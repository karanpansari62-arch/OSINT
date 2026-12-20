"""Sylva Identity Discovery & Recursive Branching Adapter.

Uses the merged Sylva repository datasets (`pgp.json`, `site_patterns.json`) plus
live GitHub, GitLab, OpenPGP.org, Reddit, Phone, Domain, and cross-platform link
extraction — producing structured identities and correlation graph edges.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SYLVA_DATA_DIR = ROOT_DIR / "repos" / "sylva" / "src" / "sylva" / "data"
PGP_JSON_PATH = SYLVA_DATA_DIR / "pgp.json"
SITE_PATTERNS_PATH = SYLVA_DATA_DIR / "site_patterns.json"

USER_AGENT = "OSINT-Hub-Sylva/1.0 (https://github.com/ppfeister/sylva)"
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
FINGERPRINT_RE = re.compile(r"^[A-Fa-f0-9]{40}(?:[A-Fa-f0-9]{24})?$")
KEYID_RE = re.compile(r"^[A-Fa-f0-9]{16}$")


def load_sylva_metadata() -> Dict[str, Any]:
    pgp_targets = []
    if PGP_JSON_PATH.exists():
        pgp_targets = json.loads(PGP_JSON_PATH.read_text(encoding="utf-8")).get("targets", [])
    site_patterns = {}
    if SITE_PATTERNS_PATH.exists():
        site_patterns = json.loads(SITE_PATTERNS_PATH.read_text(encoding="utf-8")).get("patterns", {})
    return {
        "pgp_targets": pgp_targets,
        "site_patterns": site_patterns,
        "pgp_target_count": len(pgp_targets),
        "site_pattern_count": len(site_patterns),
    }


def _extract_pgp_uids_from_armored(armored: str) -> List[Dict[str, str]]:
    """Lightweight fallback UID extractor from ASCII-armored PGP blocks if pgpy isn't available."""
    results: List[Dict[str, str]] = []
    try:
        # Try Sylva's bundled pgpy helper first if available
        import sys
        sylva_src = str(ROOT_DIR / "repos" / "sylva" / "src")
        if sylva_src not in sys.path:
            sys.path.insert(0, sylva_src)
        from sylva.helpers import pgpy  # type: ignore
        key, _ = pgpy.PGPKey.from_blob(armored)
        for uid in key._uids:
            results.append(
                {
                    "name": getattr(uid, "name", "") or "",
                    "email": getattr(uid, "email", "") or "",
                    "comment": getattr(uid, "comment", "") or "",
                }
            )
        return results
    except Exception:
        pass
    # Regex fallback on emails embedded in text (if any)
    for m in set(EMAIL_RE.findall(armored)):
        results.append({"name": "", "email": m, "comment": ""})
    return results


async def scan_github(query: str, github_token: str = "", timeout: float = 12.0) -> Dict[str, Any]:
    """Queries GitHub user profile, public repos, commit authors (leaked names/emails), and GPG keys."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    out: Dict[str, Any] = {
        "module": "github",
        "query": query,
        "profile": None,
        "users_matched": [],
        "commit_identities": [],
        "gpg_keys": [],
        "repos": [],
        "emails_found": [],
        "names_found": [],
        "error": None,
    }

    is_email = bool(EMAIL_RE.fullmatch(query.strip()))
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        try:
            # 1) Direct profile lookup if likely username
            if not is_email and " " not in query.strip():
                r_user = await client.get(f"https://api.github.com/users/{quote(query.strip())}", headers=headers)
                if r_user.status_code == 200:
                    u = r_user.json()
                    out["profile"] = {
                        "login": u.get("login"),
                        "name": u.get("name"),
                        "bio": u.get("bio"),
                        "email": u.get("email"),
                        "company": u.get("company"),
                        "location": u.get("location"),
                        "blog": u.get("blog"),
                        "twitter_username": u.get("twitter_username"),
                        "public_repos": u.get("public_repos"),
                        "followers": u.get("followers"),
                        "following": u.get("following"),
                        "avatar_url": u.get("avatar_url"),
                        "html_url": u.get("html_url"),
                        "created_at": u.get("created_at"),
                    }
                    if u.get("email"):
                        out["emails_found"].append(u["email"])
                    if u.get("name"):
                        out["names_found"].append(u["name"])

                    # Public repos
                    r_repos = await client.get(
                        f"https://api.github.com/users/{quote(u['login'])}/repos?sort=updated&per_page=10",
                        headers=headers,
                    )
                    if r_repos.status_code == 200:
                        for repo in r_repos.json():
                            out["repos"].append(
                                {
                                    "name": repo.get("name"),
                                    "full_name": repo.get("full_name"),
                                    "description": repo.get("description"),
                                    "language": repo.get("language"),
                                    "stars": repo.get("stargazers_count", 0),
                                    "fork": repo.get("fork", False),
                                    "html_url": repo.get("html_url"),
                                }
                            )

                    # Public events for leaked commit author emails (works without higher search quota!)
                    r_events = await client.get(
                        f"https://api.github.com/users/{quote(u['login'])}/events/public?per_page=50",
                        headers=headers,
                    )
                    seen_ident: set[tuple[str, str]] = set()
                    if r_events.status_code == 200:
                        for ev in r_events.json():
                            if ev.get("type") == "PushEvent":
                                for c in ev.get("payload", {}).get("commits", []):
                                    author = c.get("author", {}) or {}
                                    aname = (author.get("name") or "").strip()
                                    aemail = (author.get("email") or "").strip()
                                    key = (aname, aemail)
                                    if (aname or aemail) and key not in seen_ident:
                                        seen_ident.add(key)
                                        is_noreply = "noreply.github.com" in aemail.lower()
                                        out["commit_identities"].append(
                                            {
                                                "name": aname,
                                                "email": aemail,
                                                "is_noreply": is_noreply,
                                                "repo": (ev.get("repo") or {}).get("name", ""),
                                                "source": "public_events",
                                            }
                                        )
                                        if aemail and not is_noreply:
                                            out["emails_found"].append(aemail)
                                        if aname:
                                            out["names_found"].append(aname)

                    # GitHub GPG keys
                    r_gpg = await client.get(
                        f"https://api.github.com/users/{quote(u['login'])}/gpg_keys",
                        headers=headers,
                    )
                    if r_gpg.status_code == 200 and isinstance(r_gpg.json(), list):
                        for k in r_gpg.json():
                            emails = [e.get("email") for e in k.get("emails", []) if e.get("email")]
                            out["gpg_keys"].append(
                                {
                                    "key_id": k.get("key_id"),
                                    "emails": emails,
                                    "created_at": k.get("created_at"),
                                }
                            )
                            out["emails_found"].extend(emails)

                elif r_user.status_code == 403:
                    out["error"] = "GitHub API rate limit reached. Add a GitHub token in Settings for higher limits."

            # 2) Search users matching query (email, name, or handle)
            r_search = await client.get(
                f"https://api.github.com/search/users?q={quote(query.strip())}&per_page=8",
                headers=headers,
            )
            if r_search.status_code == 200:
                for item in r_search.json().get("items", []):
                    out["users_matched"].append(
                        {
                            "login": item.get("login"),
                            "html_url": item.get("html_url"),
                            "avatar_url": item.get("avatar_url"),
                            "type": item.get("type"),
                        }
                    )
        except Exception as exc:
            out["error"] = f"{exc.__class__.__name__}: {exc}"

    out["emails_found"] = sorted({e for e in out["emails_found"] if e})
    out["names_found"] = sorted({n for n in out["names_found"] if n})
    return out


async def scan_pgp(query: str, github_token: str = "", gitlab_token: str = "", timeout: float = 12.0) -> Dict[str, Any]:
    """Queries all PGP targets defined in Sylva's `pgp.json` (GitHub, GitLab, OpenPGP.org)."""
    q = query.strip()
    meta = load_sylva_metadata()
    targets = meta["pgp_targets"]
    results: List[Dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for t in targets:
            friendly = t.get("friendly_name", "Unknown")
            url_tpl = t.get("simple_url", "")
            val_pattern = t.get("validation_pattern")
            val_type = t.get("validation_type")
            sanitized = q

            if val_pattern and not re.match(val_pattern, q):
                continue
            if val_type == "encoded-email":
                if not EMAIL_RE.fullmatch(q):
                    continue
                sanitized = quote(q)
            elif val_type == "fingerprint":
                cleaned = q.replace(" ", "").removeprefix("0x")
                if not FINGERPRINT_RE.fullmatch(cleaned):
                    continue
                sanitized = cleaned
            elif val_type == "keyid":
                cleaned = q.replace(" ", "").removeprefix("0x")
                if not KEYID_RE.fullmatch(cleaned):
                    continue
                sanitized = cleaned

            url = url_tpl.format(query=sanitized)
            headers = {"User-Agent": USER_AGENT}
            if t.get("headers"):
                for hk, hv in t["headers"].items():
                    if "{}" in hv:
                        if "github" in friendly.lower() and github_token:
                            headers[hk] = hv.format(github_token)
                        elif "gitlab" in friendly.lower() and gitlab_token:
                            headers[hk] = hv.format(gitlab_token)
                        # omit unauthenticated empty Bearer header
                    else:
                        headers[hk] = hv

            try:
                resp = await client.get(url, headers=headers)
                if resp.status_code != 200:
                    continue
                uids: List[Dict[str, str]] = []
                if "api.github.com" in url:
                    data = resp.json()
                    for entry in data if isinstance(data, list) else []:
                        for em in entry.get("emails", []):
                            if em.get("email"):
                                uids.append({"name": "", "email": em["email"], "comment": f"key_id:{entry.get('key_id','')}"})
                elif "gitlab.com" in url:
                    data = resp.json()
                    for entry in data if isinstance(data, list) else []:
                        raw_key = entry.get("key", "")
                        if raw_key:
                            uids.extend(_extract_pgp_uids_from_armored(raw_key))
                elif "BEGIN PGP" in resp.text:
                    uids.extend(_extract_pgp_uids_from_armored(resp.text))
                if uids or (resp.status_code == 200 and resp.text.strip() and "[]" != resp.text.strip()):
                    results.append(
                        {
                            "provider": friendly,
                            "profile_url": t.get("profile_url", "").format(query=sanitized),
                            "uids": uids,
                            "emails": sorted({u["email"] for u in uids if u.get("email")}),
                            "raw_found": True,
                        }
                    )
            except Exception as exc:
                results.append({"provider": friendly, "error": str(exc), "uids": [], "emails": [], "raw_found": False})

    return {"module": "pgp", "query": q, "hits": results, "targets_checked": len(targets)}


async def scan_reddit(username: str, timeout: float = 12.0) -> Dict[str, Any]:
    """Queries public Reddit user profile, recent comments, and submitted posts (Sylva Reddit module)."""
    u = username.strip().lstrip("u/").lstrip("@")
    headers = {"User-Agent": "OSINT-Hub-Sylva/1.0 (by /u/osint_researcher)", "Accept": "application/json"}
    out: Dict[str, Any] = {
        "module": "reddit",
        "username": u,
        "found": False,
        "profile": None,
        "top_subreddits": [],
        "recent_comments": [],
        "recent_posts": [],
        "emails_mentioned": [],
        "error": None,
    }
    if " " in u or not u:
        out["error"] = "Reddit username cannot contain spaces."
        return out

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers=headers) as client:
        try:
            r_about = await client.get(f"https://www.reddit.com/user/{quote(u)}/about.json")
            if r_about.status_code == 404:
                return out
            if r_about.status_code == 429:
                out["error"] = "Reddit rate limit reached (429). Try again shortly."
                return out
            if r_about.status_code == 200:
                data = r_about.json().get("data", {})
                out["found"] = True
                out["profile"] = {
                    "name": data.get("name"),
                    "id": data.get("id"),
                    "created_utc": data.get("created_utc"),
                    "link_karma": data.get("link_karma", 0),
                    "comment_karma": data.get("comment_karma", 0),
                    "total_karma": data.get("total_karma", 0),
                    "is_mod": data.get("is_mod", False),
                    "verified": data.get("verified", False),
                    "icon_img": data.get("icon_img"),
                    "url": f"https://www.reddit.com/user/{u}",
                }

            sub_counts: Dict[str, int] = {}
            emails: set[str] = set()

            r_com = await client.get(f"https://www.reddit.com/user/{quote(u)}/comments.json?limit=25&sort=new")
            if r_com.status_code == 200:
                out["found"] = True
                for child in r_com.json().get("data", {}).get("children", []):
                    d = child.get("data", {})
                    sub = d.get("subreddit", "")
                    if sub:
                        sub_counts[sub] = sub_counts.get(sub, 0) + 1
                    body = d.get("body", "")
                    for em in EMAIL_RE.findall(body):
                        emails.add(em)
                    if len(out["recent_comments"]) < 10:
                        out["recent_comments"].append(
                            {
                                "subreddit": sub,
                                "body": body[:280],
                                "score": d.get("score", 0),
                                "created_utc": d.get("created_utc"),
                                "url": f"https://www.reddit.com{d.get('permalink', '')}",
                            }
                        )

            r_sub = await client.get(f"https://www.reddit.com/user/{quote(u)}/submitted.json?limit=15&sort=new")
            if r_sub.status_code == 200:
                for child in r_sub.json().get("data", {}).get("children", []):
                    d = child.get("data", {})
                    sub = d.get("subreddit", "")
                    if sub:
                        sub_counts[sub] = sub_counts.get(sub, 0) + 1
                    text = (d.get("title", "") + " " + d.get("selftext", "")).strip()
                    for em in EMAIL_RE.findall(text):
                        emails.add(em)
                    if len(out["recent_posts"]) < 10:
                        out["recent_posts"].append(
                            {
                                "subreddit": sub,
                                "title": d.get("title", ""),
                                "score": d.get("score", 0),
                                "num_comments": d.get("num_comments", 0),
                                "url": f"https://www.reddit.com{d.get('permalink', '')}",
                            }
                        )

            out["top_subreddits"] = [
                {"subreddit": k, "count": v}
                for k, v in sorted(sub_counts.items(), key=lambda x: x[1], reverse=True)[:15]
            ]
            out["emails_mentioned"] = sorted(emails)
        except Exception as exc:
            out["error"] = f"{exc.__class__.__name__}: {exc}"

    return out


async def extract_site_patterns(urls: List[str], timeout: float = 8.0) -> Dict[str, Any]:
    """Matches discovered URLs against Sylva's `site_patterns.json` to extract linked accounts."""
    meta = load_sylva_metadata()
    patterns_map: Dict[str, Any] = meta["site_patterns"]
    discovered_links: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    matched_urls: List[tuple[str, Dict[str, Any]]] = []
    for raw_url in urls[:40]:
        try:
            host = urlparse(raw_url).netloc.lower()
        except Exception:
            continue
        for domain, cfg in patterns_map.items():
            if host == domain or (cfg.get("wildcard_subdomain") and host.endswith("." + domain)):
                matched_urls.append((raw_url, cfg))
                break

    if not matched_urls:
        return {"checked": 0, "discovered": []}

    sem = asyncio.Semaphore(8)

    async def _scrape_one(client: httpx.AsyncClient, target_url: str, cfg: Dict[str, Any]) -> None:
        async with sem:
            try:
                resp = await client.get(target_url, headers={"User-Agent": USER_AGENT})
                if resp.status_code != 200:
                    return
                html = resp.text or ""
                for pat in cfg.get("patterns", []):
                    regex = pat.get("pattern")
                    if not regex:
                        continue
                    for m in re.finditer(regex, html, re.IGNORECASE):
                        gd = m.groupdict()
                        uid = (gd.get("uid") or "").strip()
                        link_url = (gd.get("url") or "").strip()
                        plat = pat.get("platform_name", "Unknown")
                        key = (plat, uid or link_url)
                        if (uid or link_url) and key not in seen:
                            seen.add(key)
                            discovered_links.append(
                                {
                                    "source_platform": cfg.get("friendly_name", ""),
                                    "source_url": target_url,
                                    "platform": plat,
                                    "type": pat.get("validation_type", "social"),
                                    "identifier": uid,
                                    "url": link_url,
                                }
                            )
            except Exception:
                return

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False) as client:
        await asyncio.gather(*[_scrape_one(client, u, c) for u, c in matched_urls])

    return {"checked": len(matched_urls), "discovered": discovered_links}


def analyze_phone(phone_str: str, default_region: str = "IN") -> Dict[str, Any]:
    """Parses & validates phone numbers using `phonenumbers` (Sylva dependency)."""
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone

        parsed = phonenumbers.parse(phone_str.strip(), default_region or None)
        num_type = phonenumbers.number_type(parsed)
        type_names = {
            0: "FIXED_LINE",
            1: "MOBILE",
            2: "FIXED_LINE_OR_MOBILE",
            3: "TOLL_FREE",
            4: "PREMIUM_RATE",
            5: "SHARED_COST",
            6: "VOIP",
            7: "PERSONAL_NUMBER",
            8: "PAGER",
            9: "UAN",
            10: "VOICEMAIL",
            99: "UNKNOWN",
        }
        return {
            "valid": phonenumbers.is_valid_number(parsed),
            "possible": phonenumbers.is_possible_number(parsed),
            "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "country_code": parsed.country_code,
            "region": phonenumbers.region_code_for_number(parsed),
            "location": geocoder.description_for_number(parsed, "en"),
            "carrier": carrier.name_for_number(parsed, "en"),
            "timezones": list(timezone.time_zones_for_number(parsed)),
            "type": type_names.get(num_type, "UNKNOWN"),
        }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def analyze_domain(raw_input: str) -> Dict[str, Any]:
    """Extracts domain/subdomain/TLD using `tldextract` (Sylva dependency)."""
    try:
        import tldextract
        ext = tldextract.extract(raw_input.strip())
        return {
            "subdomain": ext.subdomain,
            "domain": ext.domain,
            "suffix": ext.suffix,
            "registered_domain": ext.registered_domain or (f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain),
            "fqdn": ext.fqdn,
        }
    except Exception as exc:
        return {"error": str(exc)}


async def run_sylva_branch(
    query: str,
    depth: int = 1,
    settings: Optional[Dict[str, str]] = None,
    seed_urls: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Runs unified Sylva discovery: GitHub + PGP + Reddit + Pattern Extraction + branching correlation."""
    cfg = settings or {}
    gh_token = cfg.get("github_token", "")
    gl_token = cfg.get("gitlab_token", "")
    q = query.strip()

    tasks = [
        scan_github(q, github_token=gh_token),
        scan_pgp(q, github_token=gh_token, gitlab_token=gl_token),
    ]
    is_email = bool(EMAIL_RE.fullmatch(q))
    if not is_email and " " not in q:
        tasks.append(scan_reddit(q))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    gh_res = results[0] if not isinstance(results[0], Exception) else {"error": str(results[0])}
    pgp_res = results[1] if not isinstance(results[1], Exception) else {"error": str(results[1])}
    rd_res = (
        results[2]
        if len(results) > 2 and not isinstance(results[2], Exception)
        else ({"skipped": True} if len(results) <= 2 else {"error": str(results[2])})
    )

    # Pattern extraction on seed URLs + discovered GitHub/Reddit profile URLs
    urls_to_check = list(seed_urls or [])
    if isinstance(gh_res, dict) and gh_res.get("profile") and gh_res["profile"].get("blog"):
        blog = gh_res["profile"]["blog"]
        if blog and not blog.startswith("http"):
            blog = "https://" + blog
        urls_to_check.append(blog)

    patterns_res = await extract_site_patterns(urls_to_check) if urls_to_check else {"checked": 0, "discovered": []}

    # Collect emails & branched handles
    discovered_emails: set[str] = set()
    discovered_handles: set[str] = set()
    if isinstance(gh_res, dict):
        discovered_emails.update(gh_res.get("emails_found", []))
        if gh_res.get("profile") and gh_res["profile"].get("twitter_username"):
            discovered_handles.add(gh_res["profile"]["twitter_username"])
    if isinstance(pgp_res, dict):
        for h in pgp_res.get("hits", []):
            discovered_emails.update(h.get("emails", []))
    if isinstance(rd_res, dict):
        discovered_emails.update(rd_res.get("emails_mentioned", []))
    for link in patterns_res.get("discovered", []):
        if link.get("identifier"):
            discovered_handles.add(link["identifier"])

    # Optional depth 2 branch on newly discovered email(s) via OpenPGP
    branched_pgp: List[Dict[str, Any]] = []
    if depth >= 2 and discovered_emails:
        branch_emails = [e for e in sorted(discovered_emails) if e != q][:3]
        if branch_emails:
            branch_tasks = [scan_pgp(em, github_token=gh_token, gitlab_token=gl_token) for em in branch_emails]
            branched_pgp = await asyncio.gather(*branch_tasks)

    return {
        "query": q,
        "depth": depth,
        "github": gh_res,
        "pgp": pgp_res,
        "reddit": rd_res,
        "patterns": patterns_res,
        "branched_pgp": branched_pgp,
        "summary": {
            "emails_found": sorted(discovered_emails),
            "handles_found": sorted(discovered_handles),
            "github_repos": len(gh_res.get("repos", [])) if isinstance(gh_res, dict) else 0,
            "commit_identities": len(gh_res.get("commit_identities", [])) if isinstance(gh_res, dict) else 0,
            "pgp_hits": len(pgp_res.get("hits", [])) if isinstance(pgp_res, dict) else 0,
            "reddit_found": bool(rd_res.get("found")) if isinstance(rd_res, dict) else False,
            "cross_links": len(patterns_res.get("discovered", [])),
        },
        "optional_integrations": {
            "github_token_configured": bool(gh_token),
            "gitlab_token_configured": bool(gl_token),
            "veriphone_configured": bool(cfg.get("veriphone_key")),
            "intelx_configured": bool(cfg.get("intelx_key")),
            "endato_configured": bool(cfg.get("endato_name") and cfg.get("endato_key")),
        },
    }
