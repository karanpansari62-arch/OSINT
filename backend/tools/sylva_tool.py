"""Sylva plugin tool — Identity discovery & branching using merged `repos/sylva` datasets.

Covers:
  - Full recursive branch discovery (GitHub + PGP + Reddit + site_patterns cross-links)
  - GitHub (profile, repos, public commit leaked emails/names, GPG keys)
  - PGP keyservers (`pgp.json`: GitHub, GitLab, OpenPGP.org by email/fingerprint/keyid)
  - Reddit (profile, top subreddits, recent comments & posts, mentioned emails)
  - Phone intelligence (`phonenumbers` + optional Veriphone API verification)
  - Domain / TLD breakdown (`tldextract`)
  - Cross-platform site pattern scraper (`site_patterns.json`)
  - Optional API key config (`github_token`, `gitlab_token`, `veriphone_key`, `intelx_key`, `endato_name`/`endato_key`)
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import httpx

from tools import disposable_tool

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SYLVA_DATA = ROOT_DIR / "repos" / "sylva" / "src" / "sylva" / "data"
PGP_JSON = SYLVA_DATA / "pgp.json"
PATTERNS_JSON = SYLVA_DATA / "site_patterns.json"

UA = "GHUNT-Sylva/1.0 (https://github.com/ppfeister/sylva)"
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
FP_RE = re.compile(r"^[A-Fa-f0-9]{40}(?:[A-Fa-f0-9]{24})?$")
KEYID_RE = re.compile(r"^[A-Fa-f0-9]{16}$")


def get_meta() -> Dict[str, Any]:
    pgp = json.loads(PGP_JSON.read_text(encoding="utf-8")).get("targets", []) if PGP_JSON.exists() else []
    pats = json.loads(PATTERNS_JSON.read_text(encoding="utf-8")).get("patterns", {}) if PATTERNS_JSON.exists() else {}
    return {
        "data_present": PGP_JSON.exists() and PATTERNS_JSON.exists(),
        "pgp_targets": len(pgp),
        "site_patterns": len(pats),
        "pattern_domains": sorted(pats.keys()),
        "modules": ["branch", "github", "reddit", "pgp", "phone", "domain", "patterns"],
    }


def _extract_uids(armored: str) -> List[Dict[str, str]]:
    try:
        import sys
        s_src = str(ROOT_DIR / "repos" / "sylva" / "src")
        if s_src not in sys.path:
            sys.path.insert(0, s_src)
        from sylva.helpers import pgpy  # type: ignore
        key, _ = pgpy.PGPKey.from_blob(armored)
        return [
            {
                "name": getattr(u, "name", "") or "",
                "email": getattr(u, "email", "") or "",
                "comment": getattr(u, "comment", "") or "",
            }
            for u in key._uids
        ]
    except Exception:
        return [{"name": "", "email": e, "comment": ""} for e in sorted(set(EMAIL_RE.findall(armored)))]


async def scan_github(query: str, github_token: str = "", timeout: float = 12.0) -> Dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": UA,
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    out: Dict[str, Any] = {
        "profile": None,
        "users_matched": [],
        "commit_identities": [],
        "gpg_keys": [],
        "repos": [],
        "emails_found": [],
        "names_found": [],
        "error": None,
    }
    q = query.strip()
    is_email = bool(EMAIL_RE.fullmatch(q))

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        try:
            if not is_email and " " not in q:
                ru = await client.get(f"https://api.github.com/users/{quote(q)}", headers=headers)
                if ru.status_code == 200:
                    u = ru.json()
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

                    rr = await client.get(
                        f"https://api.github.com/users/{quote(u['login'])}/repos?sort=updated&per_page=10",
                        headers=headers,
                    )
                    if rr.status_code == 200:
                        for repo in rr.json():
                            out["repos"].append(
                                {
                                    "name": repo.get("name"),
                                    "language": repo.get("language"),
                                    "stars": repo.get("stargazers_count", 0),
                                    "html_url": repo.get("html_url"),
                                }
                            )

                    revs = await client.get(
                        f"https://api.github.com/users/{quote(u['login'])}/events/public?per_page=50",
                        headers=headers,
                    )
                    seen: set[tuple[str, str]] = set()
                    if revs.status_code == 200:
                        for ev in revs.json():
                            if ev.get("type") == "PushEvent":
                                for c in ev.get("payload", {}).get("commits", []):
                                    a = c.get("author") or {}
                                    an = (a.get("name") or "").strip()
                                    ae = (a.get("email") or "").strip()
                                    if (an or ae) and (an, ae) not in seen:
                                        seen.add((an, ae))
                                        noreply = "noreply.github.com" in ae.lower()
                                        out["commit_identities"].append(
                                            {
                                                "name": an,
                                                "email": ae,
                                                "is_noreply": noreply,
                                                "repo": (ev.get("repo") or {}).get("name", ""),
                                            }
                                        )
                                        if ae and not noreply:
                                            out["emails_found"].append(ae)
                                        if an:
                                            out["names_found"].append(an)

                    rg = await client.get(f"https://api.github.com/users/{quote(u['login'])}/gpg_keys", headers=headers)
                    if rg.status_code == 200 and isinstance(rg.json(), list):
                        for k in rg.json():
                            ems = [e.get("email") for e in k.get("emails", []) if e.get("email")]
                            out["gpg_keys"].append({"key_id": k.get("key_id"), "emails": ems})
                            out["emails_found"].extend(ems)
                elif ru.status_code == 403:
                    out["error"] = "GitHub rate limit reached. Add github_token in Keys."

            rs = await client.get(f"https://api.github.com/search/users?q={quote(q)}&per_page=8", headers=headers)
            if rs.status_code == 200:
                out["users_matched"] = [
                    {"login": i.get("login"), "html_url": i.get("html_url"), "type": i.get("type")}
                    for i in rs.json().get("items", [])
                ]
        except Exception as exc:
            out["error"] = f"{exc.__class__.__name__}: {exc}"

    out["emails_found"] = sorted({e for e in out["emails_found"] if e})
    out["names_found"] = sorted({n for n in out["names_found"] if n})
    return out


async def scan_pgp(query: str, github_token: str = "", gitlab_token: str = "", timeout: float = 12.0) -> Dict[str, Any]:
    q = query.strip()
    targets = json.loads(PGP_JSON.read_text(encoding="utf-8")).get("targets", []) if PGP_JSON.exists() else []
    hits: List[Dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for t in targets:
            name = t.get("friendly_name", "PGP")
            url_tpl = t.get("simple_url", "")
            vp = t.get("validation_pattern")
            vt = t.get("validation_type")
            san = q

            if vp and not re.match(vp, q):
                continue
            if vt == "encoded-email":
                if not EMAIL_RE.fullmatch(q):
                    continue
                san = quote(q)
            elif vt == "fingerprint":
                c = q.replace(" ", "").removeprefix("0x")
                if not FP_RE.fullmatch(c):
                    continue
                san = c
            elif vt == "keyid":
                c = q.replace(" ", "").removeprefix("0x")
                if not KEYID_RE.fullmatch(c):
                    continue
                san = c

            url = url_tpl.format(query=san)
            headers = {"User-Agent": UA}
            for hk, hv in (t.get("headers") or {}).items():
                if "{}" in hv:
                    if "github" in name.lower() and github_token:
                        headers[hk] = hv.format(github_token)
                    elif "gitlab" in name.lower() and gitlab_token:
                        headers[hk] = hv.format(gitlab_token)
                else:
                    headers[hk] = hv

            try:
                resp = await client.get(url, headers=headers)
                if resp.status_code != 200:
                    continue
                uids: List[Dict[str, str]] = []
                if "api.github.com" in url:
                    for entry in resp.json() if isinstance(resp.json(), list) else []:
                        for em in entry.get("emails", []):
                            if em.get("email"):
                                uids.append({"name": "", "email": em["email"], "comment": entry.get("key_id", "")})
                elif "gitlab.com" in url:
                    for entry in resp.json() if isinstance(resp.json(), list) else []:
                        rk = entry.get("key", "")
                        if rk:
                            uids.extend(_extract_uids(rk))
                elif "BEGIN PGP" in resp.text:
                    uids.extend(_extract_uids(resp.text))
                if uids or (resp.text.strip() and resp.text.strip() != "[]"):
                    hits.append(
                        {
                            "provider": name,
                            "profile_url": t.get("profile_url", "").format(query=san),
                            "emails": sorted({u["email"] for u in uids if u.get("email")}),
                            "uids": uids,
                        }
                    )
            except Exception as exc:
                hits.append({"provider": name, "error": str(exc), "emails": [], "uids": []})

    return {"hits": hits, "targets_checked": len(targets)}


async def scan_reddit(username: str, timeout: float = 12.0) -> Dict[str, Any]:
    u = username.strip().lstrip("u/").lstrip("@")
    out: Dict[str, Any] = {
        "username": u,
        "found": False,
        "profile": None,
        "top_subreddits": [],
        "recent_comments": [],
        "recent_posts": [],
        "emails_mentioned": [],
        "error": None,
    }
    if not u or " " in u:
        out["error"] = "Invalid Reddit username."
        return out

    headers = {"User-Agent": UA, "Accept": "application/json"}
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers=headers) as client:
        try:
            ra = await client.get(f"https://www.reddit.com/user/{quote(u)}/about.json")
            if ra.status_code == 404:
                return out
            if ra.status_code == 429:
                out["error"] = "Reddit rate limit (429)."
                return out
            if ra.status_code == 200:
                d = ra.json().get("data", {})
                out["found"] = True
                out["profile"] = {
                    "name": d.get("name"),
                    "total_karma": d.get("total_karma", 0),
                    "link_karma": d.get("link_karma", 0),
                    "comment_karma": d.get("comment_karma", 0),
                    "is_mod": d.get("is_mod", False),
                    "verified": d.get("verified", False),
                    "created_utc": d.get("created_utc"),
                    "url": f"https://www.reddit.com/user/{u}",
                }

            subs: Dict[str, int] = {}
            emails: set[str] = set()
            rc = await client.get(f"https://www.reddit.com/user/{quote(u)}/comments.json?limit=25&sort=new")
            if rc.status_code == 200:
                out["found"] = True
                for ch in rc.json().get("data", {}).get("children", []):
                    d = ch.get("data", {})
                    s = d.get("subreddit", "")
                    if s:
                        subs[s] = subs.get(s, 0) + 1
                    body = d.get("body", "")
                    emails.update(EMAIL_RE.findall(body))
                    if len(out["recent_comments"]) < 10:
                        out["recent_comments"].append(
                            {
                                "subreddit": s,
                                "body": body[:280],
                                "score": d.get("score", 0),
                                "url": f"https://www.reddit.com{d.get('permalink', '')}",
                            }
                        )

            rs = await client.get(f"https://www.reddit.com/user/{quote(u)}/submitted.json?limit=15&sort=new")
            if rs.status_code == 200:
                for ch in rs.json().get("data", {}).get("children", []):
                    d = ch.get("data", {})
                    s = d.get("subreddit", "")
                    if s:
                        subs[s] = subs.get(s, 0) + 1
                    emails.update(EMAIL_RE.findall((d.get("title", "") + " " + d.get("selftext", "")).strip()))
                    if len(out["recent_posts"]) < 10:
                        out["recent_posts"].append(
                            {
                                "subreddit": s,
                                "title": d.get("title", ""),
                                "score": d.get("score", 0),
                                "url": f"https://www.reddit.com{d.get('permalink', '')}",
                            }
                        )

            out["top_subreddits"] = [{"subreddit": k, "count": v} for k, v in sorted(subs.items(), key=lambda x: x[1], reverse=True)[:15]]
            out["emails_mentioned"] = sorted(emails)
        except Exception as exc:
            out["error"] = f"{exc.__class__.__name__}: {exc}"
    return out


async def scan_patterns(urls: List[str], timeout: float = 8.0) -> Dict[str, Any]:
    patterns_map = json.loads(PATTERNS_JSON.read_text(encoding="utf-8")).get("patterns", {}) if PATTERNS_JSON.exists() else {}
    matched: List[tuple[str, Dict[str, Any]]] = []
    for raw_url in urls[:30]:
        u = raw_url.strip()
        if not u:
            continue
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        host = urlparse(u).netloc.lower()
        for dom, cfg in patterns_map.items():
            if host == dom or (cfg.get("wildcard_subdomain") and host.endswith("." + dom)):
                matched.append((u, cfg))
                break

    if not matched:
        return {"checked": 0, "discovered": [], "supported_domains": sorted(patterns_map.keys())}

    discovered: List[Dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    sem = asyncio.Semaphore(8)

    async def _one(client: httpx.AsyncClient, url: str, cfg: Dict[str, Any]) -> None:
        async with sem:
            try:
                r = await client.get(url, headers={"User-Agent": UA})
                if r.status_code != 200:
                    return
                for pat in cfg.get("patterns", []):
                    rx = pat.get("pattern")
                    if not rx:
                        continue
                    for m in re.finditer(rx, r.text or "", re.IGNORECASE):
                        gd = m.groupdict()
                        uid = (gd.get("uid") or "").strip()
                        lurl = (gd.get("url") or "").strip()
                        plat = pat.get("platform_name", "Unknown")
                        key = (plat, uid or lurl)
                        if (uid or lurl) and key not in seen:
                            seen.add(key)
                            discovered.append(
                                {
                                    "source": cfg.get("friendly_name", ""),
                                    "platform": plat,
                                    "identifier": uid,
                                    "url": lurl,
                                }
                            )
            except Exception:
                return

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False) as client:
        await asyncio.gather(*[_one(client, u, c) for u, c in matched])

    return {"checked": len(matched), "discovered": discovered}


async def analyze_phone(phone_str: str, region: str = "IN", veriphone_key: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone

        p = phonenumbers.parse(phone_str.strip(), region or None)
        types = {
            0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE",
            4: "PREMIUM_RATE", 5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER",
            8: "PAGER", 9: "UAN", 10: "VOICEMAIL", 99: "UNKNOWN",
        }
        out = {
            "valid": phonenumbers.is_valid_number(p),
            "possible": phonenumbers.is_possible_number(p),
            "e164": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL),
            "country_code": p.country_code,
            "region": phonenumbers.region_code_for_number(p),
            "location": geocoder.description_for_number(p, "en"),
            "carrier": carrier.name_for_number(p, "en"),
            "timezones": list(timezone.time_zones_for_number(p)),
            "type": types.get(phonenumbers.number_type(p), "UNKNOWN"),
        }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}

    # Optional Veriphone live enrichment (Sylva integration)
    if veriphone_key and out.get("e164"):
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.get(
                    "https://api.veriphone.io/v2/verify",
                    params={"key": veriphone_key, "default_country": region or "US", "phone": out["e164"]},
                )
                if r.status_code == 200:
                    vd = r.json()
                    out["veriphone"] = {
                        "country": vd.get("country"),
                        "phone_region": vd.get("phone_region"),
                        "carrier": vd.get("carrier"),
                        "phone_type": vd.get("phone_type"),
                    }
        except Exception as exc:
            out["veriphone_error"] = str(exc)
    return out


def analyze_domain(raw_input: str) -> Dict[str, Any]:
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


async def run_branch(query: str, depth: int = 2, settings: Optional[Dict[str, str]] = None, urls: Optional[List[str]] = None) -> Dict[str, Any]:
    cfg = settings or {}
    gh_tok = cfg.get("github_token", "")
    gl_tok = cfg.get("gitlab_token", "")
    q = query.strip()

    tasks = [scan_github(q, gh_tok), scan_pgp(q, gh_tok, gl_tok)]
    if not EMAIL_RE.fullmatch(q) and " " not in q:
        tasks.append(scan_reddit(q))
    res = await asyncio.gather(*tasks, return_exceptions=True)

    gh = res[0] if not isinstance(res[0], Exception) else {"error": str(res[0])}
    pgp = res[1] if not isinstance(res[1], Exception) else {"error": str(res[1])}
    rd = res[2] if len(res) > 2 and not isinstance(res[2], Exception) else ({"skipped": True} if len(res) <= 2 else {"error": str(res[2])})

    seed_urls = list(urls or [])
    if isinstance(gh, dict) and (gh.get("profile") or {}).get("blog"):
        seed_urls.append(gh["profile"]["blog"])
    pats = await scan_patterns(seed_urls) if seed_urls else {"checked": 0, "discovered": []}

    emails: set[str] = set()
    handles: set[str] = set()
    if isinstance(gh, dict):
        emails.update(gh.get("emails_found", []))
        tw = (gh.get("profile") or {}).get("twitter_username")
        if tw:
            handles.add(tw)
    if isinstance(pgp, dict):
        for h in pgp.get("hits", []):
            emails.update(h.get("emails", []))
    if isinstance(rd, dict):
        emails.update(rd.get("emails_mentioned", []))
    for l in pats.get("discovered", []):
        if l.get("identifier"):
            handles.add(l["identifier"])

    branched_pgp: List[Dict[str, Any]] = []
    if depth >= 2 and emails:
        next_emails = [e for e in sorted(emails) if e != q][:3]
        if next_emails:
            branched_pgp = await asyncio.gather(*[scan_pgp(e, gh_tok, gl_tok) for e in next_emails])

    return {
        "query": q,
        "depth": depth,
        "github": gh,
        "pgp": pgp,
        "reddit": rd,
        "patterns": pats,
        "branched_pgp": branched_pgp,
        "summary": {
            "emails_found": sorted(emails),
            "disposable_emails": sorted(e for e in emails if disposable_tool.index.is_disposable(e)),
            "handles_found": sorted(handles),
            "github_repos": len(gh.get("repos", [])) if isinstance(gh, dict) else 0,
            "commit_identities": len(gh.get("commit_identities", [])) if isinstance(gh, dict) else 0,
            "pgp_hits": len(pgp.get("hits", [])) if isinstance(pgp, dict) else 0,
            "reddit_found": bool(rd.get("found")) if isinstance(rd, dict) else False,
            "cross_links": len(pats.get("discovered", [])),
        },
    }
