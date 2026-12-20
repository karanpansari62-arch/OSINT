"""Unified Username Enumeration Adapter combining Sherlock (481 sites) + WhatsMyName (691 sites)."""
from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SHERLOCK_DATA_PATH = ROOT_DIR / "repos" / "sherlock" / "sherlock_project" / "resources" / "data.json"
WMN_DATA_PATH = ROOT_DIR / "repos" / "WhatsMyName" / "wmn-data.json"

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class SiteCatalog:
    """Loads, normalizes, and caches both Sherlock and WhatsMyName site definitions."""

    def __init__(self) -> None:
        self.sherlock_sites: List[Dict[str, Any]] = []
        self.wmn_sites: List[Dict[str, Any]] = []
        self.wmn_categories: List[str] = []
        self._load()

    def _load(self) -> None:
        # Load Sherlock
        if SHERLOCK_DATA_PATH.exists():
            raw = json.loads(SHERLOCK_DATA_PATH.read_text(encoding="utf-8"))
            for name, cfg in raw.items():
                if name.startswith("$"):
                    continue
                url_tpl = cfg.get("url", "")
                domain = urlparse(url_tpl.replace("{}", "test")).netloc.lower().lstrip("www.")
                self.sherlock_sites.append(
                    {
                        "id": f"sherlock:{name}",
                        "source": "sherlock",
                        "name": name,
                        "url_template": url_tpl,
                        "url_probe": cfg.get("urlProbe"),
                        "url_main": cfg.get("urlMain", ""),
                        "domain": domain,
                        "category": "general",
                        "is_nsfw": bool(cfg.get("isNSFW", False)),
                        "regex_check": cfg.get("regexCheck"),
                        "error_type": cfg.get("errorType", "status_code"),
                        "error_msg": cfg.get("errorMsg"),
                        "error_code": cfg.get("errorCode"),
                        "request_method": cfg.get("request_method", "GET"),
                        "request_payload": cfg.get("request_payload"),
                        "headers": cfg.get("headers", {}),
                        "known": [cfg["username_claimed"]] if cfg.get("username_claimed") else [],
                        "protection": [],
                        "valid": True,
                    }
                )

        # Load WhatsMyName
        if WMN_DATA_PATH.exists():
            raw_wmn = json.loads(WMN_DATA_PATH.read_text(encoding="utf-8"))
            self.wmn_categories = sorted(raw_wmn.get("categories", []))
            for cfg in raw_wmn.get("sites", []):
                name = cfg.get("name", "Unknown")
                uri_check = cfg.get("uri_check", "")
                uri_pretty = cfg.get("uri_pretty") or uri_check
                domain = urlparse(uri_pretty.replace("{account}", "test")).netloc.lower().lstrip("www.")
                cat = cfg.get("cat", "misc")
                is_nsfw = "nsfw" in cat.lower()
                self.wmn_sites.append(
                    {
                        "id": f"wmn:{name}",
                        "source": "wmn",
                        "name": name,
                        "url_template": uri_pretty.replace("{account}", "{}"),
                        "url_probe": uri_check.replace("{account}", "{}"),
                        "url_main": f"https://{domain}/" if domain else "",
                        "domain": domain,
                        "category": cat,
                        "is_nsfw": is_nsfw,
                        "regex_check": None,
                        "error_type": "wmn",
                        "e_code": cfg.get("e_code"),
                        "e_string": cfg.get("e_string", ""),
                        "m_code": cfg.get("m_code"),
                        "m_string": cfg.get("m_string", ""),
                        "post_body": cfg.get("post_body"),
                        "headers": cfg.get("headers", {}),
                        "strip_bad_char": cfg.get("strip_bad_char"),
                        "known": cfg.get("known", []),
                        "protection": cfg.get("protection", []),
                        "valid": cfg.get("valid", True) is not False,
                    }
                )

    def stats(self) -> Dict[str, Any]:
        combined_domains = {s["domain"] for s in self.sherlock_sites if s["domain"]} | {
            s["domain"] for s in self.wmn_sites if s["domain"]
        }
        return {
            "sherlock_count": len(self.sherlock_sites),
            "wmn_count": len(self.wmn_sites),
            "wmn_active_count": sum(1 for s in self.wmn_sites if s["valid"]),
            "total_definitions": len(self.sherlock_sites) + len(self.wmn_sites),
            "unique_domains": len(combined_domains),
            "categories": self.wmn_categories,
        }

    def select_sites(
        self,
        source: str = "both",
        categories: Optional[List[str]] = None,
        include_nsfw: bool = False,
        deduplicate: bool = True,
        site_filter: Optional[str] = None,
        only_valid: bool = True,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        pool: List[Dict[str, Any]] = []
        if source in ("both", "wmn"):
            # Prefer WMN first when deduplicating because WMN carries rich e_string/m_string + categories
            pool.extend(self.wmn_sites)
        if source in ("both", "sherlock"):
            pool.extend(self.sherlock_sites)

        cat_set = {c.lower() for c in categories if c} if categories else set()
        needle = site_filter.strip().lower() if site_filter else ""

        selected: List[Dict[str, Any]] = []
        seen_urls: set[str] = set()
        for site in pool:
            if only_valid and not site.get("valid", True):
                continue
            if not include_nsfw and site.get("is_nsfw"):
                continue
            if cat_set and site.get("category", "").lower() not in cat_set:
                # Allow Sherlock sites only when 'general' is selected or no category filter
                continue
            if needle:
                hay = f"{site['name']} {site['domain']} {site['category']}".lower()
                if needle not in hay:
                    continue
            if deduplicate:
                norm_url = site["url_template"].lower().rstrip("/")
                norm_key = norm_url if "{}" in norm_url else f"{site['domain']}:{site['name'].lower()}"
                if norm_key in seen_urls:
                    continue
                seen_urls.add(norm_key)
            selected.append(site)
            if limit and len(selected) >= limit:
                break
        return selected

    def directory(
        self,
        source: str = "both",
        category: str = "",
        search: str = "",
        include_nsfw: bool = True,
        offset: int = 0,
        limit: int = 100,
    ) -> Dict[str, Any]:
        cats = [category] if category else None
        all_items = self.select_sites(
            source=source,
            categories=cats,
            include_nsfw=include_nsfw,
            deduplicate=False,
            site_filter=search or None,
            only_valid=False,
        )
        slice_items = all_items[offset : offset + limit]
        clean = [
            {
                "id": s["id"],
                "source": s["source"],
                "name": s["name"],
                "domain": s["domain"],
                "category": s["category"],
                "url_template": s["url_template"],
                "url_main": s["url_main"],
                "is_nsfw": s["is_nsfw"],
                "known": s["known"],
                "protection": s["protection"],
                "valid": s["valid"],
            }
            for s in slice_items
        ]
        return {"total": len(all_items), "offset": offset, "limit": limit, "items": clean}


catalog = SiteCatalog()


def _substitute_payload(obj: Any, username: str) -> Any:
    if isinstance(obj, str):
        return obj.replace("{}", username)
    if isinstance(obj, dict):
        return {k: _substitute_payload(v, username) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_payload(v, username) for v in obj]
    return obj


async def _check_single_site(
    client: httpx.AsyncClient,
    site: Dict[str, Any],
    username: str,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with semaphore:
        user_val = username
        strip_chars = site.get("strip_bad_char")
        if strip_chars:
            for ch in strip_chars:
                user_val = user_val.replace(ch, "")

        regex_check = site.get("regex_check")
        if regex_check:
            try:
                if not re.search(regex_check, user_val):
                    return {
                        "id": site["id"],
                        "source": site["source"],
                        "site": site["name"],
                        "domain": site["domain"],
                        "category": site["category"],
                        "url": site["url_template"].replace("{}", user_val),
                        "status": "illegal",
                        "http_status": None,
                        "latency_ms": 0,
                        "detail": "Username format rejected by site regex",
                    }
            except re.error:
                pass

        profile_url = site["url_template"].replace("{}", user_val)
        probe_tpl = site.get("url_probe") or site["url_template"]
        probe_url = probe_tpl.replace("{}", user_val)

        headers = dict(DEFAULT_HEADERS)
        if site.get("headers"):
            for hk, hv in site["headers"].items():
                headers[str(hk)] = str(hv).replace("{}", user_val).replace("{account}", user_val)

        t0 = time.perf_counter()
        try:
            if site["source"] == "wmn":
                if site.get("post_body"):
                    body = site["post_body"].replace("{account}", user_val).replace("{}", user_val)
                    resp = await client.post(
                        probe_url,
                        content=body,
                        headers=headers,
                        timeout=timeout,
                        follow_redirects=True,
                    )
                else:
                    resp = await client.get(
                        probe_url,
                        headers=headers,
                        timeout=timeout,
                        follow_redirects=True,
                    )
                latency_ms = int((time.perf_counter() - t0) * 1000)
                text = resp.text or ""
                code = resp.status_code
                e_code = site.get("e_code")
                e_str = site.get("e_string") or ""
                m_code = site.get("m_code")
                m_str = site.get("m_string") or ""

                hit_missing = (m_str and m_str in text) or (m_code and code == m_code and not (e_str and e_str in text))
                hit_exists = (e_code is None or code == e_code) and (not e_str or e_str in text)

                if e_str and e_str in text and not (m_str and m_str in text):
                    status = "found"
                elif hit_exists and not hit_missing:
                    status = "found"
                else:
                    status = "not_found"

                return {
                    "id": site["id"],
                    "source": "wmn",
                    "site": site["name"],
                    "domain": site["domain"],
                    "category": site["category"],
                    "url": profile_url,
                    "status": status,
                    "http_status": code,
                    "latency_ms": latency_ms,
                    "protection": site.get("protection", []),
                }

            # Sherlock detection rules
            method = (site.get("request_method") or "GET").upper()
            error_type = site.get("error_type", "status_code")
            follow_redir = error_type != "response_url"
            payload = site.get("request_payload")

            if method == "POST":
                resp = await client.post(
                    probe_url,
                    json=_substitute_payload(payload, user_val) if payload else None,
                    headers=headers,
                    timeout=timeout,
                    follow_redirects=follow_redir,
                )
            elif method == "HEAD":
                resp = await client.head(
                    probe_url,
                    headers=headers,
                    timeout=timeout,
                    follow_redirects=follow_redir,
                )
            else:
                resp = await client.get(
                    probe_url,
                    headers=headers,
                    timeout=timeout,
                    follow_redirects=follow_redir,
                )

            latency_ms = int((time.perf_counter() - t0) * 1000)
            code = resp.status_code
            text = resp.text or ""

            if error_type == "message":
                err_msg = site.get("error_msg")
                if isinstance(err_msg, list):
                    is_missing = any(str(m) in text for m in err_msg)
                else:
                    is_missing = bool(err_msg and str(err_msg) in text)
                status = "not_found" if (is_missing or code >= 400) else "found"
            elif error_type == "response_url":
                status = "found" if 200 <= code < 300 else "not_found"
            else:
                err_code = site.get("error_code")
                if err_code is not None and code == err_code:
                    status = "not_found"
                elif 200 <= code < 300:
                    status = "found"
                else:
                    status = "not_found"

            return {
                "id": site["id"],
                "source": "sherlock",
                "site": site["name"],
                "domain": site["domain"],
                "category": site["category"],
                "url": profile_url,
                "status": status,
                "http_status": code,
                "latency_ms": latency_ms,
                "protection": [],
            }
        except httpx.TimeoutException:
            return {
                "id": site["id"],
                "source": site["source"],
                "site": site["name"],
                "domain": site["domain"],
                "category": site["category"],
                "url": profile_url,
                "status": "error",
                "http_status": None,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
                "detail": "Timeout",
            }
        except Exception as exc:
            return {
                "id": site["id"],
                "source": site["source"],
                "site": site["name"],
                "domain": site["domain"],
                "category": site["category"],
                "url": profile_url,
                "status": "error",
                "http_status": None,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
                "detail": exc.__class__.__name__,
            }


async def stream_username_scan(
    username: str,
    source: str = "both",
    categories: Optional[List[str]] = None,
    include_nsfw: bool = False,
    deduplicate: bool = True,
    concurrency: int = 35,
    timeout: float = 8.0,
    proxy_url: Optional[str] = None,
    limit: Optional[int] = None,
) -> AsyncIterator[Tuple[str, Dict[str, Any]]]:
    """Yields (event_name, payload) tuples for SSE streaming."""
    sites = catalog.select_sites(
        source=source,
        categories=categories,
        include_nsfw=include_nsfw,
        deduplicate=deduplicate,
        only_valid=True,
        limit=limit,
    )
    total = len(sites)
    yield (
        "start",
        {
            "username": username,
            "source": source,
            "total": total,
            "deduplicate": deduplicate,
            "include_nsfw": include_nsfw,
        },
    )

    if total == 0:
        yield ("done", {"total": 0, "found": 0, "not_found": 0, "errors": 0, "illegal": 0, "duration_s": 0.0})
        return

    t_start = time.perf_counter()
    semaphore = asyncio.Semaphore(max(1, min(concurrency, 100)))
    client_kwargs: Dict[str, Any] = {
        "verify": False,
        "limits": httpx.Limits(max_connections=120, max_keepalive_connections=40),
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url

    found = 0
    not_found = 0
    errors = 0
    illegal = 0
    scanned = 0

    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [
            asyncio.create_task(_check_single_site(client, site, username, timeout, semaphore))
            for site in sites
        ]
        for coro in asyncio.as_completed(tasks):
            result = await coro
            scanned += 1
            st = result["status"]
            if st == "found":
                found += 1
            elif st == "not_found":
                not_found += 1
            elif st == "illegal":
                illegal += 1
            else:
                errors += 1

            result["progress"] = {"scanned": scanned, "total": total}
            yield ("result", result)

    yield (
        "done",
        {
            "username": username,
            "total": total,
            "scanned": scanned,
            "found": found,
            "not_found": not_found,
            "errors": errors,
            "illegal": illegal,
            "duration_s": round(time.perf_counter() - t_start, 2),
        },
    )
