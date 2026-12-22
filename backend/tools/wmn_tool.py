"""WhatsMyName plugin tool (uses `repos/WhatsMyName/wmn-data.json`)."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
WMN_DATA_PATH = ROOT_DIR / "repos" / "WhatsMyName" / "wmn-data.json"

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class WMNCatalog:
    def __init__(self) -> None:
        self.sites: List[Dict[str, Any]] = []
        self.categories: List[str] = []
        self._load()

    def _load(self) -> None:
        if not WMN_DATA_PATH.exists():
            return
        raw = json.loads(WMN_DATA_PATH.read_text(encoding="utf-8"))
        self.categories = sorted(raw.get("categories", []))
        for cfg in raw.get("sites", []):
            name = cfg.get("name", "Unknown")
            uri_check = cfg.get("uri_check", "")
            uri_pretty = cfg.get("uri_pretty") or uri_check
            domain = urlparse(uri_pretty.replace("{account}", "test")).netloc.lower().lstrip("www.")
            cat = cfg.get("cat", "misc")
            self.sites.append(
                {
                    "name": name,
                    "uri_check": uri_check,
                    "uri_pretty": uri_pretty,
                    "domain": domain,
                    "category": cat,
                    "is_nsfw": "nsfw" in cat.lower(),
                    "e_code": cfg.get("e_code"),
                    "e_string": cfg.get("e_string", ""),
                    "m_code": cfg.get("m_code"),
                    "m_string": cfg.get("m_string", ""),
                    "post_body": cfg.get("post_body"),
                    "headers": cfg.get("headers") or {},
                    "strip_bad_char": cfg.get("strip_bad_char"),
                    "known": cfg.get("known") or [],
                    "protection": cfg.get("protection") or [],
                    "valid": cfg.get("valid", True) is not False,
                }
            )

    def stats(self) -> Dict[str, Any]:
        return {
            "total_sites": len(self.sites),
            "active_sites": sum(1 for s in self.sites if s["valid"]),
            "nsfw_sites": sum(1 for s in self.sites if s["is_nsfw"]),
            "categories": self.categories,
            "data_present": WMN_DATA_PATH.exists(),
        }

    def select(
        self,
        category: str = "",
        include_nsfw: bool = False,
        only_valid: bool = True,
        search: str = "",
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        cat_low = category.strip().lower()
        needle = search.strip().lower()
        out: List[Dict[str, Any]] = []
        for s in self.sites:
            if only_valid and not s["valid"]:
                continue
            if not include_nsfw and s["is_nsfw"]:
                continue
            if cat_low and s["category"].lower() != cat_low:
                continue
            if needle and needle not in f"{s['name']} {s['domain']} {s['category']}".lower():
                continue
            out.append(s)
            if limit and len(out) >= limit:
                break
        return out


catalog = WMNCatalog()


async def _check_site(
    client: httpx.AsyncClient,
    site: Dict[str, Any],
    username: str,
    timeout: float,
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with sem:
        user_val = username
        strip_chars = site.get("strip_bad_char")
        if strip_chars:
            for ch in strip_chars:
                user_val = user_val.replace(ch, "")

        profile_url = site["uri_pretty"].replace("{account}", user_val)
        probe_url = site["uri_check"].replace("{account}", user_val)
        headers = dict(DEFAULT_HEADERS)
        for hk, hv in site.get("headers", {}).items():
            headers[str(hk)] = str(hv).replace("{account}", user_val)

        t0 = time.perf_counter()
        try:
            if site.get("post_body"):
                body = site["post_body"].replace("{account}", user_val)
                resp = await client.post(probe_url, content=body, headers=headers, timeout=timeout, follow_redirects=True)
            else:
                resp = await client.get(probe_url, headers=headers, timeout=timeout, follow_redirects=True)

            latency_ms = int((time.perf_counter() - t0) * 1000)
            code = resp.status_code
            text = resp.text or ""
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
                "site": site["name"],
                "domain": site["domain"],
                "category": site["category"],
                "url": profile_url,
                "status": status,
                "http_status": code,
                "latency_ms": latency_ms,
                "protection": site.get("protection", []),
            }
        except httpx.TimeoutException:
            return {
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
                "site": site["name"],
                "domain": site["domain"],
                "category": site["category"],
                "url": profile_url,
                "status": "error",
                "http_status": None,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
                "detail": exc.__class__.__name__,
            }


async def stream_scan(
    username: str,
    category: str = "",
    include_nsfw: bool = False,
    concurrency: int = 40,
    timeout: float = 8.0,
    limit: Optional[int] = None,
) -> AsyncIterator[Tuple[str, Dict[str, Any]]]:
    sites = catalog.select(category=category, include_nsfw=include_nsfw, only_valid=True, limit=limit)
    total = len(sites)
    yield ("start", {"username": username, "total": total, "category": category, "include_nsfw": include_nsfw})
    if total == 0:
        yield ("done", {"username": username, "total": 0, "found": 0, "not_found": 0, "errors": 0, "duration_s": 0.0})
        return

    t0 = time.perf_counter()
    sem = asyncio.Semaphore(max(1, min(concurrency, 80)))
    found = not_found = errors = scanned = 0

    async with httpx.AsyncClient(
        verify=False,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=35),
    ) as client:
        tasks = [asyncio.create_task(_check_site(client, s, username, timeout, sem)) for s in sites]
        for coro in asyncio.as_completed(tasks):
            res = await coro
            scanned += 1
            if res["status"] == "found":
                found += 1
            elif res["status"] == "not_found":
                not_found += 1
            else:
                errors += 1
            res["progress"] = {"scanned": scanned, "total": total}
            yield ("result", res)

    yield (
        "done",
        {
            "username": username,
            "total": total,
            "scanned": scanned,
            "found": found,
            "not_found": not_found,
            "errors": errors,
            "duration_s": round(time.perf_counter() - t0, 2),
        },
    )
