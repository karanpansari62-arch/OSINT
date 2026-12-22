"""Sherlock plugin tool (uses `repos/sherlock/sherlock_project/resources/data.json`)."""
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

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class SherlockCatalog:
    def __init__(self) -> None:
        self.sites: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not SHERLOCK_DATA_PATH.exists():
            return
        raw = json.loads(SHERLOCK_DATA_PATH.read_text(encoding="utf-8"))
        for name, cfg in raw.items():
            if name.startswith("$"):
                continue
            url_tpl = cfg.get("url", "")
            domain = urlparse(url_tpl.replace("{}", "test")).netloc.lower().lstrip("www.")
            self.sites.append(
                {
                    "name": name,
                    "url": url_tpl,
                    "url_probe": cfg.get("urlProbe"),
                    "domain": domain,
                    "is_nsfw": bool(cfg.get("isNSFW", False)),
                    "regex_check": cfg.get("regexCheck"),
                    "error_type": cfg.get("errorType", "status_code"),
                    "error_msg": cfg.get("errorMsg"),
                    "error_code": cfg.get("errorCode"),
                    "request_method": (cfg.get("request_method") or "GET").upper(),
                    "request_payload": cfg.get("request_payload"),
                    "headers": cfg.get("headers") or {},
                }
            )

    def stats(self) -> Dict[str, Any]:
        return {
            "total_sites": len(self.sites),
            "nsfw_sites": sum(1 for s in self.sites if s["is_nsfw"]),
            "active_sfw": sum(1 for s in self.sites if not s["is_nsfw"]),
            "data_present": SHERLOCK_DATA_PATH.exists(),
        }

    def select(self, include_nsfw: bool = False, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        out = [s for s in self.sites if include_nsfw or not s["is_nsfw"]]
        return out[:limit] if limit else out


catalog = SherlockCatalog()


def _substitute(obj: Any, username: str) -> Any:
    if isinstance(obj, str):
        return obj.replace("{}", username)
    if isinstance(obj, dict):
        return {k: _substitute(v, username) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute(v, username) for v in obj]
    return obj


async def _check_site(
    client: httpx.AsyncClient,
    site: Dict[str, Any],
    username: str,
    timeout: float,
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with sem:
        profile_url = site["url"].replace("{}", username)
        probe_url = (site.get("url_probe") or site["url"]).replace("{}", username)

        rx = site.get("regex_check")
        if rx:
            try:
                if not re.search(rx, username):
                    return {
                        "site": site["name"],
                        "domain": site["domain"],
                        "url": profile_url,
                        "status": "illegal",
                        "http_status": None,
                        "latency_ms": 0,
                    }
            except re.error:
                pass

        headers = dict(DEFAULT_HEADERS)
        for hk, hv in site.get("headers", {}).items():
            headers[str(hk)] = str(hv).replace("{}", username)

        method = site["request_method"]
        err_type = site["error_type"]
        follow_redir = err_type != "response_url"
        payload = site.get("request_payload")

        t0 = time.perf_counter()
        try:
            if method == "POST":
                resp = await client.post(
                    probe_url,
                    json=_substitute(payload, username) if payload else None,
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

            if err_type == "message":
                err_msg = site.get("error_msg")
                if isinstance(err_msg, list):
                    missing = any(str(m) in text for m in err_msg)
                else:
                    missing = bool(err_msg and str(err_msg) in text)
                status = "not_found" if (missing or code >= 400) else "found"
            elif err_type == "response_url":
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
                "site": site["name"],
                "domain": site["domain"],
                "url": profile_url,
                "status": status,
                "http_status": code,
                "latency_ms": latency_ms,
            }
        except httpx.TimeoutException:
            return {
                "site": site["name"],
                "domain": site["domain"],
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
                "url": profile_url,
                "status": "error",
                "http_status": None,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
                "detail": exc.__class__.__name__,
            }


async def stream_scan(
    username: str,
    include_nsfw: bool = False,
    concurrency: int = 40,
    timeout: float = 8.0,
    limit: Optional[int] = None,
) -> AsyncIterator[Tuple[str, Dict[str, Any]]]:
    sites = catalog.select(include_nsfw=include_nsfw, limit=limit)
    total = len(sites)
    yield ("start", {"username": username, "total": total, "include_nsfw": include_nsfw})
    if total == 0:
        yield ("done", {"username": username, "total": 0, "found": 0, "not_found": 0, "errors": 0, "duration_s": 0.0})
        return

    t0 = time.perf_counter()
    sem = asyncio.Semaphore(max(1, min(concurrency, 80)))
    found = not_found = errors = illegal = scanned = 0

    async with httpx.AsyncClient(
        verify=False,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=35),
    ) as client:
        tasks = [asyncio.create_task(_check_site(client, s, username, timeout, sem)) for s in sites]
        for coro in asyncio.as_completed(tasks):
            res = await coro
            scanned += 1
            st = res["status"]
            if st == "found":
                found += 1
            elif st == "not_found":
                not_found += 1
            elif st == "illegal":
                illegal += 1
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
            "illegal": illegal,
            "duration_s": round(time.perf_counter() - t0, 2),
        },
    )
