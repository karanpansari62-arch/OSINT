"""Aquatone Web Flyover plugin tool (uses `repos/aquatone` datasets + headless Chromium).

Features:
  - Official Aquatone port lists (`small`, `medium`, `large`, `xlarge`)
  - Live DNS resolution (IPs + CNAME)
  - Concurrent TCP port probing & HTTP/HTTPS requests with page title extraction
  - Official Wappalyzer tech fingerprinting (`static/wappalyzer_fingerprints.json`, 1,109 apps)
  - Subdomain takeover detection (GitHub Pages, S3, Heroku, Azure, Surge, Ghost, Tumblr, etc.)
  - Security headers inspection
  - Live headless Chromium screenshots (`/usr/bin/chromium`)
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AQUATONE_DIR = ROOT_DIR / "repos" / "aquatone"
FP_PATH = AQUATONE_DIR / "static" / "wappalyzer_fingerprints.json"
SHOTS_DIR = ROOT_DIR / "data" / "screenshots"

PORT_LISTS: Dict[str, List[int]] = {
    "small": [80, 443],
    "medium": [80, 443, 8000, 8080, 8443],
    "large": [80, 81, 443, 591, 2082, 2087, 2095, 2096, 3000, 8000, 8001, 8008, 8080, 8083, 8443, 8834, 8888],
    "xlarge": [
        80, 81, 300, 443, 591, 593, 832, 981, 1010, 1311, 2082, 2087, 2095, 2096, 2480,
        3000, 3128, 3333, 4243, 4567, 4711, 4712, 4993, 5000, 5104, 5108, 5800, 6543,
        7000, 7396, 7474, 8000, 8001, 8008, 8014, 8042, 8069, 8080, 8081, 8088, 8090,
        8091, 8118, 8123, 8172, 8222, 8243, 8280, 8281, 8333, 8443, 8500, 8834, 8880,
        8888, 8983, 9000, 9043, 9060, 9080, 9090, 9091, 9200, 9443, 9800, 9981, 12443,
        16080, 18091, 18092, 20720, 28017,
    ],
}

# Takeover signatures matching Aquatone's `url_takeover_detector.go`
TAKEOVER_SIGNATURES: List[Dict[str, Any]] = [
    {"provider": "GitHub Pages", "cnames": [".github.io"], "body": ["There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file"]},
    {"provider": "Amazon S3", "cnames": [".amazonaws.com"], "body": ["The specified bucket does not exist", "NoSuchBucket"]},
    {"provider": "Heroku", "cnames": [".herokuapp.com", ".herokudns.com"], "body": ["No such app", "herokucdn.com/error-pages/no-such-app"]},
    {"provider": "Azure", "cnames": [".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net"], "body": ["404 Web Site not found"]},
    {"provider": "Surge.sh", "cnames": [".surge.sh"], "body": ["project not found"]},
    {"provider": "Ghost", "cnames": [".ghost.io"], "body": ["The thing you were looking for is no longer here"]},
    {"provider": "Tumblr", "cnames": [".tumblr.com"], "body": ["There's nothing here.", "Whatever you were looking for doesn't currently exist"]},
    {"provider": "Helpjuice", "cnames": [".helpjuice.com"], "body": ["We could not find what you're looking for"]},
    {"provider": "HelpScout", "cnames": [".helpscoutdocs.com"], "body": ["No settings were found for this company"]},
    {"provider": "ReadMe", "cnames": [".readme.io"], "body": ["Project doesnt exist... yet!"]},
    {"provider": "Pantheon", "cnames": [".pantheonsite.io"], "body": ["The gods are wise, but do not know of the site which you seek"]},
    {"provider": "Strikingly", "cnames": [".s.strikinglydns.com"], "body": ["page not found"]},
    {"provider": "UptimeRobot", "cnames": ["stats.uptimerobot.com"], "body": ["page not found"]},
    {"provider": "Cargo Collective", "cnames": [".cargocollective.com"], "body": ["404 Not Found"]},
    {"provider": "UserVoice", "cnames": [".uservoice.com"], "body": ["This UserVoice subdomain is currently available!"]},
    {"provider": "WordPress.com", "cnames": [".wordpress.com"], "body": ["Do you want to register"]},
    {"provider": "Campaign Monitor", "cnames": [".createsend.com"], "body": ["Trying to access your account?"]},
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
META_RE = re.compile(r'<meta[^>]+name=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']', re.IGNORECASE)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def _clean_pattern(pat: str) -> str:
    return pat.split("\\;")[0]


def _compile_fingerprints() -> List[Dict[str, Any]]:
    if not FP_PATH.exists():
        return []
    raw = json.loads(FP_PATH.read_text(encoding="utf-8", errors="ignore"))
    compiled: List[Dict[str, Any]] = []
    for item in raw:
        try:
            hdrs = []
            for hk, hv in (item.get("headers") or {}).items():
                if hv:
                    hdrs.append((hk.lower(), re.compile(_clean_pattern(str(hv)), re.IGNORECASE)))
            html_pats = [re.compile(_clean_pattern(str(p)), re.IGNORECASE) for p in (item.get("html") or [])[:6] if p]
            scr_pats = [re.compile(_clean_pattern(str(p)), re.IGNORECASE) for p in (item.get("script") or [])[:6] if p]
            meta_pats = []
            for mk, mv in (item.get("meta") or {}).items():
                if mv:
                    meta_pats.append((mk.lower(), re.compile(_clean_pattern(str(mv)), re.IGNORECASE)))
            if hdrs or html_pats or scr_pats or meta_pats:
                compiled.append(
                    {
                        "name": item.get("name", ""),
                        "categories": item.get("categories") or [],
                        "headers": hdrs,
                        "html": html_pats,
                        "script": scr_pats,
                        "meta": meta_pats,
                    }
                )
        except re.error:
            continue
    return compiled


FINGERPRINTS = _compile_fingerprints()


def find_browser() -> Optional[str]:
    for cand in ("chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def get_meta() -> Dict[str, Any]:
    return {
        "repo_present": AQUATONE_DIR.exists(),
        "fingerprints_count": len(FINGERPRINTS),
        "port_presets": {k: len(v) for k, v in PORT_LISTS.items()},
        "browser_binary": find_browser(),
        "screenshots_ready": bool(find_browser()),
        "takeover_checks": len(TAKEOVER_SIGNATURES),
    }


def _fingerprint_page(headers: Dict[str, str], html: str) -> List[Dict[str, Any]]:
    low_hdrs = {k.lower(): v for k, v in headers.items()}
    scripts = SCRIPT_RE.findall(html)
    metas = {m[0].lower(): m[1] for m in META_RE.findall(html)}
    matched: List[Dict[str, Any]] = []
    sample_html = html[:120000]

    for fp in FINGERPRINTS:
        hit = False
        for hk, rx in fp["headers"]:
            if hk in low_hdrs and rx.search(low_hdrs[hk]):
                hit = True
                break
        if not hit:
            for mk, rx in fp["meta"]:
                if mk in metas and rx.search(metas[mk]):
                    hit = True
                    break
        if not hit:
            for rx in fp["script"]:
                if any(rx.search(s) for s in scripts):
                    hit = True
                    break
        if not hit:
            for rx in fp["html"]:
                if rx.search(sample_html):
                    hit = True
                    break
        if hit:
            matched.append({"name": fp["name"], "categories": fp["categories"]})
    return matched[:25]


def _resolve_host(hostname: str) -> Dict[str, Any]:
    ips: List[str] = []
    cname = ""
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({i[4][0] for i in infos if i and i[4]})
    except Exception:
        pass
    try:
        import dns.resolver
        res = dns.resolver.Resolver()
        res.lifetime = 3.0
        ans = res.resolve(hostname, "CNAME")
        for r in ans:
            cname = str(r.target).rstrip(".")
            break
    except Exception:
        pass
    return {"ips": ips, "cname": cname}


def _detect_takeover(cname: str, body: str) -> Optional[str]:
    low_c = (cname or "").lower()
    for sig in TAKEOVER_SIGNATURES:
        cname_hit = any(c in low_c for c in sig["cnames"])
        body_hit = any(b in body for b in sig["body"])
        if cname_hit and body_hit:
            return sig["provider"]
    return None


async def _tcp_open(host: str, port: int, timeout: float = 1.6) -> bool:
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _capture_screenshot_sync(url: str, out_file: Path, browser: str, timeout: int = 18) -> bool:
    try:
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            "--ignore-certificate-errors",
            "--window-size=1280,800",
            f"--screenshot={out_file}",
            url,
        ]
        subprocess.run(cmd, capture_output=True, timeout=timeout)
        return out_file.exists() and out_file.stat().st_size > 1000
    except Exception:
        return False


def _normalize_targets(raw_targets: List[str]) -> List[Tuple[str, Optional[str]]]:
    """Returns list of (hostname, explicit_url_or_none)."""
    out: List[Tuple[str, Optional[str]]] = []
    seen: set[str] = set()
    for item in raw_targets:
        t = (item or "").strip()
        if not t or t.startswith("#"):
            continue
        if t.startswith(("http://", "https://")):
            parsed = urlparse(t)
            host = (parsed.hostname or "").lower()
            if host and t.lower() not in seen:
                seen.add(t.lower())
                out.append((host, t))
        else:
            host = t.split("/", 1)[0].split(":", 1)[0].lower()
            if host and host not in seen:
                seen.add(host)
                out.append((host, None))
    return out[:25]


async def scan_targets(
    targets: List[str],
    ports_preset: str = "small",
    take_screenshots: bool = True,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    normalized = _normalize_targets(targets)
    ports = PORT_LISTS.get(ports_preset, PORT_LISTS["small"])
    browser = find_browser() if take_screenshots else None
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()

    pages: List[Dict[str, Any]] = []
    hosts_summary: List[Dict[str, Any]] = []

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=timeout, headers={"User-Agent": UA}) as client:
        for hostname, explicit_url in normalized:
            dns_info = await asyncio.to_thread(_resolve_host, hostname)
            urls_to_probe: List[str] = []
            open_ports: List[int] = []

            if explicit_url:
                urls_to_probe.append(explicit_url)
            else:
                checks = await asyncio.gather(*[_tcp_open(hostname, p) for p in ports])
                open_ports = [p for p, ok in zip(ports, checks) if ok]
                for p in open_ports:
                    if p in (443, 8443, 9443, 12443, 2087, 2096, 8083):
                        urls_to_probe.append(f"https://{hostname}" if p == 443 else f"https://{hostname}:{p}")
                    elif p == 80:
                        urls_to_probe.append(f"http://{hostname}")
                    else:
                        urls_to_probe.append(f"http://{hostname}:{p}")
                if not urls_to_probe and dns_info["ips"]:
                    urls_to_probe = [f"https://{hostname}", f"http://{hostname}"]

            hosts_summary.append(
                {
                    "host": hostname,
                    "ips": dns_info["ips"],
                    "cname": dns_info["cname"],
                    "open_ports": open_ports,
                }
            )

            for url in urls_to_probe[:6]:
                t0 = time.perf_counter()
                try:
                    resp = await client.get(url)
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                    body = resp.text or ""
                    tm = TITLE_RE.search(body)
                    title = re.sub(r"\s+", " ", tm.group(1)).strip()[:140] if tm else ""
                    hdrs = dict(resp.headers)
                    tech = _fingerprint_page(hdrs, body)
                    takeover = _detect_takeover(dns_info["cname"], body)

                    sec_hdrs = {
                        k: hdrs.get(k) or hdrs.get(k.lower()) or ""
                        for k in ("strict-transport-security", "content-security-policy", "x-frame-options", "server", "x-powered-by")
                    }

                    shot_url = None
                    if browser and len(pages) < 12:
                        fname = hashlib.sha1(url.encode("utf-8")).hexdigest()[:14] + ".png"
                        shot_path = SHOTS_DIR / fname
                        ok_shot = await asyncio.to_thread(_capture_screenshot_sync, str(resp.url), shot_path, browser)
                        if ok_shot:
                            shot_url = f"/api/tools/aquatone/screenshot/{fname}"

                    pages.append(
                        {
                            "host": hostname,
                            "url": url,
                            "final_url": str(resp.url),
                            "status": resp.status_code,
                            "title": title,
                            "latency_ms": latency_ms,
                            "ips": dns_info["ips"],
                            "cname": dns_info["cname"],
                            "tech": tech,
                            "takeover": takeover,
                            "headers": sec_hdrs,
                            "screenshot_url": shot_url,
                        }
                    )
                except Exception as exc:
                    pages.append(
                        {
                            "host": hostname,
                            "url": url,
                            "final_url": url,
                            "status": None,
                            "title": "",
                            "latency_ms": int((time.perf_counter() - t0) * 1000),
                            "ips": dns_info["ips"],
                            "cname": dns_info["cname"],
                            "tech": [],
                            "takeover": None,
                            "headers": {},
                            "screenshot_url": None,
                            "error": exc.__class__.__name__,
                        }
                    )

    return {
        "ports_preset": ports_preset,
        "hosts_scanned": len(normalized),
        "hosts": hosts_summary,
        "pages": pages,
        "live_pages": sum(1 for p in pages if p.get("status") is not None),
        "takeovers_found": sum(1 for p in pages if p.get("takeover")),
        "screenshots_taken": sum(1 for p in pages if p.get("screenshot_url")),
        "duration_s": round(time.perf_counter() - t_start, 2),
    }
