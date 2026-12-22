"""Bluto v2.4.17 modern Python 3 engine (powered by `repos/Bluto/Bluto/doc/`).

Note: Upstream `darryllane/Bluto` is a legacy Python 2.7 tool (defunct Netcraft
scraper, search-engine scraping, and unauthenticated HIBP v2). This module
rebuilds Bluto's core workflow cleanly in Python 3 using `dnspython` and its
official wordlists:
  - MX & NS record enumeration
  - Zone transfer (AXFR) check per nameserver
  - Wildcard DNS detection & automatic wildcard-IP filtering
  - Subdomain discovery from `subdomains-top1mil-20000.txt` or `lots-of-spinach.txt` (`-e`)
  - High-value subdomain highlighting from `sub_interest.txt` (33 labels)
  - Passive `crt.sh` Certificate Transparency lookup (modern Netcraft replacement)
  - Optional masked Hunter.io API (`hunter_key`) domain email enumeration
  - Optional masked HIBP v3 API (`hibp_key`) breach check + shared disposable blocklist tagging
"""
from __future__ import annotations

import asyncio
import re
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import dns.query
import dns.resolver
import dns.zone
import httpx

import storage
from tools import disposable_tool

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "Bluto"
DOC_DIR = REPO_DIR / "Bluto" / "doc"

WORDLISTS: Dict[str, str] = {
    "top20k": "subdomains-top1mil-20000.txt",
    "spinach": "lots-of-spinach.txt",
}
INTEREST_FILE = DOC_DIR / "sub_interest.txt"

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SUB_LABEL_RE = re.compile(r"^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$")

_counts_cache: Dict[str, int] = {}
_interest_cache: Optional[Set[str]] = None
_UA = "Mozilla/5.0 (X11; Linux x86_64) Bluto-Dossier/2.4"


def clean_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    if s.startswith(("http://", "https://")):
        s = urlparse(s).hostname or ""
    else:
        s = s.split("/", 1)[0].split(":", 1)[0]
    s = s.strip(".")
    if s.startswith("*."):
        s = s[2:]
    if not DOMAIN_RE.fullmatch(s):
        raise ValueError(f"Invalid domain: {raw}")
    return s


def _count_lines(p: Path) -> int:
    k = str(p)
    if k in _counts_cache:
        return _counts_cache[k]
    if not p.is_file():
        return 0
    with p.open("rb") as f:
        cnt = sum(c.count(b"\n") for c in iter(lambda: f.read(1 << 16), b""))
    _counts_cache[k] = cnt
    return cnt


def load_interesting_labels() -> Set[str]:
    global _interest_cache
    if _interest_cache is not None:
        return _interest_cache
    labels: Set[str] = set()
    if INTEREST_FILE.is_file():
        for ln in INTEREST_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            w = ln.strip().lower()
            if w:
                labels.add(w)
    _interest_cache = labels
    return labels


def is_interesting_host(host: str, base_domain: str) -> bool:
    h = host.lower().strip(".")
    if h.endswith("." + base_domain):
        prefix = h[: -(len(base_domain) + 1)]
        labels = load_interesting_labels()
        return any(part in labels for part in prefix.split("."))
    return False


def _load_wordlist(wordlist_id: str, limit: int) -> List[str]:
    fname = WORDLISTS.get(wordlist_id) or WORDLISTS["top20k"]
    path = DOC_DIR / fname
    if not path.is_file():
        return []
    cap = max(1, min(int(limit), 5000))
    out: List[str] = []
    seen: Set[str] = set()
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for ln in f:
            w = ln.strip().lower().strip(".")
            if not w or w.startswith("#") or w in seen or not SUB_LABEL_RE.fullmatch(w):
                continue
            seen.add(w)
            out.append(w)
            if len(out) >= cap:
                break
    return out


def get_meta() -> Dict[str, Any]:
    cfg = storage.get_settings_raw()
    return {
        "repo_present": REPO_DIR.exists(),
        "version": "2.4.17",
        "legacy_python2_upstream": True,
        "wordlists": [
            {"id": k, "file": fname, "present": (DOC_DIR / fname).is_file(), "lines": _count_lines(DOC_DIR / fname)}
            for k, fname in WORDLISTS.items()
        ],
        "interest_count": len(load_interesting_labels()),
        "user_agents_count": _count_lines(DOC_DIR / "user_agents.txt"),
        "hunter_set": bool(cfg.get("hunter_key")),
        "hibp_set": bool(cfg.get("hibp_key")),
    }


def _resolve_type(name: str, rtype: str, timeout_s: float = 3.0) -> List[str]:
    res = dns.resolver.Resolver()
    res.timeout = timeout_s
    res.lifetime = timeout_s
    try:
        ans = res.resolve(name, rtype)
        if rtype == "MX":
            return sorted({f"{r.preference} {str(r.exchange).rstrip('.')}" for r in ans})
        return sorted({str(r).rstrip(".") for r in ans})
    except Exception:
        return []


def _check_axfr(domain: str, ns_hosts: List[str], timeout_s: float = 4.0) -> Dict[str, Any]:
    vulnerable: List[Dict[str, Any]] = []
    tested = 0
    for ns in ns_hosts[:8]:
        tested += 1
        ns_ips = _resolve_type(ns, "A", timeout_s=2.5)
        if not ns_ips:
            continue
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ns_ips[0], domain, timeout=timeout_s, lifetime=timeout_s))
            names = sorted({f"{str(n)}.{domain}".lstrip("@.") if str(n) != "@" else domain for n in z.nodes.keys()})
            vulnerable.append({"ns": ns, "ip": ns_ips[0], "records": names[:200], "count": len(names)})
        except Exception:
            continue
    return {"tested": tested, "vulnerable": bool(vulnerable), "transfers": vulnerable}


def _detect_wildcard(domain: str, timeout_s: float = 2.5) -> List[str]:
    probe = f"{uuid.uuid4().hex[:14]}.{domain}"
    return _resolve_type(probe, "A", timeout_s=timeout_s)


async def _fetch_crtsh(domain: str) -> List[str]:
    out: Set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _UA}, follow_redirects=True) as client:
            resp = await client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list):
                    for r in rows:
                        for part in str(r.get("name_value") or "").splitlines():
                            n = part.strip().lower().strip(".")
                            if n.startswith("*."):
                                n = n[2:]
                            if (n == domain or n.endswith("." + domain)) and DOMAIN_RE.fullmatch(n):
                                out.add(n)
    except Exception:
        pass
    return sorted(out)


async def _fetch_hunter_emails(domain: str, api_key: str) -> List[Dict[str, Any]]:
    if not api_key:
        return []
    emails: List[Dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _UA}) as client:
            resp = await client.get(
                "https://api.hunter.io/v2/domain-search",
                params={"domain": domain, "api_key": api_key, "limit": 25},
            )
            if resp.status_code == 200:
                data = (resp.json().get("data") or {}).get("emails") or []
                for e in data:
                    val = str(e.get("value") or "").strip().lower()
                    if not val:
                        continue
                    emails.append({
                        "email": val,
                        "name": f"{e.get('first_name') or ''} {e.get('last_name') or ''}".strip(),
                        "position": e.get("position") or "",
                        "confidence": e.get("confidence"),
                        "disposable": disposable_tool.index.is_disposable(val),
                        "breaches": [],
                    })
    except Exception:
        pass
    return emails


async def _check_hibp_breaches(email: str, api_key: str) -> List[str]:
    if not api_key:
        return []
    try:
        async with httpx.AsyncClient(
            timeout=8.0,
            headers={"hibp-api-key": api_key, "user-agent": _UA},
        ) as client:
            resp = await client.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}", params={"truncateResponse": "true"})
            if resp.status_code == 200:
                return [str(b.get("Name") or "") for b in (resp.json() or []) if b.get("Name")]
    except Exception:
        pass
    return []


async def run_scan(
    domain: str,
    wordlist: str = "top20k",
    limit: int = 200,
    check_axfr: bool = True,
    use_crtsh: bool = True,
    check_emails: bool = True,
    timeout_s: float = 3.0,
    concurrency: int = 25,
) -> Dict[str, Any]:
    clean_dom = clean_domain(domain)
    t0 = time.monotonic()
    cfg = storage.get_settings_raw()
    hunter_key = cfg.get("hunter_key", "")
    hibp_key = cfg.get("hibp_key", "")

    ns_records, mx_records, wildcard_ips = await asyncio.gather(
        asyncio.to_thread(_resolve_type, clean_dom, "NS", timeout_s),
        asyncio.to_thread(_resolve_type, clean_dom, "MX", timeout_s),
        asyncio.to_thread(_detect_wildcard, clean_dom, timeout_s),
    )

    axfr = {"tested": 0, "vulnerable": False, "transfers": []}
    if check_axfr and ns_records:
        axfr = await asyncio.to_thread(_check_axfr, clean_dom, ns_records, max(timeout_s, 3.0))

    wildcard_set = set(wildcard_ips)
    candidates: Dict[str, str] = {clean_dom: "root"}
    for t in axfr.get("transfers") or []:
        for n in t.get("records") or []:
            if DOMAIN_RE.fullmatch(n.lower()):
                candidates.setdefault(n.lower(), "axfr")

    if use_crtsh:
        for s in await _fetch_crtsh(clean_dom):
            candidates.setdefault(s, "crt.sh")

    for w in _load_wordlist(wordlist, limit):
        candidates.setdefault(f"{w}.{clean_dom}", "wordlist")

    sem = asyncio.Semaphore(max(1, min(int(concurrency), 60)))

    async def resolve_sub(host: str, src: str) -> Optional[Dict[str, Any]]:
        async with sem:
            ips = await asyncio.to_thread(_resolve_type, host, "A", timeout_s)
            if not ips:
                return None
            # Filter wildcard hits for wordlist probes
            if src == "wordlist" and wildcard_set and set(ips).issubset(wildcard_set):
                return None
            return {
                "host": host,
                "ips": ips,
                "source": src,
                "interesting": is_interesting_host(host, clean_dom),
            }

    results = await asyncio.gather(*(resolve_sub(h, s) for h, s in candidates.items()))
    subdomains = sorted((r for r in results if r is not None), key=lambda x: (not x["interesting"], x["host"]))
    interesting = [s["host"] for s in subdomains if s["interesting"]]

    emails: List[Dict[str, Any]] = []
    if check_emails and hunter_key:
        emails = await _fetch_hunter_emails(clean_dom, hunter_key)
        if hibp_key and emails:
            for e in emails[:10]:
                e["breaches"] = await _check_hibp_breaches(e["email"], hibp_key)

    elapsed = round(time.monotonic() - t0, 2)
    return {
        "ok": True,
        "domain": clean_dom,
        "elapsed_s": elapsed,
        "ns": ns_records,
        "mx": mx_records,
        "wildcard": {"detected": bool(wildcard_ips), "ips": wildcard_ips},
        "axfr": axfr,
        "subdomains": subdomains,
        "interesting": interesting,
        "hosts": [s["host"] for s in subdomains],
        "emails": emails,
        "hunter_used": bool(check_emails and hunter_key),
        "hibp_used": bool(check_emails and hunter_key and hibp_key),
    }
