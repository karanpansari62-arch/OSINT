"""gdns — Google / Cloudflare DNS-over-HTTPS (DoH) lookup plugin (`repos/gdns`).

Python port of `hrbrmstr/gdns`:
  - `query` / `dig` via Google DoH (`https://dns.google/resolve`) or Cloudflare DoH
  - Automatic IP → `.in-addr.arpa` / `.ip6.arpa` reverse pointer conversion for `PTR`
  - `bulk_query` across up to 50 domains/IPs concurrently
  - Full DNSSEC status flags (`AD`, `CD`, `TC`, `RD`, `RA`), rcode names, TTLs, and `Authority`
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import httpx

ROOT_DIR = __import__("pathlib").Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "gdns"

RESOLVERS: Dict[str, str] = {
    "google": "https://dns.google/resolve",
    "cloudflare": "https://cloudflare-dns.com/dns-query",
}

RR_TYPES: Dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "DS": 43,
    "RRSIG": 46,
    "NSEC": 47,
    "DNSKEY": 48,
    "CAA": 257,
    "ANY": 255,
}
RR_NAMES: Dict[int, str] = {v: k for k, v in RR_TYPES.items()}
RCODES: Dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_UA = "Mozilla/5.0 (X11; Linux x86_64) gdns-Dossier/1.0"


def normalize_target(raw: str, rtype: str) -> tuple[str, str]:
    s = (raw or "").strip().lower()
    if s.startswith(("http://", "https://")):
        s = urlparse(s).hostname or ""
    else:
        s = s.split("/", 1)[0].split(":", 1)[0] if not _is_ip(s) else s
    s = s.strip(".")
    if _is_ip(s):
        return ipaddress.ip_address(s).reverse_pointer, "PTR"
    if not DOMAIN_RE.fullmatch(s):
        raise ValueError(f"Invalid domain or IP: {raw}")
    rt = (rtype or "A").strip().upper()
    if rt not in RR_TYPES:
        raise ValueError(f"Unsupported record type: {rt}")
    return s, rt


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def get_meta() -> Dict[str, Any]:
    return {
        "repo_present": REPO_DIR.exists(),
        "resolvers": list(RESOLVERS.keys()),
        "record_types": list(RR_TYPES.keys()),
    }


async def _query_one(
    client: httpx.AsyncClient,
    raw_target: str,
    rtype: str,
    resolver: str,
    cd: bool,
    edns_subnet: str,
) -> Dict[str, Any]:
    qname, qtype = normalize_target(raw_target, rtype)
    url = RESOLVERS.get(resolver) or RESOLVERS["google"]
    params: Dict[str, Any] = {"name": qname, "type": qtype}
    if cd:
        params["cd"] = "true"
    if edns_subnet.strip():
        params["edns_client_subnet"] = edns_subnet.strip()
    headers = {"Accept": "application/dns-json", "User-Agent": _UA}
    try:
        resp = await client.get(url, params=params, headers=headers)
        if resp.status_code != 200:
            return {"entity": raw_target, "query": qname, "qtype": qtype, "ok": False, "error": f"HTTP {resp.status_code}", "answers": []}
        d = resp.json()
        answers = []
        for a in (d.get("Answer") or []):
            tnum = int(a.get("type") or 0)
            answers.append({
                "name": str(a.get("name") or "").rstrip("."),
                "type": RR_NAMES.get(tnum, str(tnum)),
                "type_id": tnum,
                "ttl": int(a.get("TTL") or 0),
                "data": str(a.get("data") or ""),
            })
        authority = []
        for a in (d.get("Authority") or []):
            tnum = int(a.get("type") or 0)
            authority.append({
                "name": str(a.get("name") or "").rstrip("."),
                "type": RR_NAMES.get(tnum, str(tnum)),
                "ttl": int(a.get("TTL") or 0),
                "data": str(a.get("data") or ""),
            })
        status_code = int(d.get("Status") or 0)
        return {
            "entity": raw_target,
            "query": qname,
            "qtype": qtype,
            "ok": True,
            "status": status_code,
            "status_name": RCODES.get(status_code, f"CODE_{status_code}"),
            "ad": bool(d.get("AD")),
            "cd": bool(d.get("CD")),
            "tc": bool(d.get("TC")),
            "ra": bool(d.get("RA")),
            "comment": str(d.get("Comment") or ""),
            "answers": answers,
            "authority": authority,
        }
    except Exception as exc:
        return {"entity": raw_target, "query": qname, "qtype": qtype, "ok": False, "error": str(exc), "answers": []}


async def run_lookup(
    targets: List[str],
    rtype: str = "A",
    resolver: str = "google",
    cd: bool = False,
    edns_subnet: str = "",
) -> Dict[str, Any]:
    cleaned = [t.strip() for t in targets if t and t.strip()][:50]
    if not cleaned:
        raise ValueError("At least one domain or IP is required.")
    if resolver not in RESOLVERS:
        raise ValueError(f"Unsupported resolver: {resolver}")
    if rtype.upper() not in RR_TYPES:
        raise ValueError(f"Unsupported record type: {rtype}")

    # Validate targets eagerly before issuing any requests
    for t in cleaned:
        normalize_target(t, rtype)

    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=10.0) as client:
        rows = await asyncio.gather(*(_query_one(client, t, rtype, resolver, cd, edns_subnet) for t in cleaned))

    flat_answers: List[Dict[str, Any]] = []
    domains: Set[str] = set()
    ips: Set[str] = set()
    for r in rows:
        if r.get("query") and not r["query"].endswith((".in-addr.arpa", ".ip6.arpa")):
            domains.add(r["query"])
        for a in r.get("answers") or []:
            flat_answers.append({"entity": r["entity"], "status": r.get("status_name", ""), "ad": r.get("ad", False), **a})
            val = a["data"].strip().rstrip(".")
            if a["type"] in ("A", "AAAA"):
                ips.add(val)
            elif a["type"] in ("CNAME", "NS", "PTR") and DOMAIN_RE.fullmatch(val.lower()):
                domains.add(val.lower())
            elif a["type"] == "MX" and " " in val:
                mx_host = val.split(" ", 1)[1].strip().rstrip(".").lower()
                if DOMAIN_RE.fullmatch(mx_host):
                    domains.add(mx_host)

    return {
        "ok": True,
        "resolver": resolver,
        "rtype": rtype.upper(),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "queries_count": len(rows),
        "answers_count": len(flat_answers),
        "unique_ips": len(ips),
        "domains": sorted(domains),
        "results": rows,
        "answers": flat_answers,
    }
