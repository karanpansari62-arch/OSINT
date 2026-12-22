"""XRay Network OSINT plugin tool (powered by `repos/xray` wordlists & grabbers).

Note: Upstream `evilsocket/xray` (v1.0.0b, Go) is marked legacy by its author
in favor of `evilsocket/legba` (Rust). This engine faithfully implements XRay's
workflow using the official `repos/xray/wordlists/*.lst` dictionaries:
  1. Passive `crt.sh` Certificate Transparency subdomain lookup
  2. Concurrent DNS subdomain enumeration from official wordlists
  3. Optional Shodan API host/port/service lookup (no port scanning)
  4. Optional ViewDNS API IP history lookup
  5. Banner & metadata grabbers:
     - HTTP/HTTPS (`Server`, `X-Powered-By`, `Location`, `<title>`, S3 bucket, `robots.txt` Disallow)
     - TLS certificate subject & SAN recursive subdomain discovery
     - DNS CHAOS (`version.bind.`, `hostname.bind.`) on port 53
     - Line banners (`ssh`, `ftp`, `smtp`, `pop`, `irc`) & `mysql` handshake on Shodan-reported ports
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import socket
import ssl
import struct
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import httpx

import storage

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
XRAY_DIR = ROOT_DIR / "repos" / "xray"
WORDLISTS_DIR = XRAY_DIR / "wordlists"

WORDLIST_FILES: Dict[str, str] = {
    "top1mil-5000": "top1mil-5000.lst",
    "top1mil-20000": "top1mil-20000.lst",
    "top1mil": "top1mil.lst",
    "default": "default.lst",
    "all": "all.lst",
}

LINE_GRABBERS: Dict[str, Set[int]] = {
    "ftp": {21},
    "ssh": {22, 2222},
    "smtp": {25, 587},
    "pop": {110},
    "irc": {6667, 6668, 6669},
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
BUCKET_RE = re.compile(r"<Name>([^<]+)</Name>")
SUB_LABEL_RE = re.compile(r"^[a-z0-9_*-]+(?:\.[a-z0-9_*-]+)*$")

_wordlist_counts_cache: Dict[str, int] = {}
_UA = "Mozilla/5.0 (X11; Linux x86_64) XRay-Dossier/1.0"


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
        raise ValueError(f"Invalid domain name: {raw}")
    return s


def _is_global_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def _count_lines(path: Path) -> int:
    key = str(path)
    if key in _wordlist_counts_cache:
        return _wordlist_counts_cache[key]
    if not path.is_file():
        return 0
    cnt = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            cnt += chunk.count(b"\n")
    _wordlist_counts_cache[key] = cnt
    return cnt


def get_wordlists_info() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key, fname in WORDLIST_FILES.items():
        p = WORDLISTS_DIR / fname
        out.append({
            "id": key,
            "file": fname,
            "present": p.is_file(),
            "lines": _count_lines(p) if p.is_file() else 0,
        })
    return out


def _load_wordlist(wordlist_id: str, limit: int) -> List[str]:
    fname = WORDLIST_FILES.get(wordlist_id) or WORDLIST_FILES["top1mil-5000"]
    path = WORDLISTS_DIR / fname
    if not path.is_file():
        return []
    words: List[str] = []
    seen: Set[str] = set()
    cap = max(1, min(int(limit), 10000))
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip().lower().strip(".")
            if not w or w.startswith("#") or w in seen:
                continue
            if not SUB_LABEL_RE.fullmatch(w):
                continue
            seen.add(w)
            words.append(w)
            if len(words) >= cap:
                break
    return words


def get_meta() -> Dict[str, Any]:
    cfg = storage.get_settings_raw()
    return {
        "repo_present": XRAY_DIR.exists(),
        "version": "1.0.0b",
        "legacy_upstream": True,
        "successor": "https://github.com/evilsocket/legba",
        "binary_ready": bool(shutil.which("xray")),
        "wordlists": get_wordlists_info(),
        "shodan_set": bool(cfg.get("shodan_key")),
        "viewdns_set": bool(cfg.get("viewdns_key")),
        "settings": storage.get_settings_masked(),
        "grabbers": [
            "http (Server, X-Powered-By, Location, <title>, S3 bucket, robots.txt)",
            "https/tls (certificate chain + recursive SAN subdomains)",
            "dns chaos (version.bind., hostname.bind.)",
            "line banners (ftp, ssh, smtp, pop, irc)",
            "mysql handshake banner",
        ],
    }


def _resolve_host(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        return ips
    except socket.gaierror:
        return []
    except Exception:
        return []


def _extract_in_scope_sub(name: str, base_domain: str) -> Optional[str]:
    n = (name or "").strip().lower().strip(".")
    if n.startswith("*."):
        n = n[2:]
    if not n or "%" in n or "*" in n:
        return None
    if n == base_domain or n.endswith("." + base_domain):
        if DOMAIN_RE.fullmatch(n):
            return n
    return None


async def fetch_crtsh_subdomains(domain: str, timeout_s: float = 12.0) -> List[str]:
    found: Set[str] = set()
    url_json = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": _UA}
    try:
        async with httpx.AsyncClient(timeout=timeout_s, headers=headers, follow_redirects=True) as client:
            resp = await client.get(url_json)
            if resp.status_code == 200:
                try:
                    rows = resp.json()
                    if isinstance(rows, list):
                        for row in rows:
                            nv = str(row.get("name_value") or "")
                            for part in nv.splitlines():
                                sub = _extract_in_scope_sub(part, domain)
                                if sub:
                                    found.add(sub)
                except Exception:
                    # Fallback matching repos/xray/crtsh.go regex
                    pat = re.compile(rf">([^<\*%]+)\.{re.escape(domain)}<", re.IGNORECASE)
                    for m in pat.findall(resp.text):
                        sub = _extract_in_scope_sub(f"{m}.{domain}", domain)
                        if sub:
                            found.add(sub)
    except Exception:
        return []
    return sorted(found)


async def fetch_viewdns_history(domain: str, api_key: str) -> List[Dict[str, Any]]:
    if not api_key:
        return []
    url = "https://api.viewdns.info/iphistory/"
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _UA}) as client:
            resp = await client.get(url, params={"domain": domain, "apikey": api_key, "output": "json"})
            if resp.status_code != 200:
                return []
            data = resp.json()
            records = ((data.get("response") or {}).get("records")) or []
            return records if isinstance(records, list) else []
    except Exception:
        return []


async def fetch_shodan_host(ip: str, api_key: str) -> Optional[Dict[str, Any]]:
    if not api_key or not _is_global_ip(ip):
        return None
    url = f"https://api.shodan.io/shodan/host/{ip}"
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _UA}) as client:
            resp = await client.get(url, params={"key": api_key, "minify": "true"})
            if resp.status_code != 200:
                return None
            d = resp.json()
            return {
                "ports": sorted(d.get("ports") or []),
                "org": d.get("org") or "",
                "isp": d.get("isp") or "",
                "asn": d.get("asn") or "",
                "os": d.get("os") or "",
                "hostnames": d.get("hostnames") or [],
                "vulns": sorted(d.get("vulns") or []),
            }
    except Exception:
        return None


def _grab_tls_info(host: str, ip: str, port: int = 443, base_domain: str = "") -> Tuple[Dict[str, str], List[str]]:
    banners: Dict[str, str] = {}
    sans: List[str] = []
    if not _is_global_ip(ip):
        return banners, sans
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                # When CERT_NONE, getpeercert() returns {} unless parsed via binary form.
                if cert:
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    if subj:
                        banners["https:chain[0]"] = (
                            f"C={subj.get('countryName','')}/O={subj.get('organizationName','')}/"
                            f"OU={subj.get('organizationalUnitName','')}/L={subj.get('localityName','')}/"
                            f"P={subj.get('stateOrProvinceName','')}/CN={subj.get('commonName','')}"
                        )
                    if base_domain:
                        cn_sub = _extract_in_scope_sub(subj.get("commonName", ""), base_domain)
                        if cn_sub:
                            sans.append(cn_sub)
                        for typ, val in cert.get("subjectAltName", ()):
                            if typ == "DNS":
                                san_sub = _extract_in_scope_sub(val, base_domain)
                                if san_sub:
                                    sans.append(san_sub)
                else:
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        pem = ssl.DER_cert_to_PEM_cert(der)
                        # Extract DNS/CN safely using OpenSSL stdlib helper if available
                        import tempfile
                        with tempfile.NamedTemporaryFile("w", suffix=".pem") as tf:
                            tf.write(pem)
                            tf.flush()
                            decoded = ssl._ssl._test_decode_cert(tf.name)  # type: ignore[attr-defined]
                        subj = dict(x[0] for x in decoded.get("subject", ()))
                        if subj:
                            banners["https:chain[0]"] = (
                                f"C={subj.get('countryName','')}/O={subj.get('organizationName','')}/"
                                f"OU={subj.get('organizationalUnitName','')}/L={subj.get('localityName','')}/"
                                f"P={subj.get('stateOrProvinceName','')}/CN={subj.get('commonName','')}"
                            )
                        if base_domain:
                            cn_sub = _extract_in_scope_sub(subj.get("commonName", ""), base_domain)
                            if cn_sub:
                                sans.append(cn_sub)
                            for typ, val in decoded.get("subjectAltName", ()):
                                if typ == "DNS":
                                    san_sub = _extract_in_scope_sub(val, base_domain)
                                    if san_sub:
                                        sans.append(san_sub)
    except Exception:
        pass
    return banners, sorted(set(sans))


async def _grab_http(host: str, ip: str, scheme: str = "https") -> Dict[str, str]:
    banners: Dict[str, str] = {}
    if not _is_global_ip(ip):
        return banners
    base_url = f"{scheme}://{host}/"
    try:
        async with httpx.AsyncClient(
            timeout=4.0,
            verify=False,
            follow_redirects=False,
            headers={"User-Agent": _UA},
        ) as client:
            resp = await client.get(base_url)
            if resp.headers.get("server"):
                banners["http:server"] = resp.headers["server"].strip()
            if resp.headers.get("x-powered-by"):
                banners["http:poweredby"] = resp.headers["x-powered-by"].strip()
            if resp.headers.get("location"):
                banners["http:redirect"] = resp.headers["location"].strip()
            body = resp.text[:65536]
            if "ListBucketResult" in body and "<Name>" in body:
                bm = BUCKET_RE.search(body)
                if bm:
                    banners["amazon:bucket"] = bm.group(1).strip()
            tm = TITLE_RE.search(body)
            if tm:
                clean_title = re.sub(r"\s+", " ", tm.group(1)).strip()[:140]
                if clean_title:
                    banners["html:title"] = clean_title
            rob = await client.get(base_url + "robots.txt")
            if rob.status_code == 200:
                disallows: List[str] = []
                for ln in rob.text.splitlines():
                    if "Disallow:" in ln:
                        tok = ln.split("Disallow:", 1)[1].strip()
                        if tok:
                            disallows.append(tok)
                    if len(disallows) >= 4:
                        disallows.append("...")
                        break
                if disallows:
                    banners["http:disallow"] = ", ".join(disallows)
    except Exception:
        pass
    return banners


def _grab_line_banner(ip: str, port: int) -> Optional[str]:
    if not _is_global_ip(ip):
        return None
    try:
        with socket.create_connection((ip, port), timeout=2.5) as sock:
            sock.settimeout(2.5)
            data = sock.recv(512)
            if not data:
                return None
            line = data.split(b"\n", 1)[0].decode("utf-8", errors="ignore").strip()
            return line[:180] if line else None
    except Exception:
        return None


def _grab_mysql_banner(ip: str, port: int = 3306) -> Optional[str]:
    if not _is_global_ip(ip):
        return None
    try:
        with socket.create_connection((ip, port), timeout=2.5) as sock:
            sock.settimeout(2.5)
            data = sock.recv(512)
            m = re.search(rb"\x0a([^\x00]+)\x00", data)
            if m:
                return m.group(1).decode("utf-8", errors="ignore").strip()[:120]
    except Exception:
        return None
    return None


def _grab_dns_chaos(ip: str, qname: str) -> Optional[str]:
    """Minimal stdlib CHAOS TXT query matching `repos/xray/grabbers/dns.go`."""
    if not _is_global_ip(ip):
        return None
    try:
        # Build DNS header: random txid=0x1337, RD=1, QDCOUNT=1
        header = struct.pack("!HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
        qbytes = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".")) + b"\x00"
        # QTYPE=TXT (16), QCLASS=CH (3)
        pkt = header + qbytes + struct.pack("!HH", 16, 3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(pkt, (ip, 53))
            resp, _ = s.recvfrom(1024)
        if len(resp) < 12:
            return None
        ancount = struct.unpack("!H", resp[6:8])[0]
        if ancount < 1:
            return None
        # Skip header + question
        idx = 12
        while idx < len(resp) and resp[idx] != 0:
            idx += 1 + resp[idx]
        idx += 5  # null + qtype + qclass
        # Parse first answer TXT record
        if idx < len(resp) and (resp[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(resp) and resp[idx] != 0:
                idx += 1 + resp[idx]
            idx += 1
        if idx + 10 > len(resp):
            return None
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[idx : idx + 10])
        idx += 10
        if rtype != 16 or rdlen < 2 or idx + rdlen > len(resp):
            return None
        tlen = resp[idx]
        return resp[idx + 1 : idx + 1 + tlen].decode("utf-8", errors="ignore").strip()[:160]
    except Exception:
        return None


def _sse(event: str, payload: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload)}\n\n"


async def stream_scan(
    raw_domain: str,
    wordlist: str = "top1mil-5000",
    limit: int = 250,
    concurrency: int = 30,
    use_crtsh: bool = True,
    grab_banners: bool = True,
) -> AsyncIterator[str]:
    t0 = time.monotonic()
    domain = clean_domain(raw_domain)
    cfg = storage.get_settings_raw()
    shodan_key = cfg.get("shodan_key", "")
    viewdns_key = cfg.get("viewdns_key", "")
    words = _load_wordlist(wordlist, limit=limit)
    conc = max(1, min(int(concurrency), 80))

    yield _sse("start", {
        "domain": domain,
        "wordlist": wordlist,
        "wordlist_count": len(words),
        "use_crtsh": use_crtsh,
        "shodan_enabled": bool(shodan_key),
        "viewdns_enabled": bool(viewdns_key),
    })

    # Stage 1: build candidate map (source tracking)
    candidates: Dict[str, str] = {domain: "root"}
    if use_crtsh:
        yield _sse("stage", {"stage": "crtsh", "state": "running"})
        crt_subs = await fetch_crtsh_subdomains(domain)
        for s in crt_subs:
            candidates.setdefault(s, "crt.sh")
        yield _sse("stage", {"stage": "crtsh", "state": "done", "count": len(crt_subs)})

    for w in words:
        candidates.setdefault(f"{w}.{domain}", "wordlist")

    viewdns_history: List[Dict[str, Any]] = []
    if viewdns_key:
        yield _sse("stage", {"stage": "viewdns", "state": "running"})
        viewdns_history = await fetch_viewdns_history(domain, viewdns_key)
        yield _sse("stage", {"stage": "viewdns", "state": "done", "count": len(viewdns_history)})

    # Stage 2: concurrent DNS resolution
    sem = asyncio.Semaphore(conc)
    total = len(candidates)
    done_cnt = 0
    resolved_hosts: Dict[str, Dict[str, Any]] = {}
    unique_ips: Set[str] = set()
    shodan_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    tls_discovered: Set[str] = set()

    async def probe_candidate(host: str, source: str) -> Optional[Dict[str, Any]]:
        async with sem:
            ips = await asyncio.to_thread(_resolve_host, host)
            if not ips:
                return None
            entry: Dict[str, Any] = {
                "host": host,
                "ips": ips,
                "source": source,
                "ports": [],
                "shodan": None,
                "banners": {},
            }
            return entry

    tasks = [asyncio.create_task(probe_candidate(h, s)) for h, s in candidates.items()]
    for fut in asyncio.as_completed(tasks):
        res = await fut
        done_cnt += 1
        if res is not None:
            h = res["host"]
            resolved_hosts[h] = res
            for ip in res["ips"]:
                unique_ips.add(ip)
            yield _sse("host_found", res)
        if done_cnt % 15 == 0 or done_cnt == total:
            yield _sse("progress", {"checked": done_cnt, "total": total, "found": len(resolved_hosts)})

    # Stage 3: enrichment (Shodan + Grabbers) on resolved hosts (capped for responsiveness)
    enrich_hosts = sorted(resolved_hosts.keys())[:40]
    total_banners = 0
    total_ports = 0

    if grab_banners or shodan_key:
        yield _sse("stage", {"stage": "grabbers", "state": "running", "count": len(enrich_hosts)})

        async def enrich_one(host: str) -> Tuple[str, Dict[str, Any], List[str]]:
            entry = resolved_hosts[host]
            ip = entry["ips"][0]
            banners: Dict[str, str] = {}
            new_subs: List[str] = []

            if shodan_key and ip not in shodan_cache:
                shodan_cache[ip] = await fetch_shodan_host(ip, shodan_key)
            sdata = shodan_cache.get(ip) if shodan_key else None
            if sdata:
                entry["shodan"] = sdata
                entry["ports"] = sdata.get("ports") or []

            if grab_banners and _is_global_ip(ip):
                https_b = await _grab_http(host, ip, scheme="https")
                if https_b:
                    banners.update(https_b)
                else:
                    http_b = await _grab_http(host, ip, scheme="http")
                    banners.update(http_b)

                tls_b, sans = await asyncio.to_thread(_grab_tls_info, host, ip, 443, domain)
                banners.update(tls_b)
                new_subs.extend(sans)

                # Only probe non-HTTP service banners on Shodan-reported open ports (no port scanning!)
                for p in entry["ports"]:
                    if p == 53:
                        ver = await asyncio.to_thread(_grab_dns_chaos, ip, "version.bind.")
                        hn = await asyncio.to_thread(_grab_dns_chaos, ip, "hostname.bind.")
                        if ver:
                            banners["dns:version"] = ver
                        if hn:
                            banners["dns:hostname"] = hn
                    elif p == 3306:
                        mb = await asyncio.to_thread(_grab_mysql_banner, ip, 3306)
                        if mb:
                            banners["mysql"] = mb
                    else:
                        for name, portset in LINE_GRABBERS.items():
                            if p in portset:
                                lb = await asyncio.to_thread(_grab_line_banner, ip, p)
                                if lb:
                                    banners[name] = lb

            entry["banners"] = banners
            return host, entry, new_subs

        enrich_tasks = [asyncio.create_task(enrich_one(h)) for h in enrich_hosts]
        for fut in asyncio.as_completed(enrich_tasks):
            _h, updated, new_subs = await fut
            total_banners += len(updated.get("banners") or {})
            total_ports += len(updated.get("ports") or [])
            for ns in new_subs:
                if ns not in resolved_hosts and ns not in tls_discovered:
                    tls_discovered.add(ns)
            yield _sse("host_updated", updated)

        # Resolve any newly discovered TLS SAN subdomains once
        for ns in sorted(tls_discovered)[:20]:
            ips = await asyncio.to_thread(_resolve_host, ns)
            if ips:
                entry = {
                    "host": ns,
                    "ips": ips,
                    "source": "tls-san",
                    "ports": [],
                    "shodan": None,
                    "banners": {},
                }
                resolved_hosts[ns] = entry
                for ip in ips:
                    unique_ips.add(ip)
                yield _sse("host_found", entry)

        yield _sse("stage", {"stage": "grabbers", "state": "done", "count": len(enrich_hosts)})

    elapsed = round(time.monotonic() - t0, 2)
    summary = {
        "domain": domain,
        "hosts_found": len(resolved_hosts),
        "unique_ips": len(unique_ips),
        "ports_reported": total_ports,
        "banners_grabbed": total_banners,
        "checked": done_cnt,
        "elapsed_s": elapsed,
        "viewdns_records": len(viewdns_history),
    }
    yield _sse("done", {
        "summary": summary,
        "hosts": sorted(resolved_hosts.values(), key=lambda x: x["host"]),
        "viewdns_history": viewdns_history,
    })


async def scan_domain(
    raw_domain: str,
    wordlist: str = "top1mil-5000",
    limit: int = 200,
    concurrency: int = 30,
    use_crtsh: bool = True,
    grab_banners: bool = True,
) -> Dict[str, Any]:
    final: Dict[str, Any] = {"summary": {}, "hosts": [], "viewdns_history": []}
    async for chunk in stream_scan(
        raw_domain=raw_domain,
        wordlist=wordlist,
        limit=limit,
        concurrency=concurrency,
        use_crtsh=use_crtsh,
        grab_banners=grab_banners,
    ):
        if chunk.startswith("event: done\n"):
            data_line = chunk.split("data: ", 1)[1].strip()
            final = json.loads(data_line)
    return final
