"""DNSRecon 1.6.3 plugin tool (powered by `/usr/bin/dnsrecon` + `repos/dnsrecon/dnsrecon/data/`).

Features:
  - Official DNSRecon types: `std`, `axfr`, `brt`, `srv`, `crt`, `caa`, `rvl`, `bing`, `yand`, `snoop`, `tld`, `zonewalk`
  - Standard enumeration flags: AXFR (`-a`), SPF reverse (`-s`), crt.sh (`-k`), Whois (`-w`), DNSSEC (`-z`), Shodan (`--shodan` using shared masked `shodan_key` passed via env var, never CLI args)
  - Official dictionaries from `repos/dnsrecon/dnsrecon/data/` (`namelist`, `top1mil-5000`, `top1mil-20000`, `top1mil`, `snoop`)
  - Structured JSON output (`-j <tempfile>`), strict array-arg execution (no shell injection), and record aggregation
  - Cross-tool interconnection: feeds discovered hosts/domains into XRay, Aquatone, Recon-ng, and the Unified Pipeline
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import storage

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "dnsrecon"
DATA_DIR = REPO_DIR / "dnsrecon" / "data"

SCAN_TYPES: List[str] = [
    "std", "crt", "axfr", "srv", "caa", "brt", "rvl", "bing", "yand", "snoop", "tld", "zonewalk"
]

DICTIONARIES: Dict[str, str] = {
    "namelist": "namelist.txt",
    "top1mil-5000": "subdomains-top1mil-5000.txt",
    "top1mil-20000": "subdomains-top1mil-20000.txt",
    "top1mil": "subdomains-top1mil.txt",
    "snoop": "snoop.txt",
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RANGE_RE = re.compile(r"^[0-9a-fA-F:./-]{3,64}$")
NS_RE = re.compile(r"^[a-zA-Z0-9.,:-]{2,200}$")
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

_dict_counts: Dict[str, int] = {}


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s or "")


def _count_lines(p: Path) -> int:
    k = str(p)
    if k in _dict_counts:
        return _dict_counts[k]
    if not p.is_file():
        return 0
    cnt = 0
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            cnt += chunk.count(b"\n")
    _dict_counts[k] = cnt
    return cnt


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


def get_version() -> str:
    cli = shutil.which("dnsrecon")
    if not cli:
        return "unknown"
    try:
        proc = subprocess.run([cli, "-V"], capture_output=True, text=True, timeout=6)
        txt = (proc.stdout or "") + " " + (proc.stderr or "")
        m = re.search(r"version\s+(\d+\.\d+\.\d+)", txt, re.IGNORECASE)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "1.6.3"


def get_meta() -> Dict[str, Any]:
    cli = shutil.which("dnsrecon")
    cfg = storage.get_settings_raw()
    dicts = [
        {"id": k, "file": fname, "present": (DATA_DIR / fname).is_file(), "lines": _count_lines(DATA_DIR / fname)}
        for k, fname in DICTIONARIES.items()
    ]
    return {
        "repo_present": REPO_DIR.exists(),
        "cli": cli,
        "cli_ready": bool(cli),
        "version": get_version(),
        "types": SCAN_TYPES,
        "dictionaries": dicts,
        "shodan_set": bool(cfg.get("shodan_key")),
    }


def _extract_hosts(records: List[Dict[str, Any]]) -> List[str]:
    hosts: Set[str] = set()
    for r in records:
        if not isinstance(r, dict):
            continue
        for key in ("name", "target", "exchange", "mname"):
            val = str(r.get(key) or "").strip().lower().rstrip(".")
            if val and DOMAIN_RE.fullmatch(val):
                hosts.add(val)
    return sorted(hosts)


async def run_scan(
    domain: str = "",
    scan_type: str = "std",
    dictionary: str = "namelist",
    ip_range: str = "",
    nameservers: str = "",
    axfr: bool = False,
    spf_rev: bool = False,
    crtsh: bool = False,
    whois: bool = False,
    dnssec: bool = False,
    use_shodan: bool = False,
    filter_wildcard: bool = True,
    tcp: bool = False,
    threads: int = 10,
    lifetime: float = 3.0,
    timeout_s: int = 120,
) -> Dict[str, Any]:
    cli = shutil.which("dnsrecon")
    if not cli:
        return {"ok": False, "error": "dnsrecon CLI not found."}

    stype = (scan_type or "std").strip().lower()
    if stype not in SCAN_TYPES:
        raise ValueError(f"Unsupported scan type: {stype}")

    if stype == "rvl":
        rng = (ip_range or "").strip()
        if not rng or not RANGE_RE.fullmatch(rng):
            raise ValueError("Valid IP range or CIDR required for rvl scan.")
        target_label = rng
        clean_dom = ""
    else:
        clean_dom = clean_domain(domain)
        target_label = clean_dom
        rng = ""

    t0 = time.monotonic()
    cfg = storage.get_settings_raw()
    shodan_key = cfg.get("shodan_key", "") if use_shodan else ""

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        json_path = Path(tf.name)

    try:
        cmd: List[str] = [cli, "-t", stype, "-j", str(json_path), "--threads", str(max(1, min(int(threads), 40))), "--lifetime", str(max(1.0, min(float(lifetime), 10.0)))]
        if clean_dom:
            cmd.extend(["-d", clean_dom])
        if rng:
            cmd.extend(["-r", rng])
        if nameservers.strip():
            ns_clean = nameservers.strip()
            if not NS_RE.fullmatch(ns_clean):
                raise ValueError("Invalid nameserver list.")
            cmd.extend(["-n", ns_clean])
        if stype in ("brt", "snoop"):
            fname = DICTIONARIES.get(dictionary) or DICTIONARIES["namelist"]
            dpath = DATA_DIR / fname
            if dpath.is_file():
                cmd.extend(["-D", str(dpath)])
        if filter_wildcard and stype == "brt":
            cmd.append("-f")
        if tcp:
            cmd.append("--tcp")
        if stype == "std":
            if axfr:
                cmd.append("-a")
            if spf_rev:
                cmd.append("-s")
            if crtsh:
                cmd.append("-k")
            if whois:
                cmd.append("-w")
            if dnssec:
                cmd.append("-z")
            if use_shodan and shodan_key:
                cmd.append("--shodan")

        env = os.environ.copy()
        if shodan_key:
            env["SHODAN_API_KEY"] = shodan_key

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
        )

        records: List[Dict[str, Any]] = []
        if json_path.is_file() and json_path.stat().st_size > 0:
            try:
                loaded = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict) and r.get("type") != "ScanInfo"]
            except Exception:
                records = []

        by_type: Dict[str, int] = {}
        ips: Set[str] = set()
        for r in records:
            rt = str(r.get("type") or "OTHER")
            by_type[rt] = by_type.get(rt, 0) + 1
            addr = str(r.get("address") or "").strip()
            if addr:
                ips.add(addr)

        hosts = _extract_hosts(records)
        elapsed = round(time.monotonic() - t0, 2)
        return {
            "ok": proc.returncode == 0 or bool(records),
            "target": target_label,
            "type": stype,
            "elapsed_s": elapsed,
            "total_records": len(records),
            "unique_hosts": len(hosts),
            "unique_ips": len(ips),
            "by_type": dict(sorted(by_type.items())),
            "hosts": hosts,
            "records": records,
            "stdout": _strip_ansi(proc.stdout or "")[-4000:],
            "stderr": _strip_ansi(proc.stderr or "")[-2000:],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "target": target_label, "type": stype, "error": f"DNSRecon timed out after {timeout_s}s.", "records": [], "hosts": []}
    finally:
        try:
            json_path.unlink(missing_ok=True)
        except Exception:
            pass
