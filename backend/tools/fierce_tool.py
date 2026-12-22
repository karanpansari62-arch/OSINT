"""Fierce Domain Scanner plugin tool (`repos/fierce-domain-scanner` + `/usr/bin/fierce`).

Uses the official `repos/fierce-domain-scanner/hosts.txt` (1,917 hostnames) wordlist
with Kali's `/usr/bin/fierce` Python 3 DNS reconnaissance runner (array args, no shell):
  - Nameserver (NS) & SOA discovery
  - Zone transfer (AXFR) misconfiguration check
  - Wildcard DNS detection
  - Subdomain DNS lookup via `hosts.txt` (configurable limit / custom list)
  - Reverse DNS sweep (`--traverse` or `--wide` within Class C boundary)
  - Structured parsing of `NS:`, `SOA:`, `Zone:`, `Wildcard:`, `Found:`, and `Nearby:`
"""
from __future__ import annotations

import ast
import asyncio
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "fierce-domain-scanner"
HOSTS_FILE = REPO_DIR / "hosts.txt"

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
NS_RE = re.compile(r"^[a-zA-Z0-9._:-]+$")
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s or "")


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


def _count_hosts() -> int:
    if not HOSTS_FILE.is_file():
        return 0
    with HOSTS_FILE.open("rb") as f:
        return sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 16), b""))


def get_meta() -> Dict[str, Any]:
    cli = shutil.which("fierce")
    return {
        "repo_present": REPO_DIR.exists(),
        "cli": cli,
        "cli_ready": bool(cli),
        "perl_script_present": (REPO_DIR / "fierce.pl").is_file(),
        "hosts_file_present": HOSTS_FILE.is_file(),
        "hosts_count": _count_hosts(),
    }


def _safe_eval_dict(raw: str) -> Dict[str, str]:
    try:
        obj = ast.literal_eval(raw.strip())
        if isinstance(obj, dict):
            return {str(k).rstrip("."): str(v).rstrip(".") for k, v in obj.items()}
    except Exception:
        pass
    return {}


def parse_fierce_output(text: str) -> Dict[str, Any]:
    nameservers: List[str] = []
    soa = ""
    zone_transfer = ""
    wildcard = ""
    found: List[Dict[str, str]] = []
    nearby: List[Dict[str, str]] = []
    hosts: Set[str] = set()
    ips: Set[str] = set()

    for line in _strip_ansi(text).splitlines():
        ln = line.strip()
        if not ln:
            continue
        if ln.startswith("NS:"):
            nameservers = [x.rstrip(".") for x in ln[3:].strip().split() if x.strip()]
            for ns in nameservers:
                if DOMAIN_RE.fullmatch(ns.lower()):
                    hosts.add(ns.lower())
        elif ln.startswith("SOA:"):
            soa = ln[4:].strip()
        elif ln.startswith("Zone:"):
            zone_transfer = ln[5:].strip()
        elif ln.startswith("Wildcard:"):
            wildcard = ln[9:].strip()
        elif ln.startswith("Found:"):
            d = _safe_eval_dict(ln[6:])
            for k, v in d.items():
                found.append({"host": k, "ip": v})
                if DOMAIN_RE.fullmatch(k.lower()):
                    hosts.add(k.lower())
                if v:
                    ips.add(v)
        elif ln.startswith("Nearby:"):
            d = _safe_eval_dict(ln[7:])
            for k, v in d.items():
                nearby.append({"ip": k, "host": v})
                if k:
                    ips.add(k)
                if DOMAIN_RE.fullmatch(v.lower()):
                    hosts.add(v.lower())

    return {
        "nameservers": nameservers,
        "soa": soa,
        "zone_transfer": zone_transfer,
        "wildcard": wildcard,
        "found": found,
        "nearby": nearby,
        "hosts": sorted(hosts),
        "unique_ips": len(ips),
    }


def _make_subset_hosts(limit: int) -> Optional[Path]:
    if not HOSTS_FILE.is_file():
        return None
    cap = max(1, min(int(limit), 2000))
    lines: List[str] = []
    with HOSTS_FILE.open("r", encoding="utf-8", errors="ignore") as f:
        for ln in f:
            w = ln.strip()
            if not w or w.startswith("#"):
                continue
            lines.append(w)
            if len(lines) >= cap:
                break
    tf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    tf.write("\n".join(lines) + "\n")
    tf.close()
    return Path(tf.name)


async def run_scan(
    domain: str,
    limit: int = 200,
    traverse: int = 0,
    wide: bool = False,
    tcp: bool = False,
    delay: float = 0.0,
    dns_servers: str = "",
    timeout_s: int = 90,
) -> Dict[str, Any]:
    cli = shutil.which("fierce")
    if not cli:
        return {"ok": False, "error": "fierce CLI not found."}

    clean_dom = clean_domain(domain)
    t0 = time.monotonic()
    temp_sub: Optional[Path] = None

    try:
        cmd: List[str] = [cli, "--domain", clean_dom]
        if HOSTS_FILE.is_file():
            if int(limit) < 1900:
                temp_sub = _make_subset_hosts(limit)
                cmd.extend(["--subdomain-file", str(temp_sub)])
            else:
                cmd.extend(["--subdomain-file", str(HOSTS_FILE)])
        if wide:
            cmd.append("--wide")
        elif traverse and int(traverse) > 0:
            cmd.extend(["--traverse", str(max(1, min(int(traverse), 20)))])
        if tcp:
            cmd.append("--tcp")
        if delay and float(delay) > 0:
            cmd.extend(["--delay", str(max(0.0, min(float(delay), 5.0)))])
        if dns_servers.strip():
            parts = [p.strip() for p in re.split(r"[\s,]+", dns_servers.strip()) if p.strip()]
            for p in parts:
                if not NS_RE.fullmatch(p):
                    raise ValueError(f"Invalid DNS server: {p}")
            if parts:
                cmd.extend(["--dns-servers", *parts])

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        raw_out = _strip_ansi((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else ""))
        parsed = parse_fierce_output(raw_out)
        elapsed = round(time.monotonic() - t0, 2)
        return {
            "ok": proc.returncode == 0 or bool(parsed["found"] or parsed["nameservers"]),
            "domain": clean_dom,
            "elapsed_s": elapsed,
            **parsed,
            "raw": raw_out[-5000:],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "domain": clean_dom, "error": f"Fierce timed out after {timeout_s}s.", "found": [], "nearby": [], "hosts": []}
    finally:
        if temp_sub is not None:
            try:
                temp_sub.unlink(missing_ok=True)
            except Exception:
                pass
