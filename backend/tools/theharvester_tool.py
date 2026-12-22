"""theHarvester 4.11.1 OSINT plugin tool (`/usr/bin/theHarvester` + `repos/theHarvester`).

Passive OSINT harvesting for domains & organizations:
  - Supports all 55 official sources from `theHarvester 4.11.1` (highlighting free no-key sources)
  - Structured JSON output (`-f <tempdir>/out`), array-arg execution (no shell injection)
  - Optional `-r` (DNS resolve), `-n` (DNS lookup), `-t` (takeover check), `-s` (Shodan), `-q` (quiet)
  - Auto-tags discovered emails against the shared disposable blocklist (`disposable_tool`)
  - Interconnects directly with Email Check, GHunt, Aquatone, XRay, Recon-ng, and the Unified Pipeline
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from tools import disposable_tool

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "theHarvester"

ALL_SOURCES: List[str] = [
    "baidu", "bevigil", "bitbucket", "brave", "bufferoverun", "builtwith", "censys",
    "certspotter", "chaos", "commoncrawl", "criminalip", "crtsh", "dehashed",
    "dnsdumpster", "duckduckgo", "dymo", "fofa", "fullhunt", "github-code", "gitlab",
    "hackertarget", "haveibeenpwned", "hudsonrock", "hunter", "hunterhow", "intelx",
    "leakix", "leaklookup", "mojeek", "netlas", "onyphe", "otx", "pentesttools",
    "projectdiscovery", "rapiddns", "robtex", "rocketreach", "securityscorecard",
    "securityTrails", "sherlockeye", "shodan", "shodanInternetDB", "subdomaincenter",
    "subdomainfinderc99", "thc", "threatcrowd", "tomba", "urlscan", "venacus",
    "virustotal", "waybackarchive", "whoisxml", "windvane", "yahoo", "zoomeye",
]

FREE_SOURCES: List[str] = [
    "crtsh", "certspotter", "hackertarget", "rapiddns", "otx", "urlscan",
    "waybackarchive", "duckduckgo", "brave", "mojeek", "yahoo", "baidu",
    "commoncrawl", "shodanInternetDB", "subdomaincenter", "subdomainfinderc99",
    "threatcrowd", "robtex", "dnsdumpster", "bufferoverun", "thc",
]

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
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


def get_meta() -> Dict[str, Any]:
    cli = shutil.which("theHarvester")
    api_keys_path = Path("/etc/theHarvester/api-keys.yaml")
    return {
        "repo_present": REPO_DIR.exists(),
        "cli": cli,
        "cli_ready": bool(cli),
        "version": "4.11.1",
        "sources": ALL_SOURCES,
        "sources_count": len(ALL_SOURCES),
        "free_sources": FREE_SOURCES,
        "api_keys_file_present": api_keys_path.is_file(),
    }


def _split_host_entry(raw: str) -> Dict[str, str]:
    s = str(raw or "").strip()
    if ":" in s and not s.startswith("["):
        parts = s.split(":", 1)
        return {"host": parts[0].strip().lower(), "ip": parts[1].strip()}
    return {"host": s.lower(), "ip": ""}


async def run_harvest(
    domain: str,
    sources: Optional[List[str]] = None,
    limit: int = 200,
    dns_resolve: bool = False,
    dns_lookup: bool = False,
    takeover: bool = False,
    shodan: bool = False,
    quiet: bool = True,
    timeout_s: int = 120,
) -> Dict[str, Any]:
    cli = shutil.which("theHarvester")
    if not cli:
        return {"ok": False, "error": "theHarvester CLI not found."}

    clean_dom = clean_domain(domain)
    allowed = set(ALL_SOURCES)
    chosen = [s for s in (sources or ["crtsh", "hackertarget", "rapiddns", "certspotter"]) if s in allowed]
    if not chosen:
        raise ValueError("No valid sources selected.")

    t0 = time.monotonic()
    cap = max(10, min(int(limit), 500))

    with tempfile.TemporaryDirectory(prefix="harvester_") as tmpdir:
        prefix = str(Path(tmpdir) / "out")
        json_path = Path(prefix + ".json")

        cmd: List[str] = [cli, "-d", clean_dom, "-b", ",".join(chosen), "-l", str(cap), "-f", prefix]
        if quiet:
            cmd.append("-q")
        if dns_resolve:
            cmd.append("-r")
        if dns_lookup:
            cmd.append("-n")
        if takeover:
            cmd.append("-t")
        if shodan:
            cmd.append("-s")

        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "domain": clean_dom, "error": f"theHarvester timed out after {timeout_s}s.", "hosts": [], "emails": []}

        raw_json: Dict[str, Any] = {}
        if json_path.is_file() and json_path.stat().st_size > 0:
            try:
                raw_json = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                raw_json = {}

        raw_hosts = raw_json.get("hosts") or []
        parsed_hosts = [_split_host_entry(h) for h in raw_hosts if str(h).strip()]
        host_names = sorted({h["host"] for h in parsed_hosts if DOMAIN_RE.fullmatch(h["host"])})

        raw_emails = sorted({str(e).strip().lower() for e in (raw_json.get("emails") or []) if str(e).strip()})
        emails_enriched = [
            {"email": em, "disposable": disposable_tool.index.is_disposable(em)}
            for em in raw_emails
        ]

        ips = sorted({str(i).strip() for i in (raw_json.get("ips") or []) if str(i).strip()})
        asns = sorted({str(a).strip() for a in (raw_json.get("asns") or []) if str(a).strip()})
        urls = sorted({str(u).strip() for u in (raw_json.get("interesting_urls") or []) if str(u).strip()})
        people = [str(p).strip() for p in (raw_json.get("people") or []) if str(p).strip()]
        takeovers = [str(t).strip() for t in (raw_json.get("takeovers") or []) if str(t).strip()]

        elapsed = round(time.monotonic() - t0, 2)
        return {
            "ok": proc.returncode == 0 or bool(raw_json),
            "domain": clean_dom,
            "sources": chosen,
            "elapsed_s": elapsed,
            "hosts": parsed_hosts,
            "host_names": host_names,
            "emails": emails_enriched,
            "ips": ips,
            "asns": asns,
            "interesting_urls": urls,
            "people": people,
            "takeovers": takeovers,
            "stdout": _strip_ansi(proc.stdout or "")[-4000:],
            "stderr": _strip_ansi(proc.stderr or "")[-2000:],
        }
