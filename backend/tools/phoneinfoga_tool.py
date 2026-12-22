"""PhoneInfoga 2.11.0 OSINT plugin (`/usr/local/bin/phoneinfoga` + `repos/phoneinfoga`).

Automatically invoked by the Unified Auto Case Desk whenever a phone number
clue is entered — returns structured local formats, country, optional OVH lookup,
and grouped public search dork links (`Social media`, `Disposable providers`,
`Reputation`, `Individuals`, `General`).
"""
from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "phoneinfoga"

PHONE_CLEAN_RE = re.compile(r"^\+?\d{7,15}$")
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s or "")


def normalize_phone(raw: str) -> str:
    s = re.sub(r"[\s\-\(\).]+", "", (raw or "").strip())
    if not s:
        raise ValueError("Phone number is required.")
    if not s.startswith("+") and len(s) == 10:
        s = "+91" + s
    elif not s.startswith("+"):
        s = "+" + s
    if not PHONE_CLEAN_RE.fullmatch(s):
        raise ValueError(f"Invalid phone number: {raw}")
    return s


def get_version() -> str:
    cli = shutil.which("phoneinfoga")
    if not cli:
        return "unknown"
    try:
        p = subprocess.run([cli, "version"], capture_output=True, text=True, timeout=5)
        txt = (p.stdout or "") + " " + (p.stderr or "")
        m = re.search(r"PhoneInfoga\s+([^\s]+)", txt)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "2.11.0"


def get_meta() -> Dict[str, Any]:
    cli = shutil.which("phoneinfoga")
    return {
        "repo_present": REPO_DIR.exists(),
        "cli": cli,
        "cli_ready": bool(cli),
        "version": get_version(),
        "scanners": ["local", "googlesearch", "ovh"],
    }


def _dork_label(url: str) -> str:
    try:
        q = parse_qs(urlparse(url).query).get("q", [""])[0]
        m = re.search(r"site:([^\s]+)", q)
        if m:
            return m.group(1)
        if "ext:doc" in q:
            return "Documents (pdf/doc/xls)"
        return "Web mention"
    except Exception:
        return "Search"


def parse_scan_output(text: str) -> Dict[str, Any]:
    local_info: Dict[str, str] = {}
    dorks: Dict[str, List[Dict[str, str]]] = {}
    ovh_info: Dict[str, str] = {}
    section = ""
    group = ""

    for raw_ln in _strip_ansi(text).splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith("Results for "):
            section = ln[12:].strip().lower()
            group = ""
            continue
        if re.match(r"^\d+\s+scanner\(s\)\s+succeeded", ln):
            break

        if section == "googlesearch":
            if ln.endswith(":") and not ln.startswith("URL:"):
                group = ln[:-1].strip()
                dorks.setdefault(group, [])
            elif ln.startswith("URL:") and group:
                url = ln[4:].strip()
                if url.startswith("http"):
                    dorks[group].append({"label": _dork_label(url), "url": url})
        elif section == "local":
            if ":" in ln:
                k, v = ln.split(":", 1)
                local_info[k.strip()] = v.strip()
        elif section == "ovh":
            if ":" in ln:
                k, v = ln.split(":", 1)
                ovh_info[k.strip()] = v.strip()

    total_dorks = sum(len(v) for v in dorks.values())
    return {
        "local": local_info,
        "ovh": ovh_info,
        "dorks": dorks,
        "dorks_count": total_dorks,
    }


async def run_scan(phone: str, use_ovh: bool = True, timeout_s: int = 25) -> Dict[str, Any]:
    cli = shutil.which("phoneinfoga")
    if not cli:
        return {"ok": False, "error": "phoneinfoga binary not found."}

    num = normalize_phone(phone)
    t0 = time.monotonic()
    cmd: List[str] = [cli, "scan", "-n", num, "-D", "numverify", "-D", "googlecse"]
    if not use_ovh:
        cmd.extend(["-D", "ovh"])

    try:
        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "number": num, "error": f"PhoneInfoga timed out after {timeout_s}s.", "local": {}, "dorks": {}}

    out = _strip_ansi((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else ""))
    parsed = parse_scan_output(out)
    return {
        "ok": proc.returncode == 0 or bool(parsed["local"]),
        "number": num,
        "elapsed_s": round(time.monotonic() - t0, 2),
        **parsed,
    }
