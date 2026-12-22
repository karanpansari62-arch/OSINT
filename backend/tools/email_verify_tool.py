"""Reacher `check-if-email-exists` plugin tool.

Uses the merged repo's official datasets (`core/src/misc/roles.txt`, `b2c.txt`)
and automatically uses:
  1. Running Reacher Docker/HTTP backend (`http://127.0.0.1:8080/v0/check_email`) if online
  2. Local `check_if_email_exists` CLI binary if installed
  3. Built-in live Python verification engine (syntax, typo suggestion, DNS MX via dnspython,
     roles.txt, b2c.txt, disposable check, Gravatar check, optional SMTP RCPT TO + catch-all)
"""
from __future__ import annotations

import asyncio
import hashlib
import random
import re
import shutil
import smtplib
import socket
import string
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REACHER_DIR = ROOT_DIR / "repos" / "check-if-email-exists"
ROLES_PATH = REACHER_DIR / "core" / "src" / "misc" / "roles.txt"
B2C_PATH = REACHER_DIR / "core" / "src" / "misc" / "b2c.txt"
DEFAULT_REACHER_URL = "http://127.0.0.1:8080"

EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)$")

DOMAIN_TYPOS = {
    "gmai.com": "gmail.com",
    "gmial.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmail.co": "gmail.com",
    "gmail.cm": "gmail.com",
    "gmaill.com": "gmail.com",
    "hotmial.com": "hotmail.com",
    "hotmal.com": "hotmail.com",
    "outlok.com": "outlook.com",
    "outllok.com": "outlook.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "iclod.com": "icloud.com",
    "icoud.com": "icloud.com",
    "protonmial.com": "protonmail.com",
}

DISPOSABLE_DOMAINS: Set[str] = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "temp-mail.org", "throwawaymail.com", "yopmail.com", "trashmail.com",
    "getnada.com", "sharklasers.com", "dispostable.com", "maildrop.cc",
    "fakeinbox.com", "mintemail.com", "mohmal.com", "emailondeck.com",
    "burnermail.io", "mailsac.com", "inboxkitten.com", "spamgourmet.com",
    "10mail.org", "tempail.com", "tmpmail.net", "tmpmail.org", "mailnesia.com",
    "discard.email", "getairmail.com", "mytemp.email", "harakirimail.com",
}


def _load_lines(path: Path) -> Set[str]:
    if not path.exists():
        return set()
    return {
        ln.strip().lower()
        for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }


ROLES_SET: Set[str] = _load_lines(ROLES_PATH)
B2C_SET: Set[str] = _load_lines(B2C_PATH)


def get_meta() -> Dict[str, Any]:
    cli_bin = shutil.which("check_if_email_exists")
    return {
        "repo_present": REACHER_DIR.exists(),
        "roles_count": len(ROLES_SET),
        "b2c_count": len(B2C_SET),
        "cli_binary": cli_bin,
        "docker_available": bool(shutil.which("docker")),
        "default_backend_url": DEFAULT_REACHER_URL,
        "engine_modes": ["auto", "builtin", "reacher_http", "cli"],
    }


def _lookup_mx(domain: str) -> Dict[str, Any]:
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        answers = resolver.resolve(domain, "MX")
        recs = sorted(
            [(int(r.preference), str(r.exchange).rstrip(".")) for r in answers],
            key=lambda x: x[0],
        )
        return {
            "accepts_mail": len(recs) > 0,
            "records": [host for _, host in recs],
            "priorities": [{"priority": prio, "host": host} for prio, host in recs],
        }
    except Exception as exc:
        return {"accepts_mail": False, "records": [], "priorities": [], "error": exc.__class__.__name__}


def _smtp_probe_sync(email: str, mx_hosts: List[str], timeout: float = 6.0) -> Dict[str, Any]:
    """Performs non-destructive SMTP RCPT TO handshake (never sends mail)."""
    if not mx_hosts:
        return {
            "can_connect_smtp": False,
            "has_full_inbox": False,
            "is_catch_all": None,
            "is_deliverable": False,
            "is_disabled": False,
            "error": "No MX hosts",
        }
    domain = email.split("@", 1)[1]
    host = mx_hosts[0]
    from_addr = "verify@example.com"
    try:
        with smtplib.SMTP(host=host, port=25, timeout=timeout) as smtp:
            smtp.ehlo_or_helo_if_needed()
            code_mail, _ = smtp.mail(from_addr)
            if code_mail >= 400:
                return {
                    "can_connect_smtp": True,
                    "has_full_inbox": False,
                    "is_catch_all": None,
                    "is_deliverable": False,
                    "is_disabled": False,
                    "smtp_host": host,
                    "smtp_code": code_mail,
                }
            code_rcpt, msg_rcpt = smtp.rcpt(email)
            msg_str = msg_rcpt.decode("utf-8", errors="ignore") if isinstance(msg_rcpt, bytes) else str(msg_rcpt)

            is_catch_all: Optional[bool] = None
            if 200 <= code_rcpt < 300:
                rand_user = "nonexistent-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
                c_rand, _ = smtp.rcpt(f"{rand_user}@{domain}")
                is_catch_all = 200 <= c_rand < 300

            low = msg_str.lower()
            has_full = "full" in low or "quota" in low or code_rcpt == 452
            is_disabled = "disabled" in low or "inactive" in low or "suspended" in low
            return {
                "can_connect_smtp": True,
                "has_full_inbox": has_full,
                "is_catch_all": is_catch_all,
                "is_deliverable": 200 <= code_rcpt < 300,
                "is_disabled": is_disabled,
                "smtp_host": host,
                "smtp_code": code_rcpt,
                "smtp_message": msg_str[:180],
            }
    except (socket.timeout, TimeoutError):
        return {"can_connect_smtp": False, "has_full_inbox": False, "is_catch_all": None, "is_deliverable": None, "is_disabled": False, "smtp_host": host, "error": "SMTP timeout (port 25 may be blocked by ISP)"}
    except Exception as exc:
        return {"can_connect_smtp": False, "has_full_inbox": False, "is_catch_all": None, "is_deliverable": None, "is_disabled": False, "smtp_host": host, "error": f"{exc.__class__.__name__}: {exc}"}


async def _check_gravatar(email: str) -> Optional[str]:
    md5 = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{md5}?d=404"
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.head(url)
            if r.status_code == 200:
                return f"https://www.gravatar.com/avatar/{md5}"
    except Exception:
        pass
    return None


async def _try_reacher_http(email: str, reacher_url: str) -> Optional[Dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.post(
                f"{reacher_url.rstrip('/')}/v0/check_email",
                json={"to_email": email},
            )
            if r.status_code == 200:
                data = r.json()
                data["engine_used"] = "reacher_http"
                return data
    except Exception:
        return None
    return None


async def _try_reacher_cli(email: str) -> Optional[Dict[str, Any]]:
    cli_bin = shutil.which("check_if_email_exists")
    if not cli_bin:
        return None
    try:
        import json
        proc = await asyncio.to_thread(
            subprocess.run,
            [cli_bin, email],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            data["engine_used"] = "reacher_cli"
            return data
    except Exception:
        return None
    return None


async def verify_email(
    email: str,
    check_smtp: bool = True,
    check_gravatar: bool = True,
    reacher_url: str = DEFAULT_REACHER_URL,
    mode: str = "auto",
) -> Dict[str, Any]:
    target = email.strip().lower()

    if mode in ("auto", "reacher_http"):
        http_res = await _try_reacher_http(target, reacher_url)
        if http_res:
            return http_res
        if mode == "reacher_http":
            return {"ok": False, "input": target, "is_reachable": "unknown", "error": f"Reacher backend unreachable at {reacher_url}"}

    if mode in ("auto", "cli"):
        cli_res = await _try_reacher_cli(target)
        if cli_res:
            return cli_res
        if mode == "cli":
            return {"ok": False, "input": target, "is_reachable": "unknown", "error": "check_if_email_exists binary not installed."}

    # Built-in live Python engine matching Reacher schema + official roles.txt & b2c.txt
    m = EMAIL_RE.fullmatch(target)
    if not m:
        return {
            "input": target,
            "is_reachable": "invalid",
            "engine_used": "builtin",
            "syntax": {"address": target, "domain": "", "is_valid_syntax": False, "username": "", "suggestion": None},
            "mx": {"accepts_mail": False, "records": []},
            "smtp": {"can_connect_smtp": False, "is_deliverable": False},
            "misc": {"is_disposable": False, "is_role_account": False, "is_b2c": False, "gravatar_url": None},
        }

    username, domain = target.split("@", 1)
    suggestion = f"{username}@{DOMAIN_TYPOS[domain]}" if domain in DOMAIN_TYPOS else None
    is_disposable = domain in DISPOSABLE_DOMAINS
    is_role = username in ROLES_SET
    is_b2c = domain in B2C_SET

    mx = await asyncio.to_thread(_lookup_mx, domain)
    gravatar_url = await _check_gravatar(target) if check_gravatar else None

    if check_smtp and mx.get("accepts_mail"):
        smtp_res = await asyncio.to_thread(_smtp_probe_sync, target, mx["records"])
    else:
        smtp_res = {
            "can_connect_smtp": False,
            "has_full_inbox": False,
            "is_catch_all": None,
            "is_deliverable": None,
            "is_disabled": False,
        }

    # Reachability verdict mirroring Reacher's classification
    if not mx.get("accepts_mail"):
        reachable = "invalid"
    elif is_disposable or smtp_res.get("is_catch_all") is True or is_role or smtp_res.get("has_full_inbox"):
        reachable = "risky"
    elif smtp_res.get("is_deliverable") is True:
        reachable = "safe"
    elif smtp_res.get("is_deliverable") is False and smtp_res.get("can_connect_smtp"):
        reachable = "invalid"
    else:
        reachable = "unknown"

    return {
        "input": target,
        "is_reachable": reachable,
        "engine_used": "builtin",
        "syntax": {
            "address": target,
            "username": username,
            "domain": domain,
            "is_valid_syntax": True,
            "suggestion": suggestion,
        },
        "mx": mx,
        "smtp": smtp_res,
        "misc": {
            "is_disposable": is_disposable,
            "is_role_account": is_role,
            "is_b2c": is_b2c,
            "gravatar_url": gravatar_url,
        },
    }
