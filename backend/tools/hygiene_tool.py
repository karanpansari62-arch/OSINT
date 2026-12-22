"""Defensive Email & Domain Hygiene Grader (A+ to F) with OWASP Guide links.

Checks:
  - Email DNS authentication: SPF (`v=spf1`), DMARC (`_dmarc.<domain>`), DKIM (common selectors)
  - TLS certificate health: protocol version, issuer, CN, expiry (`days_left`)
  - HTTP security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy, Permissions-Policy + `Server`/`X-Powered-By` disclosure note
  - Maps every finding directly to a verified local OWASP Cheat Sheet slug.

Includes strict `ipaddress.is_global` SSRF guard before opening any TLS/HTTP connection.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re
import socket
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import dns.resolver
import httpx

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

DKIM_SELECTORS: List[str] = [
    "default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "mx", "mandrill", "sendgrid"
]

SEC_HEADERS: List[Tuple[str, int, str, str]] = [
    ("content-security-policy", 10, "CSP", "Content_Security_Policy_Cheat_Sheet"),
    ("strict-transport-security", 8, "HSTS", "HTTP_Strict_Transport_Security_Cheat_Sheet"),
    ("x-frame-options", 5, "X-Frame-Options", "Clickjacking_Defense_Cheat_Sheet"),
    ("x-content-type-options", 4, "X-Content-Type-Options", "HTTP_Headers_Cheat_Sheet"),
    ("referrer-policy", 4, "Referrer-Policy", "HTTP_Headers_Cheat_Sheet"),
    ("permissions-policy", 4, "Permissions-Policy", "HTTP_Headers_Cheat_Sheet"),
]

_UA = "Mozilla/5.0 (X11; Linux x86_64) HygieneGrader/1.0"


def clean_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    if "@" in s and not s.startswith(("http://", "https://")):
        s = s.split("@", 1)[1].strip()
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


def _is_global_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def _resolve_global_ip(host: str) -> Optional[str]:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0]
            if _is_global_ip(ip):
                return ip
    except Exception:
        pass
    return None


def _query_txt(name: str, timeout_s: float = 3.0) -> List[str]:
    res = dns.resolver.Resolver()
    res.timeout = timeout_s
    res.lifetime = timeout_s
    try:
        ans = res.resolve(name, "TXT")
        out: List[str] = []
        for r in ans:
            parts = [b.decode("utf-8", errors="ignore") if isinstance(b, bytes) else str(b) for b in r.strings]
            out.append("".join(parts))
        return out
    except Exception:
        return []


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def evaluate_spf(records: List[str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    spf_recs = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf_recs:
        return 0, {"present": False, "record": "", "policy": "missing"}, {
            "check": "SPF",
            "severity": "fail",
            "detail": "No v=spf1 TXT record found (spoofing risk).",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    rec = spf_recs[0]
    low = rec.lower()
    if "+all" in low:
        return 2, {"present": True, "record": rec, "policy": "+all"}, {
            "check": "SPF",
            "severity": "fail",
            "detail": "SPF allows +all (permits any sender).",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    if "-all" in low:
        return 15, {"present": True, "record": rec, "policy": "-all"}, {
            "check": "SPF",
            "severity": "pass",
            "detail": "Strict SPF policy (-all).",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    if "~all" in low:
        return 11, {"present": True, "record": rec, "policy": "~all"}, {
            "check": "SPF",
            "severity": "warn",
            "detail": "Soft-fail SPF policy (~all). Consider -all after audit.",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    return 8, {"present": True, "record": rec, "policy": "other"}, {
        "check": "SPF",
        "severity": "warn",
        "detail": "SPF present without explicit -all / ~all.",
        "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
    }


def evaluate_dmarc(records: List[str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    dm_recs = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dm_recs:
        return 0, {"present": False, "record": "", "policy": "missing"}, {
            "check": "DMARC",
            "severity": "fail",
            "detail": "No _dmarc TXT record found.",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    rec = dm_recs[0]
    pm = re.search(r"(?:^|[;\s])p\s*=\s*([a-zA-Z]+)", rec, re.IGNORECASE)
    pol = pm.group(1).lower() if pm else "unknown"
    if pol == "reject":
        return 15, {"present": True, "record": rec, "policy": pol}, {
            "check": "DMARC",
            "severity": "pass",
            "detail": "Strong DMARC policy (p=reject).",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    if pol == "quarantine":
        return 11, {"present": True, "record": rec, "policy": pol}, {
            "check": "DMARC",
            "severity": "warn",
            "detail": "DMARC set to p=quarantine. Upgrade to p=reject when ready.",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        }
    return 5, {"present": True, "record": rec, "policy": pol}, {
        "check": "DMARC",
        "severity": "warn",
        "detail": f"DMARC is monitor-only / weak (p={pol}).",
        "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
    }


def _check_dkim(domain: str) -> List[str]:
    found: List[str] = []
    for sel in DKIM_SELECTORS:
        txts = _query_txt(f"{sel}._domainkey.{domain}", timeout_s=2.0)
        if any("v=dkim1" in t.lower() or "p=" in t.lower() for t in txts):
            found.append(sel)
    return found


def _check_tls(domain: str, ip: str) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=4.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or ""
                not_after_raw = cert.get("notAfter") or ""
                exp_dt = dt.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc) if not_after_raw else None
                days_left = (exp_dt - dt.datetime.now(dt.timezone.utc)).days if exp_dt else None
                issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")
                cn = dict(x[0] for x in cert.get("subject", ())).get("commonName", "")
                sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"]
                return {
                    "ok": True,
                    "protocol": proto,
                    "issuer": issuer,
                    "cn": cn,
                    "san_count": len(sans),
                    "not_after": exp_dt.strftime("%Y-%m-%d") if exp_dt else "",
                    "days_left": days_left,
                    "verified": True,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "verified": False, "error": f"TLS verification failed: {exc.verify_message}"}
    except Exception as exc:
        return {"ok": False, "verified": False, "error": str(exc)}


async def _check_headers(domain: str) -> Tuple[int, Dict[str, str], List[Dict[str, str]]]:
    score = 0
    present: Dict[str, str] = {}
    findings: List[Dict[str, str]] = []
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False, headers={"User-Agent": _UA}) as client:
            resp = await client.get(f"https://{domain}/")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            for hname, pts, label, slug in SEC_HEADERS:
                val = hdrs.get(hname, "")
                if val:
                    score += pts
                    present[label] = val[:160]
                    findings.append({
                        "check": label,
                        "severity": "pass",
                        "detail": f"Present: {val[:100]}",
                        "owasp_slug": slug,
                    })
                else:
                    findings.append({
                        "check": label,
                        "severity": "fail" if pts >= 8 else "warn",
                        "detail": f"Missing {hname} header.",
                        "owasp_slug": slug,
                    })
            if hdrs.get("server"):
                findings.append({
                    "check": "Server Header",
                    "severity": "warn",
                    "detail": f"Server banner exposed: {hdrs['server'][:80]}",
                    "owasp_slug": "HTTP_Headers_Cheat_Sheet",
                })
            if hdrs.get("x-powered-by"):
                findings.append({
                    "check": "X-Powered-By",
                    "severity": "warn",
                    "detail": f"Stack exposed: {hdrs['x-powered-by'][:80]}",
                    "owasp_slug": "HTTP_Headers_Cheat_Sheet",
                })
    except Exception as exc:
        findings.append({
            "check": "HTTPS Headers",
            "severity": "warn",
            "detail": f"Could not fetch HTTPS headers: {exc}",
            "owasp_slug": "HTTP_Headers_Cheat_Sheet",
        })
    return score, present, findings


async def run_hygiene_check(raw_target: str) -> Dict[str, Any]:
    domain = clean_domain(raw_target)
    t0 = time.monotonic()

    root_txts, dmarc_txts, dkim_selectors = await asyncio.gather(
        asyncio.to_thread(_query_txt, domain),
        asyncio.to_thread(_query_txt, f"_dmarc.{domain}"),
        asyncio.to_thread(_check_dkim, domain),
    )

    findings: List[Dict[str, str]] = []
    spf_pts, spf_info, spf_f = evaluate_spf(root_txts)
    dmarc_pts, dmarc_info, dmarc_f = evaluate_dmarc(dmarc_txts)
    findings.extend([spf_f, dmarc_f])

    if dkim_selectors:
        dkim_pts = 10
        findings.append({
            "check": "DKIM",
            "severity": "pass",
            "detail": f"Found selector(s): {', '.join(dkim_selectors)}",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        })
    else:
        dkim_pts = 0
        findings.append({
            "check": "DKIM",
            "severity": "warn",
            "detail": "No common DKIM selector detected (may use a custom selector).",
            "owasp_slug": "Email_Validation_and_Verification_Cheat_Sheet",
        })

    ip = await asyncio.to_thread(_resolve_global_ip, domain)
    tls_info: Dict[str, Any] = {"ok": False, "error": "No public IP resolved."}
    tls_pts = 0
    hdr_pts = 0
    headers_present: Dict[str, str] = {}

    if ip:
        tls_info, (hdr_pts, headers_present, hdr_findings) = await asyncio.gather(
            asyncio.to_thread(_check_tls, domain, ip),
            _check_headers(domain),
        )
        findings.extend(hdr_findings)
        if tls_info.get("ok"):
            days = tls_info.get("days_left")
            if days is not None and days > 30:
                tls_pts += 20
                findings.append({
                    "check": "TLS Expiry",
                    "severity": "pass",
                    "detail": f"Valid cert ({days} days remaining, expires {tls_info.get('not_after')}).",
                    "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
                })
            elif days is not None and days > 0:
                tls_pts += 12
                findings.append({
                    "check": "TLS Expiry",
                    "severity": "warn",
                    "detail": f"Cert expires soon ({days} days left, {tls_info.get('not_after')}).",
                    "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
                })
            else:
                findings.append({
                    "check": "TLS Expiry",
                    "severity": "fail",
                    "detail": "Certificate expired or expiry unavailable.",
                    "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
                })
            if tls_info.get("protocol") in ("TLSv1.3", "TLSv1.2"):
                tls_pts += 5
            else:
                findings.append({
                    "check": "TLS Protocol",
                    "severity": "fail",
                    "detail": f"Outdated protocol: {tls_info.get('protocol')}",
                    "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
                })
        else:
            findings.append({
                "check": "TLS Certificate",
                "severity": "fail",
                "detail": tls_info.get("error") or "TLS check failed.",
                "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
            })
    else:
        findings.append({
            "check": "TLS / Headers",
            "severity": "warn",
            "detail": "Skipped (no public global IP resolved).",
            "owasp_slug": "Transport_Layer_Security_Cheat_Sheet",
        })

    total_score = max(0, min(100, spf_pts + dmarc_pts + dkim_pts + tls_pts + hdr_pts))
    return {
        "ok": True,
        "domain": domain,
        "score": total_score,
        "grade": score_to_grade(total_score),
        "breakdown": {
            "email_auth": spf_pts + dmarc_pts + dkim_pts,
            "email_max": 40,
            "tls": tls_pts,
            "tls_max": 25,
            "headers": hdr_pts,
            "headers_max": 35,
        },
        "spf": spf_info,
        "dmarc": dmarc_info,
        "dkim_selectors": dkim_selectors,
        "tls": tls_info,
        "headers": headers_present,
        "findings": findings,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
