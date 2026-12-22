"""Curated Security Resource Directory parser (`repos/Awesome-Hacking/README.md`).

Exposes a searchable read-only index of educational, OSINT, defensive, AppSec,
forensics, threat-intel, and research links inside the `Guides` tab.
Explicitly filters out exploit-payload, cracking, and offensive bypass links.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "Awesome-Hacking"
README_PATH = REPO_DIR / "README.md"

LINK_ROW_RE = re.compile(r"^\[([^\]]+)\]\((https?://[^)]+)\)\s*\|\s*(.+)$")

EXCLUDED_TITLES = {
    "payloads",
    "payloadsallthethings",
    "cve poc",
    "linux kernel exploitation",
    "password cracking",
    "malware persistence",
    "gtfobins",
    "probable wordlists",
    "rfsec-toolkit",
    "ci/cd attacks",
    "red teaming toolkit",
    "red team physical tools",
    "prompt injection",
}

_cache: Optional[List[Dict[str, str]]] = None


def _load_directory() -> List[Dict[str, str]]:
    global _cache
    if _cache is not None:
        return _cache
    items: List[Dict[str, str]] = []
    if not README_PATH.is_file():
        return items
    section = ""
    for raw in README_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        ln = raw.strip()
        if ln.startswith("## "):
            section = ln[3:].strip()
            continue
        m = LINK_ROW_RE.match(ln)
        if not m:
            continue
        title, url, desc = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        if title.lower() in EXCLUDED_TITLES:
            continue
        items.append({
            "title": title,
            "url": url,
            "description": desc,
            "section": section,
        })
    _cache = items
    return items


def search_directory(query: str = "") -> Dict[str, Any]:
    all_items = _load_directory()
    q = (query or "").strip().lower()
    if q:
        matched = [
            it for it in all_items
            if q in it["title"].lower() or q in it["description"].lower() or q in it["section"].lower()
        ]
    else:
        matched = all_items
    return {
        "repo_present": REPO_DIR.exists(),
        "total": len(all_items),
        "count": len(matched),
        "excluded_count": len(EXCLUDED_TITLES),
        "items": matched,
    }
