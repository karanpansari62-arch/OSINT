"""OWASP Cheat Sheet Series local knowledge base (`repos/CheatSheetSeries`).

Indexes all official defensive Markdown cheat sheets for instant full-text search
and safe local reading inside the Auto Case Desk (`Guides` tab), plus contextual
remediation recommendations linked directly from Aquatone / DNS findings.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "CheatSheetSeries"
SHEETS_DIR = REPO_DIR / "cheatsheets"

HEADER_TO_GUIDE: Dict[str, str] = {
    "content-security-policy": "Content_Security_Policy_Cheat_Sheet",
    "strict-transport-security": "HTTP_Strict_Transport_Security_Cheat_Sheet",
    "x-frame-options": "Clickjacking_Defense_Cheat_Sheet",
    "x-content-type-options": "HTTP_Headers_Cheat_Sheet",
    "referrer-policy": "HTTP_Headers_Cheat_Sheet",
    "permissions-policy": "HTTP_Headers_Cheat_Sheet",
}

_index_cache: Optional[List[Dict[str, Any]]] = None
_by_slug: Dict[str, Dict[str, Any]] = {}


def _build_index() -> List[Dict[str, Any]]:
    global _index_cache, _by_slug
    if _index_cache is not None:
        return _index_cache
    items: List[Dict[str, Any]] = []
    by_slug: Dict[str, Dict[str, Any]] = {}
    if SHEETS_DIR.is_dir():
        for f in sorted(SHEETS_DIR.glob("*.md")):
            slug = f.stem
            raw = f.read_text(encoding="utf-8", errors="ignore")
            title = slug.replace("_", " ")
            headings: List[str] = []
            for ln in raw.splitlines():
                s = ln.strip()
                if s.startswith("# ") and title == slug.replace("_", " "):
                    title = s[2:].strip()
                elif s.startswith("## "):
                    headings.append(s[3:].strip())
            entry = {
                "slug": slug,
                "title": title,
                "headings": headings[:12],
                "size": len(raw),
                "_lower_title": title.lower(),
                "_lower_text": raw.lower(),
                "_raw": raw,
            }
            items.append(entry)
            by_slug[slug] = entry
    _index_cache = items
    _by_slug = by_slug
    return items


def get_meta() -> Dict[str, Any]:
    idx = _build_index()
    return {
        "repo_present": REPO_DIR.exists(),
        "count": len(idx),
    }


def search_guides(query: str = "", limit: int = 40) -> List[Dict[str, Any]]:
    idx = _build_index()
    q = (query or "").strip().lower()
    cap = max(1, min(int(limit), 150))
    if not q:
        return [{"slug": e["slug"], "title": e["title"], "headings": e["headings"][:5], "snippet": ""} for e in idx[:cap]]

    scored: List[tuple[int, Dict[str, Any]]] = []
    for e in idx:
        score = 0
        if q in e["_lower_title"]:
            score += 10
        if any(q in h.lower() for h in e["headings"]):
            score += 5
        pos = e["_lower_text"].find(q)
        if pos != -1:
            score += 2
        if score > 0:
            snippet = ""
            if pos != -1:
                start = max(0, pos - 60)
                end = min(len(e["_raw"]), pos + 140)
                snippet = re.sub(r"\s+", " ", e["_raw"][start:end]).strip()
            scored.append((score, {"slug": e["slug"], "title": e["title"], "headings": e["headings"][:5], "snippet": snippet}))

    scored.sort(key=lambda x: (-x[0], x[1]["title"]))
    return [row for _, row in scored[:cap]]


def read_guide(slug: str) -> Optional[Dict[str, Any]]:
    _build_index()
    e = _by_slug.get(slug)
    if not e:
        return None
    return {
        "slug": e["slug"],
        "title": e["title"],
        "headings": e["headings"],
        "markdown": e["_raw"],
    }


def recommend_for_headers(missing_headers: List[str]) -> List[Dict[str, str]]:
    _build_index()
    seen: set[str] = set()
    out: List[Dict[str, str]] = []
    for h in missing_headers:
        slug = HEADER_TO_GUIDE.get(h.strip().lower())
        if slug and slug not in seen and slug in _by_slug:
            seen.add(slug)
            out.append({"slug": slug, "title": _by_slug[slug]["title"]})
    return out
