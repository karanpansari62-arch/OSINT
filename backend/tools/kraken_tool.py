"""Kraken — Web Interface Survey & Review Tracker (`repos/Kraken`).

Modern SQLite + FastAPI + headless Chromium port of `Sw4mpf0x/Kraken`:
  - Stores surveyed web hosts/URLs with titles, HTTP status codes, and screenshot URLs
  - Review workflow states: `unchecked`, `in_progress`, `reviewed`, `flagged`
  - Editable notes & tags per host, grouped by project
  - One-click survey using `aquatone_tool` (Chromium screenshots + status + tech)
  - Direct import from Aquatone results and clean Markdown report generation
"""
from __future__ import annotations

import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from tools import aquatone_tool

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "Kraken"
DB_PATH = ROOT_DIR / "data" / "ghunt_dossier.db"

REVIEW_STATES = {"unchecked", "in_progress", "reviewed", "flagged"}
_lock = threading.Lock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_table() -> None:
    with _lock, _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kraken_hosts (
                id TEXT PRIMARY KEY,
                project TEXT NOT NULL DEFAULT 'default',
                url TEXT NOT NULL,
                host TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                status_code INTEGER,
                review_state TEXT NOT NULL DEFAULT 'unchecked',
                tags TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                screenshot_url TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_kraken_proj_url ON kraken_hosts(project, url)")
        conn.commit()


def _norm_project(raw: str) -> str:
    p = (raw or "default").strip()[:60]
    return p or "default"


def _row_to_dict(r: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "project": r["project"],
        "url": r["url"],
        "host": r["host"],
        "title": r["title"],
        "status_code": r["status_code"],
        "review_state": r["review_state"],
        "tags": r["tags"],
        "notes": r["notes"],
        "screenshot_url": r["screenshot_url"],
        "updated_at": r["updated_at"],
    }


def get_meta() -> Dict[str, Any]:
    init_table()
    with _lock, _connect() as conn:
        projs = [r[0] for r in conn.execute("SELECT DISTINCT project FROM kraken_hosts ORDER BY project").fetchall()]
        total = conn.execute("SELECT COUNT(*) FROM kraken_hosts").fetchone()[0]
    if "default" not in projs:
        projs.insert(0, "default")
    return {
        "repo_present": REPO_DIR.exists(),
        "projects": projs,
        "total_hosts": total,
        "review_states": sorted(REVIEW_STATES),
        "screenshots_ready": aquatone_tool.get_meta().get("screenshots_ready", False),
    }


def list_hosts(project: str = "default", state: str = "") -> Dict[str, Any]:
    init_table()
    proj = _norm_project(project)
    st = (state or "").strip().lower()
    with _lock, _connect() as conn:
        if st and st in REVIEW_STATES:
            rows = conn.execute(
                "SELECT * FROM kraken_hosts WHERE project = ? AND review_state = ? ORDER BY updated_at DESC",
                (proj, st),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM kraken_hosts WHERE project = ? ORDER BY updated_at DESC",
                (proj,),
            ).fetchall()
        counts_rows = conn.execute(
            "SELECT review_state, COUNT(*) FROM kraken_hosts WHERE project = ? GROUP BY review_state",
            (proj,),
        ).fetchall()
    counts = {k: 0 for k in REVIEW_STATES}
    for k, v in counts_rows:
        counts[k] = v
    items = [_row_to_dict(r) for r in rows]
    return {"project": proj, "counts": counts, "total": sum(counts.values()), "items": items}


def upsert_pages(project: str, pages: List[Dict[str, Any]]) -> Dict[str, Any]:
    init_table()
    proj = _norm_project(project)
    now = _utc_now()
    added = 0
    updated = 0
    with _lock, _connect() as conn:
        for p in pages:
            raw_url = str(p.get("url") or "").strip()
            if not raw_url:
                continue
            if not raw_url.startswith(("http://", "https://")):
                raw_url = f"https://{raw_url}"
            host = (p.get("host") or urlparse(raw_url).hostname or raw_url).strip().lower()
            title = str(p.get("title") or "").strip()[:200]
            code = p.get("status") if p.get("status") is not None else p.get("status_code")
            shot = str(p.get("screenshot_url") or "").strip()
            existing = conn.execute("SELECT id FROM kraken_hosts WHERE project = ? AND url = ?", (proj, raw_url)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE kraken_hosts
                    SET host = ?, title = CASE WHEN ? != '' THEN ? ELSE title END,
                        status_code = COALESCE(?, status_code),
                        screenshot_url = CASE WHEN ? != '' THEN ? ELSE screenshot_url END,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (host, title, title, code, shot, shot, now, existing[0]),
                )
                updated += 1
            else:
                conn.execute(
                    """
                    INSERT INTO kraken_hosts (id, project, url, host, title, status_code, review_state, tags, notes, screenshot_url, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'unchecked', '', '', ?, ?)
                    """,
                    (uuid.uuid4().hex[:12], proj, raw_url, host, title, code, shot, now),
                )
                added += 1
        conn.commit()
    return {"project": proj, "added": added, "updated": updated}


def update_host(item_id: str, review_state: Optional[str] = None, tags: Optional[str] = None, notes: Optional[str] = None) -> Optional[Dict[str, Any]]:
    init_table()
    now = _utc_now()
    with _lock, _connect() as conn:
        row = conn.execute("SELECT * FROM kraken_hosts WHERE id = ?", (item_id,)).fetchone()
        if not row:
            return None
        new_state = row["review_state"]
        if review_state is not None:
            cand = review_state.strip().lower()
            if cand not in REVIEW_STATES:
                raise ValueError(f"Invalid review state: {review_state}")
            new_state = cand
        new_tags = row["tags"] if tags is None else str(tags).strip()[:200]
        new_notes = row["notes"] if notes is None else str(notes).strip()[:4000]
        conn.execute(
            "UPDATE kraken_hosts SET review_state = ?, tags = ?, notes = ?, updated_at = ? WHERE id = ?",
            (new_state, new_tags, new_notes, now, item_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM kraken_hosts WHERE id = ?", (item_id,)).fetchone()
    return _row_to_dict(updated) if updated else None


def delete_host(item_id: str) -> bool:
    init_table()
    with _lock, _connect() as conn:
        cur = conn.execute("DELETE FROM kraken_hosts WHERE id = ?", (item_id,))
        conn.commit()
    return cur.rowcount > 0


async def survey_targets(project: str, targets: List[str], take_screenshots: bool = True) -> Dict[str, Any]:
    cleaned = [t.strip() for t in targets if t and t.strip()][:20]
    if not cleaned:
        raise ValueError("At least one host or URL is required.")
    aq = await aquatone_tool.scan_targets(cleaned, ports_preset="small", take_screenshots=take_screenshots)
    pages = [p for p in (aq.get("pages") or []) if p.get("status") is not None]
    if not pages:
        pages = [{"url": t, "host": urlparse(t if t.startswith("http") else f"https://{t}").hostname or t} for t in cleaned]
    res = upsert_pages(project, pages)
    return {"ok": True, **res, "live_pages": aq.get("live_pages", 0), "screenshots_taken": aq.get("screenshots_taken", 0)}


def build_markdown_report(project: str) -> str:
    data = list_hosts(project)
    lines = [
        f"# Kraken Survey Report — {data['project']}",
        "",
        f"- **Total Hosts:** {data['total']}",
        f"- **Unchecked:** {data['counts'].get('unchecked', 0)} | **In Progress:** {data['counts'].get('in_progress', 0)} | **Reviewed:** {data['counts'].get('reviewed', 0)} | **Flagged:** {data['counts'].get('flagged', 0)}",
        "",
        "| State | URL | Status | Title | Tags | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for it in data["items"]:
        notes = (it["notes"] or "").replace("\n", " ").replace("|", "\\|")
        lines.append(f"| {it['review_state']} | {it['url']} | {it['status_code'] or ''} | {it['title']} | {it['tags']} | {notes} |")
    return "\n".join(lines) + "\n"
