"""Local SQLite storage for OSINT Hub cases, results, graph data, and settings."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DB_PATH = DATA_DIR / "osint_hub.db"

_lock = threading.Lock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                query TEXT NOT NULL,
                query_type TEXT NOT NULL DEFAULT 'username',
                tools_used TEXT NOT NULL DEFAULT '[]',
                summary_json TEXT NOT NULL DEFAULT '{}',
                results_json TEXT NOT NULL DEFAULT '{}',
                graph_json TEXT NOT NULL DEFAULT '{"nodes":[],"edges":[]}',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


# Settings helpers
ALLOWED_SETTING_KEYS = {
    "github_token",
    "gitlab_token",
    "veriphone_key",
    "intelx_key",
    "endato_name",
    "endato_key",
    "proxy_url",
    "default_concurrency",
    "default_timeout",
    "include_nsfw",
}

SECRET_KEYS = {
    "github_token",
    "gitlab_token",
    "veriphone_key",
    "intelx_key",
    "endato_key",
}


def get_settings_raw() -> Dict[str, str]:
    with _lock, _connect() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def get_settings_masked() -> Dict[str, Any]:
    raw = get_settings_raw()
    out: Dict[str, Any] = {}
    for k in sorted(ALLOWED_SETTING_KEYS):
        val = raw.get(k, "")
        if k in SECRET_KEYS:
            if val:
                masked = val[:4] + "..." + val[-3:] if len(val) > 10 else "********"
                out[k] = {"set": True, "masked": masked}
            else:
                out[k] = {"set": False, "masked": ""}
        else:
            out[k] = val
    return out


def update_settings(updates: Dict[str, Any]) -> Dict[str, Any]:
    now = _utc_now()
    with _lock, _connect() as conn:
        for k, v in updates.items():
            if k not in ALLOWED_SETTING_KEYS:
                continue
            if v is None:
                continue
            val_str = str(v).strip()
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                """,
                (k, val_str, now),
            )
        conn.commit()
    return get_settings_masked()


# Case helpers
def create_case(
    title: str,
    query: str,
    query_type: str = "username",
    tools_used: Optional[List[str]] = None,
    summary: Optional[Dict[str, Any]] = None,
    results: Optional[Dict[str, Any]] = None,
    graph: Optional[Dict[str, Any]] = None,
    notes: str = "",
) -> Dict[str, Any]:
    case_id = str(uuid.uuid4())[:8]
    now = _utc_now()
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO cases
            (id, title, query, query_type, tools_used, summary_json, results_json, graph_json, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                title,
                query,
                query_type,
                json.dumps(tools_used or []),
                json.dumps(summary or {}),
                json.dumps(results or {}),
                json.dumps(graph or {"nodes": [], "edges": []}),
                notes,
                now,
                now,
            ),
        )
        conn.commit()
    return get_case(case_id) or {"id": case_id}


def list_cases(limit: int = 100) -> List[Dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, title, query, query_type, tools_used, summary_json, notes, created_at, updated_at
            FROM cases
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    items = []
    for row in rows:
        items.append(
            {
                "id": row["id"],
                "title": row["title"],
                "query": row["query"],
                "query_type": row["query_type"],
                "tools_used": json.loads(row["tools_used"]),
                "summary": json.loads(row["summary_json"]),
                "notes": row["notes"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )
    return items


def get_case(case_id: str) -> Optional[Dict[str, Any]]:
    with _lock, _connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "title": row["title"],
        "query": row["query"],
        "query_type": row["query_type"],
        "tools_used": json.loads(row["tools_used"]),
        "summary": json.loads(row["summary_json"]),
        "results": json.loads(row["results_json"]),
        "graph": json.loads(row["graph_json"]),
        "notes": row["notes"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def delete_case(case_id: str) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        conn.commit()
    return cur.rowcount > 0
