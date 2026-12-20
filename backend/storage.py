"""Local SQLite storage for saved GHunt dossier investigations."""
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
DB_PATH = DATA_DIR / "ghunt_dossier.db"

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
            CREATE TABLE IF NOT EXISTS dossiers (
                id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                target TEXT NOT NULL,
                title TEXT NOT NULL,
                summary_json TEXT NOT NULL DEFAULT '{}',
                data_json TEXT NOT NULL DEFAULT '{}',
                graph_json TEXT NOT NULL DEFAULT '{"nodes":[],"edges":[]}',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


def create_dossier(
    module: str,
    target: str,
    title: str,
    summary: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
    graph: Optional[Dict[str, Any]] = None,
    notes: str = "",
) -> Dict[str, Any]:
    did = str(uuid.uuid4())[:8]
    now = _utc_now()
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO dossiers (id, module, target, title, summary_json, data_json, graph_json, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                did,
                module,
                target,
                title,
                json.dumps(summary or {}),
                json.dumps(data or {}),
                json.dumps(graph or {"nodes": [], "edges": []}),
                notes,
                now,
            ),
        )
        conn.commit()
    return get_dossier(did) or {"id": did}


def list_dossiers(limit: int = 100) -> List[Dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, module, target, title, summary_json, notes, created_at
            FROM dossiers
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "module": r["module"],
            "target": r["target"],
            "title": r["title"],
            "summary": json.loads(r["summary_json"]),
            "notes": r["notes"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_dossier(dossier_id: str) -> Optional[Dict[str, Any]]:
    with _lock, _connect() as conn:
        r = conn.execute("SELECT * FROM dossiers WHERE id = ?", (dossier_id,)).fetchone()
    if not r:
        return None
    return {
        "id": r["id"],
        "module": r["module"],
        "target": r["target"],
        "title": r["title"],
        "summary": json.loads(r["summary_json"]),
        "data": json.loads(r["data_json"]),
        "graph": json.loads(r["graph_json"]),
        "notes": r["notes"],
        "created_at": r["created_at"],
    }


def delete_dossier(dossier_id: str) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute("DELETE FROM dossiers WHERE id = ?", (dossier_id,))
        conn.commit()
    return cur.rowcount > 0
