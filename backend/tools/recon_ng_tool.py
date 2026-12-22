"""Recon-ng 5.1.2 Framework plugin tool & workspace hub.

Interconnects ALL other tools in the workbench straight into real Recon-ng
SQLite workspaces (`~/.recon-ng/workspaces/<ws>/data.db`) so findings can be
queried, enriched, and run with any installed `recon-cli` module.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
RECON_HOME = Path.home() / ".recon-ng"
WORKSPACES_DIR = RECON_HOME / "workspaces"
KEYS_DB = RECON_HOME / "keys.db"
VERSION_FILE = ROOT_DIR / "repos" / "recon-ng" / "VERSION"

WS_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
MOD_NAME_RE = re.compile(r"^[a-zA-Z0-9_./-]{2,120}$")
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

TABLE_SCHEMAS: Dict[str, str] = {
    "domains": "CREATE TABLE IF NOT EXISTS domains (domain TEXT, notes TEXT, module TEXT)",
    "companies": "CREATE TABLE IF NOT EXISTS companies (company TEXT, description TEXT, notes TEXT, module TEXT)",
    "netblocks": "CREATE TABLE IF NOT EXISTS netblocks (netblock TEXT, notes TEXT, module TEXT)",
    "locations": "CREATE TABLE IF NOT EXISTS locations (latitude TEXT, longitude TEXT, street_address TEXT, notes TEXT, module TEXT)",
    "vulnerabilities": "CREATE TABLE IF NOT EXISTS vulnerabilities (host TEXT, reference TEXT, example TEXT, publish_date TEXT, category TEXT, status TEXT, notes TEXT, module TEXT)",
    "ports": "CREATE TABLE IF NOT EXISTS ports (ip_address TEXT, host TEXT, port TEXT, protocol TEXT, banner TEXT, notes TEXT, module TEXT)",
    "hosts": "CREATE TABLE IF NOT EXISTS hosts (host TEXT, ip_address TEXT, region TEXT, country TEXT, latitude TEXT, longitude TEXT, notes TEXT, module TEXT)",
    "contacts": "CREATE TABLE IF NOT EXISTS contacts (first_name TEXT, middle_name TEXT, last_name TEXT, email TEXT, title TEXT, region TEXT, country TEXT, phone TEXT, notes TEXT, module TEXT)",
    "credentials": "CREATE TABLE IF NOT EXISTS credentials (username TEXT, password TEXT, hash TEXT, type TEXT, leak TEXT, notes TEXT, module TEXT)",
    "leaks": "CREATE TABLE IF NOT EXISTS leaks (leak_id TEXT, description TEXT, source_refs TEXT, leak_type TEXT, title TEXT, import_date TEXT, leak_date TEXT, attackers TEXT, num_entries TEXT, score TEXT, num_domains_affected TEXT, attack_method TEXT, target_industries TEXT, password_hash TEXT, password_type TEXT, targets TEXT, media_refs TEXT, notes TEXT, module TEXT)",
    "pushpins": "CREATE TABLE IF NOT EXISTS pushpins (source TEXT, screen_name TEXT, profile_name TEXT, profile_url TEXT, media_url TEXT, thumb_url TEXT, message TEXT, latitude TEXT, longitude TEXT, time TEXT, notes TEXT, module TEXT)",
    "profiles": "CREATE TABLE IF NOT EXISTS profiles (username TEXT, resource TEXT, url TEXT, category TEXT, notes TEXT, module TEXT)",
    "repositories": "CREATE TABLE IF NOT EXISTS repositories (name TEXT, owner TEXT, description TEXT, resource TEXT, category TEXT, url TEXT, notes TEXT, module TEXT)",
    "dashboard": "CREATE TABLE IF NOT EXISTS dashboard (module TEXT PRIMARY KEY, runs INT)",
}


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s or "")


def get_version() -> str:
    if VERSION_FILE.exists():
        m = re.search(r"'(\d+\.\d+\.\d+)'", VERSION_FILE.read_text(encoding="utf-8", errors="ignore"))
        if m:
            return m.group(1)
    return "5.1.2"


def _ws_db(workspace: str) -> Path:
    if not WS_NAME_RE.fullmatch(workspace):
        raise ValueError("Invalid workspace name (letters, numbers, _, - only).")
    return WORKSPACES_DIR / workspace / "data.db"


def ensure_workspace(workspace: str = "default") -> Path:
    db_path = _ws_db(workspace)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        for ddl in TABLE_SCHEMAS.values():
            conn.execute(ddl)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(contacts)").fetchall()}
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
        if ver == 0 and "notes" in cols and "first_name" in cols:
            conn.execute("PRAGMA user_version = 10")
        conn.commit()
    return db_path


def list_workspaces() -> List[Dict[str, Any]]:
    ensure_workspace("default")
    items: List[Dict[str, Any]] = []
    if not WORKSPACES_DIR.exists():
        return items
    for d in sorted(WORKSPACES_DIR.iterdir()):
        db = d / "data.db"
        if d.is_dir() and db.is_file():
            counts = get_table_counts(d.name)
            items.append({"name": d.name, "counts": counts, "total_rows": sum(counts.values())})
    return items


def get_table_counts(workspace: str) -> Dict[str, int]:
    db_path = _ws_db(workspace)
    if not db_path.is_file():
        return {}
    counts: Dict[str, int] = {}
    with sqlite3.connect(str(db_path)) as conn:
        for tbl in TABLE_SCHEMAS:
            if tbl == "dashboard":
                continue
            try:
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            except Exception:
                counts[tbl] = 0
    return counts


def get_table_rows(workspace: str, table: str, limit: int = 200) -> Dict[str, Any]:
    if table not in TABLE_SCHEMAS or table == "dashboard":
        raise ValueError(f"Unsupported table: {table}")
    db_path = ensure_workspace(workspace)
    with sqlite3.connect(str(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(f"SELECT rowid, * FROM {table} ORDER BY rowid DESC LIMIT ?", (min(limit, 500),))
        rows = [dict(r) for r in cur.fetchall()]
        cols = [d[0] for d in cur.description] if cur.description else []
    return {"workspace": workspace, "table": table, "columns": cols, "rows": rows}


def insert_row(workspace: str, table: str, data: Dict[str, Any]) -> Dict[str, Any]:
    if table not in TABLE_SCHEMAS or table == "dashboard":
        raise ValueError(f"Unsupported table: {table}")
    db_path = ensure_workspace(workspace)
    with sqlite3.connect(str(db_path)) as conn:
        cols_info = conn.execute(f"PRAGMA table_info({table})").fetchall()
        valid_cols = {c[1] for c in cols_info}
        filtered = {k: str(v) for k, v in data.items() if k in valid_cols}
        if not filtered:
            raise ValueError("No valid columns provided.")
        cols = list(filtered.keys())
        placeholders = ",".join("?" for _ in cols)
        cur = conn.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({placeholders})", [filtered[c] for c in cols])
        conn.commit()
        return {"inserted": True, "rowid": cur.lastrowid}


def delete_row(workspace: str, table: str, rowid: int) -> bool:
    if table not in TABLE_SCHEMAS or table == "dashboard":
        raise ValueError(f"Unsupported table: {table}")
    db_path = ensure_workspace(workspace)
    with sqlite3.connect(str(db_path)) as conn:
        cur = conn.execute(f"DELETE FROM {table} WHERE rowid = ?", (rowid,))
        conn.commit()
    return cur.rowcount > 0


def sync_from_pipeline(workspace: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Imports findings from the Unified Pipeline (all 8 other repos) into Recon-ng SQLite tables."""
    db_path = ensure_workspace(workspace)
    added = {"profiles": 0, "contacts": 0, "domains": 0, "hosts": 0, "ports": 0, "vulnerabilities": 0}
    query = str(payload.get("query") or "")
    profiles = payload.get("profiles") or []
    graph = payload.get("graph") or {}
    nodes = graph.get("nodes") or []

    with sqlite3.connect(str(db_path)) as conn:
        for p in profiles:
            url = p.get("url", "")
            site = p.get("site", "")
            src = p.get("source", "osint")
            if not url:
                continue
            exists = conn.execute("SELECT 1 FROM profiles WHERE url = ?", (url,)).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO profiles (username, resource, url, category, notes, module) VALUES (?, ?, ?, ?, ?, ?)",
                    (query, site, url, p.get("category", "social"), "", src),
                )
                added["profiles"] += 1

        for n in nodes:
            ntype = n.get("type")
            label = str(n.get("label") or "").replace(" [TEMP]", "")
            src = n.get("source", "pipeline")
            url = n.get("url", "")
            if ntype == "email" and label:
                if not conn.execute("SELECT 1 FROM contacts WHERE email = ?", (label,)).fetchone():
                    note = "disposable" if "[TEMP]" in str(n.get("label") or "") else ""
                    conn.execute(
                        "INSERT INTO contacts (email, notes, module) VALUES (?, ?, ?)",
                        (label, note, src),
                    )
                    added["contacts"] += 1
            elif ntype == "domain" and label:
                clean_dom = label.split("/", 1)[0]
                if not conn.execute("SELECT 1 FROM domains WHERE domain = ?", (clean_dom,)).fetchone():
                    conn.execute(
                        "INSERT INTO domains (domain, notes, module) VALUES (?, ?, ?)",
                        (clean_dom, url, src),
                    )
                    added["domains"] += 1
                if not conn.execute("SELECT 1 FROM hosts WHERE host = ?", (clean_dom,)).fetchone():
                    conn.execute(
                        "INSERT INTO hosts (host, notes, module) VALUES (?, ?, ?)",
                        (clean_dom, url, src),
                    )
                    added["hosts"] += 1
            elif ntype == "profile" and url:
                if not conn.execute("SELECT 1 FROM profiles WHERE url = ?", (url,)).fetchone():
                    conn.execute(
                        "INSERT INTO profiles (username, resource, url, category, notes, module) VALUES (?, ?, ?, ?, ?, ?)",
                        (query, label, url, "social", "", src),
                    )
                    added["profiles"] += 1

        conn.commit()
    return {"workspace": workspace, "added": added, "total_added": sum(added.values())}


def get_meta() -> Dict[str, Any]:
    cli = shutil.which("recon-cli")
    ng = shutil.which("recon-ng")
    keys_info: List[Dict[str, Any]] = []
    if KEYS_DB.is_file():
        try:
            with sqlite3.connect(str(KEYS_DB)) as conn:
                for name, val in conn.execute("SELECT name, value FROM keys ORDER BY name").fetchall():
                    keys_info.append({"name": name, "set": bool(val)})
        except Exception:
            pass
    return {
        "repo_present": (ROOT_DIR / "repos" / "recon-ng").exists(),
        "version": get_version(),
        "recon_cli": cli,
        "recon_ng": ng,
        "cli_ready": bool(cli),
        "recon_home": str(RECON_HOME),
        "tables": [t for t in TABLE_SCHEMAS if t != "dashboard"],
        "workspaces": list_workspaces(),
        "keys": keys_info,
    }


async def list_installed_modules() -> Dict[str, Any]:
    cli = shutil.which("recon-cli")
    if not cli:
        return {"ok": False, "modules": [], "error": "recon-cli not found."}
    try:
        proc = await asyncio.to_thread(
            subprocess.run,
            [cli, "--no-analytics", "--no-version", "-M"],
            capture_output=True,
            text=True,
            timeout=25,
        )
        out = _strip_ansi(proc.stdout or "")
        err = _strip_ansi(proc.stderr or "")
        if proc.returncode != 0:
            return {"ok": False, "count": 0, "modules": [], "error": err[-1000:] or f"recon-cli exited with {proc.returncode}"}
        mods = sorted({ln.strip() for ln in out.splitlines() if "/" in ln and not ln.strip().startswith(("[", "*", "-")) and " " not in ln.strip()})
        return {"ok": True, "count": len(mods), "modules": mods, "raw": out[-4000:]}
    except Exception as exc:
        return {"ok": False, "modules": [], "error": str(exc)}


async def run_module(
    workspace: str,
    module: str,
    options: Optional[Dict[str, str]] = None,
    timeout_s: int = 90,
) -> Dict[str, Any]:
    cli = shutil.which("recon-cli")
    if not cli:
        return {"ok": False, "error": "recon-cli not found."}
    if not WS_NAME_RE.fullmatch(workspace):
        return {"ok": False, "error": "Invalid workspace name."}
    if not MOD_NAME_RE.fullmatch(module):
        return {"ok": False, "error": "Invalid module path."}

    ensure_workspace(workspace)
    cmd = [cli, "--no-analytics", "--no-version", "-w", workspace, "-m", module]
    for k, v in (options or {}).items():
        ks = str(k).strip()
        if re.fullmatch(r"[A-Za-z0-9_]+", ks):
            cmd.extend(["-o", f"{ks}={v}"])
    cmd.append("-x")

    try:
        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        return {
            "ok": proc.returncode == 0,
            "workspace": workspace,
            "module": module,
            "returncode": proc.returncode,
            "stdout": _strip_ansi(proc.stdout or "")[-8000:],
            "stderr": _strip_ansi(proc.stderr or "")[-4000:],
            "counts": get_table_counts(workspace),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Module timed out after {timeout_s}s."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
