"""Template for adding a new custom cyber tool module.

Example steps:
1. Copy this file to `backend/tools/whois_lookup.py`
2. Implement `async def run(target: str) -> dict:`
3. Add a `ToolSpec(..., builtin_view=False)` in `backend/tools/registry.py`
4. Mount `@app.post("/api/tools/whois")` in `backend/server.py`
The UI will automatically render the tool in the Sidebar, Home grid, category tabs,
Ctrl+K command palette, and generic runner view with Save/JSON export!
"""
from __future__ import annotations

from typing import Any, Dict


async def run(payload: Dict[str, Any]) -> Dict[str, Any]:
    target = str(payload.get("target", "")).strip()
    if not target:
        return {"ok": False, "error": "Target is required."}
    return {
        "ok": True,
        "module": "template",
        "target": target,
        "normalized": {"target": target},
        "raw": {"target": target},
    }
