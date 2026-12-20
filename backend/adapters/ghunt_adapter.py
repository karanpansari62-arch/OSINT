"""GHunt Google Intelligence Adapter.

Wraps the merged GHunt repo (`repos/GHunt`):
- Checks real GHunt credentials (`~/.malfrats/ghunt/creds.m`) and dependencies safely
- Executes SpiderDAL (Google Digital Asset Links) LIVE without requiring login
- Runs email / gaia / drive / geolocate via real GHunt CLI/module when authenticated
"""
from __future__ import annotations

import asyncio
import base64
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
GHUNT_DIR = ROOT_DIR / "repos" / "GHunt"
CREDS_PATH = Path.home() / ".malfrats" / "ghunt" / "creds.m"

REQUIRED_MODULES = [
    "httpx",
    "bs4",
    "rich",
    "geopy",
    "imagehash",
    "beautifultable",
    "autoslot",
    "inflection",
    "jsonpickle",
    "alive_progress",
]


def get_ghunt_status() -> Dict[str, Any]:
    """Checks GHunt installation, dependencies, and stored session validity (never returns secret values)."""
    missing_deps: List[str] = []
    for mod in REQUIRED_MODULES:
        try:
            __import__(mod)
        except Exception:
            missing_deps.append(mod)

    ghunt_bin = shutil.which("ghunt")
    venv_ghunt = ROOT_DIR / ".venv-ghunt" / "bin" / "ghunt"
    if not ghunt_bin and venv_ghunt.exists():
        ghunt_bin = str(venv_ghunt)

    creds_exists = CREDS_PATH.is_file()
    creds_complete = False
    creds_info: Dict[str, bool] = {"cookies": False, "osids": False, "master_token": False}

    if creds_exists:
        try:
            raw = CREDS_PATH.read_text(encoding="utf-8")
            data = json.loads(base64.b64decode(raw).decode("utf-8"))
            creds_info["cookies"] = bool(data.get("cookies"))
            creds_info["osids"] = bool(data.get("osids"))
            creds_info["master_token"] = bool((data.get("android") or {}).get("master_token"))
            creds_complete = all(creds_info.values())
        except Exception:
            creds_complete = False

    return {
        "repo_merged": GHUNT_DIR.exists(),
        "repo_path": str(GHUNT_DIR),
        "cli_binary": ghunt_bin,
        "missing_deps": missing_deps,
        "deps_ready": len(missing_deps) == 0 or bool(ghunt_bin),
        "creds_path": str(CREDS_PATH),
        "creds_exists": creds_exists,
        "creds_complete": creds_complete,
        "creds_parts": creds_info,
        "modules": [
            {"id": "spiderdal", "name": "SpiderDAL (Digital Asset Links)", "requires_login": False, "ready": True},
            {"id": "email", "name": "Google Email Lookup", "requires_login": True, "ready": creds_complete and (len(missing_deps) == 0 or bool(ghunt_bin))},
            {"id": "gaia", "name": "Gaia ID Lookup", "requires_login": True, "ready": creds_complete and (len(missing_deps) == 0 or bool(ghunt_bin))},
            {"id": "drive", "name": "Google Drive Metadata", "requires_login": True, "ready": creds_complete and (len(missing_deps) == 0 or bool(ghunt_bin))},
            {"id": "geolocate", "name": "BSSID Wi-Fi Geolocation", "requires_login": True, "ready": creds_complete and (len(missing_deps) == 0 or bool(ghunt_bin))},
            {"id": "login", "name": "Session / Login Manager", "requires_login": False, "ready": True},
        ],
    }


async def run_spiderdal(
    url: Optional[str] = None,
    package: Optional[str] = None,
    fingerprint: Optional[str] = None,
    strict: bool = False,
    max_rounds: int = 3,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Live implementation of GHunt's SpiderDAL module using Google's public Digital Asset Links API."""
    if not url and not (package and fingerprint):
        return {"error": "Provide a website/domain OR both an Android package name and SHA256 fingerprint."}

    endpoint = "https://digitalassetlinks.googleapis.com/v1/statements:list"
    sites: Dict[str, Dict[str, Any]] = {}
    pkgs: Dict[str, Dict[str, Any]] = {}
    visited: Set[str] = set()
    queue: List[Dict[str, Optional[str]]] = []

    if url:
        raw = url.strip()
        has_proto = raw.startswith(("http://", "https://"))
        domain = raw.split("//", 1)[1].strip("/") if has_proto else raw.strip("/")
        targets = [f"https://{domain}"]
        if has_proto and raw.startswith("http://"):
            targets.append(f"http://{domain}")
        if not strict and not domain.startswith("www."):
            targets.append(f"https://www.{domain}")
        for t in targets:
            queue.append({"site": t, "package": None, "fingerprint": None})

    if package and fingerprint:
        queue.append({"site": None, "package": package.strip(), "fingerprint": fingerprint.strip()})

    sem = asyncio.Semaphore(8)
    total_scanned = 0
    rounds = 0

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        while queue and rounds < max_rounds:
            rounds += 1
            batch = queue[:30]
            queue = []
            total_scanned += len(batch)

            async def _fetch(target: Dict[str, Optional[str]]) -> None:
                params: Dict[str, str] = {}
                origin_label = ""
                if target["site"]:
                    params["source.web.site"] = target["site"]
                    origin_label = target["site"]
                    visited.add(target["site"])
                else:
                    params["source.androidApp.packageName"] = target["package"] or ""
                    params["source.androidApp.certificate.sha256Fingerprint"] = target["fingerprint"] or ""
                    origin_label = f"{target['package']}${target['fingerprint']}"
                    visited.add(origin_label)

                async with sem:
                    try:
                        resp = await client.get(endpoint, params=params)
                        if resp.status_code != 200:
                            return
                        data = resp.json()
                    except Exception:
                        return

                statements = data.get("statements", [])
                if not statements:
                    return

                for st in statements:
                    tgt = st.get("target", {})
                    web = tgt.get("web", {})
                    android = tgt.get("androidApp", {})
                    if web.get("site"):
                        clean_site = web["site"].rstrip(".")
                        if clean_site not in sites:
                            sites[clean_site] = {"site": clean_site, "origins": [], "relation": st.get("relation", "")}
                        if origin_label not in sites[clean_site]["origins"]:
                            sites[clean_site]["origins"].append(origin_label)
                    if android.get("packageName"):
                        pkg_name = android["packageName"]
                        fp = ((android.get("certificate") or {}).get("sha256Fingerprint")) or ""
                        key = f"{pkg_name}${fp}"
                        if key not in pkgs:
                            pkgs[key] = {
                                "package_name": pkg_name,
                                "fingerprint": fp,
                                "origins": [],
                                "relation": st.get("relation", ""),
                            }
                        if origin_label not in pkgs[key]["origins"]:
                            pkgs[key]["origins"].append(origin_label)

            await asyncio.gather(*[_fetch(t) for t in batch])

            for s_key in sites:
                if s_key not in visited:
                    queue.append({"site": s_key, "package": None, "fingerprint": None})
            for p_key, p_val in pkgs.items():
                if p_key not in visited and p_val["fingerprint"]:
                    queue.append({"site": None, "package": p_val["package_name"], "fingerprint": p_val["fingerprint"]})

    return {
        "module": "spiderdal",
        "rounds": rounds,
        "total_scanned": total_scanned,
        "sites": list(sites.values()),
        "packages": list(pkgs.values()),
        "requires_login": False,
    }


async def run_ghunt_module(module: str, args: List[str]) -> Dict[str, Any]:
    """Runs a real GHunt CLI module (`email`, `gaia`, `drive`, `geolocate`) and parses its JSON output."""
    status = get_ghunt_status()
    if module in ("email", "gaia", "drive", "geolocate") and not status["creds_complete"]:
        return {
            "ok": False,
            "module": module,
            "error": "GHunt Google session is not configured yet.",
            "action_required": (
                "Run `./scripts/setup.sh` (if deps are missing), then authenticate with your own Google account via "
                "`ghunt login` in your terminal. Credentials are saved locally at ~/.malfrats/ghunt/creds.m."
            ),
            "creds_path": status["creds_path"],
            "missing_deps": status["missing_deps"],
        }

    if not status["deps_ready"]:
        return {
            "ok": False,
            "module": module,
            "error": "Some optional GHunt Python dependencies are not installed yet.",
            "missing_deps": status["missing_deps"],
            "action_required": "Run `./scripts/setup.sh` to install GHunt's dependencies inside `.venv-ghunt`.",
        }

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        json_out_path = Path(tf.name)

    try:
        if status["cli_binary"]:
            cmd = [status["cli_binary"], module, *args, "--json", str(json_out_path)]
        else:
            cmd = [sys.executable, str(GHUNT_DIR / "main.py"), module, *args, "--json", str(json_out_path)]

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            cwd=str(GHUNT_DIR),
            capture_output=True,
            text=True,
            timeout=90,
        )

        parsed_json: Any = None
        if json_out_path.exists() and json_out_path.stat().st_size > 0:
            try:
                parsed_json = json.loads(json_out_path.read_text(encoding="utf-8"))
            except Exception:
                parsed_json = None

        return {
            "ok": proc.returncode == 0,
            "module": module,
            "returncode": proc.returncode,
            "data": parsed_json,
            "stdout": (proc.stdout or "")[-6000:],
            "stderr": (proc.stderr or "")[-4000:],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "module": module, "error": "GHunt execution timed out after 90s."}
    except Exception as exc:
        return {"ok": False, "module": module, "error": f"{exc.__class__.__name__}: {exc}"}
    finally:
        try:
            json_out_path.unlink(missing_ok=True)
        except Exception:
            pass
