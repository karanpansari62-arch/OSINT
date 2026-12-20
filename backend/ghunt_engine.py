"""GHunt 2.3.4 (Spider Edition) Execution & Normalization Engine.

Supports ALL 6 official GHunt modules from `repos/GHunt`:
  1. email      — People/Profile, Chat, Google+, Activated Services, Play Games, Maps, Calendar
  2. gaia       — Lookup by Gaia ID (Profile, Chat, Google+, Activated Services, Maps)
  3. drive      — File/Folder metadata, sharing roles, owners/writers/readers, comments, capabilities
  4. geolocate  — BSSID Wi-Fi geolocation (single MAC or raw JSON request batch file)
  5. spiderdal  — Recursive Google Digital Asset Links mapper (works with or without login!)
  6. login      — Local session status check (never exposes tokens or cookies)
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
GHUNT_DIR = ROOT_DIR / "repos" / "GHunt"
CREDS_PATH = Path.home() / ".malfrats" / "ghunt" / "creds.m"
MANIFEST_PATH = ROOT_DIR / "repos" / "UPSTREAM_MANIFEST.json"

ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
DRIVE_ID_PATTERNS = [
    re.compile(r"/d/([a-zA-Z0-9_-]{15,})"),
    re.compile(r"/folders/([a-zA-Z0-9_-]{15,})"),
    re.compile(r"[?&]id=([a-zA-Z0-9_-]{15,})"),
]


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def extract_drive_id(raw: str) -> str:
    val = raw.strip()
    for pat in DRIVE_ID_PATTERNS:
        m = pat.search(val)
        if m:
            return m.group(1)
    return val


def detect_ghunt_cli() -> Optional[str]:
    # 1) Isolated repo venv
    venv_bin = ROOT_DIR / ".venv-ghunt" / "bin" / "ghunt"
    if venv_bin.exists():
        return str(venv_bin)
    # 2) System PATH / pipx
    found = shutil.which("ghunt")
    if found:
        return found
    # 3) Explicit ~/.local/bin/ghunt fallback
    local_bin = Path.home() / ".local" / "bin" / "ghunt"
    if local_bin.exists():
        return str(local_bin)
    return None


def get_ghunt_version() -> str:
    ver_file = GHUNT_DIR / "ghunt" / "version.py"
    if ver_file.exists():
        txt = ver_file.read_text(encoding="utf-8")
        m = re.search(r"['\"](\d+\.\d+\.\d+)['\"]", txt)
        if m:
            return m.group(1)
    return "2.3.4"


def get_status() -> Dict[str, Any]:
    cli_bin = detect_ghunt_cli()
    creds_exists = CREDS_PATH.is_file()
    creds_parts = {"cookies": False, "osids": False, "master_token": False}
    creds_complete = False
    creds_mtime = None

    if creds_exists:
        try:
            import datetime
            creds_mtime = datetime.datetime.fromtimestamp(
                CREDS_PATH.stat().st_mtime, tz=datetime.timezone.utc
            ).isoformat()
            raw = CREDS_PATH.read_text(encoding="utf-8")
            data = json.loads(base64.b64decode(raw).decode("utf-8"))
            creds_parts["cookies"] = bool(data.get("cookies"))
            creds_parts["osids"] = bool(data.get("osids"))
            creds_parts["master_token"] = bool((data.get("android") or {}).get("master_token"))
            creds_complete = all(creds_parts.values())
        except Exception:
            creds_complete = False

    manifest = {}
    if MANIFEST_PATH.exists():
        try:
            manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except Exception:
            manifest = {}

    cli_ready = bool(cli_bin)
    modules = [
        {"id": "email", "name": "Email Lookup", "cmd": "ghunt email", "requires_login": True, "ready": cli_ready and creds_complete},
        {"id": "gaia", "name": "Gaia ID Lookup", "cmd": "ghunt gaia", "requires_login": True, "ready": cli_ready and creds_complete},
        {"id": "drive", "name": "Drive Metadata", "cmd": "ghunt drive", "requires_login": True, "ready": cli_ready and creds_complete},
        {"id": "geolocate", "name": "BSSID Geolocation", "cmd": "ghunt geolocate", "requires_login": True, "ready": cli_ready and creds_complete},
        {"id": "spiderdal", "name": "SpiderDAL (Asset Links)", "cmd": "ghunt spiderdal", "requires_login": False, "ready": True},
        {"id": "login", "name": "Session / Login", "cmd": "ghunt login", "requires_login": False, "ready": cli_ready},
    ]

    return {
        "name": "GHunt Dossier",
        "version": get_ghunt_version(),
        "edition": "Spider Edition",
        "repo_path": str(GHUNT_DIR),
        "repo_present": GHUNT_DIR.exists(),
        "manifest": manifest.get("GHunt", {}),
        "cli_binary": cli_bin,
        "cli_ready": cli_ready,
        "creds_path": str(CREDS_PATH),
        "creds_exists": creds_exists,
        "creds_complete": creds_complete,
        "creds_parts": creds_parts,
        "creds_updated_at": creds_mtime,
        "modules": modules,
    }


def _safe_get(d: Any, *keys: str, default: Any = None) -> Any:
    cur = d
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return default
    return cur


def _normalize_profile_container(raw: Any, fallback_target: str = "") -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    container = raw.get("PROFILE_CONTAINER") or raw.get("profile_container") or raw
    prof = container.get("profile") if isinstance(container, dict) else None
    if not isinstance(prof, dict):
        return {}

    src_profile = _safe_get(prof, "sourceIds", "PROFILE", default={}) or {}
    email_obj = _safe_get(prof, "emails", "PROFILE", default={}) or {}
    photo_obj = _safe_get(prof, "profilePhotos", "PROFILE", default={}) or {}
    cover_obj = _safe_get(prof, "coverPhotos", "PROFILE", default={}) or {}
    name_obj = _safe_get(prof, "names", "PROFILE", default={}) or {}
    info_obj = _safe_get(prof, "profileInfos", "PROFILE", default={}) or {}
    reach_obj = _safe_get(prof, "inAppReachability", "PROFILE", default={}) or {}
    dynamite = _safe_get(prof, "extendedData", "dynamiteData", default={}) or {}
    gplus = _safe_get(prof, "extendedData", "gplusData", default={}) or {}

    gaia_id = prof.get("personId") or ""
    maps_stats = _safe_get(container, "maps", "stats", default=None)
    play_games = container.get("play_games")
    calendar = container.get("calendar")

    return {
        "email": email_obj.get("value") or (fallback_target if "@" in fallback_target else ""),
        "gaia_id": str(gaia_id),
        "full_name": name_obj.get("fullname") or "",
        "last_updated": src_profile.get("lastUpdated") or "",
        "profile_photo": {
            "url": photo_obj.get("url") or "",
            "is_default": bool(photo_obj.get("isDefault", True)),
        },
        "cover_photo": {
            "url": cover_obj.get("url") or "",
            "is_default": bool(cover_obj.get("isDefault", True)),
        },
        "user_types": info_obj.get("userTypes") or [],
        "activated_services": reach_obj.get("apps") or [],
        "chat_data": {
            "entity_type": dynamite.get("entityType"),
            "customer_id": dynamite.get("customerId"),
            "presence": dynamite.get("presence"),
            "dnd_state": dynamite.get("dndState"),
        },
        "gplus_data": {
            "is_enterprise_user": gplus.get("isEntrepriseUser"),
            "content_restriction": gplus.get("contentRestriction"),
        },
        "play_games": play_games,
        "maps": {
            "stats": maps_stats,
            "contrib_url": f"https://www.google.com/maps/contrib/{gaia_id}/reviews" if gaia_id else "",
        },
        "calendar": calendar,
        "containers": list((prof.get("sourceIds") or {}).keys()),
    }


def _normalize_drive(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    f = raw.get("file") or {}
    users = raw.get("users") or []
    src_app = raw.get("source_app")
    comments = raw.get("comments")
    return {
        "id": f.get("id", ""),
        "title": f.get("title", ""),
        "mime_type": f.get("mime_type", ""),
        "file_size": f.get("file_size"),
        "md5_checksum": f.get("md5_checksum", ""),
        "created_date": f.get("created_date", ""),
        "modified_date": f.get("modified_date", ""),
        "alternate_link": f.get("alternate_link", ""),
        "permissions": f.get("permissions") or [],
        "parents": f.get("parents") or [],
        "image_media_metadata": f.get("image_media_metadata") or {},
        "video_media_metadata": f.get("video_media_metadata") or {},
        "capabilities": f.get("capabilities") or {},
        "source_app": src_app,
        "users": users,
        "comments": comments,
    }


def build_spiderdal_graph(root_label: str, dal_data: Dict[str, Any]) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, str]] = []
    seen_edges: Set[tuple[str, str]] = set()

    def add_node(nid: str, label: str, ntype: str, url: str = "", meta: Optional[Dict[str, Any]] = None) -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "type": ntype, "url": url, "meta": meta or {}}

    def add_edge(src: str, dst: str, label: str = "linked") -> None:
        if src != dst and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edges.append({"source": src, "target": dst, "label": label})

    root_id = f"target:{root_label.lower()}"
    add_node(root_id, root_label, "target")

    for s in dal_data.get("sites", []):
        site_url = s.get("site", "")
        sid = f"site:{site_url.lower()}"
        add_node(sid, site_url.replace("https://", "").replace("http://", ""), "site", url=site_url, meta=s)
        for origin in s.get("origins", []) or [root_label]:
            oid = f"site:{origin.lower()}" if origin.startswith("http") else (f"pkg:{origin.split('$')[0]}" if "$" in origin else root_id)
            if oid not in nodes:
                oid = root_id
            add_edge(oid, sid, "web")

    for p in dal_data.get("packages", []):
        pkg = p.get("package_name", "")
        pid = f"pkg:{pkg}"
        add_node(
            pid,
            pkg,
            "package",
            url=f"https://play.google.com/store/apps/details?id={pkg}",
            meta={"fingerprint": p.get("fingerprint", ""), "relation": p.get("relation", "")},
        )
        for origin in p.get("origins", []) or [root_label]:
            oid = f"site:{origin.lower()}" if origin.startswith("http") else (f"pkg:{origin.split('$')[0]}" if "$" in origin else root_id)
            if oid not in nodes:
                oid = root_id
            add_edge(oid, pid, "android")

    return {"nodes": list(nodes.values()), "edges": edges}


async def run_spiderdal_live(
    url: Optional[str] = None,
    package: Optional[str] = None,
    fingerprint: Optional[str] = None,
    strict: bool = False,
    max_rounds: int = 3,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Direct async implementation of GHunt's SpiderDAL module (works without Google login)."""
    if not url and not (package and fingerprint):
        return {"ok": False, "error": "Provide a website/domain OR both an Android package name and SHA256 fingerprint."}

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

                for st in data.get("statements", []):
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

    result_data = {
        "rounds": rounds,
        "total_scanned": total_scanned,
        "sites": list(sites.values()),
        "packages": list(pkgs.values()),
    }
    root_label = url.strip() if url else f"{package}"
    return {
        "ok": True,
        "module": "spiderdal",
        "target": root_label,
        "data": result_data,
        "graph": build_spiderdal_graph(root_label, result_data),
    }


async def run_cli_module(
    module: str,
    args: List[str],
    target_label: str = "",
    timeout_s: int = 90,
) -> Dict[str, Any]:
    """Executes the real GHunt CLI (`email`, `gaia`, `drive`, `geolocate`) with `--json` output."""
    status = get_status()
    if module in ("email", "gaia", "drive", "geolocate"):
        if not status["cli_ready"]:
            return {
                "ok": False,
                "module": module,
                "error": "GHunt CLI binary was not found.",
                "action_required": "Run `./scripts/setup.sh` inside this repo to install GHunt in `.venv-ghunt`.",
            }
        if not status["creds_complete"]:
            return {
                "ok": False,
                "module": module,
                "error": "GHunt session is not authenticated yet.",
                "action_required": "Run `ghunt login` in your terminal to save credentials to ~/.malfrats/ghunt/creds.m.",
            }

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        json_out_path = Path(tf.name)

    try:
        cli_bin = status["cli_binary"]
        cmd = [cli_bin, module, *args, "--json", str(json_out_path)] if cli_bin else [
            sys.executable,
            str(GHUNT_DIR / "main.py"),
            module,
            *args,
            "--json",
            str(json_out_path),
        ]

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            cwd=str(GHUNT_DIR),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )

        stdout = strip_ansi(proc.stdout or "")
        stderr = strip_ansi(proc.stderr or "")
        raw_json: Any = None
        if json_out_path.exists() and json_out_path.stat().st_size > 0:
            try:
                raw_json = json.loads(json_out_path.read_text(encoding="utf-8"))
            except Exception:
                raw_json = None

        normalized: Dict[str, Any] = {}
        if module in ("email", "gaia") and raw_json:
            normalized = _normalize_profile_container(raw_json, target_label)
        elif module == "drive" and raw_json:
            normalized = _normalize_drive(raw_json)
        elif module == "geolocate" and raw_json:
            normalized = raw_json if isinstance(raw_json, dict) else {"raw": raw_json}

        not_found = (
            raw_json is None
            and any(k in stdout.lower() for k in ("wasn't found", "not found", "does not match a public"))
        )

        return {
            "ok": proc.returncode == 0 and raw_json is not None,
            "not_found": not_found,
            "module": module,
            "target": target_label,
            "returncode": proc.returncode,
            "normalized": normalized,
            "raw": raw_json,
            "stdout": stdout[-8000:],
            "stderr": stderr[-4000:],
            "error": (
                "Target was not found or has no public Google data."
                if not_found
                else (stderr.strip() or stdout.strip().splitlines()[-1] if proc.returncode != 0 and (stderr.strip() or stdout.strip()) else None)
            ),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "module": module, "target": target_label, "error": f"GHunt timed out after {timeout_s}s."}
    except Exception as exc:
        return {"ok": False, "module": module, "target": target_label, "error": f"{exc.__class__.__name__}: {exc}"}
    finally:
        try:
            json_out_path.unlink(missing_ok=True)
        except Exception:
            pass
