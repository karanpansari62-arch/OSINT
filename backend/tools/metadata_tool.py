"""Local EXIF & PDF Metadata Extractor (`/usr/bin/exiftool` + `Pillow` / `pypdf` fallback).

100% local file parsing — files are written to a short-lived temp file, inspected,
hashed (`SHA-256`, `MD5`), and deleted immediately in `finally:`.
If GPS coordinates are found, builds Google Maps / OpenStreetMap links + embed URL
and optionally reverse-geocodes via OSM Nominatim.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from tools import pipeline

MAX_BYTES = 15 * 1024 * 1024  # 15 MB cap
ALLOWED_EXTS = {
    ".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic", ".heif", ".gif", ".bmp",
    ".pdf",
}

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic", ".heif", ".gif", ".bmp"}


def _safe_suffix(filename: str) -> str:
    suf = Path(filename or "upload.bin").suffix.lower()
    if suf in ALLOWED_EXTS:
        return suf
    return ".bin"


def _build_gps(lat: float, lng: float, alt: Optional[float] = None) -> Dict[str, Any]:
    lat_r = round(float(lat), 6)
    lng_r = round(float(lng), 6)
    bbox = f"{lng_r - 0.008:.6f},{lat_r - 0.005:.6f},{lng_r + 0.008:.6f},{lat_r + 0.005:.6f}"
    return {
        "lat": lat_r,
        "lng": lng_r,
        "altitude": round(float(alt), 1) if alt is not None else None,
        "gmaps_url": f"https://www.google.com/maps?q={lat_r},{lng_r}",
        "osm_url": f"https://www.openstreetmap.org/?mlat={lat_r}&mlon={lng_r}#map=16/{lat_r}/{lng_r}",
        "osm_embed_url": f"https://www.openstreetmap.org/export/embed.html?bbox={bbox}&layer=mapnik&marker={lat_r},{lng_r}",
    }


def _run_exiftool(path: Path) -> Dict[str, Any]:
    cli = shutil.which("exiftool")
    if not cli:
        return {}
    try:
        proc = subprocess.run(
            [cli, "-j", "-n", "-G1", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            arr = json.loads(proc.stdout)
            if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                return arr[0]
    except Exception:
        pass
    return {}


def _pick(tags: Dict[str, Any], *suffixes: str) -> Any:
    for suf in suffixes:
        low = suf.lower()
        for k, v in tags.items():
            if k.lower() == low or k.lower().endswith(":" + low):
                if v not in (None, "", []):
                    return v
    return None


def _parse_pypdf(path: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        from pypdf import PdfReader  # type: ignore
        reader = PdfReader(str(path))
        meta = reader.metadata or {}
        out["Pages"] = len(reader.pages)
        for key in ("/Title", "/Author", "/Creator", "/Producer", "/Subject", "/Keywords", "/CreationDate", "/ModDate"):
            val = meta.get(key)
            if val:
                out[key.lstrip("/")] = str(val)
    except Exception:
        pass
    return out


def _extract_sync(data: bytes, filename: str) -> Dict[str, Any]:
    suf = _safe_suffix(filename)
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    kind = "pdf" if suf == ".pdf" else ("image" if suf in IMAGE_EXTS else "file")

    tags: Dict[str, Any] = {}
    with tempfile.NamedTemporaryFile(suffix=suf, delete=False) as tf:
        tf.write(data)
        tmp_path = Path(tf.name)

    try:
        tags = _run_exiftool(tmp_path)
        if not tags and kind == "pdf":
            tags = _parse_pypdf(tmp_path)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass

    camera = {
        k: v for k, v in {
            "Make": _pick(tags, "Make"),
            "Model": _pick(tags, "Model"),
            "Lens": _pick(tags, "LensModel", "Lens"),
            "ISO": _pick(tags, "ISO"),
            "Exposure": _pick(tags, "ExposureTime"),
            "FNumber": _pick(tags, "FNumber"),
            "FocalLength": _pick(tags, "FocalLength"),
            "Software": _pick(tags, "Software"),
            "Dimensions": (
                f"{_pick(tags, 'ImageWidth')} × {_pick(tags, 'ImageHeight')}"
                if _pick(tags, "ImageWidth") and _pick(tags, "ImageHeight")
                else None
            ),
        }.items() if v is not None
    }

    pdf_info = {
        k: v for k, v in {
            "Title": _pick(tags, "Title"),
            "Author": _pick(tags, "Author"),
            "Creator": _pick(tags, "Creator"),
            "Producer": _pick(tags, "Producer"),
            "Subject": _pick(tags, "Subject"),
            "Keywords": _pick(tags, "Keywords"),
            "Pages": _pick(tags, "PageCount", "Pages"),
            "PDF Version": _pick(tags, "PDFVersion"),
        }.items() if v is not None
    }

    timestamps = {
        k: str(v) for k, v in {
            "Original": _pick(tags, "DateTimeOriginal"),
            "Created": _pick(tags, "CreateDate", "CreationDate"),
            "Modified": _pick(tags, "ModifyDate", "ModDate"),
        }.items() if v is not None
    }

    gps: Optional[Dict[str, Any]] = None
    lat = _pick(tags, "GPSLatitude")
    lng = _pick(tags, "GPSLongitude")
    alt = _pick(tags, "GPSAltitude")
    try:
        if lat is not None and lng is not None:
            lat_f, lng_f = float(lat), float(lng)
            if -90 <= lat_f <= 90 and -180 <= lng_f <= 180 and not (lat_f == 0 and lng_f == 0):
                gps = _build_gps(lat_f, lng_f, float(alt) if alt is not None else None)
    except (TypeError, ValueError):
        gps = None

    skip_prefixes = ("System:", "SourceFile", "ExifTool:")
    curated: Dict[str, str] = {}
    for k, v in tags.items():
        if k.startswith(skip_prefixes) or isinstance(v, (dict, list)):
            continue
        vs = str(v).strip()
        if not vs or len(vs) > 200 or vs.startswith("(Binary data"):
            continue
        curated[k] = vs
        if len(curated) >= 80:
            break

    return {
        "ok": True,
        "filename": re.sub(r"[^a-zA-Z0-9._ -]", "_", Path(filename or "file").name)[:120],
        "kind": kind,
        "size_bytes": len(data),
        "sha256": sha256,
        "md5": md5,
        "mime": _pick(tags, "MIMEType") or "",
        "camera": camera,
        "pdf": pdf_info,
        "timestamps": timestamps,
        "gps": gps,
        "tags_count": len(curated),
        "tags": curated,
    }


async def extract_metadata(data: bytes, filename: str, geocode: bool = True) -> Dict[str, Any]:
    if not data:
        raise ValueError("Empty file.")
    if len(data) > MAX_BYTES:
        raise ValueError("File exceeds 15 MB limit.")
    result = await asyncio.to_thread(_extract_sync, data, filename)
    if geocode and result.get("gps"):
        g = result["gps"]
        result["reverse_geo"] = await pipeline.reverse_geocode_coords(g["lat"], g["lng"])
    else:
        result["reverse_geo"] = None
    return result
