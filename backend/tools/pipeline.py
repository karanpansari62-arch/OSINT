"""Unified Cross-Tool Orchestrator Pipeline (SSE) — connects ALL 18 tools / 16 repos.

Supports 11 auto-detected target types:
  - email, username, domain, ip, phone, coords (lat,lng), bssid (MAC),
    gaia (Google Gaia ID), drive (Drive/Docs URL), vehicle (IN plate format),
    and keyword (name / company / place / topic).

Accepts either 5 clean group keys (`identity`, `email`, `domain`, `web`, `search`)
or individual tool IDs for full backward compatibility.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

import httpx

import storage
from ghunt_engine import extract_drive_id, run_cli_module, run_spiderdal_live
from tools import (
    aquatone_tool,
    bluto_tool,
    disposable_tool,
    dnsrecon_tool,
    email_verify_tool,
    fierce_tool,
    gdns_tool,
    hygiene_tool,
    maryam_tool,
    phoneinfoga_tool,
    sherlock_tool,
    sylva_tool,
    wmn_tool,
    xray_tool,
    theharvester_tool,
)

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
GAIA_RE = re.compile(r"^\d{15,25}$")
PHONE_RE = re.compile(r"^\+?[\d][\d\s\-\(\)]{6,20}$")
COORDS_RE = re.compile(r"^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$")
# Standard Indian vehicle registration plate pattern (e.g. MH12DE1433, DL01AB1234, KA-05-MJ-1234)
VEHICLE_IN_RE = re.compile(r"^([A-Z]{2})[\s-]?(\d{1,2})[\s-]?([A-Z]{1,3})[\s-]?(\d{4})$")

IN_STATE_CODES: Dict[str, str] = {
    "AN": "Andaman & Nicobar", "AP": "Andhra Pradesh", "AR": "Arunachal Pradesh",
    "AS": "Assam", "BR": "Bihar", "CG": "Chhattisgarh", "CH": "Chandigarh",
    "DD": "Daman & Diu", "DL": "Delhi", "DN": "Dadra & Nagar Haveli",
    "GA": "Goa", "GJ": "Gujarat", "HP": "Himachal Pradesh", "HR": "Haryana",
    "JH": "Jharkhand", "JK": "Jammu & Kashmir", "KA": "Karnataka", "KL": "Kerala",
    "LA": "Ladakh", "LD": "Lakshadweep", "MH": "Maharashtra", "ML": "Meghalaya",
    "MN": "Manipur", "MP": "Madhya Pradesh", "MZ": "Mizoram", "NL": "Nagaland",
    "OD": "Odisha", "OR": "Odisha", "PB": "Punjab", "PY": "Puducherry",
    "RJ": "Rajasthan", "SK": "Sikkim", "TN": "Tamil Nadu", "TR": "Tripura",
    "TS": "Telangana", "UK": "Uttarakhand", "UP": "Uttar Pradesh", "WB": "West Bengal",
}

TOOL_GROUPS: Dict[str, List[str]] = {
    "identity": ["ghunt", "sherlock", "wmn", "sylva"],
    "email": ["email_verify", "ghunt"],
    "domain": ["gdns", "sylva", "spiderdal", "theharvester", "dnsrecon", "fierce", "bluto", "xray"],
    "web": ["aquatone"],
    "search": ["maryam"],
}

ALL_DEFAULT_TOOLS: set[str] = {t for grp in TOOL_GROUPS.values() for t in grp}


def _expand_tools(enabled_tools: Optional[List[str]]) -> set[str]:
    if not enabled_tools:
        return set(ALL_DEFAULT_TOOLS)
    out: set[str] = set()
    for t in enabled_tools:
        key = t.strip().lower()
        if not key:
            continue
        if key in TOOL_GROUPS:
            out.update(TOOL_GROUPS[key])
        else:
            out.add(key)
    return out or set(ALL_DEFAULT_TOOLS)


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def detect_target_type(raw: str) -> str:
    v = raw.strip()
    if EMAIL_RE.fullmatch(v):
        return "email"
    if "drive.google.com" in v or "docs.google.com" in v:
        return "drive"
    if MAC_RE.fullmatch(v):
        return "bssid"
    cm = COORDS_RE.fullmatch(v)
    if cm:
        lat, lng = float(cm.group(1)), float(cm.group(2))
        if -90 <= lat <= 90 and -180 <= lng <= 180:
            return "coords"
    if _is_ip(v):
        return "ip"
    if GAIA_RE.fullmatch(v):
        return "gaia"
    if PHONE_RE.fullmatch(v) and (v.startswith("+") or sum(c.isdigit() for c in v) >= 8):
        return "phone"
    if VEHICLE_IN_RE.fullmatch(v.upper()):
        return "vehicle"
    if "." in v and " " not in v and not v.startswith("@"):
        return "domain"
    if " " in v:
        return "keyword"
    return "username"


def parse_vehicle_plate(raw: str) -> Dict[str, Any]:
    up = raw.strip().upper()
    m = VEHICLE_IN_RE.fullmatch(up)
    if not m:
        return {"raw": raw, "normalized": up, "recognized": False}
    st, rto, series, num = m.groups()
    return {
        "raw": raw,
        "normalized": f"{st}-{rto.zfill(2)}-{series}-{num}",
        "recognized": st in IN_STATE_CODES,
        "country": "India",
        "state_code": st,
        "state": IN_STATE_CODES.get(st, "Unknown"),
        "rto_code": rto.zfill(2),
        "series": series,
        "number": num,
        "official_portal": "https://parivahan.gov.in/parivahan/",
        "note": "Private/gated RTO owner records are NOT queried. Only format decode + public OSINT mentions shown.",
    }


async def reverse_geocode_coords(lat: float, lng: float) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "lat": lat,
        "lng": lng,
        "gmaps_url": f"https://www.google.com/maps?q={lat},{lng}",
        "osm_url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lng}#map=16/{lat}/{lng}",
        "display_name": "",
        "address": {},
    }
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": "GHunt-Dossier-Local/1.0"}) as client:
            r = await client.get(
                "https://nominatim.openstreetmap.org/reverse",
                params={"lat": lat, "lon": lng, "format": "jsonv2"},
            )
            if r.status_code == 200:
                d = r.json()
                out["display_name"] = str(d.get("display_name") or "")
                out["address"] = d.get("address") or {}
    except Exception:
        pass
    return out


class CorrelationGraph:
    def __init__(self, root_label: str, root_type: str = "target") -> None:
        self.root_id = f"target:{root_label.lower()}"
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, str]] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self.add_node(self.root_id, root_label, root_type, "input")

    def add_node(self, nid: str, label: str, ntype: str, source: str, url: str = "", pivot: str = "") -> str:
        if nid not in self.nodes:
            self.nodes[nid] = {
                "id": nid,
                "label": label,
                "type": ntype,
                "source": source,
                "url": url,
                "pivot": pivot or label,
            }
        return nid

    def add_edge(self, src: str, dst: str, label: str = "linked") -> None:
        if src == dst:
            return
        k = (src, dst, label)
        if k not in self._edge_keys:
            self._edge_keys.add(k)
            self.edges.append({"source": src, "target": dst, "label": label})

    def to_dict(self) -> Dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": self.edges}


def _sse(event: str, payload: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload)}\n\n"


async def stream_unified_pipeline(
    query: str,
    enabled_tools: Optional[List[str]] = None,
    auto_chain: bool = True,
    include_nsfw: bool = False,
    site_limit: int = 200,
    concurrency: int = 35,
) -> AsyncIterator[str]:
    q = query.strip()
    qtype = detect_target_type(q)
    active = _expand_tools(enabled_tools)
    graph = CorrelationGraph(q)
    summary: Dict[str, Any] = {
        "query": q,
        "type": qtype,
        "profiles": 0,
        "emails": 0,
        "assets": 0,
        "tools_completed": [],
    }
    discovered_emails: set[str] = set()
    discovered_domains: set[str] = set()
    seen_profile_urls: set[str] = set()
    cfg = storage.get_settings_raw()

    def register_email(em: str, src: str, parent_id: str, edge_label: str) -> None:
        low = em.strip().lower()
        if not low or not EMAIL_RE.fullmatch(low):
            return
        discovered_emails.add(low)
        is_temp = disposable_tool.index.is_disposable(low)
        label = f"{low} [TEMP]" if is_temp else low
        nid = graph.add_node(f"email:{low}", label, "email", src, pivot=low)
        graph.add_edge(parent_id, nid, "disposable_email" if is_temp else edge_label)

    def register_domain(dom: str, src: str, parent_id: str, edge_label: str) -> None:
        d = dom.strip()
        if not d or "." not in d:
            return
        url = d if d.startswith(("http://", "https://")) else f"https://{d}"
        clean = d.replace("https://", "").replace("http://", "").split("/", 1)[0].strip()
        if not clean or "." not in clean:
            return
        discovered_domains.add(url)
        nid = graph.add_node(f"domain:{clean.lower()}", clean, "domain", src, url=url, pivot=clean)
        graph.add_edge(parent_id, nid, edge_label)

    def finish_event() -> str:
        summary["emails"] = len(discovered_emails)
        disposable_found = sorted(e for e in discovered_emails if disposable_tool.index.is_disposable(e))
        summary["disposable_emails"] = len(disposable_found)
        return _sse(
            "done",
            {
                "summary": summary,
                "graph": graph.to_dict(),
                "discovered_emails": sorted(discovered_emails),
                "disposable_emails": disposable_found,
                "discovered_domains": sorted(discovered_domains),
            },
        )

    yield _sse("start", {"query": q, "type": qtype, "enabled": sorted(active), "auto_chain": auto_chain})

    # --- COORDS (LOCATION) ---
    if qtype == "coords":
        cm = COORDS_RE.fullmatch(q)
        lat, lng = float(cm.group(1)), float(cm.group(2))
        yield _sse("stage", {"tool": "location", "state": "running"})
        geo = await reverse_geocode_coords(lat, lng)
        loc_label = (geo.get("address") or {}).get("city") or (geo.get("address") or {}).get("state") or f"{lat},{lng}"
        lnid = graph.add_node(f"loc:{lat},{lng}", loc_label, "location", "osm", url=geo["osm_url"], pivot=loc_label)
        graph.add_edge(graph.root_id, lnid, "coords")
        yield _sse("tool_data", {"tool": "location", "data": geo})
        yield _sse("stage", {"tool": "location", "state": "done", "count": 1})
        if "maryam" in active and geo.get("display_name"):
            city_q = (geo.get("address") or {}).get("city") or (geo.get("address") or {}).get("town") or (geo.get("address") or {}).get("state") or ""
            if city_q:
                yield _sse("stage", {"tool": "maryam", "state": "running"})
                mr = await maryam_tool.run_search(city_q, engines=["wikipedia", "duckduckgo"], limit=4)
                yield _sse("tool_data", {"tool": "maryam", "data": mr, "chained_from": "location"})
                yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        yield finish_event()
        return

    # --- VEHICLE NUMBER (FORMAT + PUBLIC OSINT MENTIONS ONLY) ---
    if qtype == "vehicle":
        yield _sse("stage", {"tool": "vehicle", "state": "running"})
        vinfo = parse_vehicle_plate(q)
        if vinfo.get("state"):
            snid = graph.add_node(f"loc:{vinfo['state']}", f"{vinfo['state']} RTO {vinfo.get('rto_code','')}", "location", "plate", url=vinfo.get("official_portal", ""))
            graph.add_edge(graph.root_id, snid, "registered_state")
        yield _sse("tool_data", {"tool": "vehicle", "data": vinfo})
        yield _sse("stage", {"tool": "vehicle", "state": "done", "count": 1})
        if "maryam" in active:
            yield _sse("stage", {"tool": "maryam", "state": "running"})
            mr = await maryam_tool.run_search(vinfo.get("normalized", q).replace("-", ""), engines=["duckduckgo", "reddit"], limit=5)
            for dom in (mr.get("domains") or [])[:6]:
                register_domain(dom, "maryam", graph.root_id, "web_mention")
            summary["assets"] += mr.get("total_results", 0)
            yield _sse("tool_data", {"tool": "maryam", "data": mr, "chained_from": "vehicle"})
            yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        yield finish_event()
        return

    # --- IP ADDRESS ---
    if qtype == "ip":
        ptr_hosts: List[str] = []
        if "gdns" in active:
            yield _sse("stage", {"tool": "gdns", "state": "running"})
            try:
                gr = await gdns_tool.run_lookup([q], rtype="PTR", resolver="google")
                for h in (gr.get("domains") or []):
                    ptr_hosts.append(h)
                    register_domain(h, "gdns", graph.root_id, "ptr")
                summary["assets"] += gr.get("answers_count", 0)
                yield _sse("tool_data", {"tool": "gdns", "data": gr})
                yield _sse("stage", {"tool": "gdns", "state": "done", "count": gr.get("answers_count", 0)})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "gdns", "data": {"error": str(exc), "answers": []}})
                yield _sse("stage", {"tool": "gdns", "state": "error", "count": 0})
        if "maryam" in active:
            yield _sse("stage", {"tool": "maryam", "state": "running"})
            mr = await maryam_tool.run_search(q, engines=["duckduckgo", "reddit", "github"], limit=5)
            for dom in (mr.get("domains") or [])[:5]:
                register_domain(dom, "maryam", graph.root_id, "web_mention")
            yield _sse("tool_data", {"tool": "maryam", "data": mr})
            yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        if auto_chain and ptr_hosts and "aquatone" in active:
            yield _sse("stage", {"tool": "aquatone", "state": "running"})
            aq = await aquatone_tool.scan_targets(ptr_hosts[:3], ports_preset="small", take_screenshots=True)
            summary["assets"] += aq.get("live_pages", 0)
            yield _sse("tool_data", {"tool": "aquatone", "data": aq, "chained_from": "gdns"})
            yield _sse("stage", {"tool": "aquatone", "state": "done", "count": aq.get("live_pages", 0)})
        yield finish_event()
        return

    # --- KEYWORD / NAME / COMPANY / ADDRESS ---
    if qtype == "keyword":
        if "maryam" in active:
            yield _sse("stage", {"tool": "maryam", "state": "running"})
            mr = await maryam_tool.run_search(q, engines=["duckduckgo", "wikipedia", "github", "reddit", "stackoverflow"], limit=6)
            for dom in (mr.get("domains") or [])[:10]:
                register_domain(dom, "maryam", graph.root_id, "web_mention")
            summary["assets"] += mr.get("total_results", 0)
            yield _sse("tool_data", {"tool": "maryam", "data": mr})
            yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        yield finish_event()
        return

    # --- DRIVE ---
    if qtype == "drive":
        fid = extract_drive_id(q)
        yield _sse("stage", {"tool": "ghunt_drive", "state": "running"})
        res = await run_cli_module("drive", [fid], target_label=fid)
        if res.get("ok"):
            users = (res.get("normalized") or {}).get("users") or []
            for u in users:
                if u.get("email_address"):
                    register_email(u["email_address"], "ghunt", graph.root_id, u.get("role", "user"))
                if u.get("gaia_id"):
                    gid = graph.add_node(f"gaia:{u['gaia_id']}", f"Gaia {u['gaia_id']}", "gaia", "ghunt", pivot=str(u["gaia_id"]))
                    graph.add_edge(graph.root_id, gid, u.get("role", "user"))
        yield _sse("tool_data", {"tool": "ghunt_drive", "data": res})
        yield _sse("stage", {"tool": "ghunt_drive", "state": "done" if res.get("ok") else "error", "count": 1 if res.get("ok") else 0})
        if auto_chain and discovered_emails:
            chain_em = sorted(discovered_emails)[0]
            if "email_verify" in active:
                yield _sse("stage", {"tool": "email_verify", "state": "running"})
                ev_res = await email_verify_tool.verify_email(chain_em, check_smtp=False, check_gravatar=True)
                yield _sse("tool_data", {"tool": "email_verify", "data": ev_res, "chained_from": "drive"})
                yield _sse("stage", {"tool": "email_verify", "state": "done", "count": ev_res.get("is_reachable", "ok")})
        yield finish_event()
        return

    # --- BSSID (LOCATION) ---
    if qtype == "bssid":
        yield _sse("stage", {"tool": "ghunt_geo", "state": "running"})
        res = await run_cli_module("geolocate", ["-b", q], target_label=q)
        yield _sse("tool_data", {"tool": "ghunt_geo", "data": res})
        yield _sse("stage", {"tool": "ghunt_geo", "state": "done" if res.get("ok") else "error", "count": 1 if res.get("ok") else 0})
        norm = res.get("normalized") or {} if res.get("ok") else {}
        lat, lng = norm.get("latitude"), norm.get("longitude")
        if auto_chain and lat is not None and lng is not None:
            geo = await reverse_geocode_coords(float(lat), float(lng))
            lnid = graph.add_node(f"loc:{lat},{lng}", f"{lat}, {lng}", "location", "ghunt", url=geo["osm_url"])
            graph.add_edge(graph.root_id, lnid, "geolocated")
            yield _sse("tool_data", {"tool": "location", "data": geo, "chained_from": "ghunt_geo"})
        yield finish_event()
        return

    # --- GAIA ---
    if qtype == "gaia":
        yield _sse("stage", {"tool": "ghunt_gaia", "state": "running"})
        res = await run_cli_module("gaia", [q], target_label=q)
        yield _sse("tool_data", {"tool": "ghunt_gaia", "data": res})
        yield _sse("stage", {"tool": "ghunt_gaia", "state": "done" if res.get("ok") else "error", "count": 1 if res.get("ok") else 0})
        yield finish_event()
        return

    # --- PHONE ---
    if qtype == "phone":
        yield _sse("stage", {"tool": "sylva_phone", "state": "running"})
        res = await sylva_tool.analyze_phone(q, region="IN", veriphone_key=cfg.get("veriphone_key", ""))
        if res.get("country"):
            lnid = graph.add_node(f"loc:{res['country']}", str(res["country"]), "location", "sylva")
            graph.add_edge(graph.root_id, lnid, "country")
        yield _sse("tool_data", {"tool": "sylva_phone", "data": res})
        yield _sse("stage", {"tool": "sylva_phone", "state": "done", "count": 1 if res.get("valid") else 0})
        yield _sse("stage", {"tool": "phoneinfoga", "state": "running"})
        try:
            pi = await phoneinfoga_tool.run_scan(q, use_ovh=True, timeout_s=20)
            summary["assets"] += pi.get("dorks_count", 0)
            yield _sse("tool_data", {"tool": "phoneinfoga", "data": pi})
            yield _sse("stage", {"tool": "phoneinfoga", "state": "done" if pi.get("ok") else "error", "count": pi.get("dorks_count", 0)})
        except Exception as exc:
            yield _sse("tool_data", {"tool": "phoneinfoga", "data": {"error": str(exc), "local": {}, "dorks": {}}})
            yield _sse("stage", {"tool": "phoneinfoga", "state": "error", "count": 0})
        if "maryam" in active:
            yield _sse("stage", {"tool": "maryam", "state": "running"})
            mr = await maryam_tool.run_search(q, engines=["duckduckgo", "reddit"], limit=5)
            for dom in (mr.get("domains") or [])[:5]:
                register_domain(dom, "maryam", graph.root_id, "web_mention")
            yield _sse("tool_data", {"tool": "maryam", "data": mr, "chained_from": "phone"})
            yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        yield finish_event()
        return

    # --- DOMAIN (FULL INTERCONNECTED DOMAIN SUITE) ---
    if qtype == "domain":
        yield _sse("stage", {"tool": "hygiene", "state": "running"})
        try:
            hy = await hygiene_tool.run_hygiene_check(q)
            yield _sse("tool_data", {"tool": "hygiene", "data": hy})
            yield _sse("stage", {"tool": "hygiene", "state": "done", "count": hy.get("grade", "")})
        except Exception as exc:
            yield _sse("tool_data", {"tool": "hygiene", "data": {"error": str(exc), "findings": []}})
            yield _sse("stage", {"tool": "hygiene", "state": "error", "count": 0})
        if "gdns" in active:
            yield _sse("stage", {"tool": "gdns", "state": "running"})
            try:
                gr = await gdns_tool.run_lookup([q], rtype="ANY", resolver="google")
                for h in (gr.get("domains") or []):
                    register_domain(h, "gdns", graph.root_id, "doh")
                summary["assets"] += gr.get("answers_count", 0)
                yield _sse("tool_data", {"tool": "gdns", "data": gr})
                yield _sse("stage", {"tool": "gdns", "state": "done", "count": gr.get("answers_count", 0)})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "gdns", "data": {"error": str(exc), "answers": []}})
                yield _sse("stage", {"tool": "gdns", "state": "error", "count": 0})
        if "sylva" in active:
            yield _sse("stage", {"tool": "sylva_domain", "state": "running"})
            dom = sylva_tool.analyze_domain(q)
            yield _sse("tool_data", {"tool": "sylva_domain", "data": dom})
            yield _sse("stage", {"tool": "sylva_domain", "state": "done", "count": 1})
        if "maryam" in active:
            yield _sse("stage", {"tool": "maryam", "state": "running"})
            mr = await maryam_tool.run_search(q, engines=["rdap", "duckduckgo", "github"], limit=4)
            yield _sse("tool_data", {"tool": "maryam", "data": mr})
            yield _sse("stage", {"tool": "maryam", "state": "done", "count": mr.get("total_results", 0)})
        if "spiderdal" in active:
            yield _sse("stage", {"tool": "spiderdal", "state": "running"})
            dal = await run_spiderdal_live(url=q, max_rounds=2)
            sites = (dal.get("data") or {}).get("sites") or []
            pkgs = (dal.get("data") or {}).get("packages") or []
            for s in sites:
                register_domain(s.get("site", ""), "ghunt", graph.root_id, "dal_site")
            for p in pkgs:
                pn = p.get("package_name", "")
                if pn:
                    nid = graph.add_node(f"pkg:{pn}", pn, "package", "ghunt", url=f"https://play.google.com/store/apps/details?id={pn}", pivot=pn)
                    graph.add_edge(graph.root_id, nid, "dal_app")
            summary["assets"] += len(sites) + len(pkgs)
            yield _sse("tool_data", {"tool": "spiderdal", "data": dal})
            yield _sse("stage", {"tool": "spiderdal", "state": "done", "count": len(sites) + len(pkgs)})
        harv_hosts: List[str] = []
        if "theharvester" in active:
            yield _sse("stage", {"tool": "theharvester", "state": "running"})
            try:
                hr = await theharvester_tool.run_harvest(
                    domain=q,
                    sources=["crtsh", "hackertarget", "rapiddns", "certspotter"],
                    limit=150,
                    quiet=True,
                    timeout_s=60,
                )
                for h in (hr.get("host_names") or []):
                    harv_hosts.append(h)
                    register_domain(h, "theharvester", graph.root_id, "harvested_host")
                for e in (hr.get("emails") or []):
                    if e.get("email"):
                        register_email(e["email"], "theharvester", graph.root_id, "harvested_email")
                summary["assets"] += len(harv_hosts)
                yield _sse("tool_data", {"tool": "theharvester", "data": hr})
                yield _sse("stage", {"tool": "theharvester", "state": "done" if hr.get("ok") else "error", "count": len(harv_hosts) + len(hr.get("emails") or [])})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "theharvester", "data": {"error": str(exc), "hosts": [], "emails": []}})
                yield _sse("stage", {"tool": "theharvester", "state": "error", "count": 0})
        dns_hosts: List[str] = []
        if "dnsrecon" in active:
            yield _sse("stage", {"tool": "dnsrecon", "state": "running"})
            try:
                dr = await dnsrecon_tool.run_scan(domain=q, scan_type="std", crtsh=True, timeout_s=60)
                for h in (dr.get("hosts") or []):
                    dns_hosts.append(h)
                    register_domain(h, "dnsrecon", graph.root_id, "dns_record")
                summary["assets"] += dr.get("total_records", 0)
                yield _sse("tool_data", {"tool": "dnsrecon", "data": dr})
                yield _sse("stage", {"tool": "dnsrecon", "state": "done" if dr.get("ok") else "error", "count": dr.get("total_records", 0)})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "dnsrecon", "data": {"error": str(exc), "records": []}})
                yield _sse("stage", {"tool": "dnsrecon", "state": "error", "count": 0})
        fierce_hosts: List[str] = []
        if "fierce" in active:
            yield _sse("stage", {"tool": "fierce", "state": "running"})
            try:
                fr = await fierce_tool.run_scan(domain=q, limit=120, traverse=0, timeout_s=45)
                for h in (fr.get("hosts") or []):
                    fierce_hosts.append(h)
                    register_domain(h, "fierce", graph.root_id, "fierce_dns")
                summary["assets"] += len(fr.get("found") or [])
                yield _sse("tool_data", {"tool": "fierce", "data": fr})
                yield _sse("stage", {"tool": "fierce", "state": "done" if fr.get("ok") else "error", "count": len(fr.get("found") or [])})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "fierce", "data": {"error": str(exc), "found": [], "hosts": []}})
                yield _sse("stage", {"tool": "fierce", "state": "error", "count": 0})
        bluto_hosts: List[str] = []
        if "bluto" in active:
            yield _sse("stage", {"tool": "bluto", "state": "running"})
            try:
                br = await bluto_tool.run_scan(domain=q, wordlist="top20k", limit=120, check_axfr=True, use_crtsh=True, check_emails=True)
                for h in (br.get("hosts") or []):
                    bluto_hosts.append(h)
                    register_domain(h, "bluto", graph.root_id, "bluto_dns")
                for e in (br.get("emails") or []):
                    if e.get("email"):
                        register_email(e["email"], "bluto", graph.root_id, "hunter_email")
                summary["assets"] += len(bluto_hosts)
                yield _sse("tool_data", {"tool": "bluto", "data": br})
                yield _sse("stage", {"tool": "bluto", "state": "done", "count": len(bluto_hosts)})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "bluto", "data": {"error": str(exc), "hosts": [], "emails": []}})
                yield _sse("stage", {"tool": "bluto", "state": "error", "count": 0})
        xray_hosts: List[str] = []
        if "xray" in active:
            yield _sse("stage", {"tool": "xray", "state": "running"})
            try:
                xr = await xray_tool.scan_domain(q, wordlist="top1mil-5000", limit=150, concurrency=30, use_crtsh=True, grab_banners=True)
                for h in (xr.get("hosts") or []):
                    hn = h.get("host", "")
                    if hn:
                        xray_hosts.append(hn)
                        register_domain(hn, "xray", graph.root_id, h.get("source") or "subdomain")
                summary["assets"] += len(xray_hosts)
                yield _sse("tool_data", {"tool": "xray", "data": xr})
                yield _sse("stage", {"tool": "xray", "state": "done", "count": len(xray_hosts)})
            except Exception as exc:
                yield _sse("tool_data", {"tool": "xray", "data": {"error": str(exc), "hosts": []}})
                yield _sse("stage", {"tool": "xray", "state": "error", "count": 0})
        if "aquatone" in active:
            yield _sse("stage", {"tool": "aquatone", "state": "running"})
            aq_targets = [q]
            for xh in (harv_hosts + xray_hosts + dns_hosts + fierce_hosts + bluto_hosts):
                if xh not in aq_targets and len(aq_targets) < 4:
                    aq_targets.append(xh)
            aq = await aquatone_tool.scan_targets(aq_targets, ports_preset="small", take_screenshots=True)
            summary["assets"] += aq.get("live_pages", 0)
            yield _sse("tool_data", {"tool": "aquatone", "data": aq})
            yield _sse("stage", {"tool": "aquatone", "state": "done", "count": aq.get("live_pages", 0)})
        # Auto-chain first harvested email into Email Check!
        if auto_chain and discovered_emails and "email_verify" in active:
            chain_em = sorted(discovered_emails)[0]
            yield _sse("stage", {"tool": "email_verify", "state": "running"})
            ev_res = await email_verify_tool.verify_email(chain_em, check_smtp=False, check_gravatar=True)
            yield _sse("tool_data", {"tool": "email_verify", "data": ev_res, "chained_from": "domain"})
            yield _sse("stage", {"tool": "email_verify", "state": "done", "count": ev_res.get("is_reachable", "ok")})
        yield finish_event()
        return

    # --- EMAIL OR USERNAME (FULL INTERCONNECTED PIPELINE) ---
    is_email = qtype == "email"
    handle = q.split("@", 1)[0] if is_email else q.lstrip("@")
    if is_email:
        discovered_emails.add(q.lower())

    async def run_email_check(target_em: str) -> Dict[str, Any]:
        return await email_verify_tool.verify_email(target_em, check_smtp=False, check_gravatar=True)

    async def run_ghunt_em(target_em: str) -> Dict[str, Any]:
        return await run_cli_module("email", [target_em], target_label=target_em)

    bg_tasks: Dict[str, asyncio.Task[Any]] = {}
    if is_email and "email_verify" in active:
        yield _sse("stage", {"tool": "email_verify", "state": "running"})
        bg_tasks["email_verify"] = asyncio.create_task(run_email_check(q))
    if is_email:
        yield _sse("stage", {"tool": "hygiene", "state": "running"})
        bg_tasks["hygiene"] = asyncio.create_task(hygiene_tool.run_hygiene_check(q))
    if is_email and "ghunt" in active:
        yield _sse("stage", {"tool": "ghunt", "state": "running"})
        bg_tasks["ghunt"] = asyncio.create_task(run_ghunt_em(q))
    if "sylva" in active:
        yield _sse("stage", {"tool": "sylva", "state": "running"})
        bg_tasks["sylva"] = asyncio.create_task(sylva_tool.run_branch(q, depth=2, settings=cfg))
    if "maryam" in active:
        yield _sse("stage", {"tool": "maryam", "state": "running"})
        bg_tasks["maryam"] = asyncio.create_task(maryam_tool.run_search(handle, engines=["duckduckgo", "github", "reddit", "stackoverflow"], limit=4))

    queue: asyncio.Queue[Optional[Tuple[str, Dict[str, Any]]]] = asyncio.Queue()
    stream_workers: List[asyncio.Task[None]] = []

    async def _pump_sherlock() -> None:
        try:
            async for ev, payload in sherlock_tool.stream_scan(handle, include_nsfw=include_nsfw, concurrency=concurrency, timeout=7.0, limit=site_limit):
                await queue.put(("sherlock_" + ev, payload))
        finally:
            await queue.put(None)

    async def _pump_wmn() -> None:
        try:
            async for ev, payload in wmn_tool.stream_scan(handle, include_nsfw=include_nsfw, concurrency=concurrency, timeout=7.0, limit=site_limit):
                await queue.put(("wmn_" + ev, payload))
        finally:
            await queue.put(None)

    if "sherlock" in active:
        yield _sse("stage", {"tool": "sherlock", "state": "running"})
        stream_workers.append(asyncio.create_task(_pump_sherlock()))
    if "wmn" in active:
        yield _sse("stage", {"tool": "wmn", "state": "running"})
        stream_workers.append(asyncio.create_task(_pump_wmn()))

    sh_found = 0
    wmn_found = 0
    finished_pumps = 0
    emitted_bg: set[str] = set()

    while finished_pumps < len(stream_workers) or len(emitted_bg) < len(bg_tasks):
        for name, task in bg_tasks.items():
            if name in emitted_bg or not task.done():
                continue
            emitted_bg.add(name)
            try:
                res = task.result()
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}

            if name == "email_verify":
                yield _sse("tool_data", {"tool": "email_verify", "data": res})
                yield _sse("stage", {"tool": "email_verify", "state": "done", "count": res.get("is_reachable", "ok")})
            elif name == "hygiene":
                yield _sse("tool_data", {"tool": "hygiene", "data": res})
                yield _sse("stage", {"tool": "hygiene", "state": "done" if res.get("ok") else "error", "count": res.get("grade", "")})
            elif name == "ghunt":
                if res.get("ok"):
                    norm = res.get("normalized") or {}
                    gid = norm.get("gaia_id")
                    if gid:
                        gnid = graph.add_node(f"gaia:{gid}", f"Gaia {gid}", "gaia", "ghunt", pivot=str(gid))
                        graph.add_edge(graph.root_id, gnid, "gaia_id")
                yield _sse("tool_data", {"tool": "ghunt", "data": res})
                yield _sse("stage", {"tool": "ghunt", "state": "done" if res.get("ok") else "error", "count": 1 if res.get("ok") else 0})
            elif name == "maryam":
                for dom in (res.get("domains") or [])[:6]:
                    register_domain(dom, "maryam", graph.root_id, "web_mention")
                yield _sse("tool_data", {"tool": "maryam", "data": res})
                yield _sse("stage", {"tool": "maryam", "state": "done", "count": res.get("total_results", 0)})
            elif name == "sylva":
                gh = (res.get("github") or {}) if isinstance(res, dict) else {}
                prof = gh.get("profile") or {}
                if prof.get("login"):
                    gh_id = graph.add_node(f"profile:github:{prof['login']}", f"GitHub @{prof['login']}", "profile", "sylva", url=prof.get("html_url", ""), pivot=prof["login"])
                    graph.add_edge(graph.root_id, gh_id, "github")
                    if prof.get("blog"):
                        register_domain(prof["blog"], "sylva", gh_id, "website")
                for em in (res.get("summary") or {}).get("emails_found", []):
                    register_email(em, "sylva", graph.root_id, "email_leak")
                rd = (res.get("reddit") or {}) if isinstance(res, dict) else {}
                if rd.get("found"):
                    rd_id = graph.add_node(f"profile:reddit:{rd.get('username')}", f"Reddit u/{rd.get('username')}", "profile", "sylva", url=f"https://www.reddit.com/user/{rd.get('username')}", pivot=rd.get("username", ""))
                    graph.add_edge(graph.root_id, rd_id, "reddit")
                    for sub in (rd.get("top_subreddits") or [])[:5]:
                        snid = graph.add_node(f"sub:{sub['subreddit'].lower()}", f"r/{sub['subreddit']}", "subreddit", "sylva", url=f"https://www.reddit.com/r/{sub['subreddit']}", pivot=sub["subreddit"])
                        graph.add_edge(rd_id, snid, "active")
                for h in ((res.get("pgp") or {}).get("hits") or []):
                    pnid = graph.add_node(f"pgp:{h.get('provider')}", f"PGP {h.get('provider')}", "pgp", "sylva", url=h.get("profile_url", ""))
                    graph.add_edge(graph.root_id, pnid, "pgp")
                cnt = len((res.get("summary") or {}).get("emails_found", [])) + (1 if prof.get("login") else 0) + (1 if rd.get("found") else 0)
                yield _sse("tool_data", {"tool": "sylva", "data": res})
                yield _sse("stage", {"tool": "sylva", "state": "done", "count": cnt})

        if finished_pumps >= len(stream_workers):
            await asyncio.sleep(0.05)
            continue

        try:
            item = await asyncio.wait_for(queue.get(), timeout=0.15)
        except asyncio.TimeoutError:
            continue

        if item is None:
            finished_pumps += 1
            continue

        ev_name, payload = item
        if ev_name == "sherlock_result":
            if payload.get("status") == "found":
                sh_found += 1
                u = (payload.get("url") or "").lower().rstrip("/")
                if u not in seen_profile_urls:
                    seen_profile_urls.add(u)
                    summary["profiles"] += 1
                nid = graph.add_node(f"profile:sh:{payload.get('domain') or payload.get('site')}", payload.get("site", ""), "profile", "sherlock", url=payload.get("url", ""), pivot=handle)
                graph.add_edge(graph.root_id, nid, "sherlock")
                yield _sse("profile_hit", {"source": "sherlock", **payload})
            yield _sse("progress", {"tool": "sherlock", **payload.get("progress", {})})
        elif ev_name == "sherlock_done":
            yield _sse("stage", {"tool": "sherlock", "state": "done", "count": sh_found})
        elif ev_name == "wmn_result":
            if payload.get("status") == "found":
                wmn_found += 1
                u = (payload.get("url") or "").lower().rstrip("/")
                if u not in seen_profile_urls:
                    seen_profile_urls.add(u)
                    summary["profiles"] += 1
                nid = graph.add_node(f"profile:wmn:{payload.get('site')}", payload.get("site", ""), "profile", "wmn", url=payload.get("url", ""), pivot=handle)
                graph.add_edge(graph.root_id, nid, "wmn")
                yield _sse("profile_hit", {"source": "wmn", **payload})
            yield _sse("progress", {"tool": "wmn", **payload.get("progress", {})})
        elif ev_name == "wmn_done":
            yield _sse("stage", {"tool": "wmn", "state": "done", "count": wmn_found})

    # --- AUTO-CHAIN ---
    if auto_chain:
        if not is_email and discovered_emails:
            chain_em = sorted(discovered_emails)[0]
            if "email_verify" in active:
                yield _sse("stage", {"tool": "email_verify", "state": "running"})
                ev_res = await run_email_check(chain_em)
                yield _sse("tool_data", {"tool": "email_verify", "data": ev_res, "chained_from": "sylva"})
                yield _sse("stage", {"tool": "email_verify", "state": "done", "count": ev_res.get("is_reachable", "ok")})
            if "ghunt" in active:
                yield _sse("stage", {"tool": "ghunt", "state": "running"})
                gh_res = await run_ghunt_em(chain_em)
                if gh_res.get("ok"):
                    gid = (gh_res.get("normalized") or {}).get("gaia_id")
                    if gid:
                        gnid = graph.add_node(f"gaia:{gid}", f"Gaia {gid}", "gaia", "ghunt", pivot=str(gid))
                        graph.add_edge(f"email:{chain_em}", gnid, "gaia_id")
                yield _sse("tool_data", {"tool": "ghunt", "data": gh_res, "chained_from": "sylva"})
                yield _sse("stage", {"tool": "ghunt", "state": "done" if gh_res.get("ok") else "error", "count": 1 if gh_res.get("ok") else 0})

        if discovered_domains:
            dom_url = sorted(discovered_domains)[0]
            dom_clean = dom_url.replace("https://", "").replace("http://", "").split("/", 1)[0]
            if "gdns" in active:
                yield _sse("stage", {"tool": "gdns", "state": "running"})
                gr = await gdns_tool.run_lookup([dom_clean], rtype="A", resolver="google")
                yield _sse("tool_data", {"tool": "gdns", "data": gr, "chained_from": "auto"})
                yield _sse("stage", {"tool": "gdns", "state": "done", "count": gr.get("answers_count", 0)})
            if "spiderdal" in active:
                yield _sse("stage", {"tool": "spiderdal", "state": "running"})
                dal_res = await run_spiderdal_live(url=dom_url, max_rounds=1)
                sites = (dal_res.get("data") or {}).get("sites") or []
                pkgs = (dal_res.get("data") or {}).get("packages") or []
                for p in pkgs:
                    pn = p.get("package_name", "")
                    if pn:
                        nid = graph.add_node(f"pkg:{pn}", pn, "package", "ghunt", url=f"https://play.google.com/store/apps/details?id={pn}", pivot=pn)
                        graph.add_edge(graph.root_id, nid, "dal_app")
                summary["assets"] += len(sites) + len(pkgs)
                yield _sse("tool_data", {"tool": "spiderdal", "data": dal_res, "chained_from": "sylva"})
                yield _sse("stage", {"tool": "spiderdal", "state": "done", "count": len(sites) + len(pkgs)})
            if "aquatone" in active:
                yield _sse("stage", {"tool": "aquatone", "state": "running"})
                aq_res = await aquatone_tool.scan_targets([dom_url], ports_preset="small", take_screenshots=True)
                summary["assets"] += aq_res.get("live_pages", 0)
                yield _sse("tool_data", {"tool": "aquatone", "data": aq_res, "chained_from": "sylva"})
                yield _sse("stage", {"tool": "aquatone", "state": "done", "count": aq_res.get("live_pages", 0)})

    yield finish_event()


LABEL_PREFIX_RE = re.compile(
    r"^(?:email|mail|user|username|handle|domain|site|url|ip|phone|mobile|tel|num|number|loc|location|addr|address|coords|bssid|mac|gaia|drive|vehicle|car|bike|plate|rto|name|company|org|query|q)\s*:\s*",
    re.IGNORECASE,
)
ADDRESS_HINT_RE = re.compile(
    r"\b(road|rd|street|st|avenue|ave|lane|ln|marg|nagar|sector|block|colony|park|plaza|tower|floor|near|opp|pin|pincode|zip|city|dist|district|state|india|delhi|mumbai|pune|bangalore|bengaluru|hyderabad|chennai|kolkata|ahmedabad|jaipur|surat|lucknow|usa|uk|london|ny|ca)\b",
    re.IGNORECASE,
)


def parse_clues(raw_text: str, max_clues: int = 12) -> List[Dict[str, str]]:
    """Split freeform / multi-line / mixed user input into typed OSINT clues.

    Preserves `lat, lng` coordinates and comma-containing street addresses while
    splitting newline/semicolon-separated entries and stripping optional `label:` prefixes.
    """
    text = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return []

    raw_parts: List[str] = []
    for line in text.split("\n"):
        ln = line.strip()
        if not ln:
            continue
        # Split on semicolons first (never breaks addresses/coords)
        for seg in ln.split(";"):
            s = seg.strip()
            if not s:
                continue
            s_clean = LABEL_PREFIX_RE.sub("", s).strip()
            if not s_clean:
                continue
            # If line has commas, preserve if it's a single coord pair or looks like an address
            if "," in s_clean and not COORDS_RE.fullmatch(s_clean) and not ADDRESS_HINT_RE.search(s_clean):
                comma_items = [c.strip() for c in s_clean.split(",") if c.strip()]
                if len(comma_items) >= 2 and all(len(c) < 60 and " " not in c for c in comma_items):
                    raw_parts.extend(comma_items)
                    continue
            raw_parts.append(s_clean)

    clues: List[Dict[str, str]] = []
    seen: set[str] = set()
    for p in raw_parts:
        key = p.lower()
        if key in seen:
            continue
        seen.add(key)
        ctype = detect_target_type(p)
        clues.append({"value": p, "type": ctype})
        if len(clues) >= max_clues:
            break
    return clues


async def forward_geocode_address(query: str) -> Optional[Dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": "GHunt-Dossier-Local/1.0"}) as client:
            r = await client.get(
                "https://nominatim.openstreetmap.org/search",
                params={"q": query, "format": "jsonv2", "limit": 1, "addressdetails": 1},
            )
            if r.status_code == 200:
                arr = r.json()
                if isinstance(arr, list) and arr:
                    hit = arr[0]
                    lat, lng = float(hit["lat"]), float(hit["lon"])
                    return {
                        "lat": lat,
                        "lng": lng,
                        "display_name": str(hit.get("display_name") or ""),
                        "address": hit.get("address") or {},
                        "gmaps_url": f"https://www.google.com/maps?q={lat},{lng}",
                        "osm_url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lng}#map=15/{lat}/{lng}",
                    }
    except Exception:
        pass
    return None


async def stream_unified_case(
    raw_text: str,
    site_limit: int = 200,
    auto_chain: bool = True,
    include_nsfw: bool = False,
) -> AsyncIterator[str]:
    """Single-call multi-input Auto-Scan orchestrator returning ONE unified case report."""
    clues = parse_clues(raw_text)
    if not clues:
        yield _sse("error", {"error": "No valid clues provided."})
        return

    case_label = clues[0]["value"] if len(clues) == 1 else f"Case ({len(clues)} clues)"
    master_graph = CorrelationGraph(case_label, root_type="target")
    case_summary: Dict[str, Any] = {
        "clues_count": len(clues),
        "clues": clues,
        "profiles": 0,
        "emails": 0,
        "disposable_emails": 0,
        "assets": 0,
        "locations": 0,
        "vehicles": 0,
    }
    all_emails: set[str] = set()
    all_disposable: set[str] = set()
    all_domains: set[str] = set()
    seen_profiles: set[str] = set()
    tracker = EvidenceTracker()

    yield _sse("case_start", {"clues": clues, "case_label": case_label})

    for idx, clue in enumerate(clues):
        val = clue["value"]
        ctype = clue["type"]
        clue_nid = master_graph.add_node(f"clue:{ctype}:{val.lower()}", val, ctype if ctype in ("email", "domain", "location") else "target", "input", pivot=val)
        master_graph.add_edge(master_graph.root_id, clue_nid, ctype)
        yield _sse("clue_start", {"index": idx, "total": len(clues), "value": val, "type": ctype})

        if ctype == "vehicle":
            case_summary["vehicles"] += 1
        elif ctype == "coords":
            case_summary["locations"] += 1

        # For address/place keywords, try OSM forward geocoding right before Maryam!
        if ctype == "keyword" and ADDRESS_HINT_RE.search(val):
            yield _sse("stage", {"tool": "location", "state": "running", "clue": val})
            geo = await forward_geocode_address(val)
            if geo:
                case_summary["locations"] += 1
                lnid = master_graph.add_node(
                    f"loc:{geo['lat']},{geo['lng']}",
                    (geo.get("address") or {}).get("city") or val[:28],
                    "location",
                    "osm",
                    url=geo["osm_url"],
                )
                master_graph.add_edge(clue_nid, lnid, "geocoded")
                yield _sse("tool_data", {"tool": "location", "clue": val, "data": geo})
                yield _sse("stage", {"tool": "location", "state": "done", "count": 1, "clue": val})
            else:
                yield _sse("stage", {"tool": "location", "state": "done", "count": 0, "clue": val})

        # Stream the full auto-selected pipeline for this clue and merge into the master report!
        async for chunk in stream_unified_pipeline(
            query=val,
            enabled_tools=None,  # Auto-select ALL relevant tools for this clue!
            auto_chain=auto_chain,
            include_nsfw=include_nsfw,
            site_limit=site_limit,
        ):
            lines = [ln for ln in chunk.strip().splitlines() if ln]
            ev_name = ""
            data_raw = ""
            for ln in lines:
                if ln.startswith("event: "):
                    ev_name = ln[7:].strip()
                elif ln.startswith("data: "):
                    data_raw = ln[6:].strip()
            if not ev_name or not data_raw or ev_name == "start":
                continue
            try:
                payload = json.loads(data_raw)
            except Exception:
                continue

            if ev_name == "stage":
                payload["clue"] = val
                yield _sse("stage", payload)
            elif ev_name == "profile_hit":
                u = (payload.get("url") or "").strip()
                uk = canonical_url_key(u)
                if uk and uk not in seen_profiles:
                    seen_profiles.add(uk)
                    case_summary["profiles"] += 1
                snap, upgraded = tracker.record(
                    "profile",
                    u,
                    payload.get("source") or "scan",
                    label=payload.get("site") or uk,
                    url=u,
                )
                payload["clue"] = val
                payload["canonical_key"] = uk
                if snap:
                    payload["sources"] = snap["sources"]
                    payload["verified"] = snap["verified"]
                    payload["confidence"] = snap["confidence"]
                yield _sse("profile_hit", payload)
                if upgraded:
                    yield _sse("evidence_update", snap)
            elif ev_name == "tool_data":
                payload["clue"] = val
                tname = payload.get("tool") or ""
                td = payload.get("data") or {}
                if tname == "location" and ctype != "coords":
                    case_summary["locations"] += 1
                yield _sse("tool_data", payload)
                # Cross-tool evidence scoring across all structured tool outputs
                recs: List[Tuple[str, str, str, str, str]] = []
                if isinstance(td, dict):
                    if tname == "theharvester":
                        for h in (td.get("host_names") or []):
                            recs.append(("domain", h, "theharvester", h, f"https://{h}"))
                        for e in (td.get("emails") or []):
                            if isinstance(e, dict) and e.get("email"):
                                recs.append(("email", e["email"], "theharvester", e["email"], ""))
                    elif tname == "dnsrecon":
                        for h in (td.get("hosts") or []):
                            recs.append(("domain", h, "dnsrecon", h, f"https://{h}"))
                    elif tname == "fierce":
                        for h in (td.get("hosts") or []):
                            recs.append(("domain", h, "fierce", h, f"https://{h}"))
                    elif tname == "bluto":
                        for h in (td.get("hosts") or []):
                            recs.append(("domain", h, "bluto", h, f"https://{h}"))
                        for e in (td.get("emails") or []):
                            if isinstance(e, dict) and e.get("email"):
                                recs.append(("email", e["email"], "bluto", e["email"], ""))
                    elif tname == "xray":
                        for h in (td.get("hosts") or []):
                            if isinstance(h, dict) and h.get("host"):
                                recs.append(("domain", h["host"], "xray", h["host"], f"https://{h['host']}"))
                    elif tname == "gdns":
                        for h in (td.get("domains") or []):
                            recs.append(("domain", h, "gdns", h, f"https://{h}"))
                    elif tname == "spiderdal":
                        for s in ((td.get("data") or {}).get("sites") or []):
                            st = s.get("site") if isinstance(s, dict) else ""
                            if st:
                                recs.append(("domain", st, "spiderdal", st, f"https://{st}"))
                    elif tname == "maryam":
                        for h in (td.get("domains") or []):
                            recs.append(("domain", h, "maryam", h, f"https://{h}"))
                    elif tname == "sylva":
                        gh_prof = ((td.get("github") or {}).get("profile") or {})
                        if gh_prof.get("html_url"):
                            recs.append(("profile", gh_prof["html_url"], "sylva", f"GitHub @{gh_prof.get('login','')}", gh_prof["html_url"]))
                        if gh_prof.get("blog"):
                            recs.append(("domain", gh_prof["blog"], "sylva", gh_prof["blog"], gh_prof["blog"]))
                        rd = td.get("reddit") or {}
                        if rd.get("found") and rd.get("username"):
                            rurl = f"https://www.reddit.com/user/{rd['username']}"
                            recs.append(("profile", rurl, "sylva", f"Reddit u/{rd['username']}", rurl))
                        for em in ((td.get("summary") or {}).get("emails_found") or []):
                            recs.append(("email", em, "sylva", em, ""))
                    elif tname == "email_verify" and td.get("input"):
                        recs.append(("email", td["input"], "email_verify", td["input"], ""))
                    elif tname == "ghunt" and td.get("ok"):
                        if td.get("target") and "@" in str(td.get("target")):
                            recs.append(("email", str(td["target"]), "ghunt", str(td["target"]), ""))
                    elif tname == "aquatone":
                        for p in (td.get("pages") or []):
                            if isinstance(p, dict) and p.get("status") is not None and p.get("host"):
                                recs.append(("domain", p["host"], "aquatone", p["host"], p.get("url", "")))
                for kind, key, src, lbl, u in recs:
                    snap, upgraded = tracker.record(kind, key, src, label=lbl, url=u)
                    if upgraded:
                        yield _sse("evidence_update", snap)
            elif ev_name == "done":
                sub_sum = payload.get("summary") or {}
                case_summary["assets"] += int(sub_sum.get("assets") or 0)
                for em in (payload.get("discovered_emails") or []):
                    all_emails.add(em)
                for dem in (payload.get("disposable_emails") or []):
                    all_disposable.add(dem)
                for dm in (payload.get("discovered_domains") or []):
                    all_domains.add(dm)
                # Merge clue subgraph into the single master case graph!
                sub_g = payload.get("graph") or {}
                id_map: Dict[str, str] = {}
                for n in (sub_g.get("nodes") or []):
                    oid = n.get("id", "")
                    if not oid:
                        continue
                    if oid.startswith("target:"):
                        id_map[oid] = clue_nid
                    else:
                        id_map[oid] = oid
                        master_graph.add_node(
                            oid,
                            n.get("label", ""),
                            n.get("type", "domain"),
                            n.get("source", ""),
                            url=n.get("url", ""),
                            pivot=n.get("pivot", ""),
                        )
                for e in (sub_g.get("edges") or []):
                    s = id_map.get(e.get("source", ""), e.get("source", ""))
                    t = id_map.get(e.get("target", ""), e.get("target", ""))
                    if s and t:
                        master_graph.add_edge(s, t, e.get("label", "linked"))

    ev_summary = tracker.summary()
    ev_map = {(it["kind"], it["key"]): it for it in ev_summary["items"]}
    gdict = master_graph.to_dict()
    for node in gdict["nodes"]:
        ntype = node.get("type")
        match_key = ""
        if ntype == "domain":
            match_key = str(node.get("pivot") or node.get("label") or "").lower().strip(".")
        elif ntype == "email":
            match_key = str(node.get("pivot") or node.get("label") or "").replace(" [TEMP]", "").lower().strip()
        elif ntype == "profile":
            match_key = canonical_url_key(node.get("url") or "")
        info = ev_map.get((ntype, match_key)) if match_key else None
        if info:
            node["verified"] = True
            node["sources"] = info["sources"]
            node["sources_count"] = info["count"]
            node["confidence"] = info["confidence"]
        else:
            node["verified"] = False
            node["sources_count"] = 1
            node["confidence"] = "single"

    case_summary["emails"] = len(all_emails)
    case_summary["disposable_emails"] = len(all_disposable)
    case_summary["verified_count"] = ev_summary["verified_count"]
    case_summary["high_count"] = ev_summary["high_count"]
    yield _sse(
        "done",
        {
            "summary": case_summary,
            "clues": clues,
            "evidence": ev_summary,
            "graph": gdict,
            "discovered_emails": sorted(all_emails),
            "disposable_emails": sorted(all_disposable),
            "discovered_domains": sorted(all_domains),
        },
    )


def canonical_url_key(url: str) -> str:
    s = (url or "").strip().lower()
    s = re.sub(r"^https?://", "", s)
    s = re.sub(r"^www\.", "", s)
    s = s.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return s


class EvidenceTracker:
    """Cross-tool deduplication & confidence scorer (2+ distinct tools = Verified)."""

    def __init__(self) -> None:
        self._items: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def record(self, kind: str, raw_key: str, source: str, label: str = "", url: str = "") -> Tuple[Dict[str, Any], bool]:
        if not raw_key or not source:
            return {}, False
        src = source.strip().lower()
        if kind == "profile":
            key = canonical_url_key(raw_key)
        elif kind == "domain":
            key = raw_key.strip().lower().replace("https://", "").replace("http://", "").split("/", 1)[0].strip(".")
        elif kind == "email":
            key = raw_key.strip().lower()
        else:
            key = raw_key.strip().lower()

        if not key:
            return {}, False

        pair = (kind, key)
        if pair not in self._items:
            self._items[pair] = {
                "kind": kind,
                "key": key,
                "label": label or key,
                "url": url,
                "sources": set(),
            }
        it = self._items[pair]
        if url and not it["url"]:
            it["url"] = url
        if label and (not it["label"] or it["label"] == key):
            it["label"] = label
        prev_n = len(it["sources"])
        it["sources"].add(src)
        new_n = len(it["sources"])
        snap = self._snapshot(it)
        upgraded = new_n >= 2 and new_n > prev_n
        return snap, upgraded

    @staticmethod
    def _snapshot(it: Dict[str, Any]) -> Dict[str, Any]:
        srcs = sorted(it["sources"])
        cnt = len(srcs)
        conf = "high" if cnt >= 3 else ("verified" if cnt == 2 else "single")
        return {
            "kind": it["kind"],
            "key": it["key"],
            "label": it["label"],
            "url": it["url"],
            "sources": srcs,
            "count": cnt,
            "verified": cnt >= 2,
            "confidence": conf,
        }

    def summary(self, limit: int = 200) -> Dict[str, Any]:
        snaps = [self._snapshot(it) for it in self._items.values()]
        verified = [s for s in snaps if s["verified"]]
        verified.sort(key=lambda x: (-x["count"], x["kind"], x["key"]))
        return {
            "total_tracked": len(snaps),
            "verified_count": len(verified),
            "high_count": sum(1 for s in verified if s["count"] >= 3),
            "profiles_verified": sum(1 for s in verified if s["kind"] == "profile"),
            "domains_verified": sum(1 for s in verified if s["kind"] == "domain"),
            "emails_verified": sum(1 for s in verified if s["kind"] == "email"),
            "items": verified[:limit],
        }
