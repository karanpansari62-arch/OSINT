"""GHunt Dossier — Dedicated FastAPI Server for mxrch/GHunt 2.3.4 (Spider Edition)."""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ghunt_engine import extract_drive_id, get_status, run_cli_module, run_spiderdal_live
from tools.registry import get_registered_tools
from tools import aquatone_tool, awesome_dir_tool, bluto_tool, disposable_tool, dnsrecon_tool, email_verify_tool, fierce_tool, gdns_tool, hygiene_tool, kraken_tool, maryam_tool, metadata_tool, owasp_guides_tool, phoneinfoga_tool, pipeline, recon_ng_tool, sherlock_tool, sylva_tool, theharvester_tool, wmn_tool, xray_tool
import storage

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"

storage.init_db()

app = FastAPI(title="GHunt Dossier", version="2.3.4")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def optional_basic_auth(request: Request, call_next: Any) -> Any:
    """Enforce HTTP Basic Auth on all routes whenever OSINT_PASSWORD is set."""
    expected_pass = os.environ.get("OSINT_PASSWORD", "").strip()
    if not expected_pass or request.url.path == "/api/health":
        return await call_next(request)
    expected_user = os.environ.get("OSINT_USER", "admin").strip() or "admin"
    auth = request.headers.get("authorization", "")
    if auth.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            user, pwd = decoded.split(":", 1)
            if secrets.compare_digest(user, expected_user) and secrets.compare_digest(pwd, expected_pass):
                return await call_next(request)
        except Exception:
            pass
    return PlainTextResponse(
        "Authentication required",
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="OSINT Workbench"'},
    )


@app.get("/api/health")
async def api_health() -> Dict[str, Any]:
    return {"ok": True}


class TargetRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)


class GeolocateRequest(BaseModel):
    bssid: Optional[str] = None
    batch_json: Optional[str] = None


class SpiderDalRequest(BaseModel):
    url: Optional[str] = None
    package: Optional[str] = None
    fingerprint: Optional[str] = None
    strict: bool = False
    max_rounds: int = Field(default=3, ge=1, le=5)


class SaveDossierRequest(BaseModel):
    module: str
    target: str
    title: str
    summary: Dict[str, Any] = Field(default_factory=dict)
    data: Dict[str, Any] = Field(default_factory=dict)
    graph: Dict[str, Any] = Field(default_factory=lambda: {"nodes": [], "edges": []})
    notes: str = ""


@app.get("/api/status")
async def api_status() -> Dict[str, Any]:
    st = get_status()
    st["dossiers_count"] = len(storage.list_dossiers(limit=200))
    st["registry"] = get_registered_tools(st)
    return st


@app.get("/api/tools")
async def api_tools() -> Dict[str, Any]:
    return get_registered_tools(get_status())


@app.get("/api/pipeline/stream")
async def api_pipeline_stream(
    query: str = Query(..., min_length=1, max_length=300),
    tools: str = Query("identity,email,domain,web,search"),
    auto_chain: bool = Query(True),
    include_nsfw: bool = Query(False),
    site_limit: int = Query(180, ge=20, le=700),
) -> StreamingResponse:
    enabled = [t.strip() for t in tools.split(",") if t.strip()]
    return StreamingResponse(
        pipeline.stream_unified_pipeline(
            query=query,
            enabled_tools=enabled,
            auto_chain=auto_chain,
            include_nsfw=include_nsfw,
            site_limit=site_limit,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@app.get("/api/report/stream")
async def api_report_stream(
    query: str = Query(..., min_length=1, max_length=2000),
    auto_chain: bool = Query(True),
    include_nsfw: bool = Query(False),
    site_limit: int = Query(200, ge=20, le=700),
) -> StreamingResponse:
    return StreamingResponse(
        pipeline.stream_unified_case(
            raw_text=query,
            site_limit=site_limit,
            auto_chain=auto_chain,
            include_nsfw=include_nsfw,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


class SylvaRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    mode: str = Field(default="branch", pattern="^(branch|github|reddit|pgp|phone|domain|patterns)$")
    depth: int = Field(default=2, ge=1, le=2)
    region: str = "IN"
    urls: list[str] = Field(default_factory=list)


class SettingsUpdateRequest(BaseModel):
    updates: Dict[str, Any]


@app.get("/api/tools/sylva/meta")
async def api_sylva_meta() -> Dict[str, Any]:
    return {**sylva_tool.get_meta(), "keys": storage.get_settings_masked()}


@app.post("/api/tools/sylva/config")
async def api_sylva_config(req: SettingsUpdateRequest) -> Dict[str, Any]:
    return {"keys": storage.set_settings(req.updates)}


@app.post("/api/tools/sylva")
async def api_sylva_run(req: SylvaRequest) -> Dict[str, Any]:
    cfg = storage.get_settings_raw()
    gh_tok = cfg.get("github_token", "")
    gl_tok = cfg.get("gitlab_token", "")
    vp_key = cfg.get("veriphone_key", "")

    if req.mode == "github":
        data = await sylva_tool.scan_github(req.query, github_token=gh_tok)
    elif req.mode == "reddit":
        data = await sylva_tool.scan_reddit(req.query)
    elif req.mode == "pgp":
        data = await sylva_tool.scan_pgp(req.query, github_token=gh_tok, gitlab_token=gl_tok)
    elif req.mode == "phone":
        data = await sylva_tool.analyze_phone(req.query, region=req.region, veriphone_key=vp_key)
    elif req.mode == "domain":
        data = sylva_tool.analyze_domain(req.query)
    elif req.mode == "patterns":
        urls = req.urls if req.urls else [req.query]
        data = await sylva_tool.scan_patterns(urls)
    else:
        data = await sylva_tool.run_branch(req.query, depth=req.depth, settings=cfg, urls=req.urls)

    return {"ok": True, "module": "sylva", "mode": req.mode, "target": req.query, "data": data}


class EmailVerifyRequest(BaseModel):
    email: str = Field(..., min_length=1, max_length=254)
    check_smtp: bool = True
    check_gravatar: bool = True
    mode: str = Field(default="auto", pattern="^(auto|builtin|reacher_http|cli)$")
    reacher_url: str = email_verify_tool.DEFAULT_REACHER_URL


class BulkEmailVerifyRequest(BaseModel):
    emails: list[str]
    check_smtp: bool = False
    check_gravatar: bool = False


class AquatoneScanRequest(BaseModel):
    targets: list[str]
    ports: str = Field(default="small", pattern="^(small|medium|large|xlarge)$")
    screenshots: bool = True


class ReconWorkspaceRequest(BaseModel):
    workspace: str = Field(..., min_length=1, max_length=48)


class ReconInsertRowRequest(BaseModel):
    workspace: str = "default"
    table: str
    data: Dict[str, Any]


class ReconRunModuleRequest(BaseModel):
    workspace: str = "default"
    module: str
    options: Dict[str, str] = Field(default_factory=dict)


class ReconSyncRequest(BaseModel):
    workspace: str = "default"
    payload: Dict[str, Any]


@app.get("/api/tools/recon-ng/meta")
async def api_recon_meta() -> Dict[str, Any]:
    return recon_ng_tool.get_meta()


@app.post("/api/tools/recon-ng/workspaces")
async def api_recon_create_ws(req: ReconWorkspaceRequest) -> Dict[str, Any]:
    try:
        recon_ng_tool.ensure_workspace(req.workspace)
        return {"ok": True, "workspaces": recon_ng_tool.list_workspaces()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/tools/recon-ng/workspaces/{workspace}/{table}")
async def api_recon_get_rows(workspace: str, table: str, limit: int = Query(200, ge=1, le=500)) -> Dict[str, Any]:
    try:
        return recon_ng_tool.get_table_rows(workspace, table, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/tools/recon-ng/row")
async def api_recon_insert_row(req: ReconInsertRowRequest) -> Dict[str, Any]:
    try:
        return recon_ng_tool.insert_row(req.workspace, req.table, req.data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/tools/recon-ng/workspaces/{workspace}/{table}/{rowid}")
async def api_recon_delete_row(workspace: str, table: str, rowid: int) -> Dict[str, Any]:
    try:
        ok = recon_ng_tool.delete_row(workspace, table, rowid)
        return {"deleted": ok}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/tools/recon-ng/modules")
async def api_recon_modules() -> Dict[str, Any]:
    return await recon_ng_tool.list_installed_modules()


@app.post("/api/tools/recon-ng/run")
async def api_recon_run(req: ReconRunModuleRequest) -> Dict[str, Any]:
    return await recon_ng_tool.run_module(req.workspace, req.module, options=req.options)


@app.post("/api/tools/recon-ng/sync")
async def api_recon_sync(req: ReconSyncRequest) -> Dict[str, Any]:
    try:
        return {"ok": True, **recon_ng_tool.sync_from_pipeline(req.workspace, req.payload)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class XrayConfigRequest(BaseModel):
    shodan_key: Optional[str] = None
    viewdns_key: Optional[str] = None


class XrayScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    wordlist: str = "top1mil-5000"
    limit: int = Field(default=250, ge=1, le=5000)
    concurrency: int = Field(default=30, ge=1, le=80)
    use_crtsh: bool = True
    grab_banners: bool = True


@app.get("/api/tools/xray/meta")
async def api_xray_meta() -> Dict[str, Any]:
    return xray_tool.get_meta()


@app.post("/api/tools/xray/config")
async def api_xray_config(req: XrayConfigRequest) -> Dict[str, Any]:
    updates: Dict[str, Any] = {}
    if req.shodan_key is not None:
        updates["shodan_key"] = req.shodan_key
    if req.viewdns_key is not None:
        updates["viewdns_key"] = req.viewdns_key
    masked = storage.set_settings(updates)
    return {"ok": True, "settings": masked, "shodan_set": bool(masked["shodan_key"]["set"]), "viewdns_set": bool(masked["viewdns_key"]["set"])}


@app.post("/api/tools/xray/scan")
async def api_xray_scan(req: XrayScanRequest) -> Dict[str, Any]:
    try:
        xray_tool.clean_domain(req.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    data = await xray_tool.scan_domain(
        raw_domain=req.domain,
        wordlist=req.wordlist,
        limit=req.limit,
        concurrency=req.concurrency,
        use_crtsh=req.use_crtsh,
        grab_banners=req.grab_banners,
    )
    return {"ok": True, "module": "xray", "target": req.domain, "data": data}


@app.get("/api/tools/xray/stream")
async def api_xray_stream(
    domain: str = Query(..., min_length=1, max_length=255),
    wordlist: str = Query("top1mil-5000"),
    limit: int = Query(250, ge=1, le=5000),
    concurrency: int = Query(30, ge=1, le=80),
    use_crtsh: bool = Query(True),
    grab_banners: bool = Query(True),
) -> StreamingResponse:
    try:
        xray_tool.clean_domain(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return StreamingResponse(
        xray_tool.stream_scan(
            raw_domain=domain,
            wordlist=wordlist,
            limit=limit,
            concurrency=concurrency,
            use_crtsh=use_crtsh,
            grab_banners=grab_banners,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class DnsreconScanRequest(BaseModel):
    domain: str = ""
    scan_type: str = "std"
    dictionary: str = "namelist"
    ip_range: str = ""
    nameservers: str = ""
    axfr: bool = False
    spf_rev: bool = False
    crtsh: bool = False
    whois: bool = False
    dnssec: bool = False
    use_shodan: bool = False
    filter_wildcard: bool = True
    tcp: bool = False
    threads: int = Field(default=10, ge=1, le=40)
    lifetime: float = Field(default=3.0, ge=1.0, le=10.0)


@app.get("/api/tools/dnsrecon/meta")
async def api_dnsrecon_meta() -> Dict[str, Any]:
    return dnsrecon_tool.get_meta()


@app.post("/api/tools/dnsrecon/scan")
async def api_dnsrecon_scan(req: DnsreconScanRequest) -> Dict[str, Any]:
    try:
        data = await dnsrecon_tool.run_scan(
            domain=req.domain,
            scan_type=req.scan_type,
            dictionary=req.dictionary,
            ip_range=req.ip_range,
            nameservers=req.nameservers,
            axfr=req.axfr,
            spf_rev=req.spf_rev,
            crtsh=req.crtsh,
            whois=req.whois,
            dnssec=req.dnssec,
            use_shodan=req.use_shodan,
            filter_wildcard=req.filter_wildcard,
            tcp=req.tcp,
            threads=req.threads,
            lifetime=req.lifetime,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": bool(data.get("ok")), "module": "dnsrecon", "target": data.get("target") or req.domain or req.ip_range, "data": data}


class FierceScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    limit: int = Field(default=200, ge=1, le=2000)
    traverse: int = Field(default=0, ge=0, le=20)
    wide: bool = False
    tcp: bool = False
    delay: float = Field(default=0.0, ge=0.0, le=5.0)
    dns_servers: str = ""


@app.get("/api/tools/fierce/meta")
async def api_fierce_meta() -> Dict[str, Any]:
    return fierce_tool.get_meta()


@app.post("/api/tools/fierce/scan")
async def api_fierce_scan(req: FierceScanRequest) -> Dict[str, Any]:
    try:
        data = await fierce_tool.run_scan(
            domain=req.domain,
            limit=req.limit,
            traverse=req.traverse,
            wide=req.wide,
            tcp=req.tcp,
            delay=req.delay,
            dns_servers=req.dns_servers,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": bool(data.get("ok")), "module": "fierce", "target": data.get("domain") or req.domain, "data": data}


class BlutoConfigRequest(BaseModel):
    hunter_key: Optional[str] = None
    hibp_key: Optional[str] = None


class BlutoScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    wordlist: str = "top20k"
    limit: int = Field(default=200, ge=1, le=5000)
    check_axfr: bool = True
    use_crtsh: bool = True
    check_emails: bool = True
    timeout_s: float = Field(default=3.0, ge=1.0, le=10.0)


@app.get("/api/tools/bluto/meta")
async def api_bluto_meta() -> Dict[str, Any]:
    return bluto_tool.get_meta()


@app.post("/api/tools/bluto/config")
async def api_bluto_config(req: BlutoConfigRequest) -> Dict[str, Any]:
    updates: Dict[str, Any] = {}
    if req.hunter_key is not None:
        updates["hunter_key"] = req.hunter_key
    if req.hibp_key is not None:
        updates["hibp_key"] = req.hibp_key
    masked = storage.set_settings(updates)
    return {
        "ok": True,
        "settings": masked,
        "hunter_set": bool(masked["hunter_key"]["set"]),
        "hibp_set": bool(masked["hibp_key"]["set"]),
    }


@app.post("/api/tools/bluto/scan")
async def api_bluto_scan(req: BlutoScanRequest) -> Dict[str, Any]:
    try:
        data = await bluto_tool.run_scan(
            domain=req.domain,
            wordlist=req.wordlist,
            limit=req.limit,
            check_axfr=req.check_axfr,
            use_crtsh=req.use_crtsh,
            check_emails=req.check_emails,
            timeout_s=req.timeout_s,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "module": "bluto", "target": data.get("domain") or req.domain, "data": data}


class MaryamSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=300)
    engines: Optional[list[str]] = None
    limit: int = Field(default=8, ge=1, le=20)


@app.get("/api/tools/maryam/meta")
async def api_maryam_meta() -> Dict[str, Any]:
    return maryam_tool.get_meta()


@app.get("/api/tools/maryam/catalog")
async def api_maryam_catalog(category: str = Query(""), q: str = Query("")) -> Dict[str, Any]:
    items = maryam_tool.get_catalog()
    cat = category.strip().lower()
    qs = q.strip().lower()
    if cat:
        items = [m for m in items if m["category"] == cat]
    if qs:
        items = [m for m in items if qs in m["id"].lower() or qs in m["name"].lower() or qs in m["description"].lower()]
    return {"count": len(items), "modules": items}


@app.post("/api/tools/maryam/search")
async def api_maryam_search(req: MaryamSearchRequest) -> Dict[str, Any]:
    try:
        data = await maryam_tool.run_search(query=req.query, engines=req.engines, limit=req.limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "module": "maryam", "target": req.query, "data": data}


class HarvesterScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    sources: Optional[list[str]] = None
    limit: int = Field(default=200, ge=10, le=500)
    dns_resolve: bool = False
    dns_lookup: bool = False
    takeover: bool = False
    shodan: bool = False
    quiet: bool = True


@app.get("/api/tools/theharvester/meta")
async def api_harvester_meta() -> Dict[str, Any]:
    return theharvester_tool.get_meta()


@app.post("/api/tools/theharvester/scan")
async def api_harvester_scan(req: HarvesterScanRequest) -> Dict[str, Any]:
    try:
        data = await theharvester_tool.run_harvest(
            domain=req.domain,
            sources=req.sources,
            limit=req.limit,
            dns_resolve=req.dns_resolve,
            dns_lookup=req.dns_lookup,
            takeover=req.takeover,
            shodan=req.shodan,
            quiet=req.quiet,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": bool(data.get("ok")), "module": "theharvester", "target": data.get("domain") or req.domain, "data": data}


class GdnsLookupRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1, max_length=50)
    rtype: str = "A"
    resolver: str = "google"
    cd: bool = False
    edns_subnet: str = ""


@app.get("/api/tools/gdns/meta")
async def api_gdns_meta() -> Dict[str, Any]:
    return gdns_tool.get_meta()


@app.post("/api/tools/gdns/lookup")
async def api_gdns_lookup(req: GdnsLookupRequest) -> Dict[str, Any]:
    try:
        data = await gdns_tool.run_lookup(
            targets=req.targets,
            rtype=req.rtype,
            resolver=req.resolver,
            cd=req.cd,
            edns_subnet=req.edns_subnet,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "module": "gdns", "target": ", ".join(req.targets[:3]), "data": data}


class PhoneInfogaRequest(BaseModel):
    phone: str = Field(..., min_length=7, max_length=32)
    use_ovh: bool = True


@app.get("/api/tools/phoneinfoga/meta")
async def api_phoneinfoga_meta() -> Dict[str, Any]:
    return phoneinfoga_tool.get_meta()


@app.post("/api/tools/phoneinfoga/scan")
async def api_phoneinfoga_scan(req: PhoneInfogaRequest) -> Dict[str, Any]:
    try:
        data = await phoneinfoga_tool.run_scan(phone=req.phone, use_ovh=req.use_ovh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": bool(data.get("ok")), "module": "phoneinfoga", "target": data.get("number") or req.phone, "data": data}


@app.get("/api/tools/owasp-guides/meta")
async def api_owasp_guides_meta() -> Dict[str, Any]:
    return owasp_guides_tool.get_meta()


@app.get("/api/tools/owasp-guides/search")
async def api_owasp_guides_search(q: str = Query(""), limit: int = Query(50, ge=1, le=150)) -> Dict[str, Any]:
    items = owasp_guides_tool.search_guides(q, limit=limit)
    return {"count": len(items), "guides": items}


@app.get("/api/tools/owasp-guides/read/{slug}")
async def api_owasp_guides_read(slug: str) -> Dict[str, Any]:
    doc = owasp_guides_tool.read_guide(slug)
    if not doc:
        raise HTTPException(status_code=404, detail="Guide not found.")
    return doc


@app.get("/api/tools/awesome-dir/search")
async def api_awesome_dir_search(q: str = Query("")) -> Dict[str, Any]:
    return awesome_dir_tool.search_directory(q)


class HygieneCheckRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=255)


@app.post("/api/tools/hygiene/check")
async def api_hygiene_check(req: HygieneCheckRequest) -> Dict[str, Any]:
    try:
        data = await hygiene_tool.run_hygiene_check(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "module": "hygiene", "target": data["domain"], "data": data}


SETTINGS_CATALOG = [
    {"key": "shodan_key", "label": "Shodan API Key", "used_by": "XRay, DNSRecon", "secret": True},
    {"key": "viewdns_key", "label": "ViewDNS API Key", "used_by": "XRay (IP History)", "secret": True},
    {"key": "hunter_key", "label": "Hunter.io API Key", "used_by": "Bluto (Domain Emails)", "secret": True},
    {"key": "hibp_key", "label": "HIBP v3 API Key", "used_by": "Bluto (Breach Check)", "secret": True},
    {"key": "veriphone_key", "label": "Veriphone API Key", "used_by": "Sylva (Phone Carrier)", "secret": True},
    {"key": "github_token", "label": "GitHub Token", "used_by": "Sylva, Maryam", "secret": True},
    {"key": "gitlab_token", "label": "GitLab Token", "used_by": "Sylva (PGP)", "secret": True},
    {"key": "intelx_key", "label": "IntelX API Key", "used_by": "Sylva (Optional)", "secret": True},
    {"key": "endato_key", "label": "Endato API Key", "used_by": "Sylva (Optional)", "secret": True},
    {"key": "endato_name", "label": "Endato AP Name", "used_by": "Sylva (Optional)", "secret": False},
]


@app.get("/api/settings")
async def api_get_settings() -> Dict[str, Any]:
    masked = storage.get_settings_masked()
    set_count = sum(1 for item in SETTINGS_CATALOG if item["secret"] and (masked.get(item["key"]) or {}).get("set"))
    return {
        "catalog": SETTINGS_CATALOG,
        "keys": masked,
        "secrets_set": set_count,
        "secrets_total": sum(1 for item in SETTINGS_CATALOG if item["secret"]),
    }


@app.post("/api/settings")
async def api_update_settings(req: SettingsUpdateRequest) -> Dict[str, Any]:
    masked = storage.set_settings(req.updates)
    set_count = sum(1 for item in SETTINGS_CATALOG if item["secret"] and (masked.get(item["key"]) or {}).get("set"))
    return {
        "ok": True,
        "catalog": SETTINGS_CATALOG,
        "keys": masked,
        "secrets_set": set_count,
        "secrets_total": sum(1 for item in SETTINGS_CATALOG if item["secret"]),
    }


@app.post("/api/tools/metadata/extract")
async def api_metadata_extract(request: Request, geocode: bool = Query(True)) -> Dict[str, Any]:
    raw = await request.body()
    fname = request.headers.get("x-filename", "upload.bin")
    try:
        data = await metadata_tool.extract_metadata(raw, filename=fname, geocode=geocode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "module": "metadata", "target": data["filename"], "data": data}


class KrakenSurveyRequest(BaseModel):
    project: str = "default"
    targets: list[str] = Field(..., min_length=1, max_length=20)
    screenshots: bool = True


class KrakenImportRequest(BaseModel):
    project: str = "default"
    pages: list[Dict[str, Any]] = Field(default_factory=list)


class KrakenUpdateRequest(BaseModel):
    review_state: Optional[str] = None
    tags: Optional[str] = None
    notes: Optional[str] = None


@app.get("/api/tools/kraken/meta")
async def api_kraken_meta() -> Dict[str, Any]:
    return kraken_tool.get_meta()


@app.get("/api/tools/kraken/hosts")
async def api_kraken_hosts(project: str = Query("default"), state: str = Query("")) -> Dict[str, Any]:
    return kraken_tool.list_hosts(project=project, state=state)


@app.post("/api/tools/kraken/survey")
async def api_kraken_survey(req: KrakenSurveyRequest) -> Dict[str, Any]:
    try:
        return await kraken_tool.survey_targets(req.project, req.targets, take_screenshots=req.screenshots)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/tools/kraken/import")
async def api_kraken_import(req: KrakenImportRequest) -> Dict[str, Any]:
    return {"ok": True, **kraken_tool.upsert_pages(req.project, req.pages)}


@app.patch("/api/tools/kraken/hosts/{item_id}")
async def api_kraken_update(item_id: str, req: KrakenUpdateRequest) -> Dict[str, Any]:
    try:
        item = kraken_tool.update_host(item_id, review_state=req.review_state, tags=req.tags, notes=req.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not item:
        raise HTTPException(status_code=404, detail="Host not found.")
    return {"ok": True, "item": item}


@app.delete("/api/tools/kraken/hosts/{item_id}")
async def api_kraken_delete(item_id: str) -> Dict[str, Any]:
    return {"deleted": kraken_tool.delete_host(item_id)}


@app.get("/api/tools/kraken/report")
async def api_kraken_report(project: str = Query("default")) -> PlainTextResponse:
    return PlainTextResponse(kraken_tool.build_markdown_report(project), media_type="text/markdown")


@app.get("/api/tools/aquatone/meta")
async def api_aquatone_meta() -> Dict[str, Any]:
    return aquatone_tool.get_meta()


@app.post("/api/tools/aquatone/scan")
async def api_aquatone_scan(req: AquatoneScanRequest) -> Dict[str, Any]:
    data = await aquatone_tool.scan_targets(
        targets=req.targets,
        ports_preset=req.ports,
        take_screenshots=req.screenshots,
    )
    return {"ok": True, "module": "aquatone", "target": ", ".join(req.targets[:3]), "data": data}


@app.get("/api/tools/aquatone/screenshot/{filename}")
async def api_aquatone_screenshot(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".png"):
        raise HTTPException(status_code=400, detail="Invalid filename")
    path = aquatone_tool.SHOTS_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(str(path), media_type="image/png")


@app.get("/api/tools/disposable/stats")
async def api_disposable_stats() -> Dict[str, Any]:
    return disposable_tool.index.stats()


@app.get("/api/tools/disposable/check")
async def api_disposable_check(query: str = Query(..., min_length=1, max_length=254)) -> Dict[str, Any]:
    return disposable_tool.index.check(query)


@app.get("/api/tools/disposable/search")
async def api_disposable_search(
    query: str = Query(""),
    limit: int = Query(100, ge=1, le=500),
) -> Dict[str, Any]:
    return disposable_tool.index.search(query=query, limit=limit)


@app.get("/api/tools/email-verify/meta")
async def api_email_verify_meta() -> Dict[str, Any]:
    return email_verify_tool.get_meta()


@app.post("/api/tools/email-verify")
async def api_email_verify(req: EmailVerifyRequest) -> Dict[str, Any]:
    res = await email_verify_tool.verify_email(
        email=req.email,
        check_smtp=req.check_smtp,
        check_gravatar=req.check_gravatar,
        reacher_url=req.reacher_url,
        mode=req.mode,
    )
    return {"ok": res.get("ok", True), "module": "email_verify", "target": req.email.strip(), "data": res}


@app.post("/api/tools/email-verify/bulk")
async def api_email_verify_bulk(req: BulkEmailVerifyRequest) -> Dict[str, Any]:
    cleaned = [e.strip() for e in req.emails if e.strip()][:50]
    import asyncio as _asyncio
    results = await _asyncio.gather(
        *[
            email_verify_tool.verify_email(e, check_smtp=req.check_smtp, check_gravatar=req.check_gravatar)
            for e in cleaned
        ]
    )
    return {"ok": True, "module": "email_verify", "count": len(results), "results": list(results)}


@app.get("/api/tools/wmn/stats")
async def api_wmn_stats() -> Dict[str, Any]:
    return wmn_tool.catalog.stats()


@app.get("/api/tools/wmn/sites")
async def api_wmn_sites(
    category: str = Query(""),
    search: str = Query(""),
    include_nsfw: bool = Query(True),
    limit: int = Query(150, ge=1, le=1000),
) -> Dict[str, Any]:
    items = wmn_tool.catalog.select(category=category, include_nsfw=include_nsfw, only_valid=False, search=search, limit=limit)
    return {
        "total": len(wmn_tool.catalog.select(category=category, include_nsfw=include_nsfw, only_valid=False, search=search)),
        "items": [
            {
                "name": s["name"],
                "domain": s["domain"],
                "category": s["category"],
                "known": s["known"],
                "is_nsfw": s["is_nsfw"],
                "valid": s["valid"],
            }
            for s in items
        ],
    }


@app.get("/api/tools/wmn/stream")
async def api_wmn_stream(
    username: str = Query(..., min_length=1, max_length=100),
    category: str = Query(""),
    include_nsfw: bool = Query(False),
    concurrency: int = Query(40, ge=5, le=80),
    timeout: float = Query(8.0, ge=2.0, le=20.0),
    limit: Optional[int] = Query(None, ge=1, le=1000),
) -> StreamingResponse:
    async def gen():
        async for ev, payload in wmn_tool.stream_scan(
            username=username.strip(),
            category=category,
            include_nsfw=include_nsfw,
            concurrency=concurrency,
            timeout=timeout,
            limit=limit,
        ):
            yield f"event: {ev}\ndata: {json.dumps(payload)}\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )



@app.get("/api/tools/sherlock/stats")
async def api_sherlock_stats() -> Dict[str, Any]:
    return sherlock_tool.catalog.stats()


@app.get("/api/tools/sherlock/stream")
async def api_sherlock_stream(
    username: str = Query(..., min_length=1, max_length=100),
    include_nsfw: bool = Query(False),
    concurrency: int = Query(40, ge=5, le=80),
    timeout: float = Query(8.0, ge=2.0, le=20.0),
    limit: Optional[int] = Query(None, ge=1, le=1000),
) -> StreamingResponse:
    async def gen():
        async for ev, payload in sherlock_tool.stream_scan(
            username=username.strip(),
            include_nsfw=include_nsfw,
            concurrency=concurrency,
            timeout=timeout,
            limit=limit,
        ):
            yield f"event: {ev}\ndata: {json.dumps(payload)}\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )



@app.post("/api/ghunt/email")
async def api_email(req: TargetRequest) -> Dict[str, Any]:
    return await run_cli_module("email", [req.target.strip()], target_label=req.target.strip())


@app.post("/api/ghunt/gaia")
async def api_gaia(req: TargetRequest) -> Dict[str, Any]:
    return await run_cli_module("gaia", [req.target.strip()], target_label=req.target.strip())


@app.post("/api/ghunt/drive")
async def api_drive(req: TargetRequest) -> Dict[str, Any]:
    file_id = extract_drive_id(req.target)
    return await run_cli_module("drive", [file_id], target_label=file_id)


@app.post("/api/ghunt/geolocate")
async def api_geolocate(req: GeolocateRequest) -> Dict[str, Any]:
    if req.bssid and req.bssid.strip():
        b = req.bssid.strip()
        return await run_cli_module("geolocate", ["-b", b], target_label=b)

    if req.batch_json and req.batch_json.strip():
        try:
            json.loads(req.batch_json)
        except json.JSONDecodeError as exc:
            return {"ok": False, "module": "geolocate", "error": f"Invalid JSON body: {exc}"}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            tf.write(req.batch_json)
            tmp_path = Path(tf.name)
        try:
            return await run_cli_module("geolocate", ["-f", str(tmp_path)], target_label="batch-bssid")
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass

    return {"ok": False, "module": "geolocate", "error": "Provide a Wi-Fi BSSID MAC address or a valid JSON request body."}


@app.post("/api/ghunt/spiderdal")
async def api_spiderdal(req: SpiderDalRequest) -> Dict[str, Any]:
    return await run_spiderdal_live(
        url=req.url,
        package=req.package,
        fingerprint=req.fingerprint,
        strict=req.strict,
        max_rounds=req.max_rounds,
    )


# --- Saved Dossiers ---
@app.get("/api/dossiers")
async def api_list_dossiers() -> Dict[str, Any]:
    return {"dossiers": storage.list_dossiers()}


@app.post("/api/dossiers")
async def api_save_dossier(req: SaveDossierRequest) -> Dict[str, Any]:
    return storage.create_dossier(
        module=req.module,
        target=req.target,
        title=req.title,
        summary=req.summary,
        data=req.data,
        graph=req.graph,
        notes=req.notes,
    )


@app.get("/api/dossiers/{dossier_id}")
async def api_get_dossier(dossier_id: str) -> Dict[str, Any]:
    d = storage.get_dossier(dossier_id)
    if not d:
        raise HTTPException(status_code=404, detail="Dossier not found")
    return d


@app.delete("/api/dossiers/{dossier_id}")
async def api_delete_dossier(dossier_id: str) -> Dict[str, Any]:
    if not storage.delete_dossier(dossier_id):
        raise HTTPException(status_code=404, detail="Dossier not found")
    return {"deleted": True, "id": dossier_id}


@app.get("/api/dossiers/{dossier_id}/export")
async def api_export_dossier(dossier_id: str, fmt: str = Query("json", pattern="^(json|csv|md)$")):
    d = storage.get_dossier(dossier_id)
    if not d:
        raise HTTPException(status_code=404, detail="Dossier not found")
    if fmt == "json":
        return JSONResponse(
            content=d,
            headers={"Content-Disposition": f'attachment; filename="ghunt-{dossier_id}.json"'},
        )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["field", "value"])
        writer.writerow(["id", d["id"]])
        writer.writerow(["module", d["module"]])
        writer.writerow(["target", d["target"]])
        writer.writerow(["created_at", d["created_at"]])
        payload = d.get("data") or {}
        for k, v in (payload.get("normalized") or payload.get("data") or payload).items():
            writer.writerow([k, json.dumps(v) if isinstance(v, (dict, list)) else v])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="ghunt-{dossier_id}.csv"'},
        )
    # Markdown
    lines = [
        f"# GHunt Dossier: {d['title']}",
        f"- **Module:** `{d['module']}`",
        f"- **Target:** `{d['target']}`",
        f"- **Recorded:** {d['created_at']}",
        "",
        "## JSON Output",
        "```json",
        json.dumps(d.get("data") or {}, indent=2),
        "```",
    ]
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="ghunt-{dossier_id}.md"'},
    )


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def serve_index():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
