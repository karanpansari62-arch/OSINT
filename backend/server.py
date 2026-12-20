"""OSINT Hub — Unified Mega-Repo Backend Server (GHunt + Sherlock + Sylva + WhatsMyName)."""
from __future__ import annotations

import asyncio
import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from adapters.ghunt_adapter import get_ghunt_status, run_ghunt_module, run_spiderdal
from adapters.sylva_adapter import (
    EMAIL_RE,
    analyze_domain,
    analyze_phone,
    extract_site_patterns,
    load_sylva_metadata,
    run_sylva_branch,
    scan_github,
    scan_pgp,
    scan_reddit,
)
from adapters.username_adapter import catalog, stream_username_scan
import storage

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
MANIFEST_PATH = ROOT_DIR / "repos" / "UPSTREAM_MANIFEST.json"

storage.init_db()

app = FastAPI(title="OSINT Hub", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Pydantic Models ---
class SylvaScanRequest(BaseModel):
    query: str
    mode: str = Field(default="branch", pattern="^(branch|github|reddit|pgp|phone|domain|patterns)$")
    depth: int = Field(default=1, ge=1, le=2)
    region: str = "IN"
    urls: List[str] = Field(default_factory=list)


class SpiderDalRequest(BaseModel):
    url: Optional[str] = None
    package: Optional[str] = None
    fingerprint: Optional[str] = None
    strict: bool = False
    max_rounds: int = Field(default=3, ge=1, le=5)


class GHuntQueryRequest(BaseModel):
    target: str


class GHuntGeolocateRequest(BaseModel):
    bssid: str


class SaveCaseRequest(BaseModel):
    title: str
    query: str
    query_type: str = "username"
    tools_used: List[str] = Field(default_factory=list)
    summary: Dict[str, Any] = Field(default_factory=dict)
    results: Dict[str, Any] = Field(default_factory=dict)
    graph: Dict[str, Any] = Field(default_factory=lambda: {"nodes": [], "edges": []})
    notes: str = ""


class SettingsUpdateRequest(BaseModel):
    updates: Dict[str, Any]


# --- Graph Builder ---
def build_correlation_graph(
    root_query: str,
    query_type: str = "username",
    username_hits: Optional[List[Dict[str, Any]]] = None,
    sylva_data: Optional[Dict[str, Any]] = None,
    spiderdal_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    nodes_map: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(nid: str, label: str, ntype: str, source: str, url: str = "", meta: Optional[Dict[str, Any]] = None) -> None:
        if nid not in nodes_map:
            nodes_map[nid] = {
                "id": nid,
                "label": label,
                "type": ntype,
                "source": source,
                "url": url,
                "meta": meta or {},
            }

    def add_edge(src: str, dst: str, label: str = "linked") -> None:
        if src == dst:
            return
        key = (src, dst, label)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": src, "target": dst, "label": label})

    root_id = f"target:{root_query.lower()}"
    add_node(root_id, root_query, "target", "pivot")

    # Username hits (Sherlock + WMN)
    for hit in (username_hits or [])[:80]:
        if hit.get("status") != "found":
            continue
        nid = f"profile:{hit.get('domain') or hit.get('site')}:{hit.get('source')}"
        add_node(
            nid,
            hit.get("site", "Profile"),
            "profile",
            hit.get("source", "wmn"),
            url=hit.get("url", ""),
            meta={"category": hit.get("category"), "http_status": hit.get("http_status")},
        )
        add_edge(root_id, nid, f"found ({hit.get('source')})")

    # Sylva data
    if isinstance(sylva_data, dict):
        gh = sylva_data.get("github") or {}
        if isinstance(gh, dict):
            prof = gh.get("profile")
            if prof and prof.get("login"):
                gh_id = f"profile:github:{prof['login']}"
                add_node(gh_id, f"GitHub @{prof['login']}", "profile", "sylva", url=prof.get("html_url", ""), meta=prof)
                add_edge(root_id, gh_id, "github")
                if prof.get("name"):
                    name_id = f"name:{prof['name'].lower()}"
                    add_node(name_id, prof["name"], "name", "sylva")
                    add_edge(gh_id, name_id, "display_name")
                if prof.get("twitter_username"):
                    tw_id = f"handle:{prof['twitter_username'].lower()}"
                    add_node(tw_id, f"@{prof['twitter_username']}", "handle", "sylva", url=f"https://x.com/{prof['twitter_username']}")
                    add_edge(gh_id, tw_id, "twitter")
                if prof.get("blog"):
                    b = prof["blog"]
                    if not b.startswith("http"):
                        b = "https://" + b
                    blog_id = f"domain:{b.lower()}"
                    add_node(blog_id, prof["blog"], "domain", "sylva", url=b)
                    add_edge(gh_id, blog_id, "website")
            for em in gh.get("emails_found", []):
                em_id = f"email:{em.lower()}"
                add_node(em_id, em, "email", "sylva")
                add_edge(root_id, em_id, "github_email")
            for ci in gh.get("commit_identities", [])[:20]:
                if ci.get("email") and not ci.get("is_noreply"):
                    em_id = f"email:{ci['email'].lower()}"
                    add_node(em_id, ci["email"], "email", "sylva", meta={"repo": ci.get("repo")})
                    add_edge(root_id, em_id, "commit_leak")
                if ci.get("name"):
                    nm_id = f"name:{ci['name'].lower()}"
                    add_node(nm_id, ci["name"], "name", "sylva")
                    add_edge(root_id, nm_id, "commit_author")
            for gk in gh.get("gpg_keys", []):
                kid = f"pgp:{gk.get('key_id')}"
                add_node(kid, f"PGP {gk.get('key_id')}", "pgp", "sylva")
                add_edge(root_id, kid, "gpg_key")
                for em in gk.get("emails", []):
                    em_id = f"email:{em.lower()}"
                    add_node(em_id, em, "email", "sylva")
                    add_edge(kid, em_id, "pgp_email")

        pgp = sylva_data.get("pgp") or {}
        for hit in (pgp.get("hits", []) if isinstance(pgp, dict) else []):
            pid = f"pgp_src:{hit.get('provider')}"
            add_node(pid, f"PGP ({hit.get('provider')})", "pgp", "sylva", url=hit.get("profile_url", ""))
            add_edge(root_id, pid, "pgp_hit")
            for em in hit.get("emails", []):
                em_id = f"email:{em.lower()}"
                add_node(em_id, em, "email", "sylva")
                add_edge(pid, em_id, "uid_email")

        rd = sylva_data.get("reddit") or {}
        if isinstance(rd, dict) and rd.get("found"):
            rd_id = f"profile:reddit:{rd.get('username')}"
            add_node(rd_id, f"Reddit u/{rd.get('username')}", "profile", "sylva", url=f"https://www.reddit.com/user/{rd.get('username')}")
            add_edge(root_id, rd_id, "reddit")
            for sub in rd.get("top_subreddits", [])[:8]:
                sid = f"subreddit:{sub['subreddit'].lower()}"
                add_node(sid, f"r/{sub['subreddit']} ({sub['count']})", "subreddit", "sylva", url=f"https://www.reddit.com/r/{sub['subreddit']}")
                add_edge(rd_id, sid, "active_in")
            for em in rd.get("emails_mentioned", []):
                em_id = f"email:{em.lower()}"
                add_node(em_id, em, "email", "sylva")
                add_edge(rd_id, em_id, "mentioned")

        pats = sylva_data.get("patterns") or {}
        for link in (pats.get("discovered", []) if isinstance(pats, dict) else []):
            lid = f"handle:{link.get('platform')}:{link.get('identifier') or link.get('url')}"
            add_node(
                lid,
                f"{link.get('platform')}: {link.get('identifier') or 'link'}",
                "profile",
                "sylva",
                url=link.get("url", ""),
            )
            add_edge(root_id, lid, "cross_link")

    # GHunt SpiderDAL data
    if isinstance(spiderdal_data, dict):
        for s in spiderdal_data.get("sites", [])[:40]:
            sid = f"domain:{s['site'].lower()}"
            add_node(sid, s["site"], "domain", "ghunt", url=s["site"], meta={"origins": s.get("origins", [])})
            add_edge(root_id, sid, "dal_site")
        for p in spiderdal_data.get("packages", [])[:40]:
            pid = f"android:{p['package_name']}"
            add_node(
                pid,
                p["package_name"],
                "android",
                "ghunt",
                url=f"https://play.google.com/store/apps/details?id={p['package_name']}",
                meta={"fingerprint": p.get("fingerprint", "")},
            )
            add_edge(root_id, pid, "dal_app")

    return {"nodes": list(nodes_map.values()), "edges": edges}


def _sse_format(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


# --- API Endpoints ---
@app.get("/api/overview")
async def api_overview() -> Dict[str, Any]:
    site_stats = catalog.stats()
    sylva_meta = load_sylva_metadata()
    ghunt_status = get_ghunt_status()
    cases = storage.list_cases(limit=200)
    manifest = {}
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return {
        "name": "OSINT Hub",
        "version": "1.0.0",
        "repos": manifest,
        "username_engine": site_stats,
        "sylva": {
            "pgp_target_count": sylva_meta["pgp_target_count"],
            "site_pattern_count": sylva_meta["site_pattern_count"],
        },
        "ghunt": ghunt_status,
        "cases_count": len(cases),
        "settings": storage.get_settings_masked(),
    }


@app.get("/api/sites")
async def api_sites(
    source: str = Query("both", pattern="^(both|sherlock|wmn)$"),
    category: str = Query(""),
    search: str = Query(""),
    include_nsfw: bool = Query(True),
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
) -> Dict[str, Any]:
    return catalog.directory(
        source=source,
        category=category,
        search=search,
        include_nsfw=include_nsfw,
        offset=offset,
        limit=limit,
    )


@app.get("/api/scan/username/stream")
async def api_scan_username_stream(
    username: str = Query(..., min_length=1, max_length=100),
    source: str = Query("both", pattern="^(both|sherlock|wmn)$"),
    categories: str = Query(""),
    include_nsfw: bool = Query(False),
    deduplicate: bool = Query(True),
    concurrency: int = Query(35, ge=5, le=80),
    timeout: float = Query(8.0, ge=2.0, le=25.0),
    limit: Optional[int] = Query(None, ge=1, le=2000),
) -> StreamingResponse:
    raw_settings = storage.get_settings_raw()
    proxy_url = raw_settings.get("proxy_url") or None
    cat_list = [c.strip() for c in categories.split(",") if c.strip()] if categories else None

    async def gen():
        async for ev, payload in stream_username_scan(
            username=username.strip(),
            source=source,
            categories=cat_list,
            include_nsfw=include_nsfw,
            deduplicate=deduplicate,
            concurrency=concurrency,
            timeout=timeout,
            proxy_url=proxy_url,
            limit=limit,
        ):
            yield _sse_format(ev, payload)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/scan/sylva")
async def api_scan_sylva(req: SylvaScanRequest) -> Dict[str, Any]:
    raw_settings = storage.get_settings_raw()
    gh_token = raw_settings.get("github_token", "")
    gl_token = raw_settings.get("gitlab_token", "")

    if req.mode == "github":
        res = await scan_github(req.query, github_token=gh_token)
        return {"mode": "github", "data": res, "graph": build_correlation_graph(req.query, "username", sylva_data={"github": res})}
    if req.mode == "reddit":
        res = await scan_reddit(req.query)
        return {"mode": "reddit", "data": res, "graph": build_correlation_graph(req.query, "username", sylva_data={"reddit": res})}
    if req.mode == "pgp":
        res = await scan_pgp(req.query, github_token=gh_token, gitlab_token=gl_token)
        return {"mode": "pgp", "data": res, "graph": build_correlation_graph(req.query, "pgp", sylva_data={"pgp": res})}
    if req.mode == "phone":
        return {"mode": "phone", "data": analyze_phone(req.query, default_region=req.region)}
    if req.mode == "domain":
        return {"mode": "domain", "data": analyze_domain(req.query)}
    if req.mode == "patterns":
        urls = req.urls if req.urls else [req.query]
        res = await extract_site_patterns(urls)
        return {"mode": "patterns", "data": res, "graph": build_correlation_graph(req.query, "url", sylva_data={"patterns": res})}

    # Full branch discovery
    res = await run_sylva_branch(req.query, depth=req.depth, settings=raw_settings, seed_urls=req.urls)
    graph = build_correlation_graph(req.query, "email" if EMAIL_RE.fullmatch(req.query.strip()) else "username", sylva_data=res)
    return {"mode": "branch", "data": res, "graph": graph}


@app.get("/api/scan/ghunt/status")
async def api_ghunt_status() -> Dict[str, Any]:
    return get_ghunt_status()


@app.post("/api/scan/ghunt/spiderdal")
async def api_ghunt_spiderdal(req: SpiderDalRequest) -> Dict[str, Any]:
    res = await run_spiderdal(
        url=req.url,
        package=req.package,
        fingerprint=req.fingerprint,
        strict=req.strict,
        max_rounds=req.max_rounds,
    )
    root_label = req.url or req.package or "dal-target"
    graph = build_correlation_graph(root_label, "domain", spiderdal_data=res)
    return {"data": res, "graph": graph}


@app.post("/api/scan/ghunt/email")
async def api_ghunt_email(req: GHuntQueryRequest) -> Dict[str, Any]:
    return await run_ghunt_module("email", [req.target.strip()])


@app.post("/api/scan/ghunt/gaia")
async def api_ghunt_gaia(req: GHuntQueryRequest) -> Dict[str, Any]:
    return await run_ghunt_module("gaia", [req.target.strip()])


@app.post("/api/scan/ghunt/drive")
async def api_ghunt_drive(req: GHuntQueryRequest) -> Dict[str, Any]:
    return await run_ghunt_module("drive", [req.target.strip()])


@app.post("/api/scan/ghunt/geolocate")
async def api_ghunt_geolocate(req: GHuntGeolocateRequest) -> Dict[str, Any]:
    return await run_ghunt_module("geolocate", ["-b", req.bssid.strip()])


@app.get("/api/pivot/stream")
async def api_mega_pivot_stream(
    query: str = Query(..., min_length=1, max_length=160),
    include_nsfw: bool = Query(False),
    concurrency: int = Query(35, ge=5, le=80),
    username_limit: int = Query(150, ge=20, le=1200),
) -> StreamingResponse:
    """One-click Mega Pivot: auto-detects target type & orchestrates all 4 tools in real-time via SSE."""
    q = query.strip()
    raw_settings = storage.get_settings_raw()
    proxy_url = raw_settings.get("proxy_url") or None

    is_email = bool(EMAIL_RE.fullmatch(q))
    is_phone = bool(re.fullmatch(r"[\+\d][\d\s\-\(\)]{6,20}", q))
    is_domain = bool(not is_email and not is_phone and "." in q and " " not in q)
    qtype = "email" if is_email else ("phone" if is_phone else ("domain" if is_domain else "username"))

    async def gen():
        yield _sse_format("start", {"query": q, "detected_type": qtype, "username_limit": username_limit})
        username_hits: List[Dict[str, Any]] = []
        sylva_data: Optional[Dict[str, Any]] = None
        spiderdal_data: Optional[Dict[str, Any]] = None
        phone_data: Optional[Dict[str, Any]] = None
        ghunt_data: Optional[Dict[str, Any]] = None

        if is_phone:
            phone_data = analyze_phone(q)
            yield _sse_format("phone", phone_data)
            yield _sse_format("done", {"query": q, "detected_type": qtype, "graph": {"nodes": [{"id": f"target:{q}", "label": q, "type": "target", "source": "pivot"}], "edges": []}})
            return

        if is_domain:
            dom_info = analyze_domain(q)
            yield _sse_format("domain", dom_info)
            spiderdal_data = await run_spiderdal(url=q, max_rounds=2)
            yield _sse_format("spiderdal", spiderdal_data)
            graph = build_correlation_graph(q, "domain", spiderdal_data=spiderdal_data)
            yield _sse_format("done", {"query": q, "detected_type": qtype, "graph": graph})
            return

        # For email, derive local username candidate too, and kick off Sylva + GHunt status
        uname = q.split("@", 1)[0] if is_email else q
        if is_email:
            yield _sse_format("phase", {"message": "Running GHunt email check & Sylva identity discovery..."})
            ghunt_data = await run_ghunt_module("email", [q])
            yield _sse_format("ghunt", ghunt_data)

        yield _sse_format("phase", {"message": f"Running Sylva discovery for '{q}'..."})
        sylva_task = asyncio.create_task(run_sylva_branch(q, depth=2, settings=raw_settings))

        yield _sse_format("phase", {"message": f"Scanning Sherlock + WhatsMyName for '{uname}'..."})
        async for ev, payload in stream_username_scan(
            username=uname,
            source="both",
            include_nsfw=include_nsfw,
            deduplicate=True,
            concurrency=concurrency,
            timeout=7.0,
            proxy_url=proxy_url,
            limit=username_limit,
        ):
            if ev == "result":
                if payload.get("status") == "found":
                    username_hits.append(payload)
                yield _sse_format("username_result", payload)
            elif ev == "done":
                yield _sse_format("username_done", payload)

        sylva_data = await sylva_task
        # Enrich cross-links on discovered profile URLs using Sylva's site_patterns.json!
        found_urls = [h["url"] for h in username_hits if h.get("url")]
        if found_urls:
            pat_res = await extract_site_patterns(found_urls)
            if isinstance(sylva_data, dict):
                sylva_data["patterns"] = pat_res
                if "summary" in sylva_data:
                    sylva_data["summary"]["cross_links"] = len(pat_res.get("discovered", []))

        yield _sse_format("sylva", sylva_data or {})

        # If GitHub profile had a blog domain, run SpiderDAL on it!
        gh_blog = ""
        if isinstance(sylva_data, dict):
            prof = (sylva_data.get("github") or {}).get("profile") or {}
            gh_blog = (prof.get("blog") or "").strip()
        if gh_blog and "." in gh_blog:
            yield _sse_format("phase", {"message": f"Running GHunt SpiderDAL on '{gh_blog}'..."})
            spiderdal_data = await run_spiderdal(url=gh_blog, max_rounds=1)
            yield _sse_format("spiderdal", spiderdal_data)

        graph = build_correlation_graph(
            q,
            qtype,
            username_hits=username_hits,
            sylva_data=sylva_data,
            spiderdal_data=spiderdal_data,
        )
        yield _sse_format(
            "done",
            {
                "query": q,
                "detected_type": qtype,
                "summary": {
                    "profiles_found": len(username_hits),
                    "emails_found": len(((sylva_data or {}).get("summary") or {}).get("emails_found", [])),
                    "cross_links": len(((sylva_data or {}).get("patterns") or {}).get("discovered", [])),
                    "dal_assets": len((spiderdal_data or {}).get("sites", [])) + len((spiderdal_data or {}).get("packages", [])),
                    "graph_nodes": len(graph["nodes"]),
                    "graph_edges": len(graph["edges"]),
                },
                "graph": graph,
            },
        )

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


# --- Cases CRUD & Export ---
@app.get("/api/cases")
async def api_list_cases() -> Dict[str, Any]:
    return {"cases": storage.list_cases()}


@app.post("/api/cases")
async def api_create_case(req: SaveCaseRequest) -> Dict[str, Any]:
    return storage.create_case(
        title=req.title,
        query=req.query,
        query_type=req.query_type,
        tools_used=req.tools_used,
        summary=req.summary,
        results=req.results,
        graph=req.graph,
        notes=req.notes,
    )


@app.get("/api/cases/{case_id}")
async def api_get_case(case_id: str) -> Dict[str, Any]:
    c = storage.get_case(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    return c


@app.delete("/api/cases/{case_id}")
async def api_delete_case(case_id: str) -> Dict[str, Any]:
    ok = storage.delete_case(case_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Case not found")
    return {"deleted": True, "id": case_id}


@app.get("/api/cases/{case_id}/export")
async def api_export_case(case_id: str, fmt: str = Query("json", pattern="^(json|csv|md)$")):
    c = storage.get_case(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    if fmt == "json":
        return JSONResponse(
            content=c,
            headers={"Content-Disposition": f'attachment; filename="case-{case_id}.json"'},
        )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["type", "source", "label", "url", "detail"])
        for n in (c.get("graph") or {}).get("nodes", []):
            writer.writerow([n.get("type", ""), n.get("source", ""), n.get("label", ""), n.get("url", ""), json.dumps(n.get("meta", {}))])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="case-{case_id}.csv"'},
        )
    # Markdown
    lines = [
        f"# Case: {c['title']}",
        f"- **Query:** `{c['query']}` ({c['query_type']})",
        f"- **Tools Used:** {', '.join(c['tools_used'])}",
        f"- **Created:** {c['created_at']}",
        "",
        "## Discovered Entities",
    ]
    for n in (c.get("graph") or {}).get("nodes", []):
        if n.get("type") == "target":
            continue
        url_part = f" — {n['url']}" if n.get("url") else ""
        lines.append(f"- **[{n.get('type','').upper()}]** ({n.get('source','')}) {n.get('label','')}{url_part}")
    if c.get("notes"):
        lines.extend(["", "## Notes", c["notes"]])
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="case-{case_id}.md"'},
    )


# --- Settings ---
@app.get("/api/settings")
async def api_get_settings() -> Dict[str, Any]:
    return {"settings": storage.get_settings_masked()}


@app.post("/api/settings")
async def api_update_settings(req: SettingsUpdateRequest) -> Dict[str, Any]:
    return {"settings": storage.update_settings(req.updates)}


# --- Frontend Static Serving ---
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def serve_index():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
