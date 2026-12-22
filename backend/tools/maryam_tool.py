"""OWASP Maryam v2.5.2-2 OSINT & Meta-Search plugin (`repos/Maryam`).

Lightweight zero-bloat Python engine:
  - Safely parses `meta` dicts from `repos/Maryam/maryam/modules/{osint,search,iris}/`
    via `ast.parse` (never executes upstream module files or pulls heavy ML deps).
  - Explicitly excludes brute-force, piracy, and dark-web crawler modules
    (`filebrute`, `entry_points`, `piratebay`, `dark_web_crawler`, `onion_search`).
  - Live async meta-search across clean public OSINT/research APIs:
    `duckduckgo`, `wikipedia`, `arxiv`, `pubmed`, `stackoverflow`, `github`
    (reuses masked `github_token`), `reddit`, `crt`, `suggest`, `dictionary`, `rdap`.
  - Interconnects discovered URLs/domains/handles with Aquatone, XRay, Recon-ng,
    Sherlock, Sylva, and the Unified Pipeline.
"""
from __future__ import annotations

import ast
import asyncio
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

import storage

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "Maryam"
MODULES_DIR = REPO_DIR / "maryam" / "modules"

EXCLUDED_MODULES = {
    "filebrute",
    "entry_points",
    "dnsbrute",
    "tldbrute",
    "piratebay",
    "dark_web_crawler",
    "onion_search",
}

LIVE_ENGINES: List[Dict[str, str]] = [
    {"id": "duckduckgo", "label": "DuckDuckGo"},
    {"id": "wikipedia", "label": "Wikipedia"},
    {"id": "github", "label": "GitHub"},
    {"id": "reddit", "label": "Reddit"},
    {"id": "stackoverflow", "label": "StackOverflow"},
    {"id": "arxiv", "label": "arXiv"},
    {"id": "pubmed", "label": "PubMed"},
    {"id": "crt", "label": "crt.sh"},
    {"id": "suggest", "label": "Suggest"},
    {"id": "dictionary", "label": "Dictionary"},
    {"id": "rdap", "label": "RDAP (Domain)"},
]

_UA = "Mozilla/5.0 (X11; Linux x86_64) Maryam-Dossier/2.5"
_catalog_cache: Optional[List[Dict[str, Any]]] = None


def _extract_meta_ast(py_file: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
                if any(isinstance(t, ast.Name) and t.id == "meta" for t in node.targets):
                    for k_node, v_node in zip(node.value.keys, node.value.values):
                        if not isinstance(k_node, ast.Constant) or not isinstance(k_node.value, str):
                            continue
                        key = k_node.value
                        if key in ("name", "version", "description", "sources"):
                            try:
                                out[key] = ast.literal_eval(v_node)
                            except Exception:
                                pass
                    return out
    except Exception:
        pass
    return out


def get_catalog() -> List[Dict[str, Any]]:
    global _catalog_cache
    if _catalog_cache is not None:
        return _catalog_cache
    items: List[Dict[str, Any]] = []
    live_ids = {e["id"] for e in LIVE_ENGINES}
    for cat in ("osint", "search", "iris"):
        cat_dir = MODULES_DIR / cat
        if not cat_dir.is_dir():
            continue
        for f in sorted(cat_dir.glob("*.py")):
            if f.name == "__init__.py" or f.stem in EXCLUDED_MODULES:
                continue
            meta = _extract_meta_ast(f)
            desc = re.sub(r"\s+", " ", str(meta.get("description") or "")).strip()
            sources = [str(s) for s in (meta.get("sources") or ())] if isinstance(meta.get("sources"), (list, tuple)) else []
            items.append({
                "id": f.stem,
                "category": cat,
                "name": str(meta.get("name") or f.stem),
                "version": str(meta.get("version") or ""),
                "description": desc,
                "sources": sources,
                "live": f.stem in live_ids,
            })
    _catalog_cache = items
    return items


def get_meta() -> Dict[str, Any]:
    cat = get_catalog()
    by_cat: Dict[str, int] = {}
    for m in cat:
        by_cat[m["category"]] = by_cat.get(m["category"], 0) + 1
    cfg = storage.get_settings_raw()
    return {
        "repo_present": REPO_DIR.exists(),
        "version": "2.5.2-2",
        "catalog_count": len(cat),
        "by_category": by_cat,
        "excluded_count": len(EXCLUDED_MODULES),
        "live_engines": LIVE_ENGINES,
        "github_token_set": bool(cfg.get("github_token")),
    }


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


async def _run_engine(client: httpx.AsyncClient, engine: str, query: str, limit: int, gh_token: str) -> List[Dict[str, Any]]:
    q = query.strip()
    cap = max(1, min(int(limit), 20))
    results: List[Dict[str, Any]] = []
    try:
        if engine == "duckduckgo":
            r = await client.get("https://api.duckduckgo.com/", params={"q": q, "format": "json", "no_html": 1, "skip_disambig": 1})
            if r.status_code == 200:
                d = r.json()
                if d.get("AbstractText") and d.get("AbstractURL"):
                    results.append({"engine": engine, "title": d.get("Heading") or q, "url": d["AbstractURL"], "snippet": d["AbstractText"][:240]})
                for topic in (d.get("RelatedTopics") or []):
                    if isinstance(topic, dict) and topic.get("FirstURL") and topic.get("Text"):
                        results.append({"engine": engine, "title": topic["Text"][:90], "url": topic["FirstURL"], "snippet": topic["Text"][:220]})
                    if len(results) >= cap:
                        break
        elif engine == "wikipedia":
            r = await client.get("https://en.wikipedia.org/w/api.php", params={"action": "opensearch", "search": q, "limit": cap, "format": "json"})
            if r.status_code == 200:
                arr = r.json()
                if isinstance(arr, list) and len(arr) >= 4:
                    for title, desc, url in zip(arr[1], arr[2], arr[3]):
                        results.append({"engine": engine, "title": str(title), "url": str(url), "snippet": str(desc)[:220]})
        elif engine == "github":
            hdrs = {"Accept": "application/vnd.github+json"}
            if gh_token:
                hdrs["Authorization"] = f"Bearer {gh_token}"
            r = await client.get("https://api.github.com/search/repositories", params={"q": q, "per_page": cap}, headers=hdrs)
            if r.status_code == 200:
                for it in (r.json().get("items") or [])[:cap]:
                    results.append({
                        "engine": engine,
                        "title": it.get("full_name") or "",
                        "url": it.get("html_url") or "",
                        "snippet": f"★{it.get('stargazers_count', 0)} · {it.get('language') or ''} · {(it.get('description') or '')[:160]}",
                    })
        elif engine == "reddit":
            r = await client.get("https://www.reddit.com/search.json", params={"q": q, "limit": cap, "sort": "relevance"})
            if r.status_code == 200:
                children = ((r.json().get("data") or {}).get("children")) or []
                for c in children[:cap]:
                    pd = c.get("data") or {}
                    perm = pd.get("permalink") or ""
                    results.append({
                        "engine": engine,
                        "title": str(pd.get("title") or "")[:120],
                        "url": f"https://www.reddit.com{perm}" if perm else "",
                        "snippet": f"r/{pd.get('subreddit', '')} · ↑{pd.get('score', 0)} · {pd.get('num_comments', 0)} comments",
                    })
        elif engine == "stackoverflow":
            r = await client.get("https://api.stackexchange.com/2.3/search/advanced", params={"q": q, "site": "stackoverflow", "pagesize": cap, "order": "desc", "sort": "relevance"})
            if r.status_code == 200:
                for it in (r.json().get("items") or [])[:cap]:
                    results.append({
                        "engine": engine,
                        "title": str(it.get("title") or "")[:120],
                        "url": str(it.get("link") or ""),
                        "snippet": f"score:{it.get('score', 0)} · ans:{it.get('answer_count', 0)} · tags:{','.join((it.get('tags') or [])[:4])}",
                    })
        elif engine == "arxiv":
            r = await client.get("https://export.arxiv.org/api/query", params={"search_query": f"all:{q}", "start": 0, "max_results": cap})
            if r.status_code == 200:
                ns = {"a": "http://www.w3.org/2005/Atom"}
                root = ET.fromstring(r.text)
                for entry in root.findall("a:entry", ns)[:cap]:
                    title = re.sub(r"\s+", " ", (entry.findtext("a:title", "", ns) or "")).strip()
                    summ = re.sub(r"\s+", " ", (entry.findtext("a:summary", "", ns) or "")).strip()
                    link = (entry.findtext("a:id", "", ns) or "").strip()
                    results.append({"engine": engine, "title": title[:140], "url": link, "snippet": summ[:220]})
        elif engine == "pubmed":
            r = await client.get("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi", params={"db": "pubmed", "term": q, "retmax": cap, "retmode": "json"})
            if r.status_code == 200:
                ids = ((r.json().get("esearchresult") or {}).get("idlist")) or []
                if ids:
                    rs = await client.get("https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi", params={"db": "pubmed", "id": ",".join(ids), "retmode": "json"})
                    if rs.status_code == 200:
                        res_map = (rs.json().get("result") or {})
                        for pid in ids:
                            it = res_map.get(pid) or {}
                            results.append({
                                "engine": engine,
                                "title": str(it.get("title") or f"PMID {pid}")[:140],
                                "url": f"https://pubmed.ncbi.nlm.nih.gov/{pid}/",
                                "snippet": f"{it.get('fulljournalname') or ''} · {it.get('pubdate') or ''}".strip(" ·"),
                            })
        elif engine == "crt":
            dom = q.replace("https://", "").replace("http://", "").split("/", 1)[0].strip()
            r = await client.get("https://crt.sh/", params={"q": f"%.{dom}", "output": "json"})
            if r.status_code == 200:
                seen: set[str] = set()
                for row in (r.json() or []):
                    for part in str(row.get("name_value") or "").splitlines():
                        sub = part.strip().lower().lstrip("*.")
                        if sub and sub not in seen:
                            seen.add(sub)
                            results.append({"engine": engine, "title": sub, "url": f"https://{sub}", "snippet": str(row.get("issuer_name") or "")[:120]})
                            if len(results) >= cap:
                                break
                    if len(results) >= cap:
                        break
        elif engine == "suggest":
            r = await client.get("https://suggestqueries.google.com/complete/search", params={"client": "firefox", "q": q})
            if r.status_code == 200:
                arr = r.json()
                if isinstance(arr, list) and len(arr) >= 2 and isinstance(arr[1], list):
                    for s in arr[1][:cap]:
                        results.append({"engine": engine, "title": str(s), "url": "", "snippet": "autocomplete suggestion"})
        elif engine == "dictionary":
            word = q.split()[0]
            r = await client.get(f"https://api.dictionaryapi.dev/api/v2/entries/en/{word}")
            if r.status_code == 200:
                for entry in (r.json() or [])[:2]:
                    for m in (entry.get("meanings") or [])[:3]:
                        defs = m.get("definitions") or []
                        if defs:
                            results.append({
                                "engine": engine,
                                "title": f"{entry.get('word', word)} ({m.get('partOfSpeech', '')})",
                                "url": str((entry.get("sourceUrls") or [""])[0]),
                                "snippet": str(defs[0].get("definition") or "")[:220],
                            })
        elif engine == "rdap":
            dom = q.replace("https://", "").replace("http://", "").split("/", 1)[0].strip().lower()
            r = await client.get(f"https://rdap.org/domain/{dom}")
            if r.status_code == 200:
                d = r.json()
                ns = [str(n.get("ldhName") or "") for n in (d.get("nameservers") or []) if n.get("ldhName")]
                events = {e.get("eventAction"): e.get("eventDate") for e in (d.get("events") or []) if e.get("eventAction")}
                results.append({
                    "engine": engine,
                    "title": d.get("ldhName") or dom,
                    "url": f"https://{dom}",
                    "snippet": f"status:{','.join((d.get('status') or [])[:3])} · ns:{','.join(ns[:4])} · reg:{str(events.get('registration') or '')[:10]}",
                })
    except Exception:
        return []
    return results


async def run_search(
    query: str,
    engines: Optional[List[str]] = None,
    limit: int = 8,
) -> Dict[str, Any]:
    q = (query or "").strip()
    if not q:
        raise ValueError("Query is required.")
    valid_ids = {e["id"] for e in LIVE_ENGINES}
    chosen = [e for e in (engines or ["duckduckgo", "wikipedia", "github", "reddit", "stackoverflow"]) if e in valid_ids]
    if not chosen:
        chosen = ["duckduckgo", "wikipedia", "github"]

    t0 = time.monotonic()
    cfg = storage.get_settings_raw()
    gh_token = cfg.get("github_token", "")

    async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _UA}, follow_redirects=True) as client:
        batches = await asyncio.gather(*(_run_engine(client, eng, q, limit, gh_token) for eng in chosen))

    results: List[Dict[str, Any]] = []
    by_engine: Dict[str, int] = {}
    domains: set[str] = set()
    for eng, batch in zip(chosen, batches):
        by_engine[eng] = len(batch)
        for item in batch:
            results.append(item)
            h = _host_from_url(item.get("url", ""))
            if h:
                domains.add(h)

    return {
        "ok": True,
        "query": q,
        "engines": chosen,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "total_results": len(results),
        "by_engine": by_engine,
        "domains": sorted(domains)[:30],
        "results": results,
    }
