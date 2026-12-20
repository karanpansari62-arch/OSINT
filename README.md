# OSINT Hub — 4-in-1 Unified Mega-Repo & Dashboard

A single monorepo and local web dashboard merging four open-source OSINT projects into one unified investigation workflow:

1. **[GHunt](https://github.com/mxrch/GHunt)** (`repos/GHunt`) — Google Email, Gaia ID, Drive metadata, BSSID Geolocation, Session manager, and **SpiderDAL** (Google Digital Asset Links — works live without login)
2. **[Sherlock](https://github.com/sherlock-project/sherlock)** (`repos/sherlock`) — Username search across **481** sites (`data.json`)
3. **[Sylva](https://github.com/ppfeister/sylva)** (`repos/sylva`) — Identity discovery & recursive branching using `pgp.json` and `site_patterns.json` (GitHub profile/commits/emails/GPG, GitLab PGP, OpenPGP.org keyserver, Reddit activity, cross-platform link extraction, phone & domain parsing)
4. **[WhatsMyName](https://github.com/WebBreacher/WhatsMyName)** (`repos/WhatsMyName`) — Community username dataset with **691** sites across **21** categories (`wmn-data.json`)

> Exact upstream URLs, branches, and commit SHAs are recorded in `repos/UPSTREAM_MANIFEST.json`.

## Features in the Single Dashboard

- **Command Center (Mega Pivot):** Enter a username, email, domain, or phone number once — auto-detects target type and orchestrates Sherlock + WhatsMyName + Sylva + GHunt together via live Server-Sent Events (SSE).
- **Username Recon (1,172 total definitions):** Combined Sherlock + WhatsMyName async scanner with URL deduplication, 21-category filter, NSFW toggle, concurrency control, proxy support, live progress, and one-click Sylva cross-link extraction.
- **Sylva Identity & Branch:** GitHub profile, repos, commit author email leaks, GPG keys, GitLab/OpenPGP keyserver lookups, Reddit comments/top subreddits, phone metadata (`phonenumbers`), domain/TLD parser (`tldextract`), and `site_patterns.json` cross-link scraping.
- **GHunt Google Suite:**
  - **SpiderDAL** runs live immediately without Google login.
  - **Email / Gaia ID / Drive / Geolocate** execute the merged `repos/GHunt` CLI once you authenticate locally via `ghunt login`.
- **Interactive Identity Graph:** Pure Canvas force-directed graph connecting Targets ↔ Profiles ↔ Emails ↔ PGP Keys ↔ Subreddits ↔ Domains ↔ Android Packages. Drag nodes, inspect details, or click **Pivot on this →**.
- **Site Directory:** Search and filter all 1,172 merged Sherlock + WhatsMyName site definitions and their `known` test handles.
- **Saved Cases & Exports:** Local SQLite persistence (`data/osint_hub.db`) with one-click JSON, CSV, and Markdown export.
- **Settings & API Keys:** Local masked storage for optional GitHub, GitLab, Veriphone, IntelX, Endato keys and HTTP/SOCKS proxy URL.

## Quick Start

```bash
cd osint-hub
chmod +x scripts/setup.sh scripts/start.sh

# Start immediately (works on systems with FastAPI/Uvicorn/httpx installed)
./scripts/start.sh
```

Open **http://127.0.0.1:8787** in your browser.

### Optional: Full GHunt Login (for Email, Gaia, Drive, Geolocate)

```bash
./scripts/setup.sh
./.venv-ghunt/bin/ghunt login
```

Credentials are stored locally at `~/.malfrats/ghunt/creds.m` and are never exposed in full by the dashboard. Refresh the status in the **GHunt Google** tab afterward.

## Legal / Authorized Use

Use **OSINT Hub** strictly for authorized security research, CTFs, defensive audits, and self-checks on accounts or assets you own or have explicit permission to investigate. Respect rate limits, platform terms of service, and applicable privacy laws.
