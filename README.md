# GHunt Dossier — Web UI & Backend for mxrch/GHunt

Dedicated local web dashboard and FastAPI backend built strictly around **[mxrch/GHunt](https://github.com/mxrch/GHunt)** (`2.3.4 Spider Edition`).

Included upstream repos: `repos/GHunt`, `repos/sherlock`, `repos/sylva`, `repos/WhatsMyName`, `repos/check-if-email-exists`, `repos/disposable-email-domains`, `repos/burner-email-providers`, `repos/aquatone`, `repos/recon-ng`, `repos/xray`, `repos/dnsrecon`, `repos/fierce-domain-scanner`, `repos/Bluto`, `repos/Maryam`, `repos/theHarvester`, `repos/gdns`, `repos/phoneinfoga`, `repos/CheatSheetSeries`, `repos/Awesome-Hacking`, and `repos/Kraken` (each available on its own dedicated page + interconnected inside Auto Case Desk).

## Included GHunt Modules (6 / 6)

1. **Email Lookup (`ghunt email`)** — Profile photo, cover photo, last edit timestamp, Gaia ID, user types, Chat (`dynamiteData`), Google+ extended data, activated Google services, Play Games, Maps stats & public Google Calendar events.
2. **Gaia ID Lookup (`ghunt gaia`)** — Direct lookup via numeric Gaia ID with full profile & Maps data.
3. **Drive Metadata (`ghunt drive`)** — Accepts full Google Drive URLs or file/folder IDs; extracts metadata, MD5 checksum, link-sharing roles, source app, users grouped by role (owner/writer/commenter/reader), comments & capabilities.
4. **BSSID Geolocation (`ghunt geolocate`)** — Single Wi-Fi MAC (`-b`) or raw Google Geolocation API JSON batch body (`-f`) with coordinates, accuracy, reverse-geocoded address, and Google Maps/OSM links.
5. **SpiderDAL (`ghunt spiderdal`)** — Live recursive Digital Asset Links mapper (works **without** Google login) with an interactive drafting-grid relationship graph.
6. **Session / Login Manager (`ghunt login`)** — Live local status check for `~/.malfrats/ghunt/creds.m` (never exposes tokens or cookies).
7. **Sherlock (`recon` plugin)** — Live async SSE username scanner using `repos/sherlock/sherlock_project/resources/data.json` with NSFW toggle, site limit, live filters, Save & JSON export.
8. **Sylva (`recon` plugin)** — Identity discovery & branching using `repos/sylva/src/sylva/data/{pgp.json,site_patterns.json}`: Branch (depth 1/2), GitHub (profile/repos/commit leaks/GPG), Reddit (profile/subreddits/comments), PGP keyservers (GitHub/GitLab/OpenPGP.org), Phone (`phonenumbers` + optional Veriphone), Domain (`tldextract`), Site Pattern cross-link scraper & masked optional API keys.
9. **WhatsMyName (`recon` plugin)** — Live async SSE username scanner & searchable site directory using `repos/WhatsMyName/wmn-data.json` (**691** sites across **21** categories) with NSFW toggle, category filter, Save & JSON export.
10. **Email Check (`recon` plugin — Reacher `check-if-email-exists`)** — Uses `roles.txt`, `b2c.txt`, merged **`disposable-email-domains` + `burner-email-providers`** blocklist (subdomain matching + per-source attribution) across Email Check, Sylva, and the Unified Pipeline. Includes Single, Bulk, and searchable Blocklist tabs.
11. **Aquatone (`web` plugin)** — Visual HTTP/HTTPS flyover using `repos/aquatone` official port presets (`small`/`medium`/`large`/`xlarge`), **1,109** Wappalyzer tech fingerprints, subdomain takeover detection, DNS IPs/CNAME, security headers, and live headless **Chromium** screenshots — interconnected with the Unified Pipeline & `Auto-Chain`.
12. **Recon-ng (`framework` plugin)** — Real `~/.recon-ng/workspaces/<ws>/data.db` workspace manager (14 official tables), `recon-cli` module runner, masked keys status, and **one-click `Sync → Recon-ng`** directly from the Unified Pipeline!
13. **XRay (`web` plugin — `evilsocket/xray` v1.0.0b, legacy upstream)** — Uses official `repos/xray/wordlists/*.lst` (`top1mil-5000`, `top1mil-20000`, `top1mil`, `default`, `all` — 489,829 lines), passive `crt.sh`, optional masked **Shodan** & **ViewDNS** API keys, HTTP/TLS/SAN/CHAOS/banner grabbers (only on Shodan-reported ports, no port scanning), live SSE streaming, and direct **`→ Aquatone`** & **`Sync → Recon-ng`** pivots!
14. **DNSRecon (`web` plugin — `darkoperator/dnsrecon` 1.6.3)** — Wraps `/usr/bin/dnsrecon` with official `repos/dnsrecon/dnsrecon/data/*.txt` dictionaries (**141,518 lines**), all 12 scan types (`std`, `crt`, `axfr`, `srv`, `caa`, `brt`, `rvl`, `bing`, `yand`, `snoop`, `tld`, `zonewalk`), `std` flags (AXFR/SPF/`crt.sh`/Whois/DNSSEC/Shodan via `SHODAN_API_KEY` env var), type filter chips, and pivots to **XRay**, **Aquatone**, **Recon-ng**, and the **Unified Pipeline**!
15. **Fierce (`web` plugin — `davidpepper/fierce-domain-scanner`)** — Combines the official `repos/fierce-domain-scanner/hosts.txt` (**1,917 hosts**) with `/usr/bin/fierce` for NS/SOA, zone transfer check, wildcard detection, subdomain DNS lookup, reverse DNS sweep (`--traverse` / `--wide`), and pivots to **DNSRecon**, **XRay**, **Aquatone**, **Recon-ng**, and the **Unified Pipeline**!
16. **Bluto (`web` plugin — `darryllane/Bluto` v2.4.17, legacy Python 2 upstream)** — Rebuilt cleanly in Python 3 (`dnspython`) using `repos/Bluto/Bluto/doc/` wordlists (`top20k`: 19,982, `lots-of-spinach`: 208,005, `sub_interest`: 34 labels): MX/NS, AXFR check, wildcard filtering, passive `crt.sh`, optional masked **Hunter.io** & **HIBP v3** keys, shared disposable tagging, and pivots to **Email Check**, **Aquatone**, **Recon-ng**, and the **Unified Pipeline**!
17. **OWASP Maryam (`framework` plugin — `saeeddhqan/Maryam` v2.5.2-2)** — Zero-bloat meta-search engine across **11 live public APIs** (`duckduckgo`, `wikipedia`, `github` reusing masked `github_token`, `reddit`, `stackoverflow`, `arxiv`, `pubmed`, `crt.sh`, `suggest`, `dictionary`, `rdap`), AST-parsed safe catalog (`osint`, `search`, `iris`, excluding brute/piracy/dark-web modules), and **`Sync → Recon-ng`** pivot!
18. **theHarvester (`recon` plugin — `laramies/theHarvester` 4.11.1)** — Wraps `/usr/bin/theHarvester` across all **55 official sources** (free no-key sources prioritized), structured JSON output, `-r`/`-n`/`-t`/`-s` flags, shared disposable email tagging (`[TEMP]`), and pivots to **Email Check**, **GHunt**, **Aquatone**, **Recon-ng**, and the **Unified Pipeline**!
19. **gDNS (DoH) (`web` plugin — `hrbrmstr/gdns`)** — Python port for **Google** & **Cloudflare DNS-over-HTTPS** (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `SRV`, `CAA`, `DS`, `DNSKEY`, `ANY`), automatic IP→reverse PTR conversion, bulk lookups (up to 50), DNSSEC `AD`/`CD` flags, EDNS client subnet, and pivots to **Aquatone** & **Recon-ng**!
20. **PhoneInfoga (`recon` plugin — `sundowndev/phoneinfoga` 2.11.0)** — Wraps `/usr/local/bin/phoneinfoga` automatically inside the Auto Case Desk for every phone number clue: local/E.164/international formats, country, optional OVH lookup, and grouped Google dork links (`Social media`, `Disposable providers`, `Reputation`, `Individuals`, `General`).
21. **OWASP Cheat Sheet Series (`Guides` tab — `OWASP/CheatSheetSeries`)** — Searchable local reader for all **145 official defensive secure-coding & remediation cheat sheets** (CSP, HSTS, Auth, XSS/SQLi prevention, TLS, Docker, API security, etc.).
22. **Awesome Security Directory (`Guides → Resource Directory` — `Hack-with-Github/Awesome-Hacking`)** — Read-only searchable directory of curated OSINT, AppSec, DevSecOps, detection engineering, forensics, threat-intel, and educational links (payload/exploit/cracking entries excluded).
23. **Email/Domain Hygiene Grader (`web` plugin — Auto-wired on `domain` & `email` clues)** — Audits **SPF**, **DMARC**, **DKIM**, **TLS expiry/protocol**, and **HTTP Security Headers** (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), calculates an **`A+` to `F` grade (`0–100`)**, and links every weak/missing check straight to its matching local **OWASP Cheat Sheet**!
24. **EXIF / PDF Metadata Extractor (`Photo / PDF` drag-and-drop on Auto Case Desk)** — 100% local extraction via `/usr/bin/exiftool` (+ `pypdf` fallback): camera, lens, timestamps, PDF author/creator/pages, `SHA-256`/`MD5`, plus **GPS coordinate extraction → embedded OpenStreetMap map preview**, reverse-geocode, and **`Scan Coords →`** auto-chain!
25. **Standalone Report Exports (`HTML`, `MD`, `CSV`, `JSON`, `Print / PDF`)** — Instant client-side offline exports directly from the topbar: self-contained Swiss-paper static HTML, structured Markdown dossier, and RFC-4180 CSV spreadsheet.
26. **Kraken Survey (`web` plugin — `Sw4mpf0x/Kraken`)** — Modern SQLite + FastAPI + headless Chromium web interface survey desk: review workflow (`unchecked`/`in_progress`/`reviewed`/`flagged`), editable tags & notes per host, project grouping, Aquatone import, and Markdown report export (legacy Django/MySQL/PhantomJS tarballs omitted).

Plus: **Saved Dossiers** archive stored locally in SQLite (`data/ghunt_dossier.db`) with **JSON / CSV / Markdown** export.

## Quick Start

```bash
cd /home/karan/Projects/osint
chmod +x scripts/setup.sh scripts/start.sh
./scripts/start.sh
```

Open **http://127.0.0.1:8787** in your browser.

### Authenticate GHunt (required for Email, Gaia, Drive, Geolocate)

```bash
ghunt login
```

To clear saved credentials:

```bash
ghunt login --clean
```

## Legal / Authorized Use

Use strictly for authorized security research, CTFs, defensive audits, and accounts/assets you own or have explicit permission to inspect.
