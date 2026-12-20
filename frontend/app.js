(() => {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const state = {
    overview: null,
    currentQuery: '',
    currentType: 'username',
    usernameResults: [],
    pivotResults: [],
    sylvaResult: null,
    dalResult: null,
    ghuntResult: null,
    ghuntActiveMod: 'email',
    graph: { nodes: [], edges: [] },
    pivotES: null,
    unES: null,
  };

  const VIEW_META = {
    pivot: ['Command Center', 'One target bar — auto-pivots across Sherlock, WhatsMyName, Sylva & GHunt.'],
    username: ['Username Recon', 'Live streaming scan across Sherlock (481) + WhatsMyName (691) sites.'],
    sylva: ['Sylva Identity & Branch', 'GitHub commits/emails/PGP, Reddit activity, keyservers, phone & cross-links.'],
    ghunt: ['GHunt Google Suite', 'Live SpiderDAL Digital Asset Links + Email, Gaia ID, Drive & BSSID Geolocate.'],
    graph: ['Identity Correlation Graph', 'Drag nodes, click to inspect details, or pivot directly into a discovered entity.'],
    directory: ['Site Directory', 'Browse & search every site definition merged from Sherlock and WhatsMyName.'],
    cases: ['Saved Cases', 'Local SQLite investigation history with JSON, CSV & Markdown export.'],
    settings: ['Settings & API Keys', 'Local API keys, proxy config, GHunt login guide & merged repo versions.'],
  };

  const NODE_COLORS = {
    target: '#8e2420',
    profile: '#1d5c44',
    email: '#9a5d0c',
    name: '#6e6457',
    handle: '#267356',
    pgp: '#5b326c',
    subreddit: '#b45309',
    domain: '#1e3a5f',
    android: '#a23b5e',
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg, ms = 3200) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add('hidden'), ms);
  }

  function switchView(view) {
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    const [title, sub] = VIEW_META[view] || ['OSINT Hub', ''];
    $('#pageTitle').textContent = title;
    $('#pageSubtitle').textContent = sub;
    if (view === 'graph') {
      requestAnimationFrame(() => graphEngine.resizeAndRender());
    } else if (view === 'directory') {
      loadDirectory();
    } else if (view === 'cases') {
      loadCases();
    } else if (view === 'ghunt') {
      loadGhuntStatus();
    }
  }

  $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
  $$('[data-jump]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.jump)));

  function updateGraphCount() {
    const n = state.graph.nodes.length;
    const e = state.graph.edges.length;
    $('#navGraphCount').textContent = n;
    $('#graphStatsLabel').textContent = `${n} nodes · ${e} edges`;
  }

  function mergeGraph(newGraph) {
    if (!newGraph) return;
    const nmap = new Map(state.graph.nodes.map((n) => [n.id, n]));
    (newGraph.nodes || []).forEach((n) => {
      if (!nmap.has(n.id)) nmap.set(n.id, n);
    });
    const eseen = new Set(state.graph.edges.map((e) => `${e.source}|${e.target}|${e.label}`));
    const edges = [...state.graph.edges];
    (newGraph.edges || []).forEach((e) => {
      const k = `${e.source}|${e.target}|${e.label}`;
      if (!eseen.has(k)) {
        eseen.add(k);
        edges.push(e);
      }
    });
    state.graph = { nodes: Array.from(nmap.values()), edges };
    updateGraphCount();
    graphEngine.setData(state.graph);
  }

  function setGraph(g) {
    state.graph = g || { nodes: [], edges: [] };
    updateGraphCount();
    graphEngine.setData(state.graph);
  }

  // --- Load Overview ---
  async function loadOverview() {
    try {
      const res = await fetch('/api/overview');
      const data = await res.json();
      state.overview = data;

      const ue = data.username_engine;
      $('#navSiteCount').textContent = ue.total_definitions;
      $('#kpiTotalSites').textContent = ue.total_definitions.toLocaleString();
      $('#kpiSiteBreakdown').textContent = `Sherlock (${ue.sherlock_count}) + WMN (${ue.wmn_count})`;
      $('#kpiUniqueDomains').textContent = ue.unique_domains.toLocaleString();
      $('#kpiSylva').textContent = `${data.sylva.pgp_target_count} + ${data.sylva.site_pattern_count}`;
      $('#navCasesCount').textContent = data.cases_count;

      const ghReady = data.ghunt.creds_complete;
      $('#kpiGhunt').textContent = ghReady ? 'READY' : 'DAL ONLY';
      $('#kpiGhuntSub').textContent = ghReady ? 'Full Google session loaded' : 'SpiderDAL live · Login for Email/Gaia';
      $('#navGhuntBadge').textContent = ghReady ? 'OK' : 'DAL';
      const ghPill = $('#ghuntPill');
      ghPill.classList.toggle('pill-green', ghReady);
      ghPill.classList.toggle('pill-amber', !ghReady);

      // Populate category dropdowns
      const catOpts = ['<option value="">All Categories</option>']
        .concat(ue.categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`))
        .concat(['<option value="general">general (Sherlock)</option>']);
      $('#unCategory').innerHTML = catOpts.join('');
      $('#dirCategory').innerHTML = catOpts.join('');

      // Manifest & Settings
      const mBox = $('#manifestBox');
      mBox.innerHTML = Object.entries(data.repos || {})
        .map(
          ([name, info]) => `
          <div class="intel-block">
            <h4>${esc(name)}</h4>
            <div class="muted"><a href="${esc(info.url)}" target="_blank">${esc(info.url)}</a></div>
            <div class="muted mt-sm" style="margin-top:4px">Branch: <code>${esc(info.branch)}</code> · Commit: <code>${esc((info.commit || '').slice(0, 10))}</code></div>
          </div>`
        )
        .join('');

      applySettingsUI(data.settings || {});
    } catch (e) {
      toast('Failed to load overview: ' + e.message);
    }
  }

  function applySettingsUI(s) {
    ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_key'].forEach((k) => {
      const el = $(`#st_${k}`);
      if (!el) return;
      const obj = s[k];
      el.textContent = obj && obj.set ? `(Saved: ${obj.masked})` : '';
    });
    if (s.endato_name) $('#set_endato_name').value = s.endato_name;
    if (s.proxy_url) $('#set_proxy_url').value = s.proxy_url;
  }

  // --- MEGA PIVOT ---
  function renderPivotHit(hit) {
    const box = $('#pivotHitsList');
    if (box.querySelector('.empty-state')) box.innerHTML = '';
    const srcPill = hit.source === 'sherlock' ? 'pill-cyan' : 'pill-purple';
    const item = document.createElement('div');
    item.className = 'hit-item';
    item.innerHTML = `
      <div>
        <div class="hit-title">${esc(hit.site)}</div>
        <div class="hit-meta">
          <span class="pill ${srcPill}">${esc(hit.source)}</span>
          <span>${esc(hit.category || 'general')}</span>
          <span>${hit.latency_ms}ms</span>
        </div>
      </div>
      <a class="btn btn-xs btn-ghost" href="${esc(hit.url)}" target="_blank" rel="noopener">Open ↗</a>
    `;
    box.prepend(item);
  }

  function renderIntelCard(title, html) {
    const box = $('#pivotIntelBox');
    if (box.querySelector('.empty-state')) box.innerHTML = '';
    const div = document.createElement('div');
    div.className = 'intel-block';
    div.innerHTML = `<h4>${esc(title)}</h4>${html}`;
    box.appendChild(div);
  }

  function stopPivot() {
    if (state.pivotES) {
      state.pivotES.close();
      state.pivotES = null;
    }
    $('#btnRunPivot').classList.remove('hidden');
    $('#btnStopPivot').classList.add('hidden');
  }

  $('#btnStopPivot').addEventListener('click', () => {
    stopPivot();
    $('#pivotStatus').textContent = 'Stopped by user.';
  });

  $('#btnRunPivot').addEventListener('click', () => {
    const q = $('#pivotInput').value.trim();
    if (!q) return toast('Enter a username, email, domain, or phone number.');
    stopPivot();

    state.currentQuery = q;
    state.pivotResults = [];
    state.sylvaResult = null;
    state.dalResult = null;
    state.ghuntResult = null;
    setGraph({ nodes: [], edges: [] });

    $('#pivotHitsList').innerHTML = '<div class="empty-state">Scanning...</div>';
    $('#pivotIntelBox').innerHTML = '';
    $('#pivotHitCount').textContent = '0';
    $('#pivotProgressWrap').classList.remove('hidden');
    $('#pivotProgressBar').style.width = '0%';
    $('#btnRunPivot').classList.add('hidden');
    $('#btnStopPivot').classList.remove('hidden');

    const limit = $('#pivotLimit').value;
    const nsfw = $('#pivotNsfw').checked;
    const params = new URLSearchParams({ query: q, include_nsfw: nsfw, username_limit: limit });
    const es = new EventSource(`/api/pivot/stream?${params}`);
    state.pivotES = es;

    es.addEventListener('start', (ev) => {
      const d = JSON.parse(ev.data);
      state.currentType = d.detected_type;
      $('#pivotStatus').textContent = `Detected: ${d.detected_type.toUpperCase()} — orchestrating all engines...`;
    });
    es.addEventListener('phase', (ev) => {
      const d = JSON.parse(ev.data);
      $('#pivotStatus').textContent = d.message;
    });
    es.addEventListener('username_result', (ev) => {
      const hit = JSON.parse(ev.data);
      const { scanned, total } = hit.progress || { scanned: 0, total: 1 };
      $('#pivotProgressBar').style.width = `${Math.round((scanned / Math.max(1, total)) * 100)}%`;
      if (hit.status === 'found') {
        state.pivotResults.push(hit);
        state.usernameResults.push(hit);
        $('#pivotHitCount').textContent = state.pivotResults.length;
        renderPivotHit(hit);
      }
    });
    es.addEventListener('phone', (ev) => {
      const d = JSON.parse(ev.data);
      renderIntelCard('Phone Intelligence', renderKeyValueGrid(d));
    });
    es.addEventListener('domain', (ev) => {
      const d = JSON.parse(ev.data);
      renderIntelCard('Domain Breakdown (tldextract)', renderKeyValueGrid(d));
    });
    es.addEventListener('ghunt', (ev) => {
      const d = JSON.parse(ev.data);
      state.ghuntResult = d;
      renderIntelCard('GHunt Email Module', d.ok ? `<pre>${esc(JSON.stringify(d.data || d.stdout, null, 2))}</pre>` : `<div class="muted">${esc(d.error)} — ${esc(d.action_required || '')}</div>`);
    });
    es.addEventListener('sylva', (ev) => {
      const d = JSON.parse(ev.data);
      state.sylvaResult = d;
      const sum = d.summary || {};
      const chips = [];
      (sum.emails_found || []).forEach((em) => chips.push(`<span class="chip chip-email">${esc(em)}</span>`));
      (sum.handles_found || []).forEach((h) => chips.push(`<span class="chip chip-handle">@${esc(h)}</span>`));
      renderIntelCard(
        'Sylva Identity Summary',
        `<div class="muted">GitHub Repos: <strong>${sum.github_repos || 0}</strong> · Commit Identities: <strong>${sum.commit_identities || 0}</strong> · PGP Hits: <strong>${sum.pgp_hits || 0}</strong> · Reddit: <strong>${sum.reddit_found ? 'YES' : 'No'}</strong> · Cross-Links: <strong>${sum.cross_links || 0}</strong></div>` +
          (chips.length ? `<div class="chip-list mt-sm">${chips.join('')}</div>` : '')
      );
      if (d.patterns && d.patterns.discovered && d.patterns.discovered.length) {
        renderIntelCard(
          'Extracted Cross-Links (site_patterns.json)',
          d.patterns.discovered
            .map((l) => `<div class="hit-meta"><span class="pill pill-green">${esc(l.platform)}</span> <a href="${esc(l.url)}" target="_blank">${esc(l.identifier || l.url)}</a></div>`)
            .join('')
        );
      }
    });
    es.addEventListener('spiderdal', (ev) => {
      const d = JSON.parse(ev.data);
      state.dalResult = d;
      renderIntelCard(
        'GHunt SpiderDAL (Digital Asset Links)',
        `<div class="muted">Sites: <strong>${(d.sites || []).length}</strong> · Android Packages: <strong>${(d.packages || []).length}</strong></div>` +
          (d.packages || []).slice(0, 8).map((p) => `<div class="hit-meta"><span class="pill pill-cyan">APK</span> ${esc(p.package_name)}</div>`).join('')
      );
    });
    es.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      if (d.graph) setGraph(d.graph);
      const s = d.summary || {};
      $('#pivotStatus').textContent = `Complete — ${s.profiles_found ?? state.pivotResults.length} profiles, ${s.emails_found ?? 0} emails, ${s.graph_nodes ?? state.graph.nodes.length} graph nodes.`;
      stopPivot();
      if ($('#pivotHitsList').querySelector('.empty-state')) {
        $('#pivotHitsList').innerHTML = '<div class="empty-state">No profile hits found for this target.</div>';
      }
    });
    es.onerror = () => {
      stopPivot();
      $('#pivotStatus').textContent = 'Stream ended or encountered an error.';
    };
  });

  $('#pivotInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('#btnRunPivot').click();
  });

  // --- USERNAME RECON (SHERLOCK + WHATSMYNAME) ---
  function stopUsername() {
    if (state.unES) {
      state.unES.close();
      state.unES = null;
    }
    $('#btnRunUsername').classList.remove('hidden');
    $('#btnStopUsername').classList.add('hidden');
  }

  function renderUsernameTable() {
    const sf = $('#unStatusFilter').value;
    const tf = $('#unTextFilter').value.trim().toLowerCase();
    const rows = state.usernameResults.filter((r) => {
      if (sf !== 'all' && r.status !== sf) return false;
      if (tf && !`${r.site} ${r.domain} ${r.category}`.toLowerCase().includes(tf)) return false;
      return true;
    });
    const body = $('#unResultsBody');
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching results yet.</td></tr>';
      return;
    }
    body.innerHTML = rows
      .map((r) => {
        const stPill =
          r.status === 'found'
            ? '<span class="pill pill-green">FOUND</span>'
            : r.status === 'error'
            ? `<span class="pill pill-amber">${esc(r.detail || 'ERROR')}</span>`
            : r.status === 'illegal'
            ? '<span class="pill">SKIP</span>'
            : '<span class="pill">MISS</span>';
        const srcPill = r.source === 'sherlock' ? 'pill-cyan' : 'pill-purple';
        return `<tr>
          <td>${stPill}</td>
          <td><span class="pill ${srcPill}">${esc(r.source)}</span></td>
          <td><strong>${esc(r.site)}</strong></td>
          <td class="muted">${esc(r.category || 'general')}</td>
          <td><code>${r.http_status ?? '—'}</code></td>
          <td class="muted">${r.latency_ms}ms</td>
          <td><a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a></td>
        </tr>`;
      })
      .join('');
  }

  $('#unStatusFilter').addEventListener('change', renderUsernameTable);
  $('#unTextFilter').addEventListener('input', renderUsernameTable);
  $('#btnStopUsername').addEventListener('click', stopUsername);

  $('#btnRunUsername').addEventListener('click', () => {
    const username = $('#unInput').value.trim();
    if (!username) return toast('Enter a username.');
    stopUsername();

    state.currentQuery = username;
    state.currentType = 'username';
    state.usernameResults = [];
    let found = 0, missing = 0, errors = 0;

    $('#unProgressWrap').classList.remove('hidden');
    $('#unProgressBar').style.width = '0%';
    $('#unStatFound').textContent = '0';
    $('#unStatMissing').textContent = '0';
    $('#unStatError').textContent = '0';
    $('#unStatTime').textContent = '0s';
    $('#btnRunUsername').classList.add('hidden');
    $('#btnStopUsername').classList.remove('hidden');
    renderUsernameTable();

    const params = new URLSearchParams({
      username,
      source: $('#unSource').value,
      categories: $('#unCategory').value,
      include_nsfw: $('#unNsfw').checked,
      deduplicate: $('#unDedup').checked,
      concurrency: $('#unConcurrency').value || '35',
    });
    const lim = $('#unLimit').value.trim();
    if (lim) params.set('limit', lim);

    const es = new EventSource(`/api/scan/username/stream?${params}`);
    state.unES = es;

    es.addEventListener('start', (ev) => {
      const d = JSON.parse(ev.data);
      $('#unStatScanned').textContent = `0/${d.total}`;
    });
    es.addEventListener('result', (ev) => {
      const r = JSON.parse(ev.data);
      state.usernameResults.push(r);
      if (r.status === 'found') found++;
      else if (r.status === 'error') errors++;
      else missing++;
      const { scanned, total } = r.progress || { scanned: 0, total: 1 };
      $('#unStatScanned').textContent = `${scanned}/${total}`;
      $('#unStatFound').textContent = found;
      $('#unStatMissing').textContent = missing;
      $('#unStatError').textContent = errors;
      $('#unProgressBar').style.width = `${Math.round((scanned / Math.max(1, total)) * 100)}%`;
      if (r.status === 'found' || scanned % 12 === 0 || scanned === total) renderUsernameTable();
    });
    es.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      $('#unStatTime').textContent = `${d.duration_s}s`;
      renderUsernameTable();
      // Merge found profiles into graph
      const rootId = `target:${username.toLowerCase()}`;
      const nodes = [{ id: rootId, label: username, type: 'target', source: 'username' }];
      const edges = [];
      state.usernameResults
        .filter((r) => r.status === 'found')
        .slice(0, 70)
        .forEach((h) => {
          const nid = `profile:${h.domain || h.site}:${h.source}`;
          nodes.push({ id: nid, label: h.site, type: 'profile', source: h.source, url: h.url });
          edges.push({ source: rootId, target: nid, label: `found (${h.source})` });
        });
      mergeGraph({ nodes, edges });
      stopUsername();
      toast(`Scan finished: ${d.found} profiles found in ${d.duration_s}s`);
    });
    es.onerror = () => stopUsername();
  });

  $('#btnUnExtractPatterns').addEventListener('click', async () => {
    const urls = state.usernameResults.filter((r) => r.status === 'found' && r.url).map((r) => r.url);
    if (!urls.length) return toast('Run a username scan first to extract cross-links.');
    toast(`Checking ${Math.min(urls.length, 40)} found profiles with Sylva site_patterns.json...`);
    const res = await fetch('/api/scan/sylva', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: state.currentQuery || urls[0], mode: 'patterns', urls }),
    });
    const data = await res.json();
    if (data.graph) mergeGraph(data.graph);
    const count = (data.data && data.data.discovered ? data.data.discovered.length : 0);
    toast(`Sylva extracted ${count} cross-linked accounts!`);
    if (count) {
      state.sylvaResult = data.data;
      switchView('sylva');
      renderSylvaOutput('patterns', data.data);
    }
  });

  // --- SYLVA ---
  function renderKeyValueGrid(obj) {
    if (!obj || typeof obj !== 'object') return '<div class="muted">No data</div>';
    return (
      '<div class="kv-grid">' +
      Object.entries(obj)
        .filter(([, v]) => v !== null && v !== undefined && v !== '')
        .map(
          ([k, v]) =>
            `<div class="kv-item"><div class="kv-label">${esc(k)}</div><div class="kv-val">${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)}</div></div>`
        )
        .join('') +
      '</div>'
    );
  }

  function renderSylvaGithub(gh) {
    if (!gh) return '';
    let html = `<div class="card"><h4>GitHub Intelligence</h4>`;
    if (gh.error) html += `<div class="pill pill-amber mb-sm">${esc(gh.error)}</div>`;
    if (gh.profile) {
      html += renderKeyValueGrid(gh.profile);
    }
    if (gh.emails_found && gh.emails_found.length) {
      html += `<div class="mt-sm"><strong>Discovered Emails</strong><div class="chip-list mt-sm">${gh.emails_found
        .map((e) => `<span class="chip chip-email">${esc(e)}</span>`)
        .join('')}</div></div>`;
    }
    if (gh.commit_identities && gh.commit_identities.length) {
      html += `<div class="mt-sm"><strong>Commit Author Identities (${gh.commit_identities.length})</strong><div class="table-wrap mt-sm"><table><thead><tr><th>Name</th><th>Email</th><th>Repo</th><th>Type</th></tr></thead><tbody>${gh.commit_identities
        .map(
          (c) =>
            `<tr><td>${esc(c.name)}</td><td><code>${esc(c.email)}</code></td><td class="muted">${esc(c.repo)}</td><td>${c.is_noreply ? '<span class="pill">noreply</span>' : '<span class="pill pill-amber">DIRECT</span>'}</td></tr>`
        )
        .join('')}</tbody></table></div></div>`;
    }
    if (gh.repos && gh.repos.length) {
      html += `<div class="mt-sm"><strong>Recent Repositories</strong><div class="chip-list mt-sm">${gh.repos
        .map((r) => `<a class="chip" href="${esc(r.html_url)}" target="_blank">${esc(r.name)} (${r.stars}★)</a>`)
        .join('')}</div></div>`;
    }
    html += '</div>';
    return html;
  }

  function renderSylvaReddit(rd) {
    if (!rd || rd.skipped) return '';
    let html = `<div class="card"><h4>Reddit Intelligence</h4>`;
    if (rd.error) html += `<div class="pill pill-amber mb-sm">${esc(rd.error)}</div>`;
    if (!rd.found) {
      html += `<div class="muted">No public Reddit profile found for <code>${esc(rd.username)}</code>.</div></div>`;
      return html;
    }
    if (rd.profile) html += renderKeyValueGrid(rd.profile);
    if (rd.top_subreddits && rd.top_subreddits.length) {
      html += `<div class="mt-sm"><strong>Active Subreddits</strong><div class="chip-list mt-sm">${rd.top_subreddits
        .map((s) => `<span class="chip">r/${esc(s.subreddit)} (${s.count})</span>`)
        .join('')}</div></div>`;
    }
    if (rd.recent_comments && rd.recent_comments.length) {
      html += `<div class="mt-sm stack-gap">${rd.recent_comments
        .slice(0, 5)
        .map(
          (c) =>
            `<div class="intel-block"><div class="hit-meta"><span class="pill pill-purple">r/${esc(c.subreddit)}</span><a href="${esc(c.url)}" target="_blank">Permalink ↗</a></div><div style="margin-top:4px">${esc(c.body)}</div></div>`
        )
        .join('')}</div>`;
    }
    html += '</div>';
    return html;
  }

  function renderSylvaPgp(pgp) {
    if (!pgp) return '';
    const hits = pgp.hits || [];
    return `<div class="card"><h4>PGP Keyserver Hits (${hits.length} / ${pgp.targets_checked || 0} targets)</h4>${
      hits.length
        ? hits
            .map(
              (h) =>
                `<div class="intel-block mt-sm"><div class="hit-meta"><span class="pill pill-purple">${esc(h.provider)}</span>${h.profile_url ? `<a href="${esc(h.profile_url)}" target="_blank">Open ↗</a>` : ''}</div><div class="chip-list mt-sm">${(h.emails || [])
                  .map((e) => `<span class="chip chip-email">${esc(e)}</span>`)
                  .join('') || '<span class="muted">Key found (no readable UID emails)</span>'}</div></div>`
            )
            .join('')
        : '<div class="muted">No public PGP keys matched this query.</div>'
    }</div>`;
  }

  function renderSylvaOutput(mode, d) {
    const out = $('#sylvaOutput');
    if (mode === 'github') out.innerHTML = renderSylvaGithub(d);
    else if (mode === 'reddit') out.innerHTML = renderSylvaReddit(d);
    else if (mode === 'pgp') out.innerHTML = renderSylvaPgp(d);
    else if (mode === 'phone') out.innerHTML = `<div class="card"><h4>Phone Number Intelligence</h4>${renderKeyValueGrid(d)}</div>`;
    else if (mode === 'domain') out.innerHTML = `<div class="card"><h4>Domain / TLD Parser</h4>${renderKeyValueGrid(d)}</div>`;
    else if (mode === 'patterns') {
      const links = d.discovered || [];
      out.innerHTML = `<div class="card"><h4>Extracted Cross-Platform Links (${links.length} from ${d.checked || 0} pages)</h4>${
        links.length
          ? `<div class="table-wrap mt-sm"><table><thead><tr><th>Found On</th><th>Platform</th><th>Identifier</th><th>URL</th></tr></thead><tbody>${links
              .map((l) => `<tr><td>${esc(l.source_platform)}</td><td><span class="pill pill-green">${esc(l.platform)}</span></td><td><code>${esc(l.identifier)}</code></td><td><a href="${esc(l.url)}" target="_blank">${esc(l.url)}</a></td></tr>`)
              .join('')}</tbody></table></div>`
          : '<div class="muted">No matching cross-links discovered on those pages.</div>'
      }</div>`;
    } else {
      // branch
      out.innerHTML =
        `<div class="card"><h4>Branch Summary</h4>${renderKeyValueGrid(d.summary || {})}</div>` +
        renderSylvaGithub(d.github) +
        renderSylvaPgp(d.pgp) +
        renderSylvaReddit(d.reddit);
    }
  }

  $('#btnRunSylva').addEventListener('click', async () => {
    const query = $('#sylvaInput').value.trim();
    const mode = $('#sylvaMode').value;
    if (!query) return toast('Enter a query for Sylva.');
    state.currentQuery = query;
    const btn = $('#btnRunSylva');
    btn.disabled = true;
    btn.textContent = 'Running...';
    $('#sylvaOutput').innerHTML = '<div class="card empty-state">Querying Sylva modules...</div>';
    try {
      const res = await fetch('/api/scan/sylva', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query,
          mode,
          depth: Number($('#sylvaDepth').value || 1),
          region: $('#sylvaRegion').value.trim() || 'IN',
        }),
      });
      const json = await res.json();
      state.sylvaResult = json.data;
      if (json.graph) mergeGraph(json.graph);
      renderSylvaOutput(mode, json.data);
    } catch (e) {
      $('#sylvaOutput').innerHTML = `<div class="card pill-red">Error: ${esc(e.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = 'Run Sylva';
    }
  });

  // --- GHUNT ---
  async function loadGhuntStatus() {
    const res = await fetch('/api/scan/ghunt/status');
    const st = await res.json();
    const authPill = $('#ghuntAuthPill');
    authPill.textContent = st.creds_complete ? 'Authenticated' : 'Session Needed';
    authPill.className = `pill ${st.creds_complete ? 'pill-green' : 'pill-amber'}`;

    const modHtml = (st.modules || [])
      .map(
        (m) =>
          `<div class="chip">${m.ready ? '🟢' : '🟡'} ${esc(m.name)}</div>`
      )
      .join('');
    $('#ghuntStatusBody').innerHTML = `
      <div class="chip-list">${modHtml}</div>
      <div class="muted mt-sm">
        Repo merged: <code>${st.repo_merged ? 'YES' : 'NO'}</code> ·
        Deps ready: <code>${st.deps_ready ? 'YES' : 'Missing: ' + esc(st.missing_deps.join(', '))}</code> ·
        Credentials: <code>${st.creds_complete ? 'LOADED' : 'Not configured (' + esc(st.creds_path) + ')'}</code>
      </div>
    `;
  }
  $('#btnRefreshGhunt').addEventListener('click', loadGhuntStatus);

  const GHUNT_LABELS = {
    email: ['Target Google Email Address', 'target@gmail.com'],
    gaia: ['Target Gaia ID', '1049823489023489023'],
    drive: ['Google Drive File or Folder ID', '1N__vVu4c9fCt4EHxfthUNzVOs_tp8l6tHcMBnpOZv_M'],
    geolocate: ['Wi-Fi BSSID (MAC Address)', '30:86:2d:c4:29:d0'],
  };

  $$('#ghuntTabs .tab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#ghuntTabs .tab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      state.ghuntActiveMod = t.dataset.ghuntMod;
      const [lbl, ph] = GHUNT_LABELS[state.ghuntActiveMod];
      $('#ghuntInputLabel').textContent = lbl;
      $('#ghuntInput').placeholder = ph;
    });
  });

  $('#btnRunDal').addEventListener('click', async () => {
    const url = $('#dalUrl').value.trim() || null;
    const pkg = $('#dalPkg').value.trim() || null;
    const fp = $('#dalFp').value.trim() || null;
    if (!url && !(pkg && fp)) return toast('Enter a domain/URL OR both Android package & SHA256 fingerprint.');
    $('#dalOutput').innerHTML = '<div class="muted">Spidering Google Digital Asset Links...</div>';
    try {
      const res = await fetch('/api/scan/ghunt/spiderdal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, package: pkg, fingerprint: fp, strict: $('#dalStrict').checked }),
      });
      const json = await res.json();
      const d = json.data || {};
      state.dalResult = d;
      if (json.graph) mergeGraph(json.graph);
      if (d.error) {
        $('#dalOutput').innerHTML = `<div class="pill pill-red">${esc(d.error)}</div>`;
        return;
      }
      const sites = d.sites || [];
      const pkgs = d.packages || [];
      $('#dalOutput').innerHTML = `
        <div class="muted">Scanned <strong>${d.total_scanned}</strong> assets across <strong>${d.rounds}</strong> rounds → <strong>${sites.length}</strong> sites, <strong>${pkgs.length}</strong> Android apps.</div>
        ${sites.length ? `<div class="chip-list mt-sm">${sites.map((s) => `<a class="chip" href="${esc(s.site)}" target="_blank">${esc(s.site)}</a>`).join('')}</div>` : ''}
        ${pkgs.length ? `<div class="stack-gap mt-sm">${pkgs.map((p) => `<div class="intel-block"><strong>${esc(p.package_name)}</strong><div class="muted" style="word-break:break-all;font-family:var(--mono);font-size:11px">${esc(p.fingerprint)}</div></div>`).join('')}</div>` : ''}
      `;
    } catch (e) {
      $('#dalOutput').innerHTML = `<div class="pill pill-red">${esc(e.message)}</div>`;
    }
  });

  $('#btnRunGhuntMod').addEventListener('click', async () => {
    const val = $('#ghuntInput').value.trim();
    if (!val) return toast('Enter a target value.');
    const mod = state.ghuntActiveMod;
    const payload = mod === 'geolocate' ? { bssid: val } : { target: val };
    $('#ghuntModOutput').innerHTML = '<div class="muted">Executing GHunt...</div>';
    try {
      const res = await fetch(`/api/scan/ghunt/${mod}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const d = await res.json();
      state.ghuntResult = d;
      if (d.ok) {
        $('#ghuntModOutput').innerHTML = `<pre>${esc(JSON.stringify(d.data || d.stdout, null, 2))}</pre>`;
      } else {
        $('#ghuntModOutput').innerHTML = `
          <div class="info-box">
            <strong>${esc(d.error || 'GHunt failed')}</strong>
            <div class="muted mt-sm">${esc(d.action_required || d.stderr || '')}</div>
          </div>`;
      }
    } catch (e) {
      $('#ghuntModOutput').innerHTML = `<div class="pill pill-red">${esc(e.message)}</div>`;
    }
  });

  // --- SITE DIRECTORY ---
  let dirTimer = null;
  async function loadDirectory() {
    const params = new URLSearchParams({
      source: $('#dirSource').value,
      category: $('#dirCategory').value,
      search: $('#dirSearch').value.trim(),
      limit: '150',
    });
    const res = await fetch(`/api/sites?${params}`);
    const d = await res.json();
    $('#dirTotalLabel').textContent = `Showing ${d.items.length} of ${d.total.toLocaleString()} definitions`;
    $('#dirBody').innerHTML = d.items
      .map(
        (s) => `<tr>
          <td><span class="pill ${s.source === 'sherlock' ? 'pill-cyan' : 'pill-purple'}">${esc(s.source)}</span></td>
          <td><strong>${esc(s.name)}</strong></td>
          <td class="muted">${esc(s.domain)}</td>
          <td>${esc(s.category)}</td>
          <td><code>${esc((s.known || []).slice(0, 2).join(', ') || '—')}</code></td>
          <td>${s.is_nsfw ? '<span class="pill pill-red">NSFW</span>' : s.valid ? '<span class="pill pill-green">Active</span>' : '<span class="pill">Archived</span>'}</td>
        </tr>`
      )
      .join('');
  }
  $('#dirSearch').addEventListener('input', () => {
    clearTimeout(dirTimer);
    dirTimer = setTimeout(loadDirectory, 200);
  });
  $('#dirSource').addEventListener('change', loadDirectory);
  $('#dirCategory').addEventListener('change', loadDirectory);

  // --- CASES & EXPORTS ---
  async function loadCases() {
    const res = await fetch('/api/cases');
    const d = await res.json();
    const list = d.cases || [];
    $('#navCasesCount').textContent = list.length;
    if (!list.length) {
      $('#casesList').innerHTML = '<div class="empty-state">No saved cases yet.</div>';
      return;
    }
    $('#casesList').innerHTML = list
      .map(
        (c) => `
        <div class="case-card">
          <div>
            <div class="hit-title">${esc(c.title)}</div>
            <div class="hit-meta">
              <span class="pill pill-cyan">${esc(c.query_type)}</span>
              <code>${esc(c.query)}</code>
              <span>${esc((c.created_at || '').slice(0, 19).replace('T', ' '))}</span>
            </div>
          </div>
          <div class="filter-row">
            <button class="btn btn-xs btn-ghost" onclick="window._loadCase('${c.id}')">Load</button>
            <a class="btn btn-xs btn-ghost" href="/api/cases/${c.id}/export?fmt=json">JSON</a>
            <a class="btn btn-xs btn-ghost" href="/api/cases/${c.id}/export?fmt=csv">CSV</a>
            <a class="btn btn-xs btn-ghost" href="/api/cases/${c.id}/export?fmt=md">MD</a>
            <button class="btn btn-xs btn-danger" onclick="window._delCase('${c.id}')">Delete</button>
          </div>
        </div>`
      )
      .join('');
  }

  window._loadCase = async (id) => {
    const res = await fetch(`/api/cases/${id}`);
    const c = await res.json();
    state.currentQuery = c.query;
    state.currentType = c.query_type;
    if (c.graph) setGraph(c.graph);
    if (c.results && c.results.usernameResults) {
      state.usernameResults = c.results.usernameResults;
      renderUsernameTable();
    }
    toast(`Loaded case "${c.title}" (${state.graph.nodes.length} nodes)`);
    switchView('graph');
  };

  window._delCase = async (id) => {
    await fetch(`/api/cases/${id}`, { method: 'DELETE' });
    toast('Case deleted.');
    loadCases();
  };

  $('#btnRefreshCases').addEventListener('click', loadCases);

  $('#btnSaveCase').addEventListener('click', async () => {
    if (!state.currentQuery && !state.graph.nodes.length) {
      return toast('Run a scan first before saving a case.');
    }
    const title = `${state.currentQuery || 'Investigation'} (${new Date().toLocaleDateString()})`;
    const res = await fetch('/api/cases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title,
        query: state.currentQuery || 'manual',
        query_type: state.currentType,
        tools_used: ['sherlock', 'wmn', 'sylva', 'ghunt'],
        summary: { nodes: state.graph.nodes.length, edges: state.graph.edges.length },
        results: {
          usernameResults: state.usernameResults.filter((r) => r.status === 'found'),
          sylva: state.sylvaResult,
          spiderdal: state.dalResult,
        },
        graph: state.graph,
      }),
    });
    const saved = await res.json();
    toast(`Saved case #${saved.id}`);
    loadCases();
  });

  function downloadFile(name, content, type) {
    const blob = new Blob([content], { type });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
  }

  $('#btnExportJson').addEventListener('click', () => {
    const payload = {
      query: state.currentQuery,
      graph: state.graph,
      found_profiles: state.usernameResults.filter((r) => r.status === 'found'),
      sylva: state.sylvaResult,
      spiderdal: state.dalResult,
      ghunt: state.ghuntResult,
    };
    downloadFile(`osint-${state.currentQuery || 'export'}.json`, JSON.stringify(payload, null, 2), 'application/json');
  });

  $('#btnExportCsv').addEventListener('click', () => {
    const lines = ['type,source,label,url'];
    state.graph.nodes.forEach((n) => {
      const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      lines.push([q(n.type), q(n.source), q(n.label), q(n.url)].join(','));
    });
    downloadFile(`osint-${state.currentQuery || 'export'}.csv`, lines.join('\n'), 'text/csv');
  });

  // --- SETTINGS ---
  $('#btnSaveSettings').addEventListener('click', async () => {
    const keys = ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_name', 'endato_key', 'proxy_url'];
    const updates = {};
    keys.forEach((k) => {
      const v = $(`#set_${k}`).value.trim();
      if (v) updates[k] = v;
    });
    if (!Object.keys(updates).length) return toast('Enter a value to update.');
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updates }),
    });
    const d = await res.json();
    applySettingsUI(d.settings || {});
    ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_key'].forEach((k) => ($(`#set_${k}`).value = ''));
    toast('Settings saved locally.');
  });

  // --- INTERACTIVE FORCE-DIRECTED GRAPH (PURE CANVAS) ---
  const graphEngine = (() => {
    const canvas = $('#graphCanvas');
    const ctx = canvas.getContext('2d');
    let nodes = [];
    let edges = [];
    let dragging = null;
    let selected = null;
    let raf = null;
    let ticks = 0;

    function sizeCanvas() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const w = Math.max(400, rect.width || 900);
      const h = Math.max(380, rect.height || 580);
      canvas.width = w * devicePixelRatio;
      canvas.height = h * devicePixelRatio;
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
      return { w, h };
    }

    function layoutReset() {
      const { w, h } = sizeCanvas();
      const cx = w / 2, cy = h / 2;
      nodes.forEach((n, i) => {
        if (n.type === 'target') {
          n.x = cx; n.y = cy; n.vx = 0; n.vy = 0; n.r = 19;
        } else {
          const ang = (i / Math.max(1, nodes.length - 1)) * Math.PI * 2;
          const rad = 110 + (i % 4) * 48;
          n.x = cx + Math.cos(ang) * rad;
          n.y = cy + Math.sin(ang) * rad;
          n.vx = 0; n.vy = 0;
          n.r = n.type === 'email' || n.type === 'pgp' ? 11 : 9;
        }
      });
      ticks = 220;
      startLoop();
    }

    function setData(g) {
      const prev = new Map(nodes.map((n) => [n.id, n]));
      nodes = (g.nodes || []).map((n) => {
        const old = prev.get(n.id);
        return old ? { ...n, x: old.x, y: old.y, vx: 0, vy: 0, r: old.r } : { ...n, x: 450, y: 290, vx: 0, vy: 0, r: n.type === 'target' ? 19 : 9 };
      });
      const nMap = new Map(nodes.map((n) => [n.id, n]));
      edges = (g.edges || []).map((e) => ({ ...e, s: nMap.get(e.source), t: nMap.get(e.target) })).filter((e) => e.s && e.t);
      layoutReset();
    }

    function step() {
      const w = canvas.width / devicePixelRatio;
      const h = canvas.height / devicePixelRatio;
      const cx = w / 2, cy = h / 2;

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          let d2 = dx * dx + dy * dy + 1;
          let f = 1400 / d2;
          let fx = (dx / Math.sqrt(d2)) * f;
          let fy = (dy / Math.sqrt(d2)) * f;
          if (a !== dragging) { a.vx -= fx; a.vy -= fy; }
          if (b !== dragging) { b.vx += fx; b.vy += fy; }
        }
      }

      edges.forEach((e) => {
        let dx = e.t.x - e.s.x, dy = e.t.y - e.s.y;
        let dist = Math.sqrt(dx * dx + dy * dy) || 1;
        let targetLen = e.s.type === 'target' ? 150 : 95;
        let f = (dist - targetLen) * 0.035;
        let fx = (dx / dist) * f, fy = (dy / dist) * f;
        if (e.s !== dragging) { e.s.vx += fx; e.s.vy += fy; }
        if (e.t !== dragging) { e.t.vx -= fx; e.t.vy -= fy; }
      });

      nodes.forEach((n) => {
        if (n === dragging) return;
        n.vx += (cx - n.x) * 0.0025;
        n.vy += (cy - n.y) * 0.0025;
        n.vx *= 0.84; n.vy *= 0.84;
        n.x = Math.max(24, Math.min(w - 24, n.x + n.vx));
        n.y = Math.max(24, Math.min(h - 24, n.y + n.vy));
      });
    }

    function draw() {
      const w = canvas.width / devicePixelRatio;
      const h = canvas.height / devicePixelRatio;
      ctx.clearRect(0, 0, w, h);

      if (!nodes.length) {
        ctx.fillStyle = '#6e6457';
        ctx.font = 'italic 14px Georgia, serif';
        ctx.textAlign = 'center';
        ctx.fillText('Run a Mega Pivot, Username Scan, Sylva, or SpiderDAL to map correlated entities on this sheet.', w / 2, h / 2);
        return;
      }

      // Edges — warm graphite ink lines
      edges.forEach((e) => {
        const hi = selected && (e.s === selected || e.t === selected);
        ctx.lineWidth = hi ? 1.8 : 1.05;
        ctx.strokeStyle = hi ? 'rgba(142, 36, 32, 0.78)' : 'rgba(84, 70, 54, 0.28)';
        ctx.beginPath();
        ctx.moveTo(e.s.x, e.s.y);
        ctx.lineTo(e.t.x, e.t.y);
        ctx.stroke();
      });

      // Nodes — stamped archival ink pins
      ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
      ctx.textAlign = 'center';
      nodes.forEach((n) => {
        const col = NODE_COLORS[n.type] || '#6e6457';
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = col;
        ctx.shadowColor = 'rgba(42, 30, 18, 0.25)';
        ctx.shadowBlur = selected === n ? 10 : 5;
        ctx.shadowOffsetY = 2;
        ctx.fill();
        ctx.shadowBlur = 0;
        ctx.shadowOffsetY = 0;
        ctx.strokeStyle = selected === n ? '#1c1814' : '#fffdf8';
        ctx.lineWidth = selected === n ? 2.6 : 2;
        ctx.stroke();

        const lbl = n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label;
        ctx.lineWidth = 3;
        ctx.strokeStyle = 'rgba(251, 248, 241, 0.92)';
        ctx.strokeText(lbl, n.x, n.y + n.r + 14);
        ctx.fillStyle = n.type === 'target' ? '#1c1814' : '#3a332b';
        ctx.fillText(lbl, n.x, n.y + n.r + 14);
      });
    }

    function startLoop() {
      cancelAnimationFrame(raf);
      const loop = () => {
        if (ticks > 0 || dragging) {
          step();
          ticks--;
        }
        draw();
        if (ticks > 0 || dragging) raf = requestAnimationFrame(loop);
      };
      raf = requestAnimationFrame(loop);
    }

    function pick(mx, my) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        if (Math.hypot(mx - n.x, my - n.y) <= n.r + 6) return n;
      }
      return null;
    }

    function showInspector(n) {
      const insp = $('#graphInspector');
      if (!n) {
        insp.classList.add('hidden');
        return;
      }
      insp.classList.remove('hidden');
      insp.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <span class="pill pill-cyan">${esc(n.type.toUpperCase())}</span>
          <span class="muted">${esc(n.source)}</span>
        </div>
        <div style="font-weight:700;margin:6px 0;word-break:break-word">${esc(n.label)}</div>
        ${n.url ? `<div class="mb-sm"><a href="${esc(n.url)}" target="_blank" rel="noopener">Open URL ↗</a></div>` : ''}
        <button class="btn btn-xs btn-primary" id="btnPivotNode">Pivot on this →</button>
      `;
      $('#btnPivotNode').onclick = () => {
        $('#pivotInput').value = n.label.replace(/^(GitHub @|Reddit u\/|PGP )/, '');
        switchView('pivot');
        $('#btnRunPivot').click();
      };
    }

    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const hit = pick(e.clientX - rect.left, e.clientY - rect.top);
      dragging = hit;
      selected = hit;
      showInspector(hit);
      if (hit) startLoop();
      else draw();
    });
    window.addEventListener('mousemove', (e) => {
      if (!dragging) return;
      const rect = canvas.getBoundingClientRect();
      dragging.x = e.clientX - rect.left;
      dragging.y = e.clientY - rect.top;
      ticks = Math.max(ticks, 30);
      draw();
    });
    window.addEventListener('mouseup', () => {
      dragging = null;
    });
    window.addEventListener('resize', () => {
      if ($('#view-graph').classList.contains('active')) {
        sizeCanvas();
        draw();
      }
    });

    return {
      setData,
      resizeAndRender: () => {
        sizeCanvas();
        draw();
      },
      relayout: layoutReset,
    };
  })();

  $('#btnRelayoutGraph').addEventListener('click', () => graphEngine.relayout());
  $('#btnClearGraph').addEventListener('click', () => setGraph({ nodes: [], edges: [] }));

  // Boot
  loadOverview();
})();
