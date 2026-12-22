(() => {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const state = {
    status: null,
    tools: [],
    categories: [],
    activeCategory: 'all',
    activeDynamicTool: null,
    lastModule: null,
    lastTarget: '',
    lastResult: null,
    lastGraph: { nodes: [], edges: [] },
  };

  const VIEW_META = {
    overview: 'Auto Case Desk',
    phoneinfoga: 'PhoneInfoga',
    hygiene: 'Hygiene Grader',
    kraken: 'Kraken Survey',
    metadata: 'EXIF / Metadata',
    email: 'Email',
    gaia: 'Gaia ID',
    drive: 'Drive',
    geolocate: 'BSSID',
    spiderdal: 'SpiderDAL',
    sherlock: 'Sherlock',
    sylva: 'Sylva',
    wmn: 'WhatsMyName',
    email_verify: 'Email Check',
    theharvester: 'theHarvester',
    aquatone: 'Aquatone',
    xray: 'XRay',
    dnsrecon: 'DNSRecon',
    fierce: 'Fierce',
    bluto: 'Bluto',
    gdns: 'gDNS (DoH)',
    recon_ng: 'Recon-ng',
    maryam: 'Maryam',
    guides: 'OWASP Guides',
    settings: 'Settings',
    session: 'Session',
    dossiers: 'Saved',
    dynamic: 'Tool',
  };

  const NODE_COLORS = {
    target: '#9e2a2b',
    site: '#1d3557',
    package: '#7f2b4b',
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg, ms = 2400) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add('hidden'), ms);
  }

  window._copyText = async (txt) => {
    try {
      await navigator.clipboard.writeText(txt);
      toast('COPIED');
    } catch {
      toast('COPY FAILED');
    }
  };

  function switchView(view, titleOverride = '') {
    $$('.nav-item, .top-nav-btn').forEach((b) => {
      const match = b.dataset.view === view && (!state.activeDynamicTool || b.dataset.toolId === state.activeDynamicTool.id);
      b.classList.toggle('active', view === 'dynamic' ? match : b.dataset.view === view && !b.dataset.toolId);
    });
    $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    $('#pageTitle').textContent = titleOverride || VIEW_META[view] || 'GHUNT';
    if (view === 'spiderdal') requestAnimationFrame(() => dalGraph.resizeAndRender());
    if (view === 'sherlock') loadSherlockStats();
    if (view === 'sylva') loadSylvaMeta();
    if (view === 'wmn') loadWmnStats();
    if (view === 'email_verify') loadEvMeta();
    if (view === 'theharvester') loadThMeta();
    if (view === 'aquatone') loadAqMeta();
    if (view === 'xray') loadXrayMeta();
    if (view === 'dnsrecon') loadDrMeta();
    if (view === 'fierce') loadFiMeta();
    if (view === 'bluto') loadBlMeta();
    if (view === 'gdns') loadGdMeta();
    if (view === 'recon_ng') loadRnMeta();
    if (view === 'maryam') loadMyMeta();
    if (view === 'guides') loadOwaspGuides();
    if (view === 'phoneinfoga') loadPiMeta();
    if (view === 'kraken') loadKrakenView();
    if (view === 'settings') loadSettingsView();
    if (view === 'dossiers') loadDossiers();
    if (view === 'session') loadStatus();
  }

  function openTool(tool) {
    if (!tool) return;
    if (tool.builtin_view) {
      state.activeDynamicTool = null;
      switchView(tool.id, tool.name);
      return;
    }
    state.activeDynamicTool = tool;
    const fields = tool.fields && tool.fields.length ? tool.fields : [{ name: 'target', label: 'Target', placeholder: tool.placeholder || 'Input' }];
    const wrap = $('#dynamicFormWrap');
    wrap.innerHTML = `
      <form id="dynToolForm" class="dispatch-row ${fields.length === 1 ? 'dispatch-row-2' : ''}" style="${fields.length > 1 ? `grid-template-columns:repeat(${Math.min(fields.length, 3)},1fr) auto;` : ''}">
        ${fields.map((f) => `<input class="input input-lg" name="${esc(f.name)}" placeholder="${esc(f.placeholder || f.label || f.name)}" />`).join('')}
        <button class="btn btn-primary btn-lg" type="submit">Run</button>
      </form>`;
    $('#dynamicOutput').innerHTML = '';
    $('#dynToolForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.currentTarget);
      const payload = {};
      fd.forEach((v, k) => { payload[k] = String(v).trim(); });
      const targetLabel = payload.target || payload.url || payload.domain || Object.values(payload)[0] || tool.id;
      const btn = ev.currentTarget.querySelector('button[type="submit"]');
      btn.disabled = true; btn.textContent = '...';
      try {
        const r = await fetch(tool.endpoint, {
          method: tool.method || 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await r.json();
        state.lastModule = tool.id; state.lastTarget = targetLabel; state.lastResult = data; state.lastGraph = data.graph || { nodes: [], edges: [] };
        $('#dynamicOutput').innerHTML = data.ok === false
          ? renderErrorCard(data)
          : `<div class="sheet">${kvGrid(data.normalized || data.data || data)}</div>${rawDrawers({ raw: data.raw || data })}`;
      } catch (e) {
        $('#dynamicOutput').innerHTML = `<div class="sheet"><div class="info-box">${esc(e.message)}</div></div>`;
      } finally {
        btn.disabled = false; btn.textContent = 'Run';
      }
    });
    switchView('dynamic', tool.name);
  }

  function renderDynamicNav() {
    const container = $('#dynamicNavGroups');
    if (!container) return;
    let idx = 2;
    container.innerHTML = state.categories
      .map((cat) => {
        const groupTools = state.tools.filter((t) => t.category === cat);
        const itemsHtml = groupTools
          .map((t) => {
            const num = String(idx++).padStart(2, '0');
            const isActive = (!t.builtin_view && state.activeDynamicTool && state.activeDynamicTool.id === t.id);
            return `<button class="nav-item ${isActive ? 'active' : ''}" data-view="${t.builtin_view ? esc(t.id) : 'dynamic'}" ${t.builtin_view ? '' : `data-tool-id="${esc(t.id)}"`}>
              <span class="nav-num">${num}</span>
              <span class="nav-text">${esc(t.name)}</span>
              ${!t.requires_auth ? '<span class="nav-tag nav-tag-live">LIVE</span>' : ''}
            </button>`;
          })
          .join('');
        return `<div class="nav-group-label">${esc(cat)}</div>${itemsHtml}`;
      })
      .join('');

    container.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tid = btn.dataset.toolId || btn.dataset.view;
        const found = state.tools.find((t) => t.id === tid);
        if (found) openTool(found);
        else switchView(btn.dataset.view);
      });
    });

    // Populate Quick Dispatch selector dynamically
    const qSel = $('#quickModule');
    if (qSel) {
      qSel.innerHTML = state.tools.map((t) => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('');
    }
  }

  function renderCategoryTabs() {
    const bar = $('#catFilterTabs');
    if (!bar) return;
    const cats = ['all', ...state.categories];
    bar.innerHTML = cats
      .map((c) => `<button class="utab ${state.activeCategory === c ? 'active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`)
      .join('');
    bar.querySelectorAll('[data-cat]').forEach((b) => {
      b.addEventListener('click', () => {
        state.activeCategory = b.dataset.cat;
        renderCategoryTabs();
        renderToolGrid();
      });
    });
  }

  function renderToolGrid() {
    const q = ($('#toolFilterInput') ? $('#toolFilterInput').value : '').trim().toLowerCase();
    const list = state.tools.filter((t) => {
      if (state.activeCategory !== 'all' && t.category !== state.activeCategory) return false;
      if (q && !`${t.name} ${t.id} ${t.category}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const grid = $('#overviewModules');
    if (!list.length) {
      grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1;">No tools</div>';
      return;
    }
    grid.innerHTML = list
      .map(
        (t, i) => `
        <div class="module-card" data-open-tool="${esc(t.id)}">
          <div class="module-card-top">
            <span class="module-card-num">${esc(t.category.toUpperCase())} · ${String(i + 1).padStart(2, '0')}</span>
            <span class="pill ${t.ready ? 'pill-green' : 'pill-amber'}">${t.ready ? 'OK' : 'AUTH'}</span>
          </div>
          <div class="module-card-title">${esc(t.name)}</div>
        </div>`
      )
      .join('');
    grid.querySelectorAll('[data-open-tool]').forEach((card) => {
      card.addEventListener('click', () => {
        const found = state.tools.find((t) => t.id === card.dataset.openTool);
        if (found) openTool(found);
      });
    });
  }

  if ($('#toolFilterInput')) $('#toolFilterInput').addEventListener('input', renderToolGrid);

  // --- Ctrl+K Command Palette ---
  function getCommandItems(q = '') {
    const needle = q.trim().toLowerCase();
    const items = [
      { label: 'Home', cat: 'Core', run: () => { state.activeDynamicTool = null; switchView('overview'); } },
      ...state.tools.map((t) => ({ label: t.name, cat: t.category, run: () => openTool(t) })),
      { label: 'Session', cat: 'System', run: () => { state.activeDynamicTool = null; switchView('session'); } },
      { label: 'Saved', cat: 'System', run: () => { state.activeDynamicTool = null; switchView('dossiers'); } },
      { label: 'Save Current', cat: 'Action', run: () => $('#btnSaveDossier').click() },
      { label: 'Export JSON', cat: 'Action', run: () => $('#btnExportJson').click() },
    ];
    return needle ? items.filter((i) => `${i.label} ${i.cat}`.toLowerCase().includes(needle)) : items;
  }

  function openCmd() {
    $('#cmdOverlay').classList.remove('hidden');
    $('#cmdInput').value = '';
    renderCmdList('');
    setTimeout(() => $('#cmdInput').focus(), 20);
  }
  function closeCmd() { $('#cmdOverlay').classList.add('hidden'); }

  function renderCmdList(q) {
    const list = getCommandItems(q);
    $('#cmdList').innerHTML = list
      .map((it, i) => `<button class="cmd-item" data-cmd-idx="${i}"><span>${esc(it.label)}</span><span class="cmd-item-cat">${esc(it.cat)}</span></button>`)
      .join('') || '<div class="empty-state">No match</div>';
    $('#cmdList').querySelectorAll('[data-cmd-idx]').forEach((b) => {
      b.addEventListener('click', () => {
        list[Number(b.dataset.cmdIdx)].run();
        closeCmd();
      });
    });
  }

  if ($('#btnOpenCmd')) $('#btnOpenCmd').addEventListener('click', openCmd);
  if ($('#btnPrintReport')) $('#btnPrintReport').addEventListener('click', () => window.print());
  if ($('#brandHome')) $('#brandHome').addEventListener('click', () => switchView('overview'));
  if ($('#cmdOverlay')) $('#cmdOverlay').addEventListener('click', (e) => { if (e.target.id === 'cmdOverlay') closeCmd(); });
  if ($('#cmdInput')) {
    $('#cmdInput').addEventListener('input', (e) => renderCmdList(e.target.value));
    $('#cmdInput').addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeCmd();
      if (e.key === 'Enter') {
        const first = $('#cmdList .cmd-item');
        if (first) first.click();
      }
    });
  }
  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if ($('#cmdOverlay') && $('#cmdOverlay').classList.contains('hidden')) openCmd();
      else closeCmd();
    } else if (e.key === 'Escape' && $('#cmdOverlay') && !$('#cmdOverlay').classList.contains('hidden')) {
      closeCmd();
    }
  });

  $$('.nav-item, .top-nav-btn').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
  $$('[data-jump]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.jump)));

  function kvGrid(obj) {
    if (!obj || typeof obj !== 'object') return '';
    const entries = Object.entries(obj).filter(
      ([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)
    );
    if (!entries.length) return '<div class="muted">No additional fields returned.</div>';
    return `<div class="kv-grid">${entries
      .map(
        ([k, v]) =>
          `<div class="kv-item"><div class="kv-label">${esc(k.replace(/_/g, ' '))}</div><div class="kv-val">${esc(
            Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)
          )}</div></div>`
      )
      .join('')}</div>`;
  }

  function rawDrawers(res) {
    const parts = [];
    if (res.raw) {
      parts.push(`<details class="raw-drawer"><summary>Raw GHunt JSON Output</summary><pre>${esc(JSON.stringify(res.raw, null, 2))}</pre></details>`);
    }
    if (res.stdout) {
      parts.push(`<details class="raw-drawer"><summary>GHunt Terminal Transcript</summary><pre>${esc(res.stdout)}</pre></details>`);
    }
    return parts.join('');
  }

  function renderErrorCard(res) {
    return `<div class="sheet">
      <div class="info-box">
        <strong style="color:var(--accent)">${esc(res.error || 'GHunt returned no data')}</strong>
        ${res.action_required ? `<div class="muted mt-sm">${esc(res.action_required)}</div>` : ''}
      </div>
      <div class="stack-gap mt-md">${rawDrawers(res)}</div>
    </div>`;
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return '';
    const n = Number(bytes);
    if (!Number.isFinite(n)) return String(bytes);
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, val = n;
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
    return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function formatPrettyDate(raw) {
    if (!raw) return 'Date Unknown';
    const dt = new Date(raw);
    if (Number.isNaN(dt.getTime())) return String(raw);
    return dt.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
  }

  function formatPrettyDateTime(raw) {
    if (!raw) return 'Not reported';
    const dt = new Date(raw);
    if (Number.isNaN(dt.getTime())) return String(raw);
    return dt.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  // --- Status Loader ---
  async function loadStatus() {
    try {
      const res = await fetch('/api/status');
      const st = await res.json();
      state.status = st;

      const reg = st.registry || { categories: [], tools: [] };
      state.categories = reg.categories || [];
      state.tools = reg.tools || [];

      if ($('#navVersion')) $('#navVersion').textContent = `v${st.version}`;
      if ($('#brandEdition')) $('#brandEdition').textContent = `Auto Case Desk · ${state.tools.length} tools`;
      if ($('#kpiVersion')) $('#kpiVersion').textContent = `v${st.version}`;
      if ($('#kpiTools')) $('#kpiTools').textContent = state.tools.length;
      if ($('#kpiSession')) $('#kpiSession').textContent = st.creds_complete ? 'OK' : 'AUTH';
      if ($('#kpiDossiers')) $('#kpiDossiers').textContent = st.dossiers_count ?? 0;
      $('#navDossiersCount').textContent = st.dossiers_count ?? 0;
      $('#navSessionBadge').textContent = st.creds_complete ? 'OK' : 'AUTH';

      const pill = $('#sideAuthPill');
      pill.textContent = st.creds_complete ? 'AUTH OK' : 'LOGIN';
      pill.className = `status-stamp ${st.creds_complete ? 'pill-green' : 'pill-amber'}`;

      renderDynamicNav();
      renderCategoryTabs();
      renderToolGrid();

      const cp = st.creds_parts || {};
      $('#sessionDetails').innerHTML = `
        <div class="kv-grid" style="grid-template-columns:repeat(2,minmax(0,1fr));">
          <div class="kv-item"><div class="kv-label">CLI</div><div class="kv-val">${esc(st.cli_binary || 'Missing')}</div></div>
          <div class="kv-item"><div class="kv-label">Creds</div><div class="kv-val">${st.creds_exists ? 'FOUND' : 'MISSING'}</div></div>
        </div>
        <div class="chip-list mt-sm">
          <span class="pill ${cp.cookies ? 'pill-green' : 'pill-red'}">Cookies</span>
          <span class="pill ${cp.osids ? 'pill-green' : 'pill-red'}">OSIDs</span>
          <span class="pill ${cp.master_token ? 'pill-green' : 'pill-red'}">Token</span>
        </div>
      `;

      const man = st.manifest || {};
      $('#sessionManifest').innerHTML = `
        <div><a href="${esc(man.url || 'https://github.com/mxrch/GHunt')}" target="_blank">${esc(man.url || 'https://github.com/mxrch/GHunt.git')}</a></div>
        <div class="mt-sm">Branch: <code>${esc(man.branch || 'master')}</code> · Commit: <code>${esc((man.commit || '').slice(0, 10))}</code></div>
      `;

      loadDossiers(true);
    } catch (e) {
      toast('STATUS ERROR: ' + e.message);
    }
  }

  $('#btnRefreshStatus').addEventListener('click', loadStatus);
  $('#btnSessionRecheck').addEventListener('click', async () => {
    await loadStatus();
    toast('SESSION STATUS REFRESHED');
  });

  // --- Live Auto-Detect Badge for Unified Scan Bar (11 target types) ---
  function detectClientType(v) {
    const s = (v || '').trim();
    if (!s) return 'AUTO';
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s)) return 'EMAIL';
    if (s.includes('drive.google.com') || s.includes('docs.google.com')) return 'DRIVE';
    if (/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(s)) return 'BSSID';
    if (/^-?\d{1,2}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?$/.test(s)) return 'COORDS';
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s) || (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s))) return 'IP';
    if (/^\d{15,25}$/.test(s)) return 'GAIA';
    if (/^\+?[\d][\d\s\-\(\)]{6,20}$/.test(s) && (s.startsWith('+') || s.replace(/\D/g, '').length >= 8)) return 'PHONE';
    if (/^[A-Za-z]{2}[\s-]?\d{1,2}[\s-]?[A-Za-z]{1,3}[\s-]?\d{4}$/.test(s)) return 'VEHICLE';
    if (s.includes('.') && !s.includes(' ') && !s.startsWith('@')) return 'DOMAIN';
    if (s.includes(' ')) return 'QUERY';
    return 'USER';
  }

  const LABEL_PREFIX_RE = /^(?:email|mail|user|username|handle|domain|site|url|ip|phone|mobile|tel|num|number|loc|location|addr|address|coords|bssid|mac|gaia|drive|vehicle|car|bike|plate|rto|name|company|org|query|q)\s*:\s*/i;
  const ADDR_HINT_RE = /\b(road|rd|street|st|avenue|ave|lane|ln|marg|nagar|sector|block|colony|park|plaza|tower|floor|near|opp|pin|pincode|zip|city|dist|district|state|india|delhi|mumbai|pune|bangalore|bengaluru|hyderabad|chennai|kolkata|ahmedabad|jaipur|surat|lucknow|usa|uk|london|ny|ca)\b/i;

  function parseClientClues(raw) {
    const text = (raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
    if (!text) return [];
    const parts = [];
    text.split('\n').forEach((line) => {
      const ln = line.trim();
      if (!ln) return;
      ln.split(';').forEach((seg) => {
        const sc = seg.trim().replace(LABEL_PREFIX_RE, '').trim();
        if (!sc) return;
        const isCoords = /^-?\d{1,2}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?$/.test(sc);
        if (sc.includes(',') && !isCoords && !ADDR_HINT_RE.test(sc)) {
          const items = sc.split(',').map((c) => c.trim()).filter(Boolean);
          if (items.length >= 2 && items.every((c) => c.length < 60 && !c.includes(' '))) {
            parts.push(...items);
            return;
          }
        }
        parts.push(sc);
      });
    });
    const out = [], seen = new Set();
    parts.forEach((p) => {
      const k = p.toLowerCase();
      if (!seen.has(k) && out.length < 12) {
        seen.add(k);
        out.push({ value: p, type: detectClientType(p) });
      }
    });
    return out;
  }

  function renderCluePreview() {
    const clues = parseClientClues($('#quickInput').value);
    const badge = $('#pipeTypeBadge');
    const wrap = $('#cluePreview');
    if (badge) badge.textContent = clues.length === 0 ? 'AUTO' : clues.length === 1 ? clues[0].type : `${clues.length} CLUES`;
    if (!wrap) return;
    if (!clues.length) { wrap.classList.add('hidden'); wrap.innerHTML = ''; return; }
    wrap.classList.remove('hidden');
    wrap.innerHTML = clues.map((c) => `<span class="clue-chip"><b>${esc(c.type)}</b> ${esc(c.value)}</span>`).join('');
  }

  $('#quickInput').addEventListener('input', renderCluePreview);
  $('#quickInput').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && $('#btnRunPipe')) {
      e.preventDefault();
      $('#btnRunPipe').click();
    }
  });

  // --- Build Visual Investigation Timeline from GHunt Profile ---
  function buildProfileTimeline(p) {
    const events = [];

    if (p.last_updated) {
      events.push({
        ts: new Date(p.last_updated).getTime() || 0,
        dateLabel: formatPrettyDate(p.last_updated),
        subDate: p.last_updated.slice(11, 16) ? `${p.last_updated.slice(11, 16)} UTC` : '',
        category: 'Profile Activity',
        title: 'Google Account Profile Last Modified',
        desc: 'Timestamp extracted from PROFILE source container metadata.',
        dot: 'timeline-dot-accent',
      });
    }

    const calItems = (p.calendar && p.calendar.events && p.calendar.events.items) || [];
    calItems.slice(0, 12).forEach((ev) => {
      const startRaw = (ev.start && (ev.start.dateTime || ev.start.date)) || '';
      events.push({
        ts: new Date(startRaw).getTime() || 0,
        dateLabel: formatPrettyDate(startRaw),
        subDate: ev.status ? ev.status.toUpperCase() : 'EVENT',
        category: 'Public Calendar',
        title: ev.summary || 'Untitled Calendar Event',
        desc: ev.location || (ev.end ? `Ends ${formatPrettyDate(ev.end.dateTime || ev.end.date)}` : 'Visible on public Google Calendar.'),
        dot: 'timeline-dot-navy',
      });
    });

    if (p.play_games) {
      events.push({
        ts: 0,
        dateLabel: 'INDEXED',
        subDate: 'PLAY GAMES',
        category: 'Gaming Identity',
        title: `Play Games Profile Detected${p.play_games.name ? ` — ${p.play_games.name}` : ''}`,
        desc: p.play_games.id ? `Player ID: ${p.play_games.id}` : 'Linked Google Play Games account discovered.',
        dot: 'timeline-dot-sage',
      });
    }

    if (p.maps && p.maps.stats) {
      const total = typeof p.maps.stats === 'object' ? Object.values(p.maps.stats).find((v) => typeof v === 'number') : null;
      events.push({
        ts: 0,
        dateLabel: 'INDEXED',
        subDate: 'GOOGLE MAPS',
        category: 'Contributor Activity',
        title: 'Google Maps Public Contributor Record',
        desc: total != null ? `Activity metrics recorded across reviews, photos & local contributions.` : 'Contributor profile accessible via Gaia ID.',
        dot: 'timeline-dot-sage',
      });
    }

    if ((p.activated_services || []).length) {
      events.push({
        ts: 0,
        dateLabel: 'ACTIVE',
        subDate: `${p.activated_services.length} SERVICES`,
        category: 'Reachability',
        title: 'Activated Google Services Enumerated',
        desc: p.activated_services.join(', '),
        dot: '',
      });
    }

    events.push({
      ts: Date.now(),
      dateLabel: formatPrettyDate(new Date().toISOString()),
      subDate: 'SNAPSHOT',
      category: 'Dossier Compiled',
      title: 'GHunt Intelligence Snapshot Recorded',
      desc: `Generated locally for ${p.email || p.gaia_id || 'subject'}.`,
      dot: 'timeline-dot-accent',
    });

    // Sort dated items newest first, keep undated/indexed neatly grouped before snapshot
    events.sort((a, b) => (b.ts || 0) - (a.ts || 0));
    return events;
  }

  // --- Luxury Editorial Profile Report Renderer (Email & Gaia) ---
  function renderProfileDossier(res, mode) {
    if (!res.ok) return renderErrorCard(res);
    const p = res.normalized || {};
    const uid = `rep_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
    const initials = (p.full_name || p.email || p.gaia_id || 'G').slice(0, 2).toUpperCase();
    const hasCustomPhoto = p.profile_photo && p.profile_photo.url && !p.profile_photo.is_default;
    const hasCustomCover = p.cover_photo && p.cover_photo.url && !p.cover_photo.is_default;

    const servicesList = p.activated_services || [];
    const calItems = (p.calendar && p.calendar.events && p.calendar.events.items) || [];
    const timeline = buildProfileTimeline(p);
    const userTypes = (p.user_types || []).map((u) => `<span class="pill pill-cyan">${esc(u)}</span>`).join('');

    const idToken = (label, val) =>
      val
        ? `<span class="id-token"><span class="muted">${esc(label)}:</span> ${esc(val)} <button class="copy-btn" onclick="window._copyText('${esc(val)}')">Copy</button></span>`
        : '';

    const timelineHtml = timeline
      .map(
        (ev) => `
        <div class="timeline-item">
          <div class="timeline-date">
            <div>${esc(ev.dateLabel)}</div>
            <div style="font-size:9.5px;color:var(--subtle);margin-top:2px;">${esc(ev.subDate)}</div>
          </div>
          <div class="timeline-spine"><span class="timeline-dot ${ev.dot}"></span></div>
          <div class="timeline-body">
            <div class="timeline-cat">${esc(ev.category)}</div>
            <div class="timeline-title">${esc(ev.title)}</div>
            <div class="timeline-desc">${esc(ev.desc)}</div>
          </div>
        </div>`
      )
      .join('');

    const servicesHtml = servicesList.length
      ? `<div class="services-matrix">${servicesList
          .map((s) => `<div class="service-tile"><span class="service-dot"></span>${esc(s)}</div>`)
          .join('')}</div>`
      : '<div class="muted">No activated Google services reported.</div>';

    let html = `<article class="subject-dossier" id="${uid}">`;
    if (hasCustomCover) {
      html += `<img class="subject-cover" src="${esc(p.cover_photo.url)}" alt="Cover Photo" />`;
    }

    html += `<div class="subject-inner">
      <div class="subject-kicker">
        <span>SUBJECT DOSSIER · ${mode.toUpperCase()} INTELLIGENCE</span>
        <span>${p.last_updated ? `LAST EDIT: ${esc(formatPrettyDate(p.last_updated))}` : 'PUBLIC PROFILE'}</span>
      </div>

      <div class="subject-header">
        ${
          hasCustomPhoto
            ? `<img class="portrait-frame" src="${esc(p.profile_photo.url)}" alt="Portrait" />`
            : `<div class="portrait-monogram">${esc(initials)}</div>`
        }
        <div>
          <h2 class="subject-name">${esc(p.full_name || p.email || p.gaia_id || 'Google Account')}</h2>
          <div class="subject-identifiers">
            ${idToken('EMAIL', p.email)}
            ${idToken('GAIA', p.gaia_id)}
            ${userTypes}
          </div>
        </div>
        <div class="subject-actions">
          ${p.gaia_id && mode === 'email' ? `<button class="btn btn-primary btn-xs" onclick="window._pivotGaia('${esc(p.gaia_id)}')">Pivot Gaia ID →</button>` : ''}
          ${p.maps && p.maps.contrib_url ? `<a class="btn btn-ghost btn-xs" href="${esc(p.maps.contrib_url)}" target="_blank" rel="noopener">Maps Reviews ↗</a>` : ''}
        </div>
      </div>

      <!-- Highlights Strip -->
      <div class="report-highlights">
        <div class="highlight-box">
          <div class="highlight-num">${servicesList.length}</div>
          <div class="highlight-lbl">Active Services</div>
        </div>
        <div class="highlight-box">
          <div class="highlight-num">${calItems.length}</div>
          <div class="highlight-lbl">Calendar Events</div>
        </div>
        <div class="highlight-box">
          <div class="highlight-num">${p.play_games ? 'YES' : '—'}</div>
          <div class="highlight-lbl">Play Games</div>
        </div>
        <div class="highlight-box">
          <div class="highlight-num">${hasCustomPhoto ? 'YES' : 'DEF'}</div>
          <div class="highlight-lbl">Custom Portrait</div>
        </div>
      </div>

      <!-- Editorial Section Tabs -->
      <div class="report-tabs" data-report-tabs="${uid}">
        <button class="rtab active" data-rp="timeline">Overview &amp; Timeline</button>
        <button class="rtab" data-rp="services">Services &amp; Extended</button>
        <button class="rtab" data-rp="ecosystem">Maps, Games &amp; Calendar</button>
        <button class="rtab" data-rp="raw">Raw Source</button>
      </div>

      <!-- Tab 1: Overview & Visual Timeline -->
      <div class="report-pane active" data-rp-pane="timeline">
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Last Profile Edit</div><div class="kv-val">${esc(formatPrettyDateTime(p.last_updated))}</div></div>
          <div class="kv-item"><div class="kv-label">Source Containers</div><div class="kv-val">${esc((p.containers || []).join(', ') || 'PROFILE')}</div></div>
          <div class="kv-item"><div class="kv-label">Chat Entity Type</div><div class="kv-val">${esc((p.chat_data && p.chat_data.entity_type) || '—')}</div></div>
          <div class="kv-item"><div class="kv-label">Chat Customer ID</div><div class="kv-val">${esc((p.chat_data && p.chat_data.customer_id) || 'Not found')}</div></div>
          <div class="kv-item"><div class="kv-label">Enterprise Account</div><div class="kv-val">${p.gplus_data && p.gplus_data.is_enterprise_user ? 'YES' : 'No'}</div></div>
          <div class="kv-item"><div class="kv-label">Media Status</div><div class="kv-val">${hasCustomPhoto ? 'Custom Photo' : 'Default'} · ${hasCustomCover ? 'Custom Cover' : 'No Cover'}</div></div>
        </div>

        <div class="mt-md" style="padding-top:14px;">
          <div class="section-kicker">Chronological Investigation Timeline</div>
          <div class="timeline">${timelineHtml}</div>
        </div>
      </div>

      <!-- Tab 2: Services & Extended -->
      <div class="report-pane" data-rp-pane="services">
        <div class="section-kicker">Activated Google Services Matrix</div>
        ${servicesHtml}
        <div class="two-col mt-md">
          <div class="rule-block">
            <div class="block-label">Google Chat (dynamiteData)</div>
            ${kvGrid(p.chat_data || {})}
          </div>
          <div class="rule-block">
            <div class="block-label">Google+ Extended Data</div>
            ${kvGrid(p.gplus_data || {})}
          </div>
        </div>
      </div>

      <!-- Tab 3: Maps, Play Games & Calendar -->
      <div class="report-pane" data-rp-pane="ecosystem">
        <div class="stack-gap">
          <div class="rule-block">
            <div class="block-label">Google Maps Contributor Stats</div>
            ${p.maps && p.maps.stats ? kvGrid(p.maps.stats) : '<div class="muted">No public Google Maps stats returned.</div>'}
          </div>
          <div class="rule-block">
            <div class="block-label">Google Play Games Profile</div>
            ${p.play_games ? kvGrid(p.play_games) : '<div class="muted">No linked Play Games profile found.</div>'}
          </div>
          <div class="rule-block">
            <div class="block-label">Public Google Calendar</div>
            ${
              p.calendar
                ? `${kvGrid(p.calendar.details || {})}${
                    calItems.length
                      ? `<div class="table-wrap mt-sm"><table><thead><tr><th>Summary</th><th>Start</th><th>End</th><th>Status</th></tr></thead><tbody>${calItems
                          .map(
                            (ev) =>
                              `<tr><td><strong>${esc(ev.summary || 'Untitled')}</strong></td><td><code>${esc((ev.start && (ev.start.dateTime || ev.start.date)) || '')}</code></td><td><code>${esc((ev.end && (ev.end.dateTime || ev.end.date)) || '')}</code></td><td>${esc(ev.status || '')}</td></tr>`
                          )
                          .join('')}</tbody></table></div>`
                      : '<div class="muted mt-sm">Public calendar found; no recent events listed.</div>'
                  }`
                : '<div class="muted">No public Google Calendar discovered.</div>'
            }
          </div>
        </div>
      </div>

      <!-- Tab 4: Raw JSON & Terminal -->
      <div class="report-pane" data-rp-pane="raw">
        <div class="stack-gap">${rawDrawers(res) || '<div class="muted">No raw output attached.</div>'}</div>
      </div>
    </div></article>`;

    // Bind report tabs after DOM insertion
    setTimeout(() => {
      const root = document.getElementById(uid);
      if (!root) return;
      const tabs = root.querySelectorAll('[data-rp]');
      const panes = root.querySelectorAll('[data-rp-pane]');
      tabs.forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = btn.dataset.rp;
          tabs.forEach((t) => t.classList.toggle('active', t === btn));
          panes.forEach((pn) => pn.classList.toggle('active', pn.dataset.rpPane === target));
        });
      });
    }, 0);

    return html;
  }

  window._pivotGaia = (gid) => {
    $('#gaiaInput').value = gid;
    switchView('gaia');
    $('#btnRunGaia').click();
  };

  async function runPostLookup(endpoint, payload, outEl, btn, busyText, idleText, renderer, moduleName, targetLabel) {
    btn.disabled = true;
    btn.textContent = busyText;
    outEl.innerHTML = `<div class="sheet empty-state">Executing <code>ghunt ${esc(moduleName)}</code>…</div>`;
    try {
      const r = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await r.json();
      state.lastModule = moduleName;
      state.lastTarget = targetLabel;
      state.lastResult = data;
      state.lastGraph = data.graph || { nodes: [], edges: [] };
      outEl.innerHTML = renderer(data);
    } catch (e) {
      outEl.innerHTML = `<div class="sheet"><div class="info-box"><strong style="color:var(--accent)">Request failed:</strong> ${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = idleText;
    }
  }

  $('#btnRunEmail').addEventListener('click', () => {
    const target = $('#emailInput').value.trim();
    if (!target) return toast('ENTER AN EMAIL ADDRESS');
    runPostLookup('/api/ghunt/email', { target }, $('#emailOutput'), $('#btnRunEmail'), '...', 'Run', (r) => renderProfileDossier(r, 'email'), 'email', target);
  });
  $('#emailInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunEmail').click(); });

  $('#btnRunGaia').addEventListener('click', () => {
    const target = $('#gaiaInput').value.trim();
    if (!target) return toast('ENTER A GAIA ID');
    runPostLookup('/api/ghunt/gaia', { target }, $('#gaiaOutput'), $('#btnRunGaia'), '...', 'Run', (r) => renderProfileDossier(r, 'gaia'), 'gaia', target);
  });
  $('#gaiaInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunGaia').click(); });

  // --- Drive Renderer ---
  function renderDriveDossier(res) {
    if (!res.ok) return renderErrorCard(res);
    const d = res.normalized || {};
    const isFolder = d.mime_type === 'application/vnd.google-apps.folder';
    const anyonePerm = (d.permissions || []).find((x) => x.id === 'anyoneWithLink');

    let html = `<div class="sheet">
      <div class="sheet-head">
        <h2>${isFolder ? 'Folder: ' : 'Document: '}${esc(d.title || d.id)}</h2>
        <div class="filter-row">
          ${anyonePerm ? `<span class="pill pill-amber">Link Shared: ${esc((anyonePerm.role || '').toUpperCase())}</span>` : ''}
          ${d.alternate_link ? `<a class="btn btn-xs btn-ghost" href="${esc(d.alternate_link)}" target="_blank" rel="noopener">Open in Drive ↗</a>` : ''}
        </div>
      </div>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">${isFolder ? 'Folder ID' : 'File ID'}</div><div class="kv-val">${esc(d.id)}</div></div>
        <div class="kv-item"><div class="kv-label">MIME Type</div><div class="kv-val">${esc(d.mime_type)}</div></div>
        <div class="kv-item"><div class="kv-label">Size</div><div class="kv-val">${esc(d.file_size ? formatBytes(d.file_size) : '—')}</div></div>
        <div class="kv-item"><div class="kv-label">MD5 Checksum</div><div class="kv-val">${esc(d.md5_checksum || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Created</div><div class="kv-val">${esc(formatPrettyDateTime(d.created_date))}</div></div>
        <div class="kv-item"><div class="kv-label">Modified</div><div class="kv-val">${esc(formatPrettyDateTime(d.modified_date))}</div></div>
      </div>
      ${d.source_app ? `<div class="mt-md"><div class="section-kicker">Source Application</div>${kvGrid(d.source_app)}</div>` : ''}
    </div>`;

    const users = d.users || [];
    if (users.length) {
      const roles = ['owner', 'writer', 'commenter', 'reader', 'none'];
      html += `<div class="sheet"><div class="sheet-head"><h2>Associated Users</h2><span class="meta-tag">${users.length} Records</span></div>`;
      roles.forEach((role) => {
        const group = users.filter((u) => (u.role || '').toLowerCase() === role);
        if (!group.length) return;
        html += `<div class="role-group role-group-${role}">
          <div class="block-label">${esc(role)} (${group.length})</div>
          <div class="table-wrap mt-sm"><table><thead><tr><th>Name</th><th>Email</th><th>Gaia ID</th><th>Pivot</th></tr></thead><tbody>
          ${group
            .map(
              (u) => `<tr>
                <td><strong>${esc(u.name || '—')}</strong>${u.is_last_modifying_user ? ' <span class="pill pill-amber">Last Edit</span>' : ''}</td>
                <td><code>${esc(u.email_address || '—')}</code></td>
                <td><code>${esc(u.gaia_id || '—')}</code></td>
                <td>${u.email_address ? `<button class="btn btn-xs btn-ghost" onclick="window._pivotEmail('${esc(u.email_address)}')">Hunt →</button>` : ''}</td>
              </tr>`
            )
            .join('')}
          </tbody></table></div>
        </div>`;
      });
      html += `</div>`;
    }

    if (d.comments && d.comments.items && d.comments.items.length) {
      html += `<div class="sheet"><div class="sheet-head"><h2>Document Comments</h2><span class="meta-tag">${d.comments.items.length}</span></div>
        <div class="stack-gap">${d.comments.items
          .slice(0, 15)
          .map((c) => `<div class="rule-block"><strong>${esc((c.author && c.author.displayName) || 'Unknown')}</strong><div class="muted mt-sm">${esc(c.content || c.htmlContent || '')}</div></div>`)
          .join('')}</div>
      </div>`;
    }

    const caps = Object.entries(d.capabilities || {}).filter(([, v]) => v === true).map(([k]) => k);
    if (caps.length) {
      html += `<div class="sheet"><div class="sheet-head"><h2>Capabilities</h2><span class="meta-tag">${caps.length} Enabled</span></div><div class="chip-list">${caps.map((c) => `<span class="chip">${esc(c)}</span>`).join('')}</div></div>`;
    }

    html += rawDrawers(res);
    return html;
  }

  window._pivotEmail = (em) => { $('#emailInput').value = em; switchView('email'); $('#btnRunEmail').click(); };

  $('#btnRunDrive').addEventListener('click', () => {
    const target = $('#driveInput').value.trim();
    if (!target) return toast('PASTE A DRIVE URL OR ID');
    runPostLookup('/api/ghunt/drive', { target }, $('#driveOutput'), $('#btnRunDrive'), '...', 'Run', renderDriveDossier, 'drive', target);
  });
  $('#driveInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunDrive').click(); });

  // --- Geolocate ---
  $$('#geoTabs .utab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#geoTabs .utab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      const isBatch = t.dataset.geo === 'batch';
      $('#geoSinglePane').classList.toggle('hidden', isBatch);
      $('#geoBatchPane').classList.toggle('hidden', !isBatch);
    });
  });

  function renderGeoDossier(res) {
    if (!res.ok) return renderErrorCard(res);
    const d = res.normalized || {};
    const lat = d.latitude, lng = d.longitude;
    const mapUrl = lat != null && lng != null ? `https://www.google.com/maps/search/?q=${lat},${lng}` : '';
    const osmUrl = lat != null && lng != null ? `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lng}#map=16/${lat}/${lng}` : '';
    return `<div class="sheet">
      <div class="sheet-head">
        <h2>Geolocation Fix</h2>
        <div class="filter-row">
          ${mapUrl ? `<a class="btn btn-xs btn-primary" href="${esc(mapUrl)}" target="_blank" rel="noopener">Google Maps ↗</a>` : ''}
          ${osmUrl ? `<a class="btn btn-xs btn-ghost" href="${esc(osmUrl)}" target="_blank" rel="noopener">OpenStreetMap ↗</a>` : ''}
        </div>
      </div>
      <div class="kv-grid" style="grid-template-columns:repeat(2,minmax(0,1fr));">
        <div class="kv-item"><div class="kv-label">Latitude</div><div class="kv-val">${esc(lat)}</div></div>
        <div class="kv-item"><div class="kv-label">Longitude</div><div class="kv-val">${esc(lng)}</div></div>
        <div class="kv-item"><div class="kv-label">Accuracy</div><div class="kv-val">${esc(d.accuracy != null ? `${d.accuracy} meters` : '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Estimated Address</div><div class="kv-val">${esc(d.pretty_address || '—')}</div></div>
      </div>
      ${d.address ? `<div class="mt-md"><div class="section-kicker">Address Components</div>${kvGrid(d.address)}</div>` : ''}
    </div>${rawDrawers(res)}`;
  }

  $('#btnRunBssid').addEventListener('click', () => {
    const bssid = $('#bssidInput').value.trim();
    if (!bssid) return toast('ENTER A BSSID MAC ADDRESS');
    runPostLookup('/api/ghunt/geolocate', { bssid }, $('#geoOutput'), $('#btnRunBssid'), '...', 'Run', renderGeoDossier, 'geolocate', bssid);
  });
  $('#btnRunBssidBatch').addEventListener('click', () => {
    const batch_json = $('#bssidBatchInput').value.trim();
    if (!batch_json) return toast('PASTE A VALID JSON BODY');
    runPostLookup('/api/ghunt/geolocate', { batch_json }, $('#geoOutput'), $('#btnRunBssidBatch'), '...', 'Run', renderGeoDossier, 'geolocate', 'batch-bssid');
  });

  // --- SpiderDAL + Swiss Drafting Graph ---
  const dalGraph = (() => {
    const canvas = $('#dalCanvas');
    const ctx = canvas.getContext('2d');
    let nodes = [], edges = [], dragging = null, selected = null, raf = null, ticks = 0;

    function sizeCanvas() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const w = Math.max(400, rect.width || 900), h = Math.max(300, rect.height || 440);
      canvas.width = w * devicePixelRatio; canvas.height = h * devicePixelRatio;
      canvas.style.width = `${w}px`; canvas.style.height = `${h}px`;
      ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
      return { w, h };
    }

    function layoutReset() {
      const { w, h } = sizeCanvas(), cx = w / 2, cy = h / 2;
      nodes.forEach((n, i) => {
        if (n.type === 'target') { n.x = cx; n.y = cy; n.r = 17; }
        else {
          const ang = (i / Math.max(1, nodes.length - 1)) * Math.PI * 2;
          const rad = 120 + (i % 3) * 44;
          n.x = cx + Math.cos(ang) * rad; n.y = cy + Math.sin(ang) * rad;
          n.r = n.type === 'package' ? 10.5 : 9;
        }
        n.vx = 0; n.vy = 0;
      });
      ticks = 200; startLoop();
    }

    function setData(g) {
      nodes = (g.nodes || []).map((n) => ({ ...n, x: 450, y: 220, vx: 0, vy: 0, r: n.type === 'target' ? 17 : 9.5 }));
      const nmap = new Map(nodes.map((n) => [n.id, n]));
      edges = (g.edges || []).map((e) => ({ ...e, s: nmap.get(e.source), t: nmap.get(e.target) })).filter((e) => e.s && e.t);
      $('#dalGraphStats').textContent = `${nodes.length} nodes · ${edges.length} edges`;
      layoutReset();
    }

    function step() {
      const w = canvas.width / devicePixelRatio, h = canvas.height / devicePixelRatio, cx = w / 2, cy = h / 2;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          const dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy + 1, f = 1400 / d2, d = Math.sqrt(d2);
          if (a !== dragging) { a.vx -= (dx / d) * f; a.vy -= (dy / d) * f; }
          if (b !== dragging) { b.vx += (dx / d) * f; b.vy += (dy / d) * f; }
        }
      }
      edges.forEach((e) => {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, dist = Math.sqrt(dx * dx + dy * dy) || 1, f = (dist - 128) * 0.038;
        if (e.s !== dragging) { e.s.vx += (dx / dist) * f; e.s.vy += (dy / dist) * f; }
        if (e.t !== dragging) { e.t.vx -= (dx / dist) * f; e.t.vy -= (dy / dist) * f; }
      });
      nodes.forEach((n) => {
        if (n === dragging) return;
        n.vx += (cx - n.x) * 0.0028; n.vy += (cy - n.y) * 0.0028;
        n.vx *= 0.84; n.vy *= 0.84;
        n.x = Math.max(24, Math.min(w - 24, n.x + n.vx));
        n.y = Math.max(24, Math.min(h - 24, n.y + n.vy));
      });
    }

    function draw() {
      const w = canvas.width / devicePixelRatio, h = canvas.height / devicePixelRatio;
      ctx.clearRect(0, 0, w, h);
      if (!nodes.length) {
        ctx.fillStyle = '#8f867b';
        ctx.font = '600 11px "IBM Plex Mono", Menlo, monospace';
        ctx.textAlign = 'center';
        ctx.fillText('NO GRAPH DATA', w / 2, h / 2);
        return;
      }
      edges.forEach((e) => {
        const hi = selected && (e.s === selected || e.t === selected);
        ctx.lineWidth = hi ? 1.8 : 1;
        ctx.strokeStyle = hi ? '#9e2a2b' : 'rgba(22,20,18,0.22)';
        ctx.beginPath(); ctx.moveTo(e.s.x, e.s.y); ctx.lineTo(e.t.x, e.t.y); ctx.stroke();
      });
      ctx.font = '600 10.5px "IBM Plex Mono", Menlo, monospace';
      ctx.textAlign = 'center';
      nodes.forEach((n) => {
        const col = NODE_COLORS[n.type] || '#6c655c';
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = col; ctx.fill();
        ctx.strokeStyle = selected === n ? '#161412' : '#ffffff';
        ctx.lineWidth = selected === n ? 2.5 : 2;
        ctx.stroke();
        const lbl = n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label;
        ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(251,250,246,0.95)';
        ctx.strokeText(lbl, n.x, n.y + n.r + 14);
        ctx.fillStyle = '#161412';
        ctx.fillText(lbl, n.x, n.y + n.r + 14);
      });
    }

    function startLoop() {
      cancelAnimationFrame(raf);
      const loop = () => {
        if (ticks > 0 || dragging) { step(); ticks--; }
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

    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const hit = pick(e.clientX - rect.left, e.clientY - rect.top);
      dragging = hit; selected = hit;
      const insp = $('#dalInspector');
      if (!hit) { insp.classList.add('hidden'); draw(); return; }
      insp.classList.remove('hidden');
      insp.innerHTML = `
        <span class="meta-tag">${esc(hit.type.toUpperCase())}</span>
        <div style="font-family:var(--serif);font-size:15px;font-weight:700;margin:8px 0;word-break:break-word">${esc(hit.label)}</div>
        ${hit.meta && hit.meta.fingerprint ? `<div class="muted" style="font-family:var(--mono);font-size:10px;word-break:break-all;margin-bottom:8px">${esc(hit.meta.fingerprint)}</div>` : ''}
        ${hit.url ? `<a href="${esc(hit.url)}" target="_blank" rel="noopener">Open External Link ↗</a>` : ''}
      `;
      startLoop();
    });
    window.addEventListener('mousemove', (e) => {
      if (!dragging) return;
      const rect = canvas.getBoundingClientRect();
      dragging.x = e.clientX - rect.left; dragging.y = e.clientY - rect.top;
      ticks = Math.max(ticks, 25); draw();
    });
    window.addEventListener('mouseup', () => { dragging = null; });
    window.addEventListener('resize', () => { if ($('#view-spiderdal').classList.contains('active')) { sizeCanvas(); draw(); } });

    return { setData, resizeAndRender: () => { sizeCanvas(); draw(); }, relayout: layoutReset };
  })();

  $('#btnDalRelayout').addEventListener('click', () => dalGraph.relayout());

  $('#btnRunDal').addEventListener('click', async () => {
    const url = $('#dalUrl').value.trim() || null;
    const pkg = $('#dalPkg').value.trim() || null;
    const fp = $('#dalFp').value.trim() || null;
    if (!url && !(pkg && fp)) return toast('PROVIDE DOMAIN OR PACKAGE + FINGERPRINT');
    const btn = $('#btnRunDal');
    btn.disabled = true; btn.textContent = '...';
    $('#dalOutput').innerHTML = '';
    try {
      const r = await fetch('/api/ghunt/spiderdal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, package: pkg, fingerprint: fp, strict: $('#dalStrict').checked, max_rounds: Number($('#dalRounds').value || 3) }),
      });
      const res = await r.json();
      if (!res.ok) { $('#dalOutput').innerHTML = renderErrorCard(res); return; }
      state.lastModule = 'spiderdal'; state.lastTarget = res.target; state.lastResult = res;
      state.lastGraph = res.graph || { nodes: [], edges: [] };
      dalGraph.setData(state.lastGraph);

      const sites = (res.data && res.data.sites) || [];
      const pkgs = (res.data && res.data.packages) || [];
      $('#dalOutput').innerHTML = `
        <div class="sheet">
          <div class="sheet-head"><h2>Linked Web Sites</h2><span class="meta-tag">${sites.length}</span></div>
          ${sites.length ? `<div class="stack-gap">${sites.map((s) => `<div class="hit-item"><div><div class="hit-title"><a href="${esc(s.site)}" target="_blank">${esc(s.site)}</a></div><div class="hit-meta">${esc(s.relation || 'assetlink')}</div></div></div>`).join('')}</div>` : '<div class="muted">No linked websites returned.</div>'}
        </div>
        <div class="sheet">
          <div class="sheet-head"><h2>Android Packages</h2><span class="meta-tag">${pkgs.length}</span></div>
          ${pkgs.length ? `<div class="stack-gap">${pkgs.map((p) => `<div class="rule-block"><strong>${esc(p.package_name)}</strong><div class="muted" style="font-family:var(--mono);font-size:10.5px;word-break:break-all;margin-top:4px">${esc(p.fingerprint)}</div></div>`).join('')}</div>` : '<div class="muted">No linked Android packages returned.</div>'}
        </div>`;
      toast(`SPIDERDAL: ${sites.length} SITES, ${pkgs.length} APPS`);
    } catch (e) {
      $('#dalOutput').innerHTML = `<div class="sheet"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  // --- Saved Dossiers ---
  async function loadDossiers(onlyRecent = false) {
    const r = await fetch('/api/dossiers');
    const d = await r.json();
    const list = d.dossiers || [];
    $('#kpiDossiers').textContent = list.length;
    $('#navDossiersCount').textContent = list.length;

    const renderList = (items) => {
      if (!items.length) return '<div class="empty-state">Empty</div>';
      return items
        .map(
          (x) => `
          <div class="case-card">
            <div>
              <div class="hit-title">${esc(x.title)}</div>
              <div class="hit-meta">
                <span class="pill pill-cyan">${esc(x.module)}</span>
                <code>${esc(x.target)}</code>
              </div>
            </div>
            <div class="filter-row">
              <button class="btn btn-xs btn-ghost" onclick="window._openDossier('${x.id}')">Open</button>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=json">JSON</a>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=csv">CSV</a>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=md">MD</a>
              <button class="btn btn-xs btn-danger" onclick="window._delDossier('${x.id}')">Del</button>
            </div>
          </div>`
        )
        .join('');
    };

    const wrap = $('#overviewRecentWrap');
    if (wrap) wrap.classList.toggle('hidden', list.length === 0);
    $('#overviewRecent').innerHTML = renderList(list.slice(0, 4));
    if (!onlyRecent) $('#dossiersList').innerHTML = renderList(list);
  }

  window._openDossier = async (id) => {
    const r = await fetch(`/api/dossiers/${id}`);
    const d = await r.json();
    state.lastModule = d.module; state.lastTarget = d.target; state.lastResult = d.data;
    state.lastGraph = d.graph || { nodes: [], edges: [] };
    if (d.module === 'email') { switchView('email'); $('#emailOutput').innerHTML = renderProfileDossier(d.data, 'email'); }
    else if (d.module === 'gaia') { switchView('gaia'); $('#gaiaOutput').innerHTML = renderProfileDossier(d.data, 'gaia'); }
    else if (d.module === 'drive') { switchView('drive'); $('#driveOutput').innerHTML = renderDriveDossier(d.data); }
    else if (d.module === 'geolocate') { switchView('geolocate'); $('#geoOutput').innerHTML = renderGeoDossier(d.data); }
    else if (d.module === 'spiderdal') { switchView('spiderdal'); dalGraph.setData(d.graph || { nodes: [], edges: [] }); }
    else if (d.module === 'sherlock') {
      switchView('sherlock');
      shResults = (d.data && d.data.results) || [];
      $('#shInput').value = d.target || '';
      $('#shStatFound').textContent = shResults.filter((x) => x.status === 'found').length;
      renderShTable();
    } else if (d.module === 'sylva') {
      switchView('sylva');
      $('#sylvaInput').value = d.target || '';
      renderSylvaResult((d.data && d.data.mode) || 'branch', (d.data && d.data.data) || {});
    } else if (d.module === 'wmn') {
      switchView('wmn');
      wmnResults = (d.data && d.data.results) || [];
      $('#wmnInput').value = d.target || '';
      $('#wmnStatFound').textContent = wmnResults.filter((x) => x.status === 'found').length;
      renderWmnTable();
    } else if (d.module === 'email_verify') {
      switchView('email_verify');
      $('#evInput').value = d.target || '';
      $('#evOutput').innerHTML = renderEvResult(d.data && d.data.data ? d.data.data : d.data);
    } else if (d.module === 'aquatone') {
      switchView('aquatone');
      renderAqPages((d.data && d.data.data) || d.data || {});
    } else if (d.module === 'xray') {
      switchView('xray');
      const xd = (d.data && d.data.data) || d.data || {};
      $('#xrayInput').value = d.target || '';
      renderXrayHosts(xd.hosts || [], xd.summary || {}, xd.viewdns_history || []);
    } else if (d.module === 'dnsrecon') {
      switchView('dnsrecon');
      const dd = (d.data && d.data.data) || d.data || {};
      $('#drInput').value = d.target || '';
      renderDrResult(dd);
    } else if (d.module === 'fierce') {
      switchView('fierce');
      const fd = (d.data && d.data.data) || d.data || {};
      $('#fiInput').value = d.target || '';
      renderFiResult(fd);
    } else if (d.module === 'bluto') {
      switchView('bluto');
      const bd = (d.data && d.data.data) || d.data || {};
      $('#blInput').value = d.target || '';
      renderBlResult(bd);
    } else if (d.module === 'maryam') {
      switchView('maryam');
      const md = (d.data && d.data.data) || d.data || {};
      $('#myInput').value = d.target || '';
      renderMyResults(md);
    } else if (d.module === 'theharvester') {
      switchView('theharvester');
      const hd = (d.data && d.data.data) || d.data || {};
      $('#thInput').value = d.target || '';
      renderThResult(hd);
    } else if (d.module === 'gdns') {
      switchView('gdns');
      const gd = (d.data && d.data.data) || d.data || {};
      $('#gdInput').value = (d.target || '').replace(/,\s*/g, '\n');
      renderGdResult(gd);
    } else if (d.module === 'pipeline') {
      switchView('overview');
      $('#quickInput').value = d.target || '';
      $('#pipeResultsWrap').classList.remove('hidden');
      pipeHits = (d.data && d.data.profiles) || [];
      renderPipeProfiles();
      uniGraph.setData(d.graph || { nodes: [], edges: [] });
      $('#kpiProfiles').textContent = pipeHits.length;
      $('#kpiGraph').textContent = ((d.graph && d.graph.nodes) || []).length;
    }
    toast(`OPENED: ${d.title}`);
  };

  window._delDossier = async (id) => {
    await fetch(`/api/dossiers/${id}`, { method: 'DELETE' });
    toast('DOSSIER DELETED');
    loadDossiers();
  };

  $('#btnReloadDossiers').addEventListener('click', () => loadDossiers());

  $('#btnSaveDossier').addEventListener('click', async () => {
    if (!state.lastResult || !state.lastModule) return toast('RUN A LOOKUP FIRST');
    const title = `${state.lastModule.toUpperCase()}: ${state.lastTarget}`;
    const r = await fetch('/api/dossiers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        module: state.lastModule, target: state.lastTarget, title,
        summary: { ok: Boolean(state.lastResult.ok) }, data: state.lastResult, graph: state.lastGraph,
      }),
    });
    const saved = await r.json();
    toast(`SAVED DOSSIER #${saved.id}`);
    loadDossiers();
  });

  $('#btnExportJson').addEventListener('click', () => {
    if (!state.lastResult) return toast('NOTHING TO EXPORT YET');
    const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `ghunt-${state.lastModule || 'report'}-${Date.now()}.json`;
    a.click();
  });

  // --- Sherlock Plugin Tool (SSE Live Stream) ---
  let shES = null;
  let shResults = [];

  async function loadSherlockStats() {
    try {
      const r = await fetch('/api/tools/sherlock/stats');
      const s = await r.json();
      $('#shTotalSites').textContent = `${s.total_sites} sites`;
    } catch { /* ignore */ }
  }

  function stopSherlock() {
    if (shES) { shES.close(); shES = null; }
    $('#btnRunSh').classList.remove('hidden');
    $('#btnStopSh').classList.add('hidden');
  }

  function renderShTable() {
    const sf = $('#shStatusFilter').value;
    const tf = $('#shTextFilter').value.trim().toLowerCase();
    const rows = shResults.filter((r) => {
      if (sf !== 'all' && r.status !== sf) return false;
      if (tf && !`${r.site} ${r.domain}`.toLowerCase().includes(tf)) return false;
      return true;
    });
    $('#shBody').innerHTML = rows.length
      ? rows.map((r) => {
          const st = r.status === 'found'
            ? '<span class="pill pill-green">FOUND</span>'
            : r.status === 'error'
            ? `<span class="pill pill-amber">${esc(r.detail || 'ERR')}</span>`
            : r.status === 'illegal'
            ? '<span class="pill">SKIP</span>'
            : '<span class="pill">MISS</span>';
          return `<tr>
            <td>${st}</td>
            <td><strong>${esc(r.site)}</strong></td>
            <td><code>${r.http_status ?? '—'}</code></td>
            <td class="muted">${r.latency_ms}</td>
            <td><a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a></td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="5" class="empty-state">No results</td></tr>';
  }

  $('#shStatusFilter').addEventListener('change', renderShTable);
  $('#shTextFilter').addEventListener('input', renderShTable);
  $('#btnStopSh').addEventListener('click', stopSherlock);

  $('#btnRunSh').addEventListener('click', () => {
    const username = $('#shInput').value.trim();
    if (!username) return toast('ENTER USERNAME');
    stopSherlock();
    shResults = [];
    let found = 0, miss = 0;

    $('#shProgressWrap').classList.remove('hidden');
    $('#shProgressFill').style.width = '0%';
    $('#shStatFound').textContent = '0';
    $('#shStatMiss').textContent = '0';
    $('#shStatTime').textContent = '0s';
    $('#btnRunSh').classList.add('hidden');
    $('#btnStopSh').classList.remove('hidden');
    renderShTable();

    const params = new URLSearchParams({
      username,
      include_nsfw: $('#shNsfw').checked,
      concurrency: '40',
    });
    const lim = $('#shLimit').value;
    if (lim) params.set('limit', lim);

    const es = new EventSource(`/api/tools/sherlock/stream?${params}`);
    shES = es;

    es.addEventListener('start', (ev) => {
      const d = JSON.parse(ev.data);
      $('#shStatScanned').textContent = `0/${d.total}`;
    });
    es.addEventListener('result', (ev) => {
      const r = JSON.parse(ev.data);
      shResults.push(r);
      if (r.status === 'found') found++;
      else miss++;
      const { scanned, total } = r.progress || { scanned: 0, total: 1 };
      $('#shStatScanned').textContent = `${scanned}/${total}`;
      $('#shStatFound').textContent = found;
      $('#shStatMiss').textContent = miss;
      $('#shProgressFill').style.width = `${Math.round((scanned / Math.max(1, total)) * 100)}%`;
      if (r.status === 'found' || scanned % 15 === 0 || scanned === total) renderShTable();
    });
    es.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      $('#shStatTime').textContent = `${d.duration_s}s`;
      renderShTable();
      state.lastModule = 'sherlock';
      state.lastTarget = username;
      state.lastResult = { ok: true, module: 'sherlock', target: username, summary: d, results: shResults.filter((x) => x.status === 'found') };
      state.lastGraph = { nodes: [], edges: [] };
      stopSherlock();
      toast(`FOUND ${d.found} · ${d.duration_s}s`);
    });
    es.onerror = () => stopSherlock();
  });
  $('#shInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunSh').click(); });

  // --- Sylva Plugin Tool ---
  let sylvaMode = 'branch';

  const SYLVA_PH = {
    branch: 'username / email',
    github: 'GitHub username or email',
    reddit: 'Reddit username',
    pgp: 'username / email / fingerprint / keyid',
    phone: '+919876543210',
    domain: 'sub.example.com',
    patterns: 'https://about.me/user',
  };

  async function loadSylvaMeta() {
    try {
      const r = await fetch('/api/tools/sylva/meta');
      const m = await r.json();
      const k = m.keys || {};
      ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_key'].forEach((name) => {
        const el = $(`#sk_${name}`);
        if (el) el.textContent = k[name] && k[name].set ? `(${k[name].masked})` : '';
      });
      if (k.endato_name) $('#in_endato_name').value = k.endato_name;
    } catch { /* ignore */ }
  }

  $$('#sylvaTabs .utab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#sylvaTabs .utab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      sylvaMode = t.dataset.sylva;
      const isKeys = sylvaMode === 'keys';
      $('#sylvaRunPane').classList.toggle('hidden', isKeys);
      $('#sylvaKeysPane').classList.toggle('hidden', !isKeys);
      $('#sylvaPhoneOpts').style.display = sylvaMode === 'phone' ? 'flex' : 'none';
      $('#sylvaDepth').style.display = sylvaMode === 'branch' ? '' : 'none';
      if (!isKeys) $('#sylvaInput').placeholder = SYLVA_PH[sylvaMode] || 'target';
      else loadSylvaMeta();
    });
  });

  $('#btnSaveSylvaKeys').addEventListener('click', async () => {
    const updates = {};
    ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_name', 'endato_key'].forEach((k) => {
      const v = $(`#in_${k}`).value.trim();
      if (v) updates[k] = v;
    });
    if (!Object.keys(updates).length) return toast('NO CHANGES');
    await fetch('/api/tools/sylva/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updates }),
    });
    ['github_token', 'gitlab_token', 'veriphone_key', 'intelx_key', 'endato_key'].forEach((k) => ($(`#in_${k}`).value = ''));
    await loadSylvaMeta();
    toast('KEYS SAVED');
  });

  window._pivotSherlock = (handle) => {
    $('#shInput').value = handle;
    switchView('sherlock');
    $('#btnRunSh').click();
  };

  function renderEmailChips(emails) {
    if (!emails || !emails.length) return '';
    return `<div class="chip-list mt-sm">${emails
      .map((em) => `<span class="id-token">${esc(em)} <button class="copy-btn" onclick="window._pivotEmail('${esc(em)}')">GHunt→</button></span>`)
      .join('')}</div>`;
  }

  function renderHandleChips(handles) {
    if (!handles || !handles.length) return '';
    return `<div class="chip-list mt-sm">${handles
      .map((h) => `<span class="id-token">@${esc(h)} <button class="copy-btn" onclick="window._pivotSherlock('${esc(h)}')">Sherlock→</button></span>`)
      .join('')}</div>`;
  }

  function renderSylvaGithub(gh) {
    if (!gh) return '';
    let html = '<div class="sheet"><div class="sheet-head"><h2>GitHub</h2></div>';
    if (gh.error) html += `<div class="info-box mb-md">${esc(gh.error)}</div>`;
    if (gh.profile) html += kvGrid(gh.profile);
    if (gh.emails_found && gh.emails_found.length) html += `<div class="mt-md"><div class="block-label">Emails</div>${renderEmailChips(gh.emails_found)}</div>`;
    if (gh.commit_identities && gh.commit_identities.length) {
      html += `<div class="mt-md"><div class="block-label">Commit Identities (${gh.commit_identities.length})</div><div class="table-wrap mt-sm"><table><thead><tr><th>Name</th><th>Email</th><th>Repo</th><th>Type</th></tr></thead><tbody>${gh.commit_identities
        .map((c) => `<tr><td>${esc(c.name)}</td><td><code>${esc(c.email)}</code></td><td class="muted">${esc(c.repo)}</td><td>${c.is_noreply ? '<span class="pill">noreply</span>' : '<span class="pill pill-amber">DIRECT</span>'}</td></tr>`)
        .join('')}</tbody></table></div></div>`;
    }
    if (gh.repos && gh.repos.length) {
      html += `<div class="mt-md"><div class="block-label">Repos</div><div class="chip-list">${gh.repos.map((r) => `<a class="chip" href="${esc(r.html_url)}" target="_blank">${esc(r.name)} (${r.stars}★)</a>`).join('')}</div></div>`;
    }
    return html + '</div>';
  }

  function renderSylvaReddit(rd) {
    if (!rd || rd.skipped) return '';
    let html = '<div class="sheet"><div class="sheet-head"><h2>Reddit</h2></div>';
    if (rd.error) html += `<div class="info-box mb-md">${esc(rd.error)}</div>`;
    if (!rd.found) return html + `<div class="muted">Not found</div></div>`;
    if (rd.profile) html += kvGrid(rd.profile);
    if (rd.top_subreddits && rd.top_subreddits.length) {
      html += `<div class="mt-md"><div class="block-label">Subreddits</div><div class="chip-list">${rd.top_subreddits.map((s) => `<span class="chip">r/${esc(s.subreddit)} (${s.count})</span>`).join('')}</div></div>`;
    }
    if (rd.recent_comments && rd.recent_comments.length) {
      html += `<div class="mt-md stack-gap">${rd.recent_comments.slice(0, 6).map((c) => `<div class="rule-block"><strong>r/${esc(c.subreddit)}</strong> <a href="${esc(c.url)}" target="_blank">↗</a><div class="muted mt-sm">${esc(c.body)}</div></div>`).join('')}</div>`;
    }
    return html + '</div>';
  }

  function renderSylvaPgp(pgp) {
    if (!pgp) return '';
    const hits = pgp.hits || [];
    return `<div class="sheet"><div class="sheet-head"><h2>PGP</h2><span class="meta-tag">${hits.length} / ${pgp.targets_checked || 0}</span></div>${
      hits.length
        ? hits.map((h) => `<div class="rule-block mt-sm"><strong>${esc(h.provider)}</strong> ${h.profile_url ? `<a href="${esc(h.profile_url)}" target="_blank">↗</a>` : ''}${renderEmailChips(h.emails)}</div>`).join('')
        : '<div class="muted">No hits</div>'
    }</div>`;
  }

  function renderSylvaResult(mode, d) {
    const out = $('#sylvaOutput');
    if (mode === 'github') out.innerHTML = renderSylvaGithub(d);
    else if (mode === 'reddit') out.innerHTML = renderSylvaReddit(d);
    else if (mode === 'pgp') out.innerHTML = renderSylvaPgp(d);
    else if (mode === 'phone') out.innerHTML = `<div class="sheet"><div class="sheet-head"><h2>Phone</h2></div>${kvGrid(d)}</div>`;
    else if (mode === 'domain') out.innerHTML = `<div class="sheet"><div class="sheet-head"><h2>Domain</h2></div>${kvGrid(d)}</div>`;
    else if (mode === 'patterns') {
      const links = d.discovered || [];
      out.innerHTML = `<div class="sheet"><div class="sheet-head"><h2>Patterns</h2><span class="meta-tag">${links.length}</span></div>${
        links.length
          ? `<div class="table-wrap"><table><thead><tr><th>From</th><th>Platform</th><th>ID</th><th>URL</th></tr></thead><tbody>${links.map((l) => `<tr><td>${esc(l.source)}</td><td><strong>${esc(l.platform)}</strong></td><td><code>${esc(l.identifier)}</code></td><td><a href="${esc(l.url)}" target="_blank">${esc(l.url)}</a></td></tr>`).join('')}</tbody></table></div>`
          : '<div class="muted">No links</div>'
      }</div>`;
    } else {
      const sum = d.summary || {};
      out.innerHTML =
        `<div class="sheet"><div class="sheet-head"><h2>Summary</h2></div>${kvGrid({
          repos: sum.github_repos,
          commits: sum.commit_identities,
          pgp_hits: sum.pgp_hits,
          reddit: sum.reddit_found ? 'YES' : 'NO',
          cross_links: sum.cross_links,
        })}${renderEmailChips(sum.emails_found)}${renderHandleChips(sum.handles_found)}</div>` +
        renderSylvaGithub(d.github) +
        renderSylvaPgp(d.pgp) +
        renderSylvaReddit(d.reddit);
    }
  }

  $('#btnRunSylva').addEventListener('click', async () => {
    const query = $('#sylvaInput').value.trim();
    if (!query) return toast('ENTER TARGET');
    const btn = $('#btnRunSylva');
    btn.disabled = true; btn.textContent = '...';
    $('#sylvaOutput').innerHTML = '';
    try {
      const r = await fetch('/api/tools/sylva', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query,
          mode: sylvaMode,
          depth: Number($('#sylvaDepth').value || 2),
          region: ($('#sylvaRegion').value || 'IN').trim(),
        }),
      });
      const res = await r.json();
      state.lastModule = 'sylva';
      state.lastTarget = query;
      state.lastResult = res;
      state.lastGraph = { nodes: [], edges: [] };
      renderSylvaResult(sylvaMode, res.data || {});
    } catch (e) {
      $('#sylvaOutput').innerHTML = `<div class="sheet"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });
  $('#sylvaInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunSylva').click(); });

  // --- WhatsMyName Plugin Tool (SSE + Sites Directory) ---
  let wmnES = null;
  let wmnResults = [];
  let wmnLoaded = false;

  async function loadWmnStats() {
    try {
      const r = await fetch('/api/tools/wmn/stats');
      const s = await r.json();
      $('#wmnTotalSites').textContent = `${s.total_sites} sites · ${s.categories.length} cats`;
      if (!wmnLoaded) {
        const opts = ['<option value="">All Categories</option>']
          .concat((s.categories || []).map((c) => `<option value="${esc(c)}">${esc(c)}</option>`))
          .join('');
        $('#wmnCat').innerHTML = opts;
        $('#wmnDirCat').innerHTML = opts;
        wmnLoaded = true;
      }
    } catch { /* ignore */ }
  }

  async function loadWmnSites() {
    const params = new URLSearchParams({
      category: $('#wmnDirCat').value,
      search: $('#wmnDirSearch').value.trim(),
      limit: '250',
    });
    const r = await fetch(`/api/tools/wmn/sites?${params}`);
    const d = await r.json();
    $('#wmnDirCount').textContent = `${d.items.length} / ${d.total}`;
    $('#wmnDirBody').innerHTML = d.items
      .map(
        (s) => `<tr>
          <td><strong>${esc(s.name)}</strong></td>
          <td class="muted">${esc(s.domain)}</td>
          <td>${esc(s.category)}</td>
          <td><code>${esc((s.known || []).slice(0, 2).join(', ') || '—')}</code></td>
          <td>${s.is_nsfw ? '<span class="pill pill-red">NSFW</span>' : s.valid ? '<span class="pill pill-green">OK</span>' : '<span class="pill">OFF</span>'}</td>
        </tr>`
      )
      .join('');
  }

  $$('#wmnTabs .utab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#wmnTabs .utab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      const isSites = t.dataset.wmn === 'sites';
      $('#wmnScanPane').classList.toggle('hidden', isSites);
      $('#wmnScanResults').classList.toggle('hidden', isSites);
      $('#wmnSitesPane').classList.toggle('hidden', !isSites);
      $('#wmnSitesResults').classList.toggle('hidden', !isSites);
      if (isSites) loadWmnSites();
    });
  });

  let wmnDirTimer = null;
  $('#wmnDirSearch').addEventListener('input', () => { clearTimeout(wmnDirTimer); wmnDirTimer = setTimeout(loadWmnSites, 180); });
  $('#wmnDirCat').addEventListener('change', loadWmnSites);

  function stopWmn() {
    if (wmnES) { wmnES.close(); wmnES = null; }
    $('#btnRunWmn').classList.remove('hidden');
    $('#btnStopWmn').classList.add('hidden');
  }

  function renderWmnTable() {
    const sf = $('#wmnStatusFilter').value;
    const tf = $('#wmnTextFilter').value.trim().toLowerCase();
    const rows = wmnResults.filter((r) => {
      if (sf !== 'all' && r.status !== sf) return false;
      if (tf && !`${r.site} ${r.domain} ${r.category}`.toLowerCase().includes(tf)) return false;
      return true;
    });
    $('#wmnBody').innerHTML = rows.length
      ? rows.map((r) => {
          const st = r.status === 'found'
            ? '<span class="pill pill-green">FOUND</span>'
            : r.status === 'error'
            ? `<span class="pill pill-amber">${esc(r.detail || 'ERR')}</span>`
            : '<span class="pill">MISS</span>';
          return `<tr>
            <td>${st}</td>
            <td><strong>${esc(r.site)}</strong></td>
            <td class="muted">${esc(r.category)}</td>
            <td><code>${r.http_status ?? '—'}</code></td>
            <td class="muted">${r.latency_ms}</td>
            <td><a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a></td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="6" class="empty-state">No results</td></tr>';
  }

  $('#wmnStatusFilter').addEventListener('change', renderWmnTable);
  $('#wmnTextFilter').addEventListener('input', renderWmnTable);
  $('#btnStopWmn').addEventListener('click', stopWmn);

  $('#btnRunWmn').addEventListener('click', () => {
    const username = $('#wmnInput').value.trim();
    if (!username) return toast('ENTER USERNAME');
    stopWmn();
    wmnResults = [];
    let found = 0, miss = 0;

    $('#wmnProgressWrap').classList.remove('hidden');
    $('#wmnProgressFill').style.width = '0%';
    $('#wmnStatFound').textContent = '0';
    $('#wmnStatMiss').textContent = '0';
    $('#wmnStatTime').textContent = '0s';
    $('#btnRunWmn').classList.add('hidden');
    $('#btnStopWmn').classList.remove('hidden');
    renderWmnTable();

    const params = new URLSearchParams({
      username,
      category: $('#wmnCat').value,
      include_nsfw: $('#wmnNsfw').checked,
      concurrency: '40',
    });
    const lim = $('#wmnLimit').value;
    if (lim) params.set('limit', lim);

    const es = new EventSource(`/api/tools/wmn/stream?${params}`);
    wmnES = es;

    es.addEventListener('start', (ev) => {
      const d = JSON.parse(ev.data);
      $('#wmnStatScanned').textContent = `0/${d.total}`;
    });
    es.addEventListener('result', (ev) => {
      const r = JSON.parse(ev.data);
      wmnResults.push(r);
      if (r.status === 'found') found++;
      else miss++;
      const { scanned, total } = r.progress || { scanned: 0, total: 1 };
      $('#wmnStatScanned').textContent = `${scanned}/${total}`;
      $('#wmnStatFound').textContent = found;
      $('#wmnStatMiss').textContent = miss;
      $('#wmnProgressFill').style.width = `${Math.round((scanned / Math.max(1, total)) * 100)}%`;
      if (r.status === 'found' || scanned % 15 === 0 || scanned === total) renderWmnTable();
    });
    es.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      $('#wmnStatTime').textContent = `${d.duration_s}s`;
      renderWmnTable();
      state.lastModule = 'wmn';
      state.lastTarget = username;
      state.lastResult = { ok: true, module: 'wmn', target: username, summary: d, results: wmnResults.filter((x) => x.status === 'found') };
      state.lastGraph = { nodes: [], edges: [] };
      stopWmn();
      toast(`FOUND ${d.found} · ${d.duration_s}s`);
    });
    es.onerror = () => stopWmn();
  });
  $('#wmnInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunWmn').click(); });

  // --- Email Check (Reacher check-if-email-exists) ---
  async function loadEvMeta() {
    try {
      const r = await fetch('/api/tools/email-verify/meta');
      const m = await r.json();
      $('#evMeta').textContent = `roles:${m.roles_count} · b2c:${m.b2c_count} · disp:${m.disposable_count}`;
      if ($('#evBlockCount')) $('#evBlockCount').textContent = `${m.disposable_count} disposable domains`;
    } catch { /* ignore */ }
  }

  async function searchDisposableList(q = '') {
    try {
      const r = await fetch(`/api/tools/disposable/search?query=${encodeURIComponent(q)}&limit=150`);
      const d = await r.json();
      $('#evBlockCount').textContent = `${d.items.length} / ${d.total} domains`;
      $('#evOutput').innerHTML = `<div class="sheet"><div class="chip-list">${
        d.items.map((dom) => `<span class="chip">${esc(dom)}</span>`).join('') || '<span class="muted">No match</span>'
      }</div></div>`;
    } catch { /* ignore */ }
  }

  $$('#evTabs .utab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#evTabs .utab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      const mode = t.dataset.ev;
      $('#evSinglePane').classList.toggle('hidden', mode !== 'single');
      $('#evBulkPane').classList.toggle('hidden', mode !== 'bulk');
      $('#evBlockPane').classList.toggle('hidden', mode !== 'blocklist');
      if (mode === 'blocklist') searchDisposableList($('#evBlockInput').value.trim());
    });
  });

  if ($('#btnCheckBlock')) {
    $('#btnCheckBlock').addEventListener('click', async () => {
      const q = $('#evBlockInput').value.trim();
      if (!q) return searchDisposableList('');
      const [cr, sr] = await Promise.all([
        fetch(`/api/tools/disposable/check?query=${encodeURIComponent(q)}`).then((x) => x.json()),
        fetch(`/api/tools/disposable/search?query=${encodeURIComponent(q)}&limit=120`).then((x) => x.json()),
      ]);
      $('#evBlockCount').textContent = `${sr.items.length} / ${sr.total} matches`;
      $('#evOutput').innerHTML = `
        <div class="sheet">
          <div class="sheet-head">
            <h2>${esc(cr.domain || q)}</h2>
            ${cr.is_disposable ? '<span class="pill pill-red">DISPOSABLE / TEMP</span>' : '<span class="pill pill-green">NOT BLOCKED</span>'}
          </div>
          ${kvGrid({ domain: cr.domain, disposable: cr.is_disposable ? 'YES' : 'NO', matched_rule: cr.matched_domain || '—', sources: (cr.sources || []).join(', ') || '—' })}
        </div>
        ${sr.items.length ? `<div class="sheet"><div class="chip-list">${sr.items.map((dom) => `<span class="chip">${esc(dom)}</span>`).join('')}</div></div>` : ''}`;
    });
    let blockTimer = null;
    $('#evBlockInput').addEventListener('input', () => {
      clearTimeout(blockTimer);
      blockTimer = setTimeout(() => searchDisposableList($('#evBlockInput').value.trim()), 200);
    });
    $('#evBlockInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnCheckBlock').click(); });
  }

  function evBadge(status) {
    if (status === 'safe') return '<span class="pill pill-green">SAFE</span>';
    if (status === 'risky') return '<span class="pill pill-amber">RISKY</span>';
    if (status === 'invalid') return '<span class="pill pill-red">INVALID</span>';
    return '<span class="pill">UNKNOWN</span>';
  }

  function renderEvResult(d) {
    if (!d || d.ok === false) return renderErrorCard(d || { error: 'Failed' });
    const sx = d.syntax || {};
    const mx = d.mx || {};
    const sm = d.smtp || {};
    const ms = d.misc || {};
    const recs = mx.priorities || (mx.records || []).map((h, i) => ({ priority: i, host: h }));

    return `<div class="sheet">
      <div class="sheet-head">
        <h2>${esc(d.input || '')}</h2>
        <div class="filter-row">
          ${evBadge(d.is_reachable)}
          <span class="meta-tag">${esc(d.engine_used || 'builtin')}</span>
          ${d.input ? `<button class="btn btn-xs btn-ghost" onclick="window._pivotEmail('${esc(d.input)}')">GHunt→</button>` : ''}
        </div>
      </div>

      ${ms.gravatar_url ? `<div class="mb-md"><img class="portrait-frame" src="${esc(ms.gravatar_url)}" alt="Gravatar" /></div>` : ''}

      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">Syntax</div><div class="kv-val">${sx.is_valid_syntax ? 'VALID' : 'INVALID'}</div></div>
        <div class="kv-item"><div class="kv-label">Suggestion</div><div class="kv-val">${esc(sx.suggestion || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Accepts Mail (MX)</div><div class="kv-val">${mx.accepts_mail ? 'YES' : 'NO'}</div></div>
        <div class="kv-item"><div class="kv-label">Disposable</div><div class="kv-val">${ms.is_disposable ? 'YES' : 'NO'}</div></div>
        <div class="kv-item"><div class="kv-label">Role Account</div><div class="kv-val">${ms.is_role_account ? 'YES' : 'NO'}</div></div>
        <div class="kv-item"><div class="kv-label">B2C / Free</div><div class="kv-val">${ms.is_b2c ? 'YES' : 'NO'}</div></div>
        <div class="kv-item"><div class="kv-label">SMTP Connect</div><div class="kv-val">${sm.can_connect_smtp ? 'OK' : 'NO'}</div></div>
        <div class="kv-item"><div class="kv-label">Deliverable</div><div class="kv-val">${sm.is_deliverable === true ? 'YES' : sm.is_deliverable === false ? 'NO' : '—'}</div></div>
        <div class="kv-item"><div class="kv-label">Catch-All</div><div class="kv-val">${sm.is_catch_all === true ? 'YES' : sm.is_catch_all === false ? 'NO' : '—'}</div></div>
      </div>

      ${sm.error ? `<div class="info-box mt-md">${esc(sm.error)}</div>` : ''}

      ${recs.length ? `<div class="mt-md"><div class="block-label">MX Records (${recs.length})</div><div class="table-wrap mt-sm"><table><thead><tr><th>Priority</th><th>Mail Host</th></tr></thead><tbody>${recs.map((x) => `<tr><td><code>${esc(x.priority)}</code></td><td><code>${esc(x.host)}</code></td></tr>`).join('')}</tbody></table></div></div>` : ''}
    </div>${rawDrawers({ raw: d })}`;
  }

  $('#btnRunEv').addEventListener('click', async () => {
    const email = $('#evInput').value.trim();
    if (!email) return toast('ENTER EMAIL');
    const btn = $('#btnRunEv');
    btn.disabled = true; btn.textContent = '...';
    $('#evOutput').innerHTML = '';
    try {
      const r = await fetch('/api/tools/email-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          mode: $('#evMode').value,
          check_smtp: $('#evSmtp').checked,
          check_gravatar: $('#evGravatar').checked,
        }),
      });
      const res = await r.json();
      state.lastModule = 'email_verify';
      state.lastTarget = email;
      state.lastResult = res;
      state.lastGraph = { nodes: [], edges: [] };
      $('#evOutput').innerHTML = renderEvResult(res.data || res);
    } catch (e) {
      $('#evOutput').innerHTML = `<div class="sheet"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });
  $('#evInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunEv').click(); });

  $('#btnRunEvBulk').addEventListener('click', async () => {
    const emails = $('#evBulkInput').value.split('\n').map((x) => x.trim()).filter(Boolean);
    if (!emails.length) return toast('PASTE EMAILS');
    const btn = $('#btnRunEvBulk');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/email-verify/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ emails, check_smtp: false, check_gravatar: false }),
      });
      const res = await r.json();
      state.lastModule = 'email_verify';
      state.lastTarget = `bulk (${res.count})`;
      state.lastResult = res;
      state.lastGraph = { nodes: [], edges: [] };
      $('#evOutput').innerHTML = `<div class="sheet" style="padding:0;"><div class="table-wrap" style="border:none;"><table><thead><tr><th>Status</th><th>Email</th><th>MX</th><th>Role</th><th>Disposable</th><th>B2C</th></tr></thead><tbody>${
        (res.results || []).map((x) => `<tr>
          <td>${evBadge(x.is_reachable)}</td>
          <td><code>${esc(x.input)}</code></td>
          <td>${(x.mx && x.mx.accepts_mail) ? 'YES' : 'NO'}</td>
          <td>${(x.misc && x.misc.is_role_account) ? 'YES' : '—'}</td>
          <td>${(x.misc && x.misc.is_disposable) ? 'YES' : '—'}</td>
          <td>${(x.misc && x.misc.is_b2c) ? 'YES' : '—'}</td>
        </tr>`).join('')
      }</tbody></table></div></div>`;
    } catch (e) {
      $('#evOutput').innerHTML = `<div class="sheet"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Run Bulk';
    }
  });

  // --- Unified Interconnected Pipeline + Correlation Graph ---
  let pipeES = null;
  let pipeHits = [];
  let pipeSeenUrls = new Set();
  const pipeStageMap = {};
  const STAGE_LABELS = {
    ghunt: 'GHunt',
    ghunt_drive: 'Drive',
    ghunt_geo: 'BSSID',
    ghunt_gaia: 'Gaia',
    email_verify: 'Email Check',
    sherlock: 'Sherlock',
    wmn: 'WhatsMyName',
    sylva: 'Sylva',
    sylva_phone: 'Phone',
    phoneinfoga: 'PhoneInfoga',
    sylva_domain: 'Domain',
    spiderdal: 'SpiderDAL',
    theharvester: 'theHarvester',
    dnsrecon: 'DNSRecon',
    fierce: 'Fierce',
    bluto: 'Bluto',
    xray: 'XRay',
    gdns: 'gDNS',
    hygiene: 'Hygiene (A–F)',
    maryam: 'Maryam',
    location: 'Location',
    vehicle: 'Vehicle',
    aquatone: 'Aquatone',
  };

  const UNI_COLORS = {
    target: '#9e2a2b',
    profile: '#1e5641',
    email: '#8c5a10',
    gaia: '#9e2a2b',
    pgp: '#563466',
    subreddit: '#b45309',
    domain: '#1d3557',
    location: '#0f766e',
    package: '#7f2b4b',
  };

  const uniGraph = (() => {
    const canvas = $('#uniCanvas');
    if (!canvas) return { setData() {}, resizeAndRender() {}, relayout() {} };
    const ctx = canvas.getContext('2d');
    let nodes = [], edges = [], dragging = null, selected = null, raf = null, ticks = 0;

    function sizeCanvas() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const w = Math.max(400, rect.width || 920), h = Math.max(360, rect.height || 520);
      canvas.width = w * devicePixelRatio; canvas.height = h * devicePixelRatio;
      canvas.style.width = `${w}px`; canvas.style.height = `${h}px`;
      ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
      return { w, h };
    }

    function layoutReset() {
      const { w, h } = sizeCanvas(), cx = w / 2, cy = h / 2;
      nodes.forEach((n, i) => {
        if (n.type === 'target') { n.x = cx; n.y = cy; n.r = 18; }
        else {
          const ang = (i / Math.max(1, nodes.length - 1)) * Math.PI * 2;
          const rad = 115 + (i % 4) * 44;
          n.x = cx + Math.cos(ang) * rad; n.y = cy + Math.sin(ang) * rad;
          n.r = (n.type === 'email' || n.type === 'gaia' || n.type === 'pgp') ? 11 : 8.5;
        }
        n.vx = 0; n.vy = 0;
      });
      ticks = 210; startLoop();
    }

    function setData(g) {
      nodes = (g.nodes || []).map((n) => ({ ...n, x: 460, y: 260, vx: 0, vy: 0, r: n.type === 'target' ? 18 : 9 }));
      const nmap = new Map(nodes.map((n) => [n.id, n]));
      edges = (g.edges || []).map((e) => ({ ...e, s: nmap.get(e.source), t: nmap.get(e.target) })).filter((e) => e.s && e.t);
      $('#uniGraphStats').textContent = `${nodes.length} · ${edges.length}`;
      $('#kpiGraph').textContent = nodes.length;
      layoutReset();
    }

    function step() {
      const w = canvas.width / devicePixelRatio, h = canvas.height / devicePixelRatio, cx = w / 2, cy = h / 2;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          const dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy + 1, f = 1450 / d2, d = Math.sqrt(d2);
          if (a !== dragging) { a.vx -= (dx / d) * f; a.vy -= (dy / d) * f; }
          if (b !== dragging) { b.vx += (dx / d) * f; b.vy += (dy / d) * f; }
        }
      }
      edges.forEach((e) => {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, dist = Math.sqrt(dx * dx + dy * dy) || 1, f = (dist - 135) * 0.036;
        if (e.s !== dragging) { e.s.vx += (dx / dist) * f; e.s.vy += (dy / dist) * f; }
        if (e.t !== dragging) { e.t.vx -= (dx / dist) * f; e.t.vy -= (dy / dist) * f; }
      });
      nodes.forEach((n) => {
        if (n === dragging) return;
        n.vx += (cx - n.x) * 0.0028; n.vy += (cy - n.y) * 0.0028;
        n.vx *= 0.84; n.vy *= 0.84;
        n.x = Math.max(24, Math.min(w - 24, n.x + n.vx));
        n.y = Math.max(24, Math.min(h - 24, n.y + n.vy));
      });
    }

    function draw() {
      const w = canvas.width / devicePixelRatio, h = canvas.height / devicePixelRatio;
      ctx.clearRect(0, 0, w, h);
      if (!nodes.length) return;
      edges.forEach((e) => {
        const hi = selected && (e.s === selected || e.t === selected);
        ctx.lineWidth = hi ? 1.8 : 1;
        ctx.strokeStyle = hi ? '#9e2a2b' : 'rgba(22,20,18,0.20)';
        ctx.beginPath(); ctx.moveTo(e.s.x, e.s.y); ctx.lineTo(e.t.x, e.t.y); ctx.stroke();
      });
      ctx.font = '600 10px "IBM Plex Mono", Menlo, monospace';
      ctx.textAlign = 'center';
      nodes.forEach((n) => {
        const col = UNI_COLORS[n.type] || '#6c655c';
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = col; ctx.fill();
        ctx.strokeStyle = selected === n ? '#161412' : '#ffffff';
        ctx.lineWidth = selected === n ? 2.5 : 1.8;
        ctx.stroke();
        const lbl = n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label;
        ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(251,250,246,0.95)';
        ctx.strokeText(lbl, n.x, n.y + n.r + 13);
        ctx.fillStyle = '#161412';
        ctx.fillText(lbl, n.x, n.y + n.r + 13);
      });
    }

    function startLoop() {
      cancelAnimationFrame(raf);
      const loop = () => {
        if (ticks > 0 || dragging) { step(); ticks--; }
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

    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const hit = pick(e.clientX - rect.left, e.clientY - rect.top);
      dragging = hit; selected = hit;
      const insp = $('#uniInspector');
      if (!hit) { insp.classList.add('hidden'); draw(); return; }
      insp.classList.remove('hidden');
      insp.innerHTML = `
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
          <span class="meta-tag">${esc(hit.type.toUpperCase())}</span>
          <span class="muted">${esc(hit.source || '')}</span>
        </div>
        <div style="font-family:var(--serif);font-size:15px;font-weight:700;margin:8px 0;word-break:break-word">${esc(hit.label)}</div>
        <div class="filter-row">
          ${hit.pivot ? `<button class="btn btn-xs btn-primary" onclick="window._pivotAll('${esc(hit.pivot)}')">Pivot All →</button>` : ''}
          ${hit.url ? `<a class="btn btn-xs btn-ghost" href="${esc(hit.url)}" target="_blank" rel="noopener">Open ↗</a>` : ''}
        </div>
      `;
      startLoop();
    });
    window.addEventListener('mousemove', (e) => {
      if (!dragging) return;
      const rect = canvas.getBoundingClientRect();
      dragging.x = e.clientX - rect.left; dragging.y = e.clientY - rect.top;
      ticks = Math.max(ticks, 25); draw();
    });
    window.addEventListener('mouseup', () => { dragging = null; });
    window.addEventListener('resize', () => { if (!$('#pipeGraphPane').classList.contains('hidden')) { sizeCanvas(); draw(); } });

    return { setData, resizeAndRender: () => { sizeCanvas(); draw(); }, relayout: layoutReset };
  })();

  $('#btnUniRelayout').addEventListener('click', () => uniGraph.relayout());

  // Toggle chips behavior
  $$('.pipe-toggles .toggle-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      setTimeout(() => {
        const inp = chip.querySelector('input');
        chip.classList.toggle('active', Boolean(inp && inp.checked));
      }, 0);
    });
  });

  // Feed / Graph tab switcher
  $$('#pipeViewTabs .utab').forEach((btn) => {
    btn.addEventListener('click', () => {
      $$('#pipeViewTabs .utab').forEach((x) => x.classList.remove('active'));
      btn.classList.add('active');
      const isGraph = btn.dataset.pv === 'graph';
      $('#pipeFeedPane').classList.toggle('hidden', isGraph);
      $('#pipeGraphPane').classList.toggle('hidden', !isGraph);
      if (isGraph) requestAnimationFrame(() => uniGraph.resizeAndRender());
    });
  });

  function renderPipeStages() {
    const el = $('#pipeStages');
    const keys = Object.keys(pipeStageMap);
    if (!keys.length) { el.classList.add('hidden'); return; }
    el.classList.remove('hidden');
    el.innerHTML = keys
      .map((k) => {
        const s = pipeStageMap[k];
        const countStr = s.count !== undefined && s.count !== null ? ` · ${s.count}` : '';
        return `<span class="stage-pill ${esc(s.state)}"><i class="sdot"></i>${esc(STAGE_LABELS[k] || k)}${esc(countStr)}</span>`;
      })
      .join('');
  }

  const pipeVerifiedMap = {};
  const pipeProfileByKey = {};

  function canonUrlKey(u) {
    return String(u || '')
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/^www\./, '')
      .split('#')[0]
      .split('?')[0]
      .replace(/\/$/, '');
  }

  function renderPipeVerified() {
    const card = $('#pipeVerifiedCard');
    const listEl = $('#pipeVerifiedList');
    const cntEl = $('#pipeVerifiedCount');
    if (!card || !listEl) return;
    const items = Object.values(pipeVerifiedMap).sort((a, b) => (b.count - a.count) || a.kind.localeCompare(b.kind) || a.key.localeCompare(b.key));
    if (!items.length) { card.classList.add('hidden'); return; }
    card.classList.remove('hidden');
    if (cntEl) cntEl.textContent = `${items.length} VERIFIED`;
    listEl.innerHTML = items.slice(0, 60).map((it) => `
      <span class="chip" style="border-color:var(--sage);" title="${esc(it.kind)} · confirmed by ${esc((it.sources || []).join(', '))}">
        <span class="pill ${it.count >= 3 ? 'pill-green' : 'pill-cyan'}" style="padding:1px 5px;font-size:9px;">${it.count}×</span>
        ${it.url ? `<a href="${esc(it.url)}" target="_blank" rel="noopener">${esc(it.label || it.key)}</a>` : esc(it.label || it.key)}
        <span class="meta-tag">[${esc((it.sources || []).join(', '))}]</span>
      </span>`).join('');
  }

  function renderPipeProfiles() {
    const tf = ($('#pipeProfileFilter').value || '').trim().toLowerCase();
    const sorted = [...pipeHits].sort((a, b) => ((b.sources ? b.sources.length : 1) - (a.sources ? a.sources.length : 1)));
    const list = tf
      ? sorted.filter((h) => `${h.site} ${h.domain || ''} ${(h.sources || [h.source]).join(' ')}`.toLowerCase().includes(tf))
      : sorted;
    $('#pipeProfilesCount').textContent = pipeHits.length;
    $('#pipeProfilesList').innerHTML = list.length
      ? list
          .map((h) => {
            const srcs = h.sources && h.sources.length ? h.sources : [h.source || 'scan'];
            const pills = srcs.map((s) => `<span class="pill ${s === 'sherlock' ? 'pill-cyan' : (s === 'wmn' ? 'pill-purple' : 'pill-amber')}">${s === 'sherlock' ? 'SH' : (s === 'wmn' ? 'WMN' : esc(s.slice(0, 3).toUpperCase()))}</span>`).join(' ');
            const ver = srcs.length >= 2 ? `<span class="pill pill-green">VERIFIED · ${srcs.length}×</span>` : '';
            return `<div class="pipe-hit-row">
              <div class="pipe-hit-left">
                ${pills}
                <span class="pipe-hit-site">${esc(h.site)}</span>
                ${ver}
              </div>
              <a class="btn btn-xs btn-ghost" href="${esc(h.url)}" target="_blank" rel="noopener">↗</a>
            </div>`;
          })
          .join('')
      : '<div class="empty-state">No hits yet</div>';
  }
  $('#pipeProfileFilter').addEventListener('input', renderPipeProfiles);

  function addPipeIntelCard(title, badgeHtml, bodyHtml) {
    const div = document.createElement('div');
    div.className = 'sheet';
    div.innerHTML = `<div class="sheet-head"><h2>${esc(title)}</h2><div class="filter-row">${badgeHtml || ''}</div></div>${bodyHtml}`;
    $('#pipeIntelCards').prepend(div);
  }

  window._pivotAll = (target) => {
    $('#quickInput').value = target;
    renderCluePreview();
    switchView('overview');
    $('#btnRunPipe').click();
  };

  function stopPipe() {
    if (pipeES) { pipeES.close(); pipeES = null; }
    $('#btnRunPipe').classList.remove('hidden');
    $('#btnStopPipe').classList.add('hidden');
  }
  $('#btnStopPipe').addEventListener('click', stopPipe);

  $('#btnRunPipe').addEventListener('click', () => {
    const q = $('#quickInput').value.trim();
    if (!q) return toast('ENTER INFO FIRST');
    stopPipe();
    renderCluePreview();

    const siteLimit = $('#pipeLimit').value || '200';

    pipeHits = [];
    pipeSeenUrls = new Set();
    Object.keys(pipeStageMap).forEach((k) => delete pipeStageMap[k]);
    Object.keys(pipeVerifiedMap).forEach((k) => delete pipeVerifiedMap[k]);
    Object.keys(pipeProfileByKey).forEach((k) => delete pipeProfileByKey[k]);
    if ($('#pipeVerifiedCard')) $('#pipeVerifiedCard').classList.add('hidden');
    $('#pipeIntelCards').innerHTML = '';
    $('#pipeResultsWrap').classList.remove('hidden');
    if ($('#pipeProfilesSheet')) $('#pipeProfilesSheet').classList.add('hidden');
    $('#kpiProfiles').textContent = '0';
    $('#kpiEmails').textContent = '0';
    $('#kpiAssets').textContent = '0';
    $('#kpiGraph').textContent = '0';
    renderPipeProfiles();
    renderPipeStages();

    $('#btnRunPipe').classList.add('hidden');
    $('#btnStopPipe').classList.remove('hidden');

    const params = new URLSearchParams({
      query: q,
      auto_chain: 'true',
      site_limit: siteLimit,
    });
    const es = new EventSource(`/api/report/stream?${params}`);
    pipeES = es;

    es.addEventListener('case_start', (ev) => {
      const d = JSON.parse(ev.data);
      const clues = d.clues || [];
      $('#pipeTypeBadge').textContent = clues.length === 1 ? clues[0].type.toUpperCase() : `${clues.length} CLUES`;
      state.lastModule = 'pipeline';
      state.lastTarget = d.case_label || q.slice(0, 80);
    });

    es.addEventListener('clue_start', (ev) => {
      const d = JSON.parse(ev.data);
      toast(`SCANNING ${d.index + 1}/${d.total}: ${d.type.toUpperCase()}`);
    });

    es.addEventListener('stage', (ev) => {
      const d = JSON.parse(ev.data);
      const key = d.tool;
      pipeStageMap[key] = { state: d.state, count: d.count };
      renderPipeStages();
    });

    es.addEventListener('profile_hit', (ev) => {
      const h = JSON.parse(ev.data);
      const ck = h.canonical_key || canonUrlKey(h.url);
      if (!ck) return;
      const incoming = h.sources && h.sources.length ? h.sources : [h.source || 'scan'];
      if (pipeProfileByKey[ck]) {
        const cur = pipeProfileByKey[ck];
        const merged = Array.from(new Set([...(cur.sources || []), ...incoming]));
        cur.sources = merged;
        cur.verified = merged.length >= 2;
        renderPipeProfiles();
        return;
      }
      const row = { ...h, canonical_key: ck, sources: Array.from(new Set(incoming)) };
      pipeProfileByKey[ck] = row;
      pipeSeenUrls.add(ck);
      pipeHits.unshift(row);
      if ($('#pipeProfilesSheet')) $('#pipeProfilesSheet').classList.remove('hidden');
      $('#kpiProfiles').textContent = pipeHits.length;
      renderPipeProfiles();
    });

    es.addEventListener('evidence_update', (ev) => {
      const it = JSON.parse(ev.data);
      pipeVerifiedMap[`${it.kind}:${it.key}`] = it;
      renderPipeVerified();
      if (it.kind === 'profile' && pipeProfileByKey[it.key]) {
        pipeProfileByKey[it.key].sources = it.sources;
        pipeProfileByKey[it.key].verified = true;
        renderPipeProfiles();
      }
    });

    es.addEventListener('tool_data', (ev) => {
      const pkt = JSON.parse(ev.data);
      const tool = pkt.tool;
      const d = pkt.data || {};
      const clueTag = pkt.clue ? `<span class="chip">${esc(pkt.clue.slice(0, 28))}</span>` : '';
      const chainTag = `${clueTag}${pkt.chained_from ? `<span class="pill pill-amber">AUTO ← ${esc(pkt.chained_from)}</span>` : ''}`;

      if (tool === 'email_verify') {
        const badge = `${chainTag}${evBadge(d.is_reachable)}`;
        const sx = d.syntax || {}, mx = d.mx || {}, ms = d.misc || {};
        addPipeIntelCard(
          `Email Check · ${d.input || ''}`,
          badge,
          `${kvGrid({
            syntax: sx.is_valid_syntax ? 'VALID' : 'INVALID',
            suggestion: sx.suggestion,
            mx: mx.accepts_mail ? `${(mx.records || []).length} MX` : 'NONE',
            disposable: ms.is_disposable ? 'YES' : 'NO',
            role: ms.is_role_account ? 'YES' : 'NO',
            b2c: ms.is_b2c ? 'YES' : 'NO',
          })}`
        );
      } else if (tool === 'ghunt' || tool === 'ghunt_gaia') {
        if (!d.ok) {
          addPipeIntelCard('GHunt', `${chainTag}<span class="pill pill-amber">NO MATCH</span>`, `<div class="muted">${esc(d.error || 'No public Google profile')}</div>`);
        } else {
          const p = d.normalized || {};
          const svcs = (p.activated_services || []).map((s) => `<span class="chip">${esc(s)}</span>`).join('');
          const pivBtn = p.gaia_id ? `<button class="btn btn-xs btn-primary" onclick="window._pivotAll('${esc(p.gaia_id)}')">Pivot Gaia →</button>` : '';
          addPipeIntelCard(
            'GHunt Account',
            `${chainTag}<span class="pill pill-green">FOUND</span>${pivBtn}`,
            `<div style="display:flex;gap:14px;align-items:center;margin-bottom:12px;">
              ${p.profile_photo && p.profile_photo.url && !p.profile_photo.is_default ? `<img class="portrait-frame" style="width:58px;height:58px;" src="${esc(p.profile_photo.url)}" />` : ''}
              <div><div class="hit-title">${esc(p.full_name || p.email || p.gaia_id)}</div><div class="muted"><code>${esc(p.gaia_id || '')}</code></div></div>
            </div>
            ${svcs ? `<div class="chip-list">${svcs}</div>` : ''}`
          );
        }
      } else if (tool === 'ghunt_drive') {
        if (!d.ok) addPipeIntelCard('GHunt Drive', '<span class="pill pill-red">ERR</span>', `<div class="muted">${esc(d.error || 'Not found')}</div>`);
        else {
          const dr = d.normalized || {};
          const users = (dr.users || []).slice(0, 8);
          addPipeIntelCard(
            `Drive · ${dr.title || dr.id}`,
            '<span class="pill pill-green">FOUND</span>',
            `${kvGrid({ id: dr.id, mime: dr.mime_type, modified: dr.modified_date })}${
              users.length ? `<div class="chip-list mt-sm">${users.map((u) => `<span class="id-token">${esc(u.email_address || u.name)} ${u.email_address ? `<button class="copy-btn" onclick="window._pivotAll('${esc(u.email_address)}')">Pivot→</button>` : ''}</span>`).join('')}</div>` : ''
            }`
          );
        }
      } else if (tool === 'ghunt_geo') {
        if (!d.ok) addPipeIntelCard('GHunt BSSID', '<span class="pill pill-red">ERR</span>', `<div class="muted">${esc(d.error || 'Not found')}</div>`);
        else {
          const g = d.normalized || {};
          addPipeIntelCard('Geolocation', '<span class="pill pill-green">FIX</span>', kvGrid({ lat: g.latitude, lng: g.longitude, accuracy: g.accuracy, address: g.pretty_address }));
        }
      } else if (tool === 'sylva') {
        const sum = d.summary || {};
        const gh = d.github || {};
        const dispSet = new Set(sum.disposable_emails || []);
        const emails = (sum.emails_found || []).map((em) => `<span class="id-token">${esc(em)}${dispSet.has(em) ? ' <span class="pill pill-red">TEMP</span>' : ''} <button class="copy-btn" onclick="window._pivotAll('${esc(em)}')">Pivot→</button></span>`).join('');
        const handles = (sum.handles_found || []).map((h) => `<span class="id-token">@${esc(h)} <button class="copy-btn" onclick="window._pivotAll('${esc(h)}')">Pivot→</button></span>`).join('');
        const blogBtn = (gh.profile && gh.profile.blog) ? `<button class="btn btn-xs btn-ghost" onclick="window._pivotAll('${esc(gh.profile.blog)}')">Spider Blog →</button>` : '';
        addPipeIntelCard(
          'Sylva Identity',
          `<span class="meta-tag">${(sum.emails_found || []).length} emails</span>${dispSet.size ? `<span class="pill pill-red">${dispSet.size} TEMP</span>` : ''}${blogBtn}`,
          `${kvGrid({ repos: sum.github_repos, commits: sum.commit_identities, pgp: sum.pgp_hits, reddit: sum.reddit_found ? 'YES' : 'NO' })}${emails ? `<div class="chip-list mt-sm">${emails}</div>` : ''}${handles ? `<div class="chip-list mt-sm">${handles}</div>` : ''}`
        );
      } else if (tool === 'sylva_phone') {
        addPipeIntelCard('Phone Intel', d.valid ? '<span class="pill pill-green">VALID</span>' : '<span class="pill pill-red">INVALID</span>', kvGrid(d));
      } else if (tool === 'sylva_domain') {
        addPipeIntelCard('Domain Parse', '<span class="pill pill-cyan">DNS</span>', kvGrid(d));
      } else if (tool === 'spiderdal') {
        const sites = (d.data && d.data.sites) || [];
        const pkgs = (d.data && d.data.packages) || [];
        $('#kpiAssets').textContent = sites.length + pkgs.length;
        addPipeIntelCard(
          'SpiderDAL Assets',
          `${chainTag}<span class="meta-tag">${sites.length} sites · ${pkgs.length} apps</span>`,
          `<div class="chip-list">${pkgs.slice(0, 12).map((p) => `<span class="chip">${esc(p.package_name)}</span>`).join('') || '<span class="muted">No APKs</span>'}</div>`
        );
      } else if (tool === 'hygiene') {
        const g = d.grade || '—';
        const gCls = (g === 'A+' || g === 'A' || g === 'B') ? 'pill-green' : ((g === 'C' || g === 'D') ? 'pill-amber' : 'pill-red');
        const bd = d.breakdown || {};
        const tls = d.tls || {};
        const findings = d.findings || [];
        const rows = findings.map((f) => {
          const sCls = f.severity === 'pass' ? 'pill-green' : (f.severity === 'warn' ? 'pill-amber' : 'pill-red');
          const guideBtn = (f.owasp_slug && f.severity !== 'pass')
            ? `<button class="btn btn-xs btn-ghost" onclick="window._openGuide('${esc(f.owasp_slug)}')">OWASP →</button>`
            : '';
          return `<tr>
            <td><strong>${esc(f.check)}</strong></td>
            <td><span class="pill ${sCls}">${esc(f.severity)}</span></td>
            <td class="meta-tag">${esc(f.detail)}</td>
            <td>${guideBtn}</td>
          </tr>`;
        }).join('');
        addPipeIntelCard(
          `Hygiene Grade · ${d.domain || ''}`,
          `${chainTag}<span class="pill ${gCls}" style="font-size:12px;padding:3px 9px;">${esc(g)} · ${d.score ?? 0}/100</span>`,
          `${kvGrid({
            'Email Auth': `${bd.email_auth ?? 0}/${bd.email_max ?? 40}`,
            TLS: `${bd.tls ?? 0}/${bd.tls_max ?? 25}${tls.days_left != null ? ` (${tls.days_left}d)` : ''}`,
            Headers: `${bd.headers ?? 0}/${bd.headers_max ?? 35}`,
            SPF: (d.spf && d.spf.policy) || '—',
            DMARC: (d.dmarc && d.dmarc.policy) || '—',
            DKIM: (d.dkim_selectors || []).join(', ') || 'none',
          })}
          <div class="table-wrap mt-md"><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Fix</th></tr></thead><tbody>${rows}</tbody></table></div>`
        );
      } else if (tool === 'phoneinfoga') {
        const loc = d.local || {};
        const ovh = d.ovh || {};
        const dorks = d.dorks || {};
        const dorkHtml = Object.entries(dorks).map(([grp, links]) => `
          <div class="mt-sm">
            <div class="meta-tag" style="font-weight:600;color:var(--ink);margin-bottom:4px;">${esc(grp)} (${links.length})</div>
            <div class="chip-list">${links.slice(0, 10).map((l) => `<a class="chip" href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)} ↗</a>`).join('')}</div>
          </div>`).join('');
        addPipeIntelCard(
          `PhoneInfoga · ${d.number || ''}`,
          `${chainTag}<span class="meta-tag">${d.dorks_count ?? 0} dorks</span>`,
          `${kvGrid(loc)}${Object.keys(ovh).length ? `<div class="mt-sm">${kvGrid(ovh)}</div>` : ''}${dorkHtml}`
        );
      } else if (tool === 'location') {
        const links = [
          d.gmaps_url ? `<a class="btn btn-xs btn-ghost" href="${esc(d.gmaps_url)}" target="_blank">Google Maps ↗</a>` : '',
          d.osm_url ? `<a class="btn btn-xs btn-ghost" href="${esc(d.osm_url)}" target="_blank">OSM ↗</a>` : '',
        ].join(' ');
        addPipeIntelCard(
          'Location Geocode',
          `${chainTag}<span class="meta-tag">${esc(d.lat)}, ${esc(d.lng)}</span>`,
          `<div class="mb-md">${esc(d.display_name || 'Address unavailable')}</div><div class="checks">${links}</div>`
        );
      } else if (tool === 'vehicle') {
        addPipeIntelCard(
          'Vehicle Plate (Format)',
          `<span class="chip">${esc(d.normalized || '')}</span>`,
          `${kvGrid({ State: d.state, RTO: d.rto_code, Series: d.series, Number: d.number })}
           <div class="meta-tag mt-sm">${esc(d.note || '')}</div>
           ${d.official_portal ? `<div class="mt-sm"><a class="btn btn-xs btn-primary-outline" href="${esc(d.official_portal)}" target="_blank">Official Parivahan ↗</a></div>` : ''}`
        );
      } else if (tool === 'gdns') {
        const ans = d.answers || [];
        addPipeIntelCard(
          'gDNS (DoH)',
          `${chainTag}<span class="meta-tag">${ans.length} answers · ${esc(d.resolver || 'google')}</span>`,
          ans.length
            ? `<div class="stack-gap">${ans.slice(0, 10).map((a) => `<div class="meta-tag mono"><strong>${esc(a.type)}</strong> ${esc(a.name)} → ${esc(a.data)} (TTL ${esc(String(a.ttl))})</div>`).join('')}</div>`
            : '<div class="muted">No DNS answers</div>'
        );
      } else if (tool === 'maryam') {
        const items = d.results || [];
        addPipeIntelCard(
          'Maryam OSINT Search',
          `${chainTag}<span class="meta-tag">${items.length} results</span>`,
          items.length
            ? `<div class="stack-gap">${items.slice(0, 8).map((it) => `<div><div class="hit-title"><span class="chip">${esc(it.engine)}</span> ${it.url ? `<a href="${esc(it.url)}" target="_blank">${esc(it.title || it.url)}</a>` : esc(it.title || '')}</div>${it.snippet ? `<div class="meta-tag">${esc(it.snippet)}</div>` : ''}</div>`).join('')}</div>`
            : '<div class="muted">No public mentions found</div>'
        );
      } else if (tool === 'theharvester') {
        const hs = d.host_names || [];
        const ems = d.emails || [];
        addPipeIntelCard(
          'theHarvester OSINT',
          `${chainTag}<span class="meta-tag">${hs.length} hosts · ${ems.length} emails</span>`,
          hs.length || ems.length
            ? `<div class="chip-list">${ems.slice(0, 8).map((e) => `<span class="chip">${esc(e.email)}${e.disposable ? ' [TEMP]' : ''}</span>`).join('')}${hs.slice(0, 12).map((h) => `<span class="chip">${esc(h)}</span>`).join('')}</div>`
            : '<div class="muted">No hosts or emails returned</div>'
        );
      } else if (tool === 'dnsrecon') {
        const byType = d.by_type || {};
        const tags = Object.entries(byType).map(([k, v]) => `<span class="chip">${esc(k)}: ${v}</span>`).join('');
        addPipeIntelCard(
          'DNSRecon Records',
          `${chainTag}<span class="meta-tag">${d.total_records ?? 0} records · ${d.unique_hosts ?? 0} hosts</span>`,
          tags ? `<div class="chip-list">${tags}</div>` : '<div class="muted">No DNS records returned</div>'
        );
      } else if (tool === 'fierce') {
        const found = d.found || [];
        const nearby = d.nearby || [];
        addPipeIntelCard(
          'Fierce DNS',
          `${chainTag}<span class="meta-tag">${found.length} found · ${nearby.length} nearby</span>`,
          found.length || nearby.length
            ? `<div class="chip-list">${found.slice(0, 14).map((f) => `<span class="chip" title="${esc(f.ip)}">${esc(f.host)}</span>`).join('')}</div>`
            : `<div class="muted">${esc(d.zone_transfer || 'No extra subdomains found')}</div>`
        );
      } else if (tool === 'bluto') {
        const subs = d.subdomains || [];
        const ems = d.emails || [];
        const axfrOpen = d.axfr && d.axfr.vulnerable;
        addPipeIntelCard(
          'Bluto Recon',
          `${chainTag}<span class="meta-tag">${subs.length} subs · ${ems.length} emails${axfrOpen ? ' · AXFR OPEN' : ''}</span>`,
          subs.length || ems.length
            ? `<div class="chip-list">${subs.slice(0, 14).map((s) => `<span class="chip">${s.interesting ? '★ ' : ''}${esc(s.host)}</span>`).join('')}</div>`
            : '<div class="muted">No subdomains resolved</div>'
        );
      } else if (tool === 'xray') {
        const hosts = d.hosts || [];
        addPipeIntelCard(
          'XRay Subdomains',
          `${chainTag}<span class="meta-tag">${hosts.length} hosts · ${(d.summary || {}).unique_ips ?? 0} IPs</span>`,
          hosts.length
            ? `<div class="chip-list">${hosts.slice(0, 18).map((h) => `<span class="chip" title="${esc((h.ips || []).join(', '))}">${esc(h.host)}</span>`).join('')}</div>`
            : '<div class="muted">No subdomains resolved</div>'
        );
      } else if (tool === 'aquatone') {
        const pages = (d.pages || []).filter((p) => p.status != null);
        addPipeIntelCard(
          'Aquatone Web Flyover',
          `${chainTag}<span class="meta-tag">${pages.length} live</span>`,
          pages.slice(0, 3).map((p) => `
            <div class="mb-md">
              ${p.screenshot_url ? `<img class="aq-shot" style="height:170px;border:1px solid var(--rule-strong);margin-bottom:8px;" src="${esc(p.screenshot_url)}" alt="${esc(p.url)}" />` : ''}
              <div class="hit-title"><a href="${esc(p.url)}" target="_blank">${esc(p.title || p.url)}</a></div>
              <div class="hit-meta">
                <span class="pill ${p.status < 400 ? 'pill-green' : 'pill-amber'}">${p.status}</span>
                ${p.takeover ? `<span class="pill pill-red">TAKEOVER: ${esc(p.takeover)}</span>` : ''}
                ${(p.tech || []).slice(0, 6).map((t) => `<span class="chip">${esc(t.name)}</span>`).join('')}
              </div>
            </div>`).join('') || '<div class="muted">No live HTTP pages</div>'
        );
      }
    });

    es.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      const sum = d.summary || {};
      const evd = d.evidence || {};
      (evd.items || []).forEach((it) => { pipeVerifiedMap[`${it.kind}:${it.key}`] = it; });
      renderPipeVerified();
      $('#kpiEmails').textContent = sum.emails ?? (d.discovered_emails || []).length;
      if (sum.assets) $('#kpiAssets').textContent = sum.assets;
      const g = d.graph || { nodes: [], edges: [] };
      state.lastGraph = g;
      state.lastResult = { ok: true, module: 'pipeline', query: q, summary: sum, evidence: evd, profiles: pipeHits, graph: g };
      uniGraph.setData(g);
      stopPipe();
      toast(`DONE · ${pipeHits.length} PROFILES · ${evd.verified_count ?? 0} VERIFIED · ${g.nodes.length} NODES`);
    });

    es.onerror = () => stopPipe();
  });

  // --- Aquatone Plugin Tool (Web Flyover + Screenshots + Wappalyzer + Takeover) ---
  async function loadAqMeta() {
    try {
      const r = await fetch('/api/tools/aquatone/meta');
      const m = await r.json();
      $('#aqMeta').textContent = `fp:${m.fingerprints_count} · ${m.screenshots_ready ? 'chromium OK' : 'no browser'}`;
    } catch { /* ignore */ }
  }

  function renderAqPages(data) {
    const pages = data.pages || [];
    $('#aqStats').classList.remove('hidden');
    $('#aqStatHosts').textContent = data.hosts_scanned ?? 0;
    $('#aqStatLive').textContent = data.live_pages ?? 0;
    $('#aqStatTake').textContent = data.takeovers_found ?? 0;
    $('#aqStatShots').textContent = data.screenshots_taken ?? 0;

    $('#aqOutput').innerHTML = pages.length
      ? pages.map((p) => {
          const stClass = !p.status ? 'pill-red' : p.status < 300 ? 'pill-green' : p.status < 400 ? 'pill-cyan' : 'pill-amber';
          const techHtml = (p.tech || []).map((t) => `<span class="chip">${esc(t.name)}</span>`).join('');
          const hdrs = p.headers || {};
          return `<article class="aq-card">
            ${p.screenshot_url ? `<a href="${esc(p.screenshot_url)}" target="_blank"><img class="aq-shot" src="${esc(p.screenshot_url)}" alt="${esc(p.url)}" /></a>` : ''}
            <div class="aq-body">
              <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap;">
                <span class="pill ${stClass}">${p.status ?? (p.error || 'ERR')}</span>
                <span class="muted">${p.latency_ms}ms</span>
                ${p.takeover ? `<span class="pill pill-red">TAKEOVER: ${esc(p.takeover)}</span>` : ''}
                <button class="btn btn-xs btn-ghost" onclick="window._pivotAll('${esc(p.host)}')">Pivot →</button>
              </div>
              <div class="aq-title"><a href="${esc(p.final_url || p.url)}" target="_blank" rel="noopener">${esc(p.title || p.url)}</a></div>
              <div class="muted" style="font-family:var(--mono);font-size:11px;word-break:break-all;">${esc(p.url)}${p.cname ? ` · CNAME: ${esc(p.cname)}` : ''}</div>
              ${(p.ips || []).length ? `<div class="muted" style="font-family:var(--mono);font-size:10.5px;">IP: ${esc(p.ips.join(', '))}</div>` : ''}
              ${techHtml ? `<div class="chip-list">${techHtml}</div>` : ''}
              ${(hdrs.server || hdrs['x-powered-by']) ? `<div class="muted" style="font-family:var(--mono);font-size:10.5px;">${esc([hdrs.server, hdrs['x-powered-by']].filter(Boolean).join(' · '))}</div>` : ''}
            </div>
          </article>`;
        }).join('')
      : '<div class="sheet empty-state" style="grid-column:1/-1;">No pages</div>';
  }

  $('#btnRunAq').addEventListener('click', async () => {
    const targets = $('#aqInput').value.split('\n').map((x) => x.trim()).filter(Boolean);
    if (!targets.length) return toast('ENTER HOSTS');
    const btn = $('#btnRunAq');
    btn.disabled = true; btn.textContent = '...';
    $('#aqOutput').innerHTML = '<div class="sheet empty-state" style="grid-column:1/-1;">Probing &amp; capturing screenshots…</div>';
    try {
      const r = await fetch('/api/tools/aquatone/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targets,
          ports: $('#aqPorts').value,
          screenshots: $('#aqShots').checked,
        }),
      });
      const res = await r.json();
      state.lastModule = 'aquatone';
      state.lastTarget = targets[0];
      state.lastResult = res;
      state.lastGraph = { nodes: [], edges: [] };
      renderAqPages(res.data || {});
      toast(`DONE · ${(res.data && res.data.live_pages) || 0} LIVE`);
    } catch (e) {
      $('#aqOutput').innerHTML = `<div class="sheet" style="grid-column:1/-1;"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  // --- Recon-ng Framework Plugin + Sync Bridge ---
  let rnWs = 'default';
  let rnTable = 'profiles';
  let rnTablesList = [];
  let rnModsLoaded = false;

  if ($('#btnSyncRecon')) {
    $('#btnSyncRecon').addEventListener('click', async () => {
      if (!state.lastResult) return toast('RUN SCAN FIRST');
      const r = await fetch('/api/tools/recon-ng/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspace: rnWs || 'default',
          payload: {
            query: state.lastTarget || (state.lastResult.query || ''),
            profiles: pipeHits,
            graph: state.lastGraph || { nodes: [], edges: [] },
          },
        }),
      });
      const d = await r.json();
      if (d.ok) toast(`SYNCED ${d.total_added} ROWS → ${d.workspace}`);
      else toast('SYNC FAILED');
    });
  }

  async function loadRnMeta() {
    try {
      const r = await fetch('/api/tools/recon-ng/meta');
      const m = await r.json();
      $('#rnMeta').textContent = `v${m.version} · ${m.cli_ready ? 'recon-cli OK' : 'no cli'}`;
      rnTablesList = m.tables || [];
      const wsList = m.workspaces || [{ name: 'default', counts: {} }];
      if (!wsList.some((w) => w.name === rnWs)) rnWs = wsList[0].name;
      $('#rnWsSelect').innerHTML = wsList
        .map((w) => `<option value="${esc(w.name)}" ${w.name === rnWs ? 'selected' : ''}>${esc(w.name)} (${w.total_rows || 0})</option>`)
        .join('');
      const activeWsObj = wsList.find((w) => w.name === rnWs) || { counts: {} };
      $('#rnTableChips').innerHTML = rnTablesList
        .map((t) => `<button class="toggle-chip ${t === rnTable ? 'active' : ''}" data-rn-tbl="${esc(t)}">${esc(t)} (${(activeWsObj.counts && activeWsObj.counts[t]) || 0})</button>`)
        .join('');
      $$('[data-rn-tbl]').forEach((b) => {
        b.addEventListener('click', () => {
          rnTable = b.dataset.rnTbl;
          $$('[data-rn-tbl]').forEach((x) => x.classList.toggle('active', x === b));
          loadRnRows();
        });
      });

      const keys = m.keys || [];
      $('#rnKeysPane').innerHTML = keys.length
        ? `<div class="chip-list">${keys.map((k) => `<span class="pill ${k.set ? 'pill-green' : ''}">${esc(k.name)}</span>`).join('')}</div>`
        : '<div class="muted">No API keys in ~/.recon-ng/keys.db</div>';

      loadRnRows();
    } catch { /* ignore */ }
  }

  async function loadRnRows() {
    try {
      const r = await fetch(`/api/tools/recon-ng/workspaces/${encodeURIComponent(rnWs)}/${encodeURIComponent(rnTable)}`);
      const d = await r.json();
      const cols = d.columns || [];
      const rows = d.rows || [];
      $('#rnThead').innerHTML = cols.length ? `<tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}<th></th></tr>` : '';
      $('#rnTbody').innerHTML = rows.length
        ? rows.map((row) => `<tr>${cols.map((c) => `<td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(row[c] ?? '')}</td>`).join('')}<td><button class="btn btn-xs btn-danger" onclick="window._delRnRow(${row.rowid})">×</button></td></tr>`).join('')
        : `<tr><td colspan="${Math.max(1, cols.length + 1)}" class="empty-state">Empty</td></tr>`;
    } catch { /* ignore */ }
  }

  window._delRnRow = async (rowid) => {
    await fetch(`/api/tools/recon-ng/workspaces/${encodeURIComponent(rnWs)}/${encodeURIComponent(rnTable)}/${rowid}`, { method: 'DELETE' });
    loadRnMeta();
  };

  async function loadRnModules() {
    if (rnModsLoaded) return;
    const r = await fetch('/api/tools/recon-ng/modules');
    const d = await r.json();
    const mods = d.modules || [];
    $('#rnModSelect').innerHTML = mods.length
      ? mods.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('')
      : '<option value="">No modules installed (use recon-cli marketplace)</option>';
    rnModsLoaded = true;
  }

  $('#rnWsSelect').addEventListener('change', (e) => { rnWs = e.target.value; loadRnMeta(); });
  $('#btnRnCreateWs').addEventListener('click', async () => {
    const name = $('#rnNewWs').value.trim();
    if (!name) return toast('ENTER WS NAME');
    const r = await fetch('/api/tools/recon-ng/workspaces', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: name }),
    });
    if (r.ok) {
      rnWs = name;
      $('#rnNewWs').value = '';
      toast(`CREATED ${name}`);
      loadRnMeta();
    } else toast('INVALID NAME');
  });

  $$('#rnTabs .utab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#rnTabs .utab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      const m = t.dataset.rn;
      $('#rnTablesBar').classList.toggle('hidden', m !== 'tables');
      $('#rnTablesPane').classList.toggle('hidden', m !== 'tables');
      $('#rnModulesBar').classList.toggle('hidden', m !== 'modules');
      $('#rnModOut').classList.toggle('hidden', m !== 'modules');
      $('#rnKeysPane').classList.toggle('hidden', m !== 'keys');
      if (m === 'modules') loadRnModules();
    });
  });

  $('#btnRnRunMod').addEventListener('click', async () => {
    const module = $('#rnModSelect').value;
    if (!module) return toast('NO MODULE SELECTED');
    const optStr = $('#rnModOpt').value.trim();
    const options = {};
    if (optStr && optStr.includes('=')) {
      const [k, ...rest] = optStr.split('=');
      options[k.trim()] = rest.join('=').trim();
    }
    const btn = $('#btnRnRunMod');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/recon-ng/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace: rnWs, module, options }),
      });
      const d = await r.json();
      $('#rnModOut').innerHTML = `<pre>${esc(d.stdout || d.stderr || d.error || 'Done')}</pre>`;
      loadRnMeta();
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  // --- XRay Plugin Tool (Subdomain Recon + crt.sh + Shodan/ViewDNS + Banners) ---
  let xrayEs = null;
  let xrayHostsMap = {};
  let xrayLastSummary = {};

  async function loadXrayMeta() {
    try {
      const r = await fetch('/api/tools/xray/meta');
      const m = await r.json();
      const flags = [];
      if (m.shodan_set) flags.push('shodan');
      if (m.viewdns_set) flags.push('viewdns');
      $('#xrayMeta').textContent = `v${m.version} · ${m.wordlists.length} lists${flags.length ? ' · ' + flags.join('+') : ''}`;
      $('#xrayKeyStatus').textContent = `shodan:${m.shodan_set ? 'set' : '—'} · viewdns:${m.viewdns_set ? 'set' : '—'}`;
    } catch { /* ignore */ }
  }

  function renderXrayHosts(list, summary = {}, history = []) {
    xrayHostsMap = {};
    list.forEach((h) => { xrayHostsMap[h.host] = h; });
    xrayLastSummary = summary;
    const hosts = Object.values(xrayHostsMap).sort((a, b) => a.host.localeCompare(b.host));
    $('#xrayStats').classList.remove('hidden');
    $('#xrayOutput').classList.toggle('hidden', !hosts.length);
    $('#btnXrayToAq').classList.toggle('hidden', !hosts.length);
    $('#btnXrayToRn').classList.toggle('hidden', !hosts.length);

    const ipSet = new Set();
    let portsCnt = 0;
    let banCnt = 0;
    hosts.forEach((h) => {
      (h.ips || []).forEach((ip) => ipSet.add(ip));
      portsCnt += (h.ports || []).length;
      banCnt += Object.keys(h.banners || {}).length;
    });
    $('#xrayStatHosts').textContent = summary.hosts_found ?? hosts.length;
    $('#xrayStatIps').textContent = summary.unique_ips ?? ipSet.size;
    $('#xrayStatPorts').textContent = summary.ports_reported ?? portsCnt;
    $('#xrayStatBanners').textContent = summary.banners_grabbed ?? banCnt;

    $('#xrayTbody').innerHTML = hosts.map((h) => {
      const bEntries = Object.entries(h.banners || {}).map(([k, v]) => `<div class="meta-tag"><strong style="color:var(--ink);">${esc(k)}</strong>: ${esc(String(v).slice(0, 120))}</div>`).join('');
      const pHtml = (h.ports || []).length ? h.ports.map((p) => `<span class="chip">${esc(String(p))}</span>`).join('') : '<span class="muted">—</span>';
      return `
        <tr>
          <td class="mono"><a href="https://${esc(h.host)}" target="_blank">${esc(h.host)}</a></td>
          <td class="mono">${esc((h.ips || []).join(', ') || '—')}</td>
          <td><span class="chip">${esc(h.source || 'dns')}</span></td>
          <td><div class="chip-list">${pHtml}</div></td>
          <td>${bEntries || '<span class="muted">—</span>'}</td>
          <td><button class="btn btn-xs btn-ghost" onclick="window._xrayPivotAq('${esc(h.host)}')">→ Aq</button></td>
        </tr>`;
    }).join('');

    if (history && history.length) {
      $('#xrayHistory').classList.remove('hidden');
      $('#xrayHistory').innerHTML = `
        <div class="sheet-head"><h2>ViewDNS IP History</h2><span class="meta-tag">${history.length} records</span></div>
        <div class="table-wrap"><table><thead><tr><th>IP</th><th>Location</th><th>Owner</th><th>Last Seen</th></tr></thead>
        <tbody>${history.slice(0, 30).map((r) => `<tr><td class="mono">${esc(r.ip || '')}</td><td>${esc(r.location || '')}</td><td>${esc(r.owner || '')}</td><td>${esc(r.lastseen || '')}</td></tr>`).join('')}</tbody></table></div>`;
    } else {
      $('#xrayHistory').classList.add('hidden');
    }
  }

  function stopXray() {
    if (xrayEs) { xrayEs.close(); xrayEs = null; }
    $('#btnRunXray').classList.remove('hidden');
    $('#btnStopXray').classList.add('hidden');
  }

  window._xrayPivotAq = (host) => {
    switchView('aquatone');
    $('#aqInput').value = host;
    $('#btnRunAq').click();
  };

  $('#btnXrayKeys').addEventListener('click', () => {
    $('#xrayKeysBar').classList.toggle('hidden');
  });

  $('#btnXraySaveKeys').addEventListener('click', async () => {
    const body = {};
    const sk = $('#xrayShodanKey').value;
    const vk = $('#xrayViewDnsKey').value;
    if (sk !== '') body.shodan_key = sk;
    if (vk !== '') body.viewdns_key = vk;
    const r = await fetch('/api/tools/xray/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (r.ok) {
      $('#xrayShodanKey').value = '';
      $('#xrayViewDnsKey').value = '';
      await loadXrayMeta();
      toast('XRAY KEYS SAVED');
    } else {
      toast('KEY SAVE ERROR');
    }
  });

  $('#btnStopXray').addEventListener('click', () => {
    stopXray();
    toast('XRAY STOPPED');
  });

  $('#btnXrayToAq').addEventListener('click', () => {
    const hosts = Object.keys(xrayHostsMap).sort().slice(0, 15);
    if (!hosts.length) return;
    switchView('aquatone');
    $('#aqInput').value = hosts.join('\n');
    toast(`LOADED ${hosts.length} HOSTS IN AQUATONE`);
  });

  $('#btnXrayToRn').addEventListener('click', async () => {
    const hosts = Object.values(xrayHostsMap);
    if (!hosts.length) return;
    const payload = {
      query: $('#xrayInput').value.trim(),
      profiles: [],
      graph: {
        nodes: hosts.map((h) => ({
          id: `domain:${h.host}`,
          label: h.host,
          type: 'domain',
          source: 'xray',
          url: `https://${h.host}`,
        })),
      },
    };
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  $('#btnRunXray').addEventListener('click', () => {
    const domain = $('#xrayInput').value.trim();
    if (!domain) return toast('DOMAIN REQUIRED');
    stopXray();
    xrayHostsMap = {};
    $('#xrayTbody').innerHTML = '';
    $('#xrayHistory').classList.add('hidden');
    $('#xrayOutput').classList.remove('hidden');
    $('#xrayStats').classList.remove('hidden');
    $('#xrayProgWrap').classList.remove('hidden');
    $('#xrayProgBar').style.width = '0%';
    $('#xrayProgText').textContent = 'Starting…';
    $('#btnRunXray').classList.add('hidden');
    $('#btnStopXray').classList.remove('hidden');

    const params = new URLSearchParams({
      domain,
      wordlist: $('#xrayWordlist').value,
      limit: String(parseInt($('#xrayLimit').value, 10) || 250),
      use_crtsh: String($('#xrayCrtsh').checked),
      grab_banners: String($('#xrayBanners').checked),
    });
    xrayEs = new EventSource(`/api/tools/xray/stream?${params}`);

    xrayEs.addEventListener('stage', (ev) => {
      const d = JSON.parse(ev.data);
      $('#xrayProgText').textContent = `${d.stage}: ${d.state}${d.count != null ? ` (${d.count})` : ''}`;
    });
    xrayEs.addEventListener('host_found', (ev) => {
      const h = JSON.parse(ev.data);
      xrayHostsMap[h.host] = h;
      renderXrayHosts(Object.values(xrayHostsMap));
    });
    xrayEs.addEventListener('host_updated', (ev) => {
      const h = JSON.parse(ev.data);
      xrayHostsMap[h.host] = h;
      renderXrayHosts(Object.values(xrayHostsMap));
    });
    xrayEs.addEventListener('progress', (ev) => {
      const p = JSON.parse(ev.data);
      const pct = p.total ? Math.min(100, Math.round((p.checked / p.total) * 100)) : 0;
      $('#xrayProgBar').style.width = `${pct}%`;
      $('#xrayProgText').textContent = `${p.checked} / ${p.total} · ${p.found} found`;
    });
    xrayEs.addEventListener('done', (ev) => {
      const d = JSON.parse(ev.data);
      renderXrayHosts(d.hosts || [], d.summary || {}, d.viewdns_history || []);
      state.lastModule = 'xray';
      state.lastResult = { ok: true, module: 'xray', target: domain, data: d };
      $('#xrayProgBar').style.width = '100%';
      $('#xrayProgText').textContent = `Done in ${(d.summary || {}).elapsed_s ?? 0}s`;
      stopXray();
      toast(`XRAY · ${(d.hosts || []).length} HOSTS`);
    });
    xrayEs.onerror = () => {
      stopXray();
      toast('XRAY STREAM ENDED');
    };
  });

  // --- DNSRecon Plugin Tool (DNSRecon 1.6.3 CLI + JSON + Pipeline Pivots) ---
  let drLastData = null;
  let drTypeFilter = '';

  async function loadDrMeta() {
    try {
      const r = await fetch('/api/tools/dnsrecon/meta');
      const m = await r.json();
      $('#drMeta').textContent = `v${m.version} · ${m.cli_ready ? 'cli OK' : 'no cli'}${m.shodan_set ? ' · shodan' : ''}`;
    } catch { /* ignore */ }
  }

  function syncDrControls() {
    const t = $('#drType').value;
    $('#drDict').classList.toggle('hidden', t !== 'brt' && t !== 'snoop');
    $('#drStdFlags').classList.toggle('hidden', t !== 'std');
    $('#drInput').placeholder = t === 'rvl' ? '192.0.2.0/24 or first-last' : 'example.com';
  }
  $('#drType').addEventListener('change', syncDrControls);

  function renderDrTable() {
    const recs = ((drLastData && drLastData.records) || []).filter((r) => !drTypeFilter || r.type === drTypeFilter);
    $('#drOutput').classList.toggle('hidden', !recs.length);
    $('#drTbody').innerHTML = recs.map((r) => {
      const name = r.name || r.domain || r.zone || '—';
      const addr = r.address || r.target || r.exchange || r.mname || r.strings || '—';
      const skip = new Set(['type', 'name', 'domain', 'address', 'target', 'exchange', 'mname', 'strings']);
      const extra = Object.entries(r)
        .filter(([k, v]) => !skip.has(k) && v !== '' && v != null)
        .map(([k, v]) => `${k}=${v}`)
        .join(' · ');
      return `
        <tr>
          <td><span class="chip">${esc(r.type || 'OTHER')}</span></td>
          <td class="mono">${esc(String(name))}</td>
          <td class="mono">${esc(String(addr))}</td>
          <td class="meta-tag">${esc(extra || '—')}</td>
        </tr>`;
    }).join('');
  }

  function renderDrResult(data) {
    drLastData = data || {};
    drTypeFilter = '';
    const recs = drLastData.records || [];
    const hosts = drLastData.hosts || [];
    $('#drStats').classList.remove('hidden');
    $('#drStatRecs').textContent = drLastData.total_records ?? recs.length;
    $('#drStatHosts').textContent = drLastData.unique_hosts ?? hosts.length;
    $('#drStatIps').textContent = drLastData.unique_ips ?? 0;
    $('#drStatTime').textContent = drLastData.elapsed_s != null ? `${drLastData.elapsed_s}s` : '—';

    $('#btnDrToXray').classList.toggle('hidden', !drLastData.target || drLastData.type === 'rvl');
    $('#btnDrToAq').classList.toggle('hidden', !hosts.length);
    $('#btnDrToRn').classList.toggle('hidden', !hosts.length);

    const byType = drLastData.by_type || {};
    const keys = Object.keys(byType);
    if (keys.length) {
      $('#drTypeChips').classList.remove('hidden');
      $('#drTypeChips').innerHTML =
        `<button class="chip active" data-drf="">All (${recs.length})</button>` +
        keys.map((k) => `<button class="chip" data-drf="${esc(k)}">${esc(k)} (${byType[k]})</button>`).join('');
      $$('#drTypeChips [data-drf]').forEach((btn) => {
        btn.addEventListener('click', () => {
          $$('#drTypeChips [data-drf]').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          drTypeFilter = btn.dataset.drf || '';
          renderDrTable();
        });
      });
    } else {
      $('#drTypeChips').classList.add('hidden');
    }
    renderDrTable();

    if (!recs.length && (drLastData.stdout || drLastData.stderr || drLastData.error)) {
      $('#drRaw').classList.remove('hidden');
      $('#drRaw').innerHTML = `<pre>${esc(drLastData.error || drLastData.stdout || drLastData.stderr)}</pre>`;
    } else {
      $('#drRaw').classList.add('hidden');
    }
  }

  $('#btnRunDr').addEventListener('click', async () => {
    const val = $('#drInput').value.trim();
    const scan_type = $('#drType').value;
    if (!val) return toast(scan_type === 'rvl' ? 'IP RANGE REQUIRED' : 'DOMAIN REQUIRED');
    const btn = $('#btnRunDr');
    btn.disabled = true; btn.textContent = '...';
    try {
      const payload = {
        domain: scan_type === 'rvl' ? '' : val,
        ip_range: scan_type === 'rvl' ? val : '',
        scan_type,
        dictionary: $('#drDict').value,
        nameservers: $('#drNs').value.trim(),
        axfr: $('#drAxfr').checked,
        spf_rev: $('#drSpf').checked,
        crtsh: $('#drCrt').checked,
        whois: $('#drWhois').checked,
        dnssec: $('#drDnssec').checked,
        use_shodan: $('#drShodan').checked,
        tcp: $('#drTcp').checked,
      };
      const r = await fetch('/api/tools/dnsrecon/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'DNSRECON ERROR');
      renderDrResult(res.data || {});
      state.lastModule = 'dnsrecon';
      state.lastResult = res;
      toast(`DNSRECON · ${(res.data || {}).total_records ?? 0} RECORDS`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnDrToXray').addEventListener('click', () => {
    const t = (drLastData && drLastData.target) || $('#drInput').value.trim();
    if (!t) return;
    switchView('xray');
    $('#xrayInput').value = t;
    toast(`LOADED ${t} IN XRAY`);
  });

  $('#btnDrToAq').addEventListener('click', () => {
    const hosts = ((drLastData && drLastData.hosts) || []).slice(0, 15);
    if (!hosts.length) return;
    switchView('aquatone');
    $('#aqInput').value = hosts.join('\n');
    toast(`LOADED ${hosts.length} HOSTS IN AQUATONE`);
  });

  $('#btnDrToRn').addEventListener('click', async () => {
    const hosts = (drLastData && drLastData.hosts) || [];
    if (!hosts.length) return;
    const payload = {
      query: (drLastData && drLastData.target) || $('#drInput').value.trim(),
      profiles: [],
      graph: {
        nodes: hosts.map((h) => ({
          id: `domain:${h}`,
          label: h,
          type: 'domain',
          source: 'dnsrecon',
          url: `https://${h}`,
        })),
      },
    };
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- Fierce Domain Scanner Plugin Tool (`repos/fierce-domain-scanner` + `/usr/bin/fierce`) ---
  let fiLastData = null;

  async function loadFiMeta() {
    try {
      const r = await fetch('/api/tools/fierce/meta');
      const m = await r.json();
      $('#fiMeta').textContent = `${m.cli_ready ? 'cli OK' : 'no cli'} · ${m.hosts_count} hosts`;
    } catch { /* ignore */ }
  }

  function renderFiResult(data) {
    fiLastData = data || {};
    const found = fiLastData.found || [];
    const nearby = fiLastData.nearby || [];
    const ns = fiLastData.nameservers || [];
    const hosts = fiLastData.hosts || [];
    $('#fiStats').classList.remove('hidden');
    $('#fiStatFound').textContent = found.length;
    $('#fiStatNearby').textContent = nearby.length;
    $('#fiStatNs').textContent = ns.length;
    $('#fiStatZone').textContent = fiLastData.zone_transfer ? (fiLastData.zone_transfer.toLowerCase().includes('fail') ? 'closed' : 'OPEN') : '—';

    $('#btnFiToDr').classList.toggle('hidden', !fiLastData.domain);
    $('#btnFiToXray').classList.toggle('hidden', !fiLastData.domain);
    $('#btnFiToAq').classList.toggle('hidden', !hosts.length);
    $('#btnFiToRn').classList.toggle('hidden', !hosts.length);

    const metaParts = [];
    if (ns.length) metaParts.push({ k: 'Nameservers', v: ns.join(', ') });
    if (fiLastData.soa) metaParts.push({ k: 'SOA', v: fiLastData.soa });
    if (fiLastData.zone_transfer) metaParts.push({ k: 'Zone Transfer', v: fiLastData.zone_transfer });
    if (fiLastData.wildcard) metaParts.push({ k: 'Wildcard', v: fiLastData.wildcard });
    if (metaParts.length) {
      $('#fiMetaCard').classList.remove('hidden');
      $('#fiMetaCard').innerHTML = `<div class="kv-grid">${metaParts.map((m) => `<div class="kv-row"><span class="kv-key">${esc(m.k)}</span><span class="kv-val mono">${esc(m.v)}</span></div>`).join('')}</div>`;
    } else {
      $('#fiMetaCard').classList.add('hidden');
    }

    const rows = [
      ...found.map((f) => ({ kind: 'Found', host: f.host, ip: f.ip })),
      ...nearby.map((n) => ({ kind: 'Nearby', host: n.host, ip: n.ip })),
    ];
    $('#fiOutput').classList.toggle('hidden', !rows.length);
    $('#fiTbody').innerHTML = rows.map((r) => `
      <tr>
        <td><span class="chip">${esc(r.kind)}</span></td>
        <td class="mono"><a href="https://${esc(r.host)}" target="_blank">${esc(r.host)}</a></td>
        <td class="mono">${esc(r.ip || '—')}</td>
        <td><button class="btn btn-xs btn-ghost" onclick="window._xrayPivotAq('${esc(r.host)}')">→ Aq</button></td>
      </tr>`).join('');

    if (!rows.length && (fiLastData.error || fiLastData.raw)) {
      $('#fiRaw').classList.remove('hidden');
      $('#fiRaw').innerHTML = `<pre>${esc(fiLastData.error || fiLastData.raw)}</pre>`;
    } else {
      $('#fiRaw').classList.add('hidden');
    }
  }

  $('#btnRunFi').addEventListener('click', async () => {
    const domain = $('#fiInput').value.trim();
    if (!domain) return toast('DOMAIN REQUIRED');
    const btn = $('#btnRunFi');
    btn.disabled = true; btn.textContent = '...';
    try {
      const payload = {
        domain,
        limit: parseInt($('#fiLimit').value, 10) || 200,
        traverse: parseInt($('#fiTraverse').value, 10) || 0,
        wide: $('#fiWide').checked,
        tcp: $('#fiTcp').checked,
        dns_servers: $('#fiDns').value.trim(),
      };
      const r = await fetch('/api/tools/fierce/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'FIERCE ERROR');
      renderFiResult(res.data || {});
      state.lastModule = 'fierce';
      state.lastResult = res;
      toast(`FIERCE · ${((res.data || {}).found || []).length} FOUND`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnFiToDr').addEventListener('click', () => {
    const d = (fiLastData && fiLastData.domain) || $('#fiInput').value.trim();
    if (!d) return;
    switchView('dnsrecon');
    $('#drInput').value = d;
    toast(`LOADED ${d} IN DNSRECON`);
  });

  $('#btnFiToXray').addEventListener('click', () => {
    const d = (fiLastData && fiLastData.domain) || $('#fiInput').value.trim();
    if (!d) return;
    switchView('xray');
    $('#xrayInput').value = d;
    toast(`LOADED ${d} IN XRAY`);
  });

  $('#btnFiToAq').addEventListener('click', () => {
    const hosts = ((fiLastData && fiLastData.hosts) || []).slice(0, 15);
    if (!hosts.length) return;
    switchView('aquatone');
    $('#aqInput').value = hosts.join('\n');
    toast(`LOADED ${hosts.length} HOSTS IN AQUATONE`);
  });

  $('#btnFiToRn').addEventListener('click', async () => {
    const hosts = (fiLastData && fiLastData.hosts) || [];
    if (!hosts.length) return;
    const payload = {
      query: (fiLastData && fiLastData.domain) || $('#fiInput').value.trim(),
      profiles: [],
      graph: {
        nodes: hosts.map((h) => ({
          id: `domain:${h}`,
          label: h,
          type: 'domain',
          source: 'fierce',
          url: `https://${h}`,
        })),
      },
    };
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- Bluto Plugin Tool (v2.4.17 Python 3 engine + official doc wordlists) ---
  let blLastData = null;

  async function loadBlMeta() {
    try {
      const r = await fetch('/api/tools/bluto/meta');
      const m = await r.json();
      const flags = [];
      if (m.hunter_set) flags.push('hunter');
      if (m.hibp_set) flags.push('hibp');
      $('#blMeta').textContent = `v${m.version} · ${m.interest_count} interest${flags.length ? ' · ' + flags.join('+') : ''}`;
      $('#blKeyStatus').textContent = `hunter:${m.hunter_set ? 'set' : '—'} · hibp:${m.hibp_set ? 'set' : '—'}`;
    } catch { /* ignore */ }
  }

  function renderBlResult(data) {
    blLastData = data || {};
    const subs = blLastData.subdomains || [];
    const ems = blLastData.emails || [];
    const hosts = blLastData.hosts || [];
    const axfr = blLastData.axfr || {};
    const wc = blLastData.wildcard || {};

    $('#blStats').classList.remove('hidden');
    $('#blStatSubs').textContent = subs.length;
    $('#blStatInt').textContent = (blLastData.interesting || []).length;
    $('#blStatAxfr').textContent = axfr.tested ? (axfr.vulnerable ? 'OPEN' : 'closed') : '—';
    $('#blStatEmails').textContent = ems.length;

    $('#btnBlToAq').classList.toggle('hidden', !hosts.length);
    $('#btnBlToRn').classList.toggle('hidden', !hosts.length && !ems.length);

    const rowsMeta = [
      { k: 'NS', v: (blLastData.ns || []).join(', ') || '—' },
      { k: 'MX', v: (blLastData.mx || []).join(', ') || '—' },
      { k: 'Wildcard', v: wc.detected ? `YES (${(wc.ips || []).join(', ')})` : 'no' },
      { k: 'AXFR', v: axfr.vulnerable ? `OPEN on ${axfr.transfers.map((t) => t.ns).join(', ')}` : `closed (${axfr.tested || 0} tested)` },
    ];
    $('#blMetaCard').classList.remove('hidden');
    $('#blMetaCard').innerHTML = `<div class="kv-grid">${rowsMeta.map((m) => `<div class="kv-row"><span class="kv-key">${esc(m.k)}</span><span class="kv-val mono">${esc(m.v)}</span></div>`).join('')}</div>`;

    $('#blOutput').classList.toggle('hidden', !subs.length);
    $('#blTbody').innerHTML = subs.map((s) => `
      <tr>
        <td class="mono"><a href="https://${esc(s.host)}" target="_blank">${esc(s.host)}</a></td>
        <td class="mono">${esc((s.ips || []).join(', ') || '—')}</td>
        <td><span class="chip">${esc(s.source || 'dns')}</span></td>
        <td>${s.interesting ? '<span class="pill pill-red">INTERESTING</span>' : '<span class="muted">—</span>'}</td>
        <td><button class="btn btn-xs btn-ghost" onclick="window._xrayPivotAq('${esc(s.host)}')">→ Aq</button></td>
      </tr>`).join('');

    $('#blEmailsCard').classList.toggle('hidden', !ems.length);
    $('#blEmailsBody').innerHTML = ems.map((e) => `
      <tr>
        <td class="mono">${esc(e.email)}${e.disposable ? ' <span class="pill pill-red">TEMP</span>' : ''}</td>
        <td>${esc([e.name, e.position].filter(Boolean).join(' · ') || '—')}</td>
        <td>${(e.breaches || []).length ? e.breaches.map((b) => `<span class="chip">${esc(b)}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
        <td><button class="btn btn-xs btn-ghost" onclick="window._pivotTool('email_verify', '${esc(e.email)}')">→ Check</button></td>
      </tr>`).join('');
  }

  $('#btnBlKeys').addEventListener('click', () => $('#blKeysBar').classList.toggle('hidden'));

  $('#btnBlSaveKeys').addEventListener('click', async () => {
    const body = {};
    const hk = $('#blHunterKey').value;
    const bk = $('#blHibpKey').value;
    if (hk !== '') body.hunter_key = hk;
    if (bk !== '') body.hibp_key = bk;
    const r = await fetch('/api/tools/bluto/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (r.ok) {
      $('#blHunterKey').value = '';
      $('#blHibpKey').value = '';
      await loadBlMeta();
      toast('BLUTO KEYS SAVED');
    } else {
      toast('KEY SAVE ERROR');
    }
  });

  $('#btnRunBl').addEventListener('click', async () => {
    const domain = $('#blInput').value.trim();
    if (!domain) return toast('DOMAIN REQUIRED');
    const btn = $('#btnRunBl');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/bluto/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain,
          wordlist: $('#blWordlist').value,
          limit: parseInt($('#blLimit').value, 10) || 200,
          check_axfr: $('#blAxfr').checked,
          use_crtsh: $('#blCrt').checked,
          check_emails: $('#blEmails').checked,
        }),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'BLUTO ERROR');
      renderBlResult(res.data || {});
      state.lastModule = 'bluto';
      state.lastResult = res;
      toast(`BLUTO · ${((res.data || {}).subdomains || []).length} SUBS`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnBlToAq').addEventListener('click', () => {
    const hosts = ((blLastData && blLastData.hosts) || []).slice(0, 15);
    if (!hosts.length) return;
    switchView('aquatone');
    $('#aqInput').value = hosts.join('\n');
    toast(`LOADED ${hosts.length} HOSTS IN AQUATONE`);
  });

  $('#btnBlToRn').addEventListener('click', async () => {
    const hosts = (blLastData && blLastData.hosts) || [];
    const ems = (blLastData && blLastData.emails) || [];
    if (!hosts.length && !ems.length) return;
    const nodes = [
      ...hosts.map((h) => ({ id: `domain:${h}`, label: h, type: 'domain', source: 'bluto', url: `https://${h}` })),
      ...ems.map((e) => ({ id: `email:${e.email}`, label: e.disposable ? `${e.email} [TEMP]` : e.email, type: 'email', source: 'bluto' })),
    ];
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload: { query: $('#blInput').value.trim(), profiles: [], graph: { nodes } } }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- OWASP Maryam Plugin Tool (Meta Search + Safe OSINT/Search/Iris Catalog) ---
  let myLastData = null;

  async function loadMyMeta() {
    try {
      const r = await fetch('/api/tools/maryam/meta');
      const m = await r.json();
      $('#myMeta').textContent = `v${m.version} · ${m.catalog_count} modules · ${m.live_engines.length} live`;
    } catch { /* ignore */ }
  }

  async function loadMyCatalog() {
    const q = $('#myCatFilter').value.trim();
    const cat = $('#myCatSelect').value;
    const params = new URLSearchParams({ category: cat, q });
    const r = await fetch(`/api/tools/maryam/catalog?${params}`);
    const d = await r.json();
    $('#myCatBody').innerHTML = (d.modules || []).map((m) => `
      <tr>
        <td class="mono">${esc(m.id)}</td>
        <td><span class="chip">${esc(m.category)}</span></td>
        <td class="meta-tag">${esc(m.description || m.name)}</td>
        <td>${m.live ? '<span class="pill pill-green">live</span>' : '<span class="muted">catalog</span>'}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="muted">No matching modules</td></tr>';
  }

  function renderMyResults(data) {
    myLastData = data || {};
    const items = myLastData.results || [];
    const doms = myLastData.domains || [];
    $('#btnMyToRn').classList.toggle('hidden', !doms.length);
    if (!items.length) {
      $('#mySearchOut').innerHTML = '<div class="sheet"><div class="muted">No results returned.</div></div>';
      return;
    }
    const grouped = {};
    items.forEach((it) => { (grouped[it.engine] = grouped[it.engine] || []).push(it); });
    $('#mySearchOut').innerHTML = Object.entries(grouped).map(([eng, list]) => `
      <div class="sheet">
        <div class="sheet-head"><h2>${esc(eng)}</h2><span class="meta-tag">${list.length}</span></div>
        <div class="stack-gap">
          ${list.map((it) => `
            <div>
              <div class="hit-title">${it.url ? `<a href="${esc(it.url)}" target="_blank">${esc(it.title || it.url)}</a>` : esc(it.title || '')}</div>
              ${it.snippet ? `<div class="meta-tag">${esc(it.snippet)}</div>` : ''}
            </div>`).join('')}
        </div>
      </div>`).join('');
  }

  $$('#myTabs .utab').forEach((tab) => {
    tab.addEventListener('click', () => {
      $$('#myTabs .utab').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      const mode = tab.dataset.my;
      $('#mySearchBar').classList.toggle('hidden', mode !== 'search');
      $('#mySearchOut').classList.toggle('hidden', mode !== 'search');
      $('#myCatalogBar').classList.toggle('hidden', mode !== 'catalog');
      $('#myCatalogOut').classList.toggle('hidden', mode !== 'catalog');
      if (mode === 'catalog') loadMyCatalog();
    });
  });

  $('#myEngines').addEventListener('change', (ev) => {
    const inp = ev.target;
    if (inp && inp.type === 'checkbox') inp.parentElement.classList.toggle('active', inp.checked);
  });

  $('#myCatFilter').addEventListener('input', () => loadMyCatalog());
  $('#myCatSelect').addEventListener('change', () => loadMyCatalog());

  $('#btnRunMy').addEventListener('click', async () => {
    const query = $('#myInput').value.trim();
    if (!query) return toast('QUERY REQUIRED');
    const engines = $$('#myEngines input[type="checkbox"]:checked').map((el) => el.value);
    if (!engines.length) return toast('SELECT AN ENGINE');
    const btn = $('#btnRunMy');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/maryam/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, engines, limit: 8 }),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'MARYAM ERROR');
      renderMyResults(res.data || {});
      state.lastModule = 'maryam';
      state.lastResult = res;
      toast(`MARYAM · ${(res.data || {}).total_results ?? 0} RESULTS`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnMyToRn').addEventListener('click', async () => {
    const doms = (myLastData && myLastData.domains) || [];
    if (!doms.length) return;
    const nodes = doms.map((h) => ({ id: `domain:${h}`, label: h, type: 'domain', source: 'maryam', url: `https://${h}` }));
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload: { query: $('#myInput').value.trim(), profiles: [], graph: { nodes } } }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- theHarvester 4.11.1 Plugin Tool (55 sources + JSON + Pipeline Pivots) ---
  let thLastData = null;
  let thLoadedSources = false;
  const TH_DEFAULT_SRC = new Set(['crtsh', 'hackertarget', 'rapiddns', 'certspotter', 'otx']);

  async function loadThMeta() {
    try {
      const r = await fetch('/api/tools/theharvester/meta');
      const m = await r.json();
      $('#thMeta').textContent = `v${m.version} · ${m.sources_count} sources · ${m.cli_ready ? 'cli OK' : 'no cli'}`;
      if (!thLoadedSources && Array.isArray(m.free_sources)) {
        thLoadedSources = true;
        const freeSet = new Set(m.free_sources);
        const list = [...m.free_sources, ...(m.sources || []).filter((s) => !freeSet.has(s))];
        $('#thSources').innerHTML = list.map((s) => {
          const chk = TH_DEFAULT_SRC.has(s);
          return `<label class="toggle-chip${chk ? ' active' : ''}" title="${freeSet.has(s) ? 'no key' : 'api key'}"><input type="checkbox" value="${esc(s)}"${chk ? ' checked' : ''} /> ${esc(s)}${freeSet.has(s) ? '' : '*'}</label>`;
        }).join('');
        $('#thSources').addEventListener('change', (ev) => {
          const inp = ev.target;
          if (inp && inp.type === 'checkbox') inp.parentElement.classList.toggle('active', inp.checked);
        });
      }
    } catch { /* ignore */ }
  }

  function renderThResult(data) {
    thLastData = data || {};
    const hosts = thLastData.hosts || [];
    const hostNames = thLastData.host_names || [];
    const emails = thLastData.emails || [];
    const ips = thLastData.ips || [];
    const asns = thLastData.asns || [];
    const urls = thLastData.interesting_urls || [];
    const takeovers = thLastData.takeovers || [];
    const people = thLastData.people || [];

    $('#thStats').classList.remove('hidden');
    $('#thStatHosts').textContent = hostNames.length || hosts.length;
    $('#thStatEmails').textContent = emails.length;
    $('#thStatIps').textContent = ips.length;
    $('#thStatAsns').textContent = asns.length;

    $('#btnThToAq').classList.toggle('hidden', !hostNames.length);
    $('#btnThToRn').classList.toggle('hidden', !hostNames.length && !emails.length);

    $('#thEmailsCard').classList.toggle('hidden', !emails.length);
    $('#thEmailsBody').innerHTML = emails.map((e) => `
      <tr>
        <td class="mono">${esc(e.email)}</td>
        <td>${e.disposable ? '<span class="pill pill-red">TEMP</span>' : '<span class="muted">—</span>'}</td>
        <td class="checks">
          <button class="btn btn-xs btn-ghost" onclick="window._pivotTool('email_verify', '${esc(e.email)}')">→ Check</button>
          <button class="btn btn-xs btn-ghost" onclick="window._pivotTool('email', '${esc(e.email)}')">→ GHunt</button>
        </td>
      </tr>`).join('');

    $('#thHostsCard').classList.toggle('hidden', !hosts.length);
    $('#thHostsBody').innerHTML = hosts.map((h) => `
      <tr>
        <td class="mono"><a href="https://${esc(h.host)}" target="_blank">${esc(h.host)}</a></td>
        <td class="mono">${esc(h.ip || '—')}</td>
        <td><button class="btn btn-xs btn-ghost" onclick="window._xrayPivotAq('${esc(h.host)}')">→ Aq</button></td>
      </tr>`).join('');

    const extras = [];
    if (takeovers.length) extras.push(`<div class="mb-md"><strong style="color:var(--accent);">Takeovers (${takeovers.length})</strong><div class="chip-list mt-sm">${takeovers.map((t) => `<span class="chip">${esc(t)}</span>`).join('')}</div></div>`);
    if (asns.length) extras.push(`<div class="mb-md"><strong>ASNs (${asns.length})</strong><div class="chip-list mt-sm">${asns.map((a) => `<span class="chip">${esc(a)}</span>`).join('')}</div></div>`);
    if (people.length) extras.push(`<div class="mb-md"><strong>People (${people.length})</strong><div class="chip-list mt-sm">${people.map((p) => `<span class="chip">${esc(p)}</span>`).join('')}</div></div>`);
    if (urls.length) extras.push(`<div><strong>URLs (${urls.length})</strong><div class="stack-gap mt-sm">${urls.slice(0, 20).map((u) => `<a class="mono" href="${esc(u)}" target="_blank">${esc(u)}</a>`).join('')}</div></div>`);
    if (extras.length) {
      $('#thExtraCard').classList.remove('hidden');
      $('#thExtraCard').innerHTML = extras.join('');
    } else if (!hosts.length && !emails.length && (thLastData.error || thLastData.stdout)) {
      $('#thExtraCard').classList.remove('hidden');
      $('#thExtraCard').innerHTML = `<pre>${esc(thLastData.error || thLastData.stdout)}</pre>`;
    } else {
      $('#thExtraCard').classList.add('hidden');
    }
  }

  $('#btnRunTh').addEventListener('click', async () => {
    const domain = $('#thInput').value.trim();
    if (!domain) return toast('DOMAIN REQUIRED');
    const sources = $$('#thSources input[type="checkbox"]:checked').map((el) => el.value);
    if (!sources.length) return toast('SELECT A SOURCE');
    const btn = $('#btnRunTh');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/theharvester/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain,
          sources,
          limit: parseInt($('#thLimit').value, 10) || 200,
          dns_resolve: $('#thResolve').checked,
          dns_lookup: $('#thDns').checked,
          takeover: $('#thTakeover').checked,
          shodan: $('#thShodan').checked,
        }),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'HARVESTER ERROR');
      renderThResult(res.data || {});
      state.lastModule = 'theharvester';
      state.lastResult = res;
      toast(`HARVESTER · ${((res.data || {}).host_names || []).length} HOSTS · ${((res.data || {}).emails || []).length} EMAILS`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnThToAq').addEventListener('click', () => {
    const hs = ((thLastData && thLastData.host_names) || []).slice(0, 15);
    if (!hs.length) return;
    switchView('aquatone');
    $('#aqInput').value = hs.join('\n');
    toast(`LOADED ${hs.length} HOSTS IN AQUATONE`);
  });

  $('#btnThToRn').addEventListener('click', async () => {
    const hs = (thLastData && thLastData.host_names) || [];
    const ems = (thLastData && thLastData.emails) || [];
    if (!hs.length && !ems.length) return;
    const nodes = [
      ...hs.map((h) => ({ id: `domain:${h}`, label: h, type: 'domain', source: 'theharvester', url: `https://${h}` })),
      ...ems.map((e) => ({ id: `email:${e.email}`, label: e.disposable ? `${e.email} [TEMP]` : e.email, type: 'email', source: 'theharvester' })),
    ];
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload: { query: $('#thInput').value.trim(), profiles: [], graph: { nodes } } }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- gDNS (DoH) Plugin Tool (`hrbrmstr/gdns` port — Google / Cloudflare DoH) ---
  let gdLastData = null;

  async function loadGdMeta() {
    try {
      const r = await fetch('/api/tools/gdns/meta');
      const m = await r.json();
      $('#gdMeta').textContent = `${m.resolvers.join('/')} · ${m.record_types.length} types`;
    } catch { /* ignore */ }
  }

  function renderGdResult(data) {
    gdLastData = data || {};
    const answers = gdLastData.answers || [];
    const doms = gdLastData.domains || [];
    $('#gdStats').classList.remove('hidden');
    $('#gdStatQ').textContent = gdLastData.queries_count ?? 0;
    $('#gdStatAns').textContent = gdLastData.answers_count ?? answers.length;
    $('#gdStatIps').textContent = gdLastData.unique_ips ?? 0;
    $('#gdStatTime').textContent = gdLastData.elapsed_s != null ? `${gdLastData.elapsed_s}s` : '—';
    $('#btnGdToAq').classList.toggle('hidden', !doms.length);
    $('#btnGdToRn').classList.toggle('hidden', !doms.length);

    $('#gdOutput').classList.toggle('hidden', !answers.length);
    $('#gdTbody').innerHTML = answers.map((a) => `
      <tr>
        <td class="mono">${esc(a.entity)}</td>
        <td class="mono">${esc(a.name)}</td>
        <td><span class="chip">${esc(a.type)}</span></td>
        <td class="mono">${esc(String(a.ttl))}</td>
        <td class="mono">${esc(a.data)}</td>
        <td>${esc(a.status || '')}${a.ad ? ' <span class="pill pill-green">AD</span>' : ''}</td>
      </tr>`).join('');
  }

  $('#btnRunGd').addEventListener('click', async () => {
    const targets = $('#gdInput').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (!targets.length) return toast('DOMAIN OR IP REQUIRED');
    const btn = $('#btnRunGd');
    btn.disabled = true; btn.textContent = '...';
    try {
      const r = await fetch('/api/tools/gdns/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targets,
          rtype: $('#gdType').value,
          resolver: $('#gdResolver').value,
          cd: $('#gdCd').checked,
          edns_subnet: $('#gdEcs').value.trim(),
        }),
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'GDNS ERROR');
      renderGdResult(res.data || {});
      state.lastModule = 'gdns';
      state.lastResult = res;
      toast(`GDNS · ${(res.data || {}).answers_count ?? 0} ANSWERS`);
    } finally {
      btn.disabled = false; btn.textContent = 'Run';
    }
  });

  $('#btnGdToAq').addEventListener('click', () => {
    const doms = ((gdLastData && gdLastData.domains) || []).slice(0, 15);
    if (!doms.length) return;
    switchView('aquatone');
    $('#aqInput').value = doms.join('\n');
    toast(`LOADED ${doms.length} HOSTS IN AQUATONE`);
  });

  $('#btnGdToRn').addEventListener('click', async () => {
    const doms = (gdLastData && gdLastData.domains) || [];
    if (!doms.length) return;
    const nodes = doms.map((h) => ({ id: `domain:${h}`, label: h, type: 'domain', source: 'gdns', url: `https://${h}` }));
    const r = await fetch('/api/tools/recon-ng/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'default', payload: { query: doms[0], profiles: [], graph: { nodes } } }),
    });
    const d = await r.json();
    if (r.ok) toast(`SYNCED +${d.total_added} TO RECON-NG`);
    else toast('SYNC FAILED');
  });

  // --- OWASP Cheat Sheet Series (Defensive Reference Library — 145 guides) ---
  function safeMdPreview(md) {
    const lines = String(md || '').split('\n');
    const out = [];
    let inCode = false;
    for (const raw of lines) {
      if (raw.trim().startsWith('```')) {
        out.push(inCode ? '</pre>' : '<pre>');
        inCode = !inCode;
        continue;
      }
      if (inCode) {
        out.push(esc(raw));
        continue;
      }
      const ln = raw.trimEnd();
      if (ln.startsWith('### ')) out.push(`<h3 class="mt-md">${esc(ln.slice(4))}</h3>`);
      else if (ln.startsWith('## ')) out.push(`<h2 class="mt-md" style="border-bottom:1px solid var(--rule);padding-bottom:4px;">${esc(ln.slice(3))}</h2>`);
      else if (ln.startsWith('# ')) out.push(`<h1 style="font-family:var(--serif);margin-bottom:8px;">${esc(ln.slice(2))}</h1>`);
      else if (ln.startsWith('- ') || ln.startsWith('* ')) out.push(`<div class="meta-tag" style="color:var(--ink);padding-left:12px;">• ${esc(ln.slice(2))}</div>`);
      else if (!ln.trim()) out.push('<div style="height:6px;"></div>');
      else out.push(`<p style="font-size:13.5px;line-height:1.6;margin:4px 0;">${esc(ln)}</p>`);
    }
    if (inCode) out.push('</pre>');
    return out.join('\n');
  }

  async function loadOwaspGuides(query = '') {
    try {
      const r = await fetch(`/api/tools/owasp-guides/search?q=${encodeURIComponent(query)}&limit=150`);
      const d = await r.json();
      if ($('#owaspMeta')) $('#owaspMeta').textContent = `${d.count} guides`;
      if (!$('#owaspList')) return;
      $('#owaspList').innerHTML = (d.guides || []).map((g) => `
        <button class="pipe-hit-row" style="width:100%;text-align:left;cursor:pointer;border:none;border-bottom:1px solid var(--rule);background:transparent;" onclick="window._openGuide('${esc(g.slug)}')">
          <div>
            <div class="hit-title">${esc(g.title)}</div>
            ${g.snippet ? `<div class="meta-tag">${esc(g.snippet.slice(0, 110))}…</div>` : ''}
          </div>
        </button>`).join('') || '<div class="empty-state">No guides found</div>';
    } catch { /* ignore */ }
  }

  window._openGuide = async (slug) => {
    switchView('guides');
    const reader = $('#owaspReader');
    if (!reader) return;
    reader.innerHTML = '<div class="muted">Loading…</div>';
    try {
      const r = await fetch(`/api/tools/owasp-guides/read/${encodeURIComponent(slug)}`);
      if (!r.ok) { reader.innerHTML = '<div class="muted">Guide not found.</div>'; return; }
      const d = await r.json();
      reader.innerHTML = `<div style="max-height:620px;overflow-y:auto;padding-right:6px;">${safeMdPreview(d.markdown)}</div>`;
    } catch {
      reader.innerHTML = '<div class="muted">Failed to load guide.</div>';
    }
  };

  if ($('#owaspSearch')) {
    let owTimer = null;
    $('#owaspSearch').addEventListener('input', (e) => {
      clearTimeout(owTimer);
      owTimer = setTimeout(() => loadOwaspGuides(e.target.value.trim()), 150);
    });
  }

  // --- Guides Tabs + Curated Resource Directory (`repos/Awesome-Hacking`) ---
  async function loadAwDir(query = '') {
    try {
      const r = await fetch(`/api/tools/awesome-dir/search?q=${encodeURIComponent(query)}`);
      const d = await r.json();
      if ($('#awMeta')) $('#awMeta').textContent = `${d.count} / ${d.total}`;
      if (!$('#awTbody')) return;
      $('#awTbody').innerHTML = (d.items || []).map((it) => `
        <tr>
          <td class="mono"><a href="${esc(it.url)}" target="_blank" rel="noopener">${esc(it.title)} ↗</a></td>
          <td><span class="chip">${esc(it.section || 'Links')}</span></td>
          <td class="meta-tag">${esc(it.description || '')}</td>
        </tr>`).join('') || '<tr><td colspan="3" class="muted">No matching resources</td></tr>';
    } catch { /* ignore */ }
  }

  $$('#guidesTabs .utab').forEach((tab) => {
    tab.addEventListener('click', () => {
      $$('#guidesTabs .utab').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      const isDir = tab.dataset.gd === 'dir';
      if ($('#owaspSearchBar')) $('#owaspSearchBar').classList.toggle('hidden', isDir);
      if ($('#owaspPane')) $('#owaspPane').classList.toggle('hidden', isDir);
      if ($('#awSearchBar')) $('#awSearchBar').classList.toggle('hidden', !isDir);
      if ($('#awPane')) $('#awPane').classList.toggle('hidden', !isDir);
      if (isDir) loadAwDir($('#awSearch') ? $('#awSearch').value.trim() : '');
    });
  });

  if ($('#awSearch')) {
    let awTimer = null;
    $('#awSearch').addEventListener('input', (e) => {
      clearTimeout(awTimer);
      awTimer = setTimeout(() => loadAwDir(e.target.value.trim()), 150);
    });
  }

  // --- Unified API Settings Panel (All Keys in One Place — Masked Only) ---
  function renderSettingsPanel(data) {
    const catalog = (data && data.catalog) || [];
    const keys = (data && data.keys) || {};
    if ($('#settingsMeta')) $('#settingsMeta').textContent = `${data.secrets_set ?? 0} / ${data.secrets_total ?? 0} keys set`;
    if (!$('#settingsTbody')) return;
    $('#settingsTbody').innerHTML = catalog.map((item) => {
      const val = keys[item.key];
      const isSet = item.secret ? Boolean(val && val.set) : Boolean(val);
      const maskedTxt = item.secret ? (isSet ? val.masked : 'not set') : (val || 'not set');
      return `
        <tr>
          <td><strong>${esc(item.label)}</strong><div class="meta-tag mono">${esc(item.key)}</div></td>
          <td class="meta-tag">${esc(item.used_by)}</td>
          <td><span class="pill ${isSet ? 'pill-green' : 'pill-amber'}">${isSet ? 'SET' : 'EMPTY'}</span> <span class="meta-tag mono">${esc(maskedTxt)}</span></td>
          <td><input class="input input-sm" data-set-key="${esc(item.key)}" type="${item.secret ? 'password' : 'text'}" placeholder="${isSet ? 'Leave blank to keep' : 'Paste key…'}" autocomplete="off" style="min-width:210px;padding:6px 9px;" /></td>
          <td>${isSet ? `<button class="btn btn-xs btn-ghost" onclick="window._clearSetting('${esc(item.key)}')">Clear</button>` : ''}</td>
        </tr>`;
    }).join('');
  }

  async function loadSettingsView() {
    try {
      const r = await fetch('/api/settings');
      const d = await r.json();
      renderSettingsPanel(d);
    } catch { /* ignore */ }
  }

  window._clearSetting = async (key) => {
    const r = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updates: { [key]: '' } }),
    });
    if (r.ok) {
      const d = await r.json();
      renderSettingsPanel(d);
      toast(`CLEARED ${key}`);
    } else {
      toast('CLEAR FAILED');
    }
  };

  if ($('#btnSaveAllSettings')) {
    $('#btnSaveAllSettings').addEventListener('click', async () => {
      const updates = {};
      $$('#settingsTbody [data-set-key]').forEach((inp) => {
        const v = inp.value.trim();
        if (v !== '') updates[inp.dataset.setKey] = v;
      });
      if (!Object.keys(updates).length) return toast('NO CHANGES');
      const btn = $('#btnSaveAllSettings');
      btn.disabled = true; btn.textContent = '...';
      try {
        const r = await fetch('/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ updates }),
        });
        if (r.ok) {
          const d = await r.json();
          renderSettingsPanel(d);
          toast(`SAVED ${Object.keys(updates).length} KEY(S)`);
        } else {
          toast('SAVE FAILED');
        }
      } finally {
        btn.disabled = false; btn.textContent = 'Save All';
      }
    });
  }

  // --- Local EXIF / PDF Metadata Extractor (Drop or Pick Photo/PDF) ---
  async function handleMetaFile(file) {
    if (!file) return;
    if (file.size > 15 * 1024 * 1024) return toast('MAX 15 MB');
    toast(`EXTRACTING ${file.name}…`);
    try {
      const buf = await file.arrayBuffer();
      const r = await fetch('/api/tools/metadata/extract?geocode=true', {
        method: 'POST',
        headers: { 'X-Filename': file.name, 'Content-Type': 'application/octet-stream' },
        body: buf,
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'METADATA ERROR');
      const d = res.data || {};
      $('#pipeResultsWrap').classList.remove('hidden');

      let gpsHtml = '';
      if (d.gps) {
        const g = d.gps;
        const addr = (d.reverse_geo && d.reverse_geo.display_name) || '';
        const coordStr = `${g.lat}, ${g.lng}`;
        gpsHtml = `
          <div class="mt-md" style="border-top:1px solid var(--rule);padding-top:12px;">
            <div class="checks" style="justify-content:space-between;margin-bottom:8px;">
              <strong>GPS: <span class="mono">${esc(coordStr)}</span>${g.altitude != null ? ` · ${esc(String(g.altitude))}m` : ''}</strong>
              <div class="checks">
                <a class="btn btn-xs btn-ghost" href="${esc(g.gmaps_url)}" target="_blank" rel="noopener">Google Maps ↗</a>
                <a class="btn btn-xs btn-ghost" href="${esc(g.osm_url)}" target="_blank" rel="noopener">OSM ↗</a>
                <button class="btn btn-xs btn-primary-outline" onclick="window._pivotAll('${esc(coordStr)}')">Scan Coords →</button>
              </div>
            </div>
            ${addr ? `<div class="meta-tag mb-md">${esc(addr)}</div>` : ''}
            <iframe src="${esc(g.osm_embed_url)}" style="width:100%;height:260px;border:1px solid var(--rule-strong);" loading="lazy"></iframe>
          </div>`;
      }

      const camGrid = Object.keys(d.camera || {}).length ? `<div class="mt-sm">${kvGrid(d.camera)}</div>` : '';
      const pdfGrid = Object.keys(d.pdf || {}).length ? `<div class="mt-sm">${kvGrid(d.pdf)}</div>` : '';
      const tsGrid = Object.keys(d.timestamps || {}).length ? `<div class="mt-sm">${kvGrid(d.timestamps)}</div>` : '';
      const rawEntries = Object.entries(d.tags || {});
      const rawHtml = rawEntries.length
        ? `<details class="mt-md"><summary class="meta-tag" style="cursor:pointer;">All tags (${rawEntries.length})</summary><div class="table-wrap mt-sm" style="max-height:260px;overflow-y:auto;"><table><tbody>${rawEntries.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table></div></details>`
        : '';

      addPipeIntelCard(
        `Metadata · ${d.filename || file.name}`,
        `<span class="chip">${esc(d.kind || 'file')}</span>${d.gps ? '<span class="pill pill-green">GPS FOUND</span>' : '<span class="meta-tag">no GPS</span>'}`,
        `${kvGrid({ Size: `${Math.round((d.size_bytes || 0) / 1024)} KB`, MIME: d.mime || '—', 'SHA-256': (d.sha256 || '').slice(0, 20) + '…', MD5: d.md5 || '—' })}${camGrid}${pdfGrid}${tsGrid}${gpsHtml}${rawHtml}`
      );
      state.lastModule = 'metadata';
      state.lastResult = res;
      toast(d.gps ? 'METADATA + GPS EXTRACTED' : `METADATA OK (${d.tags_count || 0} tags)`);
    } catch {
      toast('UPLOAD FAILED');
    }
  }

  if ($('#btnMetaUpload') && $('#metaFileInput')) {
    $('#btnMetaUpload').addEventListener('click', () => $('#metaFileInput').click());
    $('#metaFileInput').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) handleMetaFile(f);
      e.target.value = '';
    });
  }

  const heroBox = $('.unified-hero');
  if (heroBox) {
    heroBox.addEventListener('dragover', (e) => { e.preventDefault(); heroBox.style.outline = '2px dashed var(--accent)'; });
    heroBox.addEventListener('dragleave', () => { heroBox.style.outline = ''; });
    heroBox.addEventListener('drop', (e) => {
      e.preventDefault();
      heroBox.style.outline = '';
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) handleMetaFile(f);
    });
  }

  // --- Standalone Report Export (Single-File HTML / Markdown / CSV) ---
  function _exportBaseName() {
    const raw = (state.lastTarget || ($('#quickInput') && $('#quickInput').value) || 'osint-report').trim();
    const safe = raw.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
    return safe || 'osint-report';
  }

  function _downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function _csvCell(v) {
    const s = String(v == null ? '' : v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  function buildStandaloneHtml() {
    const title = state.lastTarget || 'OSINT Case Report';
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const kpiHtml = `
      <div class="kpi">
        <div><span>Profiles</span><b>${esc($('#kpiProfiles') ? $('#kpiProfiles').textContent : '0')}</b></div>
        <div><span>Emails</span><b>${esc($('#kpiEmails') ? $('#kpiEmails').textContent : '0')}</b></div>
        <div><span>Assets</span><b>${esc($('#kpiAssets') ? $('#kpiAssets').textContent : '0')}</b></div>
        <div><span>Graph Nodes</span><b>${esc($('#kpiGraph') ? $('#kpiGraph').textContent : '0')}</b></div>
      </div>`;

    const pane = $('#pipeFeedPane');
    let bodyHtml = '';
    if (pane && !$('#pipeResultsWrap').classList.contains('hidden')) {
      const clone = pane.cloneNode(true);
      // Keep exported HTML strictly static & offline-safe
      clone.querySelectorAll('script, button, input, select, textarea, iframe').forEach((el) => el.remove());
      clone.querySelectorAll('.hidden').forEach((el) => el.remove());
      bodyHtml = clone.innerHTML;
    } else if (state.lastResult) {
      bodyHtml = `<div class="sheet"><pre>${esc(JSON.stringify(state.lastResult, null, 2))}</pre></div>`;
    } else {
      return null;
    }

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>OSINT Report — ${esc(title)}</title>
<style>
  body{margin:0;background:#f6f3ed;color:#161412;font-family:Inter,system-ui,sans-serif;line-height:1.5;}
  .wrap{max-width:1100px;margin:0 auto;padding:32px 24px 60px;}
  header{border-bottom:2px solid #161412;padding-bottom:14px;margin-bottom:20px;}
  h1{font-family:Georgia,serif;font-size:32px;margin:0 0 6px;}
  .meta{font-family:ui-monospace,monospace;font-size:11px;color:#5f584f;text-transform:uppercase;letter-spacing:.08em;}
  .kpi{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid #161412;background:#fff;margin-bottom:20px;}
  .kpi div{padding:14px 16px;border-right:1px solid #ddd6cb;}
  .kpi div:last-child{border-right:none;}
  .kpi span{display:block;font-family:ui-monospace,monospace;font-size:10px;color:#6f665b;text-transform:uppercase;letter-spacing:.1em;}
  .kpi b{font-family:Georgia,serif;font-size:28px;}
  .sheet{background:#fff;border:1px solid #161412;padding:18px;margin-bottom:16px;break-inside:avoid;}
  .sheet-head{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #ddd6cb;padding-bottom:8px;margin-bottom:12px;}
  h2{font-family:Georgia,serif;font-size:20px;margin:0;}
  .kv-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:8px 16px;}
  .kv-row{display:flex;justify-content:space-between;gap:10px;border-bottom:1px dashed #e2dcd2;padding:4px 0;font-size:12.5px;}
  .kv-key{color:#6f665b;font-family:ui-monospace,monospace;font-size:11px;}
  .chip-list{display:flex;flex-wrap:wrap;gap:6px;}
  .chip,.pill{display:inline-block;border:1px solid #bfb6a8;padding:2px 8px;font-family:ui-monospace,monospace;font-size:11px;background:#faf8f4;}
  .pill-green{border-color:#1e5641;color:#1e5641;background:#eef6f2;}
  .pill-red{border-color:#9e2a2b;color:#9e2a2b;background:#fbefef;}
  .pill-amber{border-color:#92400e;color:#92400e;background:#fef6e7;}
  .pill-cyan{border-color:#1d3557;color:#1d3557;background:#eef3f8;}
  table{width:100%;border-collapse:collapse;font-size:12.5px;}
  th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #e6dfd5;vertical-align:top;}
  th{font-family:ui-monospace,monospace;font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:#6f665b;}
  .mono{font-family:ui-monospace,monospace;word-break:break-all;}
  .meta-tag{font-size:11.5px;color:#5f584f;}
  .pipe-hit-row{display:flex;justify-content:space-between;align-items:center;padding:8px 14px;border-bottom:1px solid #eee8de;}
  a{color:#9e2a2b;text-decoration:none;}
  pre{background:#faf8f4;border:1px solid #ddd6cb;padding:12px;overflow:auto;font-size:11.5px;}
  @media print{body{background:#fff;}.wrap{padding:0;}}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="meta">OSINT Auto Case Desk · Standalone Report · ${esc(ts)}</div>
      <h1>${esc(title)}</h1>
    </header>
    ${kpiHtml}
    ${bodyHtml}
  </div>
</body>
</html>`;
  }

  function buildMarkdownReport() {
    const title = state.lastTarget || 'OSINT Case Report';
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const lines = [
      `# OSINT Report — ${title}`,
      ``,
      `- **Generated:** ${ts}`,
      `- **Module:** ${state.lastModule || 'pipeline'}`,
      `- **Profiles:** ${$('#kpiProfiles') ? $('#kpiProfiles').textContent : pipeHits.length}`,
      `- **Emails:** ${$('#kpiEmails') ? $('#kpiEmails').textContent : 0}`,
      `- **Assets:** ${$('#kpiAssets') ? $('#kpiAssets').textContent : 0}`,
      `- **Graph Nodes:** ${$('#kpiGraph') ? $('#kpiGraph').textContent : 0}`,
      ``,
    ];

    const verified = Object.values(pipeVerifiedMap).sort((a, b) => b.count - a.count);
    if (verified.length) {
      lines.push(`## Cross-Tool Verified (${verified.length})`, ``, `| Kind | Item | Count | Sources |`, `|---|---|---|---|`);
      verified.forEach((v) => {
        lines.push(`| ${v.kind} | ${v.url ? `[${v.label || v.key}](${v.url})` : (v.label || v.key)} | ${v.count}× | ${(v.sources || []).join(', ')} |`);
      });
      lines.push(``);
    }

    if (pipeHits.length) {
      lines.push(`## Profiles & Accounts (${pipeHits.length})`, ``, `| Site | URL | Sources | Verified |`, `|---|---|---|---|`);
      pipeHits.forEach((h) => {
        const srcs = h.sources && h.sources.length ? h.sources : [h.source || 'scan'];
        lines.push(`| ${h.site || ''} | ${h.url || ''} | ${srcs.join(', ')} | ${srcs.length >= 2 ? `YES (${srcs.length}×)` : 'no'} |`);
      });
      lines.push(``);
    }

    const res = state.lastResult;
    if (res && res.summary && res.summary.clues && res.summary.clues.length) {
      lines.push(`## Clues`, ``);
      res.summary.clues.forEach((c) => lines.push(`- **${c.type.toUpperCase()}:** \`${c.value}\``));
      lines.push(``);
    }
    if (res && res.module === 'metadata' && res.data) {
      const d = res.data;
      lines.push(`## File Metadata — ${d.filename}`, ``, `- **SHA-256:** \`${d.sha256 || ''}\``, `- **MD5:** \`${d.md5 || ''}\``);
      if (d.gps) lines.push(`- **GPS:** \`${d.gps.lat}, ${d.gps.lng}\` ([Google Maps](${d.gps.gmaps_url}))`);
      lines.push(``);
    }
    if (res && res.graph && Array.isArray(res.graph.nodes) && res.graph.nodes.length) {
      lines.push(`## Graph Nodes (${res.graph.nodes.length})`, ``, `| Type | Label | Source | Verified |`, `|---|---|---|---|`);
      res.graph.nodes.slice(0, 150).forEach((n) => {
        lines.push(`| ${n.type || ''} | ${n.label || ''} | ${n.source || ''} | ${n.verified ? `${n.sources_count || 2}×` : '1×'} |`);
      });
      lines.push(``);
    }
    return lines.join('\n');
  }

  function buildCsvReport() {
    const rows = [['kind', 'label', 'value_or_url', 'sources', 'sources_count', 'verified']];
    const verified = Object.values(pipeVerifiedMap);
    const verKeys = new Set();
    verified.forEach((v) => {
      verKeys.add(`${v.kind}:${v.key}`);
      rows.push([v.kind, v.label || v.key, v.url || v.key, (v.sources || []).join(';'), v.count || 1, v.verified ? 'yes' : 'no']);
    });
    pipeHits.forEach((h) => {
      const ck = h.canonical_key || canonUrlKey(h.url);
      if (verKeys.has(`profile:${ck}`)) return;
      const srcs = h.sources && h.sources.length ? h.sources : [h.source || 'scan'];
      rows.push(['profile', h.site || '', h.url || '', srcs.join(';'), srcs.length, srcs.length >= 2 ? 'yes' : 'no']);
    });
    const g = state.lastGraph || (state.lastResult && state.lastResult.graph) || { nodes: [] };
    (g.nodes || []).forEach((n) => {
      if (n.type === 'target') return;
      rows.push([n.type || 'node', n.label || '', n.url || n.pivot || '', (n.sources || [n.source || '']).filter(Boolean).join(';'), n.sources_count || 1, n.verified ? 'yes' : 'no']);
    });
    if (rows.length === 1 && state.lastResult && state.lastResult.module === 'metadata' && state.lastResult.data) {
      const d = state.lastResult.data;
      Object.entries(d.tags || {}).forEach(([k, v]) => rows.push(['metadata', k, v, 'exiftool', 1, 'no']));
    }
    return rows.map((r) => r.map(_csvCell).join(',')).join('\r\n') + '\r\n';
  }

  if ($('#btnExportHtml')) {
    $('#btnExportHtml').addEventListener('click', () => {
      const html = buildStandaloneHtml();
      if (!html) return toast('NOTHING TO EXPORT');
      _downloadFile(`${_exportBaseName()}.html`, html, 'text/html;charset=utf-8');
      toast('EXPORTED HTML');
    });
  }
  if ($('#btnExportMd')) {
    $('#btnExportMd').addEventListener('click', () => {
      if (!state.lastResult && !pipeHits.length) return toast('NOTHING TO EXPORT');
      _downloadFile(`${_exportBaseName()}.md`, buildMarkdownReport(), 'text/markdown;charset=utf-8');
      toast('EXPORTED MARKDOWN');
    });
  }
  if ($('#btnExportCsv')) {
    $('#btnExportCsv').addEventListener('click', () => {
      if (!state.lastResult && !pipeHits.length) return toast('NOTHING TO EXPORT');
      _downloadFile(`${_exportBaseName()}.csv`, buildCsvReport(), 'text/csv;charset=utf-8');
      toast('EXPORTED CSV');
    });
  }

  // --- Standalone Tool Views: PhoneInfoga, Hygiene Grader, EXIF/Metadata ---
  async function loadPiMeta() {
    try {
      const r = await fetch('/api/tools/phoneinfoga/meta');
      const m = await r.json();
      if ($('#piMeta')) $('#piMeta').textContent = `v${m.version} · ${m.cli_ready ? 'cli OK' : 'no cli'}`;
    } catch { /* ignore */ }
  }

  if ($('#btnRunPi')) {
    $('#btnRunPi').addEventListener('click', async () => {
      const phone = $('#piInput').value.trim();
      if (!phone) return toast('PHONE REQUIRED');
      const btn = $('#btnRunPi');
      btn.disabled = true; btn.textContent = '...';
      try {
        const r = await fetch('/api/tools/phoneinfoga/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ phone, use_ovh: Boolean($('#piOvh') && $('#piOvh').checked) }),
        });
        const res = await r.json();
        if (!r.ok) return toast(res.detail || 'PHONEINFOGA ERROR');
        const d = res.data || {};
        const dorksHtml = Object.entries(d.dorks || {}).map(([grp, links]) => `
          <div class="sheet">
            <div class="sheet-head"><h2>${esc(grp)}</h2><span class="meta-tag">${links.length}</span></div>
            <div class="chip-list">${links.map((l) => `<a class="chip" href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)} ↗</a>`).join('')}</div>
          </div>`).join('');
        $('#piOutput').innerHTML = `
          <div class="sheet">
            <div class="sheet-head"><h2>${esc(d.number || phone)}</h2><span class="meta-tag">${d.dorks_count ?? 0} dorks</span></div>
            ${kvGrid(d.local || {})}
            ${Object.keys(d.ovh || {}).length ? `<div class="mt-md">${kvGrid(d.ovh)}</div>` : ''}
          </div>
          ${dorksHtml}`;
        state.lastModule = 'phoneinfoga';
        state.lastTarget = d.number || phone;
        state.lastResult = res;
        toast(`PHONEINFOGA · ${d.dorks_count ?? 0} DORKS`);
      } finally {
        btn.disabled = false; btn.textContent = 'Run';
      }
    });
  }
  if ($('#btnPiToCase')) {
    $('#btnPiToCase').addEventListener('click', () => {
      const v = $('#piInput').value.trim();
      if (v) window._pivotAll(v);
    });
  }

  if ($('#btnRunHy')) {
    $('#btnRunHy').addEventListener('click', async () => {
      const target = $('#hyInput').value.trim();
      if (!target) return toast('DOMAIN OR EMAIL REQUIRED');
      const btn = $('#btnRunHy');
      btn.disabled = true; btn.textContent = '...';
      try {
        const r = await fetch('/api/tools/hygiene/check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target }),
        });
        const res = await r.json();
        if (!r.ok) return toast(res.detail || 'HYGIENE ERROR');
        const d = res.data || {};
        const g = d.grade || '—';
        const gCls = (g === 'A+' || g === 'A' || g === 'B') ? 'pill-green' : ((g === 'C' || g === 'D') ? 'pill-amber' : 'pill-red');
        const bd = d.breakdown || {};
        const tls = d.tls || {};
        const rows = (d.findings || []).map((f) => {
          const sCls = f.severity === 'pass' ? 'pill-green' : (f.severity === 'warn' ? 'pill-amber' : 'pill-red');
          const guideBtn = (f.owasp_slug && f.severity !== 'pass') ? `<button class="btn btn-xs btn-ghost" onclick="window._openGuide('${esc(f.owasp_slug)}')">OWASP →</button>` : '';
          return `<tr><td><strong>${esc(f.check)}</strong></td><td><span class="pill ${sCls}">${esc(f.severity)}</span></td><td class="meta-tag">${esc(f.detail)}</td><td>${guideBtn}</td></tr>`;
        }).join('');
        $('#hyOutput').innerHTML = `
          <div class="sheet">
            <div class="sheet-head">
              <h2>${esc(d.domain || target)}</h2>
              <span class="pill ${gCls}" style="font-size:13px;padding:4px 10px;">${esc(g)} · ${d.score ?? 0}/100</span>
            </div>
            ${kvGrid({
              'Email Auth': `${bd.email_auth ?? 0}/${bd.email_max ?? 40}`,
              TLS: `${bd.tls ?? 0}/${bd.tls_max ?? 25}${tls.days_left != null ? ` (${tls.days_left}d)` : ''}`,
              Headers: `${bd.headers ?? 0}/${bd.headers_max ?? 35}`,
              SPF: (d.spf && d.spf.policy) || '—',
              DMARC: (d.dmarc && d.dmarc.policy) || '—',
              DKIM: (d.dkim_selectors || []).join(', ') || 'none',
            })}
            <div class="table-wrap mt-md"><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Fix</th></tr></thead><tbody>${rows}</tbody></table></div>
          </div>`;
        state.lastModule = 'hygiene';
        state.lastTarget = d.domain || target;
        state.lastResult = res;
        toast(`HYGIENE · ${g} (${d.score ?? 0}/100)`);
      } finally {
        btn.disabled = false; btn.textContent = 'Grade';
      }
    });
  }
  if ($('#btnHyToCase')) {
    $('#btnHyToCase').addEventListener('click', () => {
      const v = $('#hyInput').value.trim();
      if (v) window._pivotAll(v);
    });
  }

  async function handleMetaToContainer(file, targetEl) {
    if (!file || !targetEl) return;
    if (file.size > 15 * 1024 * 1024) return toast('MAX 15 MB');
    toast(`EXTRACTING ${file.name}…`);
    try {
      const buf = await file.arrayBuffer();
      const r = await fetch('/api/tools/metadata/extract?geocode=true', {
        method: 'POST',
        headers: { 'X-Filename': file.name, 'Content-Type': 'application/octet-stream' },
        body: buf,
      });
      const res = await r.json();
      if (!r.ok) return toast(res.detail || 'METADATA ERROR');
      const d = res.data || {};
      let gpsHtml = '';
      if (d.gps) {
        const g = d.gps;
        const addr = (d.reverse_geo && d.reverse_geo.display_name) || '';
        const coordStr = `${g.lat}, ${g.lng}`;
        gpsHtml = `
          <div class="mt-md" style="border-top:1px solid var(--rule);padding-top:12px;">
            <div class="checks" style="justify-content:space-between;margin-bottom:8px;">
              <strong>GPS: <span class="mono">${esc(coordStr)}</span>${g.altitude != null ? ` · ${esc(String(g.altitude))}m` : ''}</strong>
              <div class="checks">
                <a class="btn btn-xs btn-ghost" href="${esc(g.gmaps_url)}" target="_blank" rel="noopener">Google Maps ↗</a>
                <a class="btn btn-xs btn-ghost" href="${esc(g.osm_url)}" target="_blank" rel="noopener">OSM ↗</a>
                <button class="btn btn-xs btn-primary-outline" onclick="window._pivotAll('${esc(coordStr)}')">Scan Coords →</button>
              </div>
            </div>
            ${addr ? `<div class="meta-tag mb-md">${esc(addr)}</div>` : ''}
            <iframe src="${esc(g.osm_embed_url)}" style="width:100%;height:260px;border:1px solid var(--rule-strong);" loading="lazy"></iframe>
          </div>`;
      }
      const rawEntries = Object.entries(d.tags || {});
      const rawHtml = rawEntries.length
        ? `<details class="mt-md"><summary class="meta-tag" style="cursor:pointer;">All tags (${rawEntries.length})</summary><div class="table-wrap mt-sm" style="max-height:260px;overflow-y:auto;"><table><tbody>${rawEntries.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table></div></details>`
        : '';
      targetEl.innerHTML = `
        <div class="sheet">
          <div class="sheet-head"><h2>${esc(d.filename || file.name)}</h2><div><span class="chip">${esc(d.kind || 'file')}</span> ${d.gps ? '<span class="pill pill-green">GPS FOUND</span>' : '<span class="meta-tag">no GPS</span>'}</div></div>
          ${kvGrid({ Size: `${Math.round((d.size_bytes || 0) / 1024)} KB`, MIME: d.mime || '—', 'SHA-256': (d.sha256 || '').slice(0, 20) + '…', MD5: d.md5 || '—' })}
          ${Object.keys(d.camera || {}).length ? `<div class="mt-sm">${kvGrid(d.camera)}</div>` : ''}
          ${Object.keys(d.pdf || {}).length ? `<div class="mt-sm">${kvGrid(d.pdf)}</div>` : ''}
          ${Object.keys(d.timestamps || {}).length ? `<div class="mt-sm">${kvGrid(d.timestamps)}</div>` : ''}
          ${gpsHtml}${rawHtml}
        </div>`;
      state.lastModule = 'metadata';
      state.lastTarget = d.filename || file.name;
      state.lastResult = res;
      toast(d.gps ? 'METADATA + GPS EXTRACTED' : `METADATA OK (${d.tags_count || 0} tags)`);
    } catch {
      toast('UPLOAD FAILED');
    }
  }

  if ($('#btnMetaPagePick') && $('#metaPageFile')) {
    $('#btnMetaPagePick').addEventListener('click', () => $('#metaPageFile').click());
    $('#metaPageFile').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) handleMetaToContainer(f, $('#metaPageOutput'));
      e.target.value = '';
    });
  }
  const metaDZ = $('#metaDropZone');
  if (metaDZ) {
    metaDZ.addEventListener('dragover', (e) => { e.preventDefault(); metaDZ.style.outline = '2px dashed var(--accent)'; });
    metaDZ.addEventListener('dragleave', () => { metaDZ.style.outline = ''; });
    metaDZ.addEventListener('drop', (e) => {
      e.preventDefault();
      metaDZ.style.outline = '';
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) handleMetaToContainer(f, $('#metaPageOutput'));
    });
  }

  // --- Kraken Web Interface Survey & Review Tracker (`Sw4mpf0x/Kraken` port) ---
  let krStateFilter = '';

  async function loadKrakenView() {
    const project = ($('#krProject') && $('#krProject').value.trim()) || 'default';
    try {
      const [mr, hr] = await Promise.all([
        fetch('/api/tools/kraken/meta'),
        fetch(`/api/tools/kraken/hosts?project=${encodeURIComponent(project)}&state=${encodeURIComponent(krStateFilter)}`),
      ]);
      const meta = await mr.json();
      const data = await hr.json();
      if ($('#krMeta')) $('#krMeta').textContent = `${meta.total_hosts ?? 0} total · ${meta.screenshots_ready ? 'chromium OK' : 'no browser'}`;
      const c = data.counts || {};
      if ($('#krCntUn')) $('#krCntUn').textContent = c.unchecked ?? 0;
      if ($('#krCntIp')) $('#krCntIp').textContent = c.in_progress ?? 0;
      if ($('#krCntRev')) $('#krCntRev').textContent = c.reviewed ?? 0;
      if ($('#krCntFlag')) $('#krCntFlag').textContent = c.flagged ?? 0;

      const items = data.items || [];
      if (!$('#krOutput')) return;
      $('#krOutput').innerHTML = items.length
        ? items.map((it) => `
          <div class="sheet">
            <div class="sheet-head">
              <div>
                <a class="mono" href="${esc(it.url)}" target="_blank" rel="noopener"><strong>${esc(it.url)}</strong></a>
                ${it.status_code ? `<span class="pill ${it.status_code < 400 ? 'pill-green' : 'pill-amber'}">${esc(String(it.status_code))}</span>` : ''}
                ${it.title ? `<span class="meta-tag"> · ${esc(it.title)}</span>` : ''}
              </div>
              <div class="checks">
                <select class="select select-sm" onchange="window._krUpdate('${esc(it.id)}', {review_state: this.value})">
                  <option value="unchecked"${it.review_state === 'unchecked' ? ' selected' : ''}>unchecked</option>
                  <option value="in_progress"${it.review_state === 'in_progress' ? ' selected' : ''}>in_progress</option>
                  <option value="reviewed"${it.review_state === 'reviewed' ? ' selected' : ''}>reviewed</option>
                  <option value="flagged"${it.review_state === 'flagged' ? ' selected' : ''}>flagged</option>
                </select>
                <button class="btn btn-xs btn-ghost" onclick="window._krDelete('${esc(it.id)}')">Del</button>
              </div>
            </div>
            <div class="two-col" style="grid-template-columns:${it.screenshot_url ? '260px 1fr' : '1fr'};gap:14px;">
              ${it.screenshot_url ? `<img src="${esc(it.screenshot_url)}" alt="${esc(it.url)}" style="width:100%;height:150px;object-fit:cover;border:1px solid var(--rule-strong);" />` : ''}
              <div class="stack-gap" style="gap:8px;">
                <input class="input input-sm" type="text" placeholder="tags (comma separated)" value="${esc(it.tags || '')}" id="krTags_${esc(it.id)}" />
                <textarea class="input textarea" rows="2" placeholder="Assessment notes…" id="krNotes_${esc(it.id)}">${esc(it.notes || '')}</textarea>
                <div><button class="btn btn-xs btn-primary-outline" onclick="window._krSaveText('${esc(it.id)}')">Save Notes</button></div>
              </div>
            </div>
          </div>`).join('')
        : '<div class="sheet"><div class="empty-state">No hosts surveyed yet in this project.</div></div>';
    } catch { /* ignore */ }
  }

  window._krUpdate = async (id, body) => {
    const r = await fetch(`/api/tools/kraken/hosts/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (r.ok) { loadKrakenView(); toast('UPDATED'); }
    else toast('UPDATE FAILED');
  };

  window._krSaveText = (id) => {
    const tags = $(`#krTags_${id}`) ? $(`#krTags_${id}`).value : '';
    const notes = $(`#krNotes_${id}`) ? $(`#krNotes_${id}`).value : '';
    window._krUpdate(id, { tags, notes });
  };

  window._krDelete = async (id) => {
    const r = await fetch(`/api/tools/kraken/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (r.ok) { loadKrakenView(); toast('DELETED'); }
  };

  $$('#krFilterChips [data-krf]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $$('#krFilterChips [data-krf]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      krStateFilter = btn.dataset.krf || '';
      loadKrakenView();
    });
  });

  if ($('#krProject')) $('#krProject').addEventListener('change', loadKrakenView);

  if ($('#btnRunKr')) {
    $('#btnRunKr').addEventListener('click', async () => {
      const targets = $('#krInput').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      if (!targets.length) return toast('HOST OR URL REQUIRED');
      const project = ($('#krProject') && $('#krProject').value.trim()) || 'default';
      const btn = $('#btnRunKr');
      btn.disabled = true; btn.textContent = '...';
      try {
        const r = await fetch('/api/tools/kraken/survey', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ project, targets, screenshots: Boolean($('#krShots') && $('#krShots').checked) }),
        });
        const d = await r.json();
        if (!r.ok) return toast(d.detail || 'SURVEY ERROR');
        await loadKrakenView();
        toast(`KRAKEN · +${d.added} ADDED · ${d.screenshots_taken} SHOTS`);
      } finally {
        btn.disabled = false; btn.textContent = 'Survey & Add';
      }
    });
  }

  if ($('#btnKrReport')) {
    $('#btnKrReport').addEventListener('click', async () => {
      const project = ($('#krProject') && $('#krProject').value.trim()) || 'default';
      const r = await fetch(`/api/tools/kraken/report?project=${encodeURIComponent(project)}`);
      if (!r.ok) return toast('REPORT FAILED');
      const md = await r.text();
      _downloadFile(`kraken-${project}.md`, md, 'text/markdown;charset=utf-8');
      toast('KRAKEN REPORT EXPORTED');
    });
  }

  loadStatus();
})();
