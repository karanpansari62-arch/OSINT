(() => {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const state = {
    status: null,
    lastModule: null,
    lastTarget: '',
    lastResult: null,
    lastGraph: { nodes: [], edges: [] },
  };

  const VIEW_META = {
    overview: ['Dossier Desk', 'Offensive Google Intelligence Framework — unified archival paper console for all 6 GHunt modules.'],
    email: ['Email Lookup', 'Resolve a Google account by email — profile, Gaia ID, Chat, Google+, Play Games, Maps & Calendar.'],
    gaia: ['Gaia ID Lookup', 'Investigate a Google account directly using its numeric Gaia ID.'],
    drive: ['Drive Metadata', 'Inspect any Google Drive file or folder ID/URL — sharing roles, users, comments & capabilities.'],
    geolocate: ['BSSID Geolocation', 'Triangulate coordinates and street address from a Wi-Fi BSSID or Google Geolocation JSON body.'],
    spiderdal: ['SpiderDAL — Asset Links', 'Recursively map linked websites and Android packages via Google Digital Asset Links (no login needed).'],
    session: ['Session / Login Manager', 'Local GHunt credentials check (~/.malfrats/ghunt/creds.m) without ever printing secret tokens.'],
    dossiers: ['Saved Dossiers', 'Archival SQLite history with JSON, CSV & Markdown report exports.'],
  };

  const NODE_COLORS = {
    target: '#8e2420',
    site: '#1e3a5f',
    package: '#a23b5e',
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
    const [title, sub] = VIEW_META[view] || ['GHunt Dossier', ''];
    $('#pageTitle').textContent = title;
    $('#pageSubtitle').textContent = sub;
    if (view === 'spiderdal') requestAnimationFrame(() => dalGraph.resizeAndRender());
    if (view === 'dossiers') loadDossiers();
    if (view === 'session') loadStatus();
  }

  $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
  $$('[data-jump]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.jump)));

  function kvGrid(obj) {
    if (!obj || typeof obj !== 'object') return '';
    const entries = Object.entries(obj).filter(([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length));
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
    return `<div class="card">
      <div class="info-box">
        <strong style="color:var(--seal)">${esc(res.error || 'GHunt returned no data')}</strong>
        ${res.action_required ? `<div class="muted mt-sm">${esc(res.action_required)}</div>` : ''}
      </div>
      <div class="stack-gap mt-sm">${rawDrawers(res)}</div>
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

  // --- Status Loader ---
  async function loadStatus() {
    try {
      const res = await fetch('/api/status');
      const st = await res.json();
      state.status = st;

      $('#navVersion').textContent = `v${st.version}`;
      $('#brandEdition').textContent = st.edition || 'Spider Edition';
      $('#kpiVersion').textContent = `v${st.version}`;
      $('#kpiCli').textContent = st.cli_ready ? 'FOUND' : 'MISSING';
      $('#kpiCliPath').textContent = st.cli_binary || 'Run ./scripts/setup.sh';
      $('#kpiSession').textContent = st.creds_complete ? 'ACTIVE' : 'NEEDED';
      $('#kpiSessionSub').textContent = st.creds_complete
        ? `Updated ${(st.creds_updated_at || '').slice(0, 10)}`
        : 'Run ghunt login in terminal';
      $('#kpiDossiers').textContent = st.dossiers_count ?? 0;
      $('#navDossiersCount').textContent = st.dossiers_count ?? 0;
      $('#navSessionBadge').textContent = st.creds_complete ? 'OK' : 'LOGIN';

      const pill = $('#sideAuthPill');
      pill.textContent = st.creds_complete ? 'Session Active' : 'Login Needed';
      pill.className = `pill ${st.creds_complete ? 'pill-green' : 'pill-amber'}`;

      // Overview module cards
      $('#overviewModules').innerHTML = (st.modules || [])
        .map(
          (m) => `
          <div class="module-card" data-open-mod="${esc(m.id)}">
            <div class="module-card-top">
              <div class="module-card-title">${esc(m.name)}</div>
              <span class="pill ${m.ready ? 'pill-green' : 'pill-amber'}">${m.ready ? 'READY' : 'SETUP'}</span>
            </div>
            <div><code>${esc(m.cmd)}</code></div>
            <div class="muted">${m.requires_login ? 'Requires Google session' : 'No login required'}</div>
          </div>`
        )
        .join('');
      $$('[data-open-mod]').forEach((card) =>
        card.addEventListener('click', () => switchView(card.dataset.openMod === 'login' ? 'session' : card.dataset.openMod))
      );

      // Session view details
      const cp = st.creds_parts || {};
      $('#sessionDetails').innerHTML = `
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">CLI Binary</div><div class="kv-val">${esc(st.cli_binary || 'Not found')}</div></div>
          <div class="kv-item"><div class="kv-label">Credentials File</div><div class="kv-val">${esc(st.creds_path)}</div></div>
          <div class="kv-item"><div class="kv-label">File Exists</div><div class="kv-val">${st.creds_exists ? 'YES' : 'NO'}</div></div>
          <div class="kv-item"><div class="kv-label">Last Updated</div><div class="kv-val">${esc(st.creds_updated_at ? st.creds_updated_at.slice(0, 19).replace('T', ' ') + ' UTC' : '—')}</div></div>
        </div>
        <div class="chip-list mt-sm">
          <span class="pill ${cp.cookies ? 'pill-green' : 'pill-red'}">Cookies: ${cp.cookies ? 'OK' : 'Missing'}</span>
          <span class="pill ${cp.osids ? 'pill-green' : 'pill-red'}">OSIDs: ${cp.osids ? 'OK' : 'Missing'}</span>
          <span class="pill ${cp.master_token ? 'pill-green' : 'pill-red'}">Master Token: ${cp.master_token ? 'OK' : 'Missing'}</span>
        </div>
        <div class="muted mt-sm">Secrets inside <code>creds.m</code> are never exposed to the browser or saved to Git.</div>
      `;

      const man = st.manifest || {};
      $('#sessionManifest').innerHTML = `
        <div><a href="${esc(man.url || 'https://github.com/mxrch/GHunt')}" target="_blank">${esc(man.url || 'https://github.com/mxrch/GHunt.git')}</a></div>
        <div class="mt-sm" style="margin-top:4px">Branch: <code>${esc(man.branch || 'master')}</code> · Commit: <code>${esc((man.commit || '').slice(0, 10))}</code></div>
      `;

      loadDossiers(true);
    } catch (e) {
      toast('Failed to fetch GHunt status: ' + e.message);
    }
  }

  $('#btnRefreshStatus').addEventListener('click', loadStatus);
  $('#btnSessionRecheck').addEventListener('click', async () => {
    await loadStatus();
    toast('Session status refreshed.');
  });

  // --- Quick Dispatch Auto-Detect ---
  $('#quickInput').addEventListener('input', () => {
    const v = $('#quickInput').value.trim();
    if (!v) return;
    if (v.includes('@')) $('#quickModule').value = 'email';
    else if (v.includes('drive.google.com') || v.includes('docs.google.com')) $('#quickModule').value = 'drive';
    else if (/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(v)) $('#quickModule').value = 'geolocate';
    else if (/^\d{15,25}$/.test(v)) $('#quickModule').value = 'gaia';
    else if (v.includes('.') && !v.includes(' ')) $('#quickModule').value = 'spiderdal';
  });

  $('#btnQuickRun').addEventListener('click', () => {
    const val = $('#quickInput').value.trim();
    const mod = $('#quickModule').value;
    if (!val) return toast('Enter a target first.');
    if (mod === 'email') {
      $('#emailInput').value = val;
      switchView('email');
      $('#btnRunEmail').click();
    } else if (mod === 'gaia') {
      $('#gaiaInput').value = val;
      switchView('gaia');
      $('#btnRunGaia').click();
    } else if (mod === 'drive') {
      $('#driveInput').value = val;
      switchView('drive');
      $('#btnRunDrive').click();
    } else if (mod === 'geolocate') {
      $('#bssidInput').value = val;
      switchView('geolocate');
      $('#btnRunBssid').click();
    } else {
      $('#dalUrl').value = val;
      switchView('spiderdal');
      $('#btnRunDal').click();
    }
  });
  $('#quickInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('#btnQuickRun').click();
  });

  // --- Render Google Profile (Email & Gaia) ---
  function renderProfileDossier(res, mode) {
    if (!res.ok) return renderErrorCard(res);
    const p = res.normalized || {};
    const initials = (p.full_name || p.email || p.gaia_id || 'G').slice(0, 2).toUpperCase();
    const hasCustomPhoto = p.profile_photo && p.profile_photo.url && !p.profile_photo.is_default;
    const hasCustomCover = p.cover_photo && p.cover_photo.url && !p.cover_photo.is_default;

    const services = (p.activated_services || [])
      .map((s) => `<span class="chip chip-handle">${esc(s)}</span>`)
      .join('');
    const userTypes = (p.user_types || [])
      .map((u) => `<span class="pill pill-cyan">${esc(u)}</span>`)
      .join('');

    let html = `<div class="card">`;
    if (hasCustomCover) {
      html += `<img class="cover-strip" src="${esc(p.cover_photo.url)}" alt="Cover Photo" />`;
    }
    html += `
      <div class="dossier-hero">
        ${
          hasCustomPhoto
            ? `<img class="avatar-frame" src="${esc(p.profile_photo.url)}" alt="Profile Picture" />`
            : `<div class="avatar-placeholder">${esc(initials)}</div>`
        }
        <div class="dossier-identity">
          <div class="dossier-name">${esc(p.full_name || p.email || p.gaia_id || 'Google Account')}</div>
          <div class="hit-meta">
            ${p.email ? `<span class="chip chip-email">${esc(p.email)}</span>` : ''}
            ${p.gaia_id ? `<span class="chip">Gaia ID: ${esc(p.gaia_id)}</span>` : ''}
            ${userTypes}
          </div>
        </div>
        <div class="filter-row">
          ${p.gaia_id && mode === 'email' ? `<button class="btn btn-xs btn-primary" onclick="window._pivotGaia('${esc(p.gaia_id)}')">Pivot Gaia ID →</button>` : ''}
          ${p.maps && p.maps.contrib_url ? `<a class="btn btn-xs btn-ghost" href="${esc(p.maps.contrib_url)}" target="_blank" rel="noopener">Maps Reviews ↗</a>` : ''}
        </div>
      </div>

      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">Last Profile Edit</div><div class="kv-val">${esc(p.last_updated || 'Not reported')}</div></div>
        <div class="kv-item"><div class="kv-label">Containers</div><div class="kv-val">${esc((p.containers || []).join(', ') || 'PROFILE')}</div></div>
        <div class="kv-item"><div class="kv-label">Chat Entity Type</div><div class="kv-val">${esc((p.chat_data && p.chat_data.entity_type) || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Chat Customer ID</div><div class="kv-val">${esc((p.chat_data && p.chat_data.customer_id) || 'Not found')}</div></div>
        <div class="kv-item"><div class="kv-label">Enterprise User</div><div class="kv-val">${p.gplus_data && p.gplus_data.is_enterprise_user ? 'YES' : 'No'}</div></div>
        <div class="kv-item"><div class="kv-label">Profile Photo</div><div class="kv-val">${hasCustomPhoto ? 'Custom' : 'Default'}</div></div>
      </div>

      ${services ? `<div class="mt-sm"><h4>Activated Google Services</h4><div class="chip-list">${services}</div></div>` : ''}
    </div>`;

    // Play Games
    if (p.play_games) {
      html += `<div class="card"><h4>Google Play Games Profile</h4>${kvGrid(p.play_games)}</div>`;
    }

    // Maps Stats
    if (p.maps && p.maps.stats) {
      html += `<div class="card"><h4>Google Maps Contributor Stats</h4>${kvGrid(p.maps.stats)}</div>`;
    }

    // Calendar
    if (p.calendar) {
      const calDet = p.calendar.details || {};
      const calEvs = (p.calendar.events && p.calendar.events.items) || [];
      html += `<div class="card"><h4>Public Google Calendar</h4>${kvGrid(calDet)}`;
      if (calEvs.length) {
        html += `<div class="table-wrap mt-sm"><table><thead><tr><th>Summary</th><th>Start</th><th>End</th><th>Status</th></tr></thead><tbody>${calEvs
          .map(
            (ev) =>
              `<tr><td><strong>${esc(ev.summary || 'Untitled')}</strong></td><td><code>${esc(ev.start && (ev.start.dateTime || ev.start.date) || '')}</code></td><td><code>${esc(ev.end && (ev.end.dateTime || ev.end.date) || '')}</code></td><td>${esc(ev.status || '')}</td></tr>`
          )
          .join('')}</tbody></table></div>`;
      } else {
        html += `<div class="muted mt-sm">Public calendar found, no recent events listed.</div>`;
      }
      html += `</div>`;
    }

    html += rawDrawers(res);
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
    outEl.innerHTML = `<div class="card empty-state">Executing <code>ghunt ${esc(moduleName)}</code>…</div>`;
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
      outEl.innerHTML = `<div class="card"><div class="info-box"><strong style="color:var(--seal)">Request failed:</strong> ${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = idleText;
    }
  }

  // --- Email Handler ---
  $('#btnRunEmail').addEventListener('click', () => {
    const target = $('#emailInput').value.trim();
    if (!target) return toast('Enter an email address.');
    runPostLookup('/api/ghunt/email', { target }, $('#emailOutput'), $('#btnRunEmail'), 'Hunting…', 'Run Email Lookup', (r) => renderProfileDossier(r, 'email'), 'email', target);
  });
  $('#emailInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunEmail').click(); });

  // --- Gaia Handler ---
  $('#btnRunGaia').addEventListener('click', () => {
    const target = $('#gaiaInput').value.trim();
    if (!target) return toast('Enter a Gaia ID.');
    runPostLookup('/api/ghunt/gaia', { target }, $('#gaiaOutput'), $('#btnRunGaia'), 'Hunting…', 'Run Gaia Lookup', (r) => renderProfileDossier(r, 'gaia'), 'gaia', target);
  });
  $('#gaiaInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunGaia').click(); });

  // --- Drive Renderer & Handler ---
  function renderDriveDossier(res) {
    if (!res.ok) return renderErrorCard(res);
    const d = res.normalized || {};
    const isFolder = d.mime_type === 'application/vnd.google-apps.folder';
    const anyonePerm = (d.permissions || []).find((x) => x.id === 'anyoneWithLink');

    let html = `<div class="card">
      <div class="card-head">
        <h3>${isFolder ? '📁' : '📄'} ${esc(d.title || d.id)}</h3>
        <div class="filter-row">
          ${anyonePerm ? `<span class="pill pill-amber">Shared via Link: ${esc((anyonePerm.role || '').toUpperCase())}</span>` : ''}
          ${d.alternate_link ? `<a class="btn btn-xs btn-ghost" href="${esc(d.alternate_link)}" target="_blank" rel="noopener">Open in Drive ↗</a>` : ''}
        </div>
      </div>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">${isFolder ? 'Folder ID' : 'File ID'}</div><div class="kv-val">${esc(d.id)}</div></div>
        <div class="kv-item"><div class="kv-label">MIME Type</div><div class="kv-val">${esc(d.mime_type)}</div></div>
        <div class="kv-item"><div class="kv-label">Size</div><div class="kv-val">${esc(d.file_size ? formatBytes(d.file_size) : '—')}</div></div>
        <div class="kv-item"><div class="kv-label">MD5 Checksum</div><div class="kv-val">${esc(d.md5_checksum || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Created</div><div class="kv-val">${esc(d.created_date || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Modified</div><div class="kv-val">${esc(d.modified_date || '—')}</div></div>
      </div>
      ${d.source_app ? `<div class="mt-sm"><h4>Source Application</h4>${kvGrid(d.source_app)}</div>` : ''}
    </div>`;

    // Users grouped by role
    const users = d.users || [];
    if (users.length) {
      const roles = ['owner', 'writer', 'commenter', 'reader', 'none'];
      html += `<div class="card"><h4>Associated Users (${users.length})</h4>`;
      roles.forEach((role) => {
        const group = users.filter((u) => (u.role || '').toLowerCase() === role);
        if (!group.length) return;
        html += `<div class="role-group role-group-${role}">
          <div class="muted" style="text-transform:uppercase;font-family:var(--mono);font-size:11px;font-weight:700">${esc(role)} (${group.length})</div>
          <div class="table-wrap mt-sm"><table><thead><tr><th>Name</th><th>Email</th><th>Gaia ID</th><th>Action</th></tr></thead><tbody>
          ${group
            .map(
              (u) => `<tr>
                <td><strong>${esc(u.name || '—')}</strong>${u.is_last_modifying_user ? ' <span class="pill pill-amber">Last Edit</span>' : ''}</td>
                <td><code>${esc(u.email_address || '—')}</code></td>
                <td><code>${esc(u.gaia_id || '—')}</code></td>
                <td>${u.email_address ? `<button class="btn btn-xs btn-ghost" onclick="window._pivotEmail('${esc(u.email_address)}')">Hunt Email →</button>` : ''}</td>
              </tr>`
            )
            .join('')}
          </tbody></table></div>
        </div>`;
      });
      html += `</div>`;
    }

    // Comments
    if (d.comments && d.comments.items && d.comments.items.length) {
      html += `<div class="card"><h4>Comments (${d.comments.items.length})</h4>
        <div class="stack-gap">${d.comments.items
          .slice(0, 15)
          .map(
            (c) => `<div class="intel-block"><strong>${esc((c.author && c.author.displayName) || 'Unknown')}</strong><div class="muted" style="margin-top:3px">${esc(c.content || c.htmlContent || '')}</div></div>`
          )
          .join('')}</div>
      </div>`;
    }

    // Capabilities
    const caps = Object.entries(d.capabilities || {}).filter(([, v]) => v === true).map(([k]) => k);
    if (caps.length) {
      html += `<div class="card"><h4>Capabilities (${caps.length})</h4><div class="chip-list">${caps.map((c) => `<span class="chip">${esc(c)}</span>`).join('')}</div></div>`;
    }

    html += rawDrawers(res);
    return html;
  }

  window._pivotEmail = (em) => {
    $('#emailInput').value = em;
    switchView('email');
    $('#btnRunEmail').click();
  };

  $('#btnRunDrive').addEventListener('click', () => {
    const target = $('#driveInput').value.trim();
    if (!target) return toast('Paste a Drive URL or File/Folder ID.');
    runPostLookup('/api/ghunt/drive', { target }, $('#driveOutput'), $('#btnRunDrive'), 'Inspecting…', 'Inspect Drive Item', renderDriveDossier, 'drive', target);
  });
  $('#driveInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#btnRunDrive').click(); });

  // --- Geolocate ---
  $$('#geoTabs .tab').forEach((t) => {
    t.addEventListener('click', () => {
      $$('#geoTabs .tab').forEach((x) => x.classList.remove('active'));
      t.classList.add('active');
      const isBatch = t.dataset.geo === 'batch';
      $('#geoSinglePane').classList.toggle('hidden', isBatch);
      $('#geoBatchPane').classList.toggle('hidden', !isBatch);
    });
  });

  function renderGeoDossier(res) {
    if (!res.ok) return renderErrorCard(res);
    const d = res.normalized || {};
    const lat = d.latitude;
    const lng = d.longitude;
    const mapUrl = lat != null && lng != null ? `https://www.google.com/maps/search/?q=${lat},${lng}` : '';
    const osmUrl = lat != null && lng != null ? `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lng}#map=16/${lat}/${lng}` : '';
    return `<div class="card">
      <div class="card-head">
        <h3>Geolocation Fix</h3>
        <div class="filter-row">
          ${mapUrl ? `<a class="btn btn-xs btn-primary" href="${esc(mapUrl)}" target="_blank" rel="noopener">Open in Google Maps ↗</a>` : ''}
          ${osmUrl ? `<a class="btn btn-xs btn-ghost" href="${esc(osmUrl)}" target="_blank" rel="noopener">OpenStreetMap ↗</a>` : ''}
        </div>
      </div>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">Latitude</div><div class="kv-val">${esc(lat)}</div></div>
        <div class="kv-item"><div class="kv-label">Longitude</div><div class="kv-val">${esc(lng)}</div></div>
        <div class="kv-item"><div class="kv-label">Accuracy</div><div class="kv-val">${esc(d.accuracy != null ? `${d.accuracy} meters` : '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Estimated Address</div><div class="kv-val">${esc(d.pretty_address || '—')}</div></div>
      </div>
      ${d.address ? `<div class="mt-sm"><h4>Address Components</h4>${kvGrid(d.address)}</div>` : ''}
    </div>${rawDrawers(res)}`;
  }

  $('#btnRunBssid').addEventListener('click', () => {
    const bssid = $('#bssidInput').value.trim();
    if (!bssid) return toast('Enter a Wi-Fi BSSID MAC address.');
    runPostLookup('/api/ghunt/geolocate', { bssid }, $('#geoOutput'), $('#btnRunBssid'), 'Locating…', 'Geolocate BSSID', renderGeoDossier, 'geolocate', bssid);
  });
  $('#btnRunBssidBatch').addEventListener('click', () => {
    const batch_json = $('#bssidBatchInput').value.trim();
    if (!batch_json) return toast('Paste a valid JSON request body.');
    runPostLookup('/api/ghunt/geolocate', { batch_json }, $('#geoOutput'), $('#btnRunBssidBatch'), 'Locating…', 'Geolocate Batch JSON', renderGeoDossier, 'geolocate', 'batch-bssid');
  });

  // --- SpiderDAL + Interactive Blueprint Graph ---
  const dalGraph = (() => {
    const canvas = $('#dalCanvas');
    const ctx = canvas.getContext('2d');
    let nodes = [], edges = [], dragging = null, selected = null, raf = null, ticks = 0;

    function sizeCanvas() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const w = Math.max(400, rect.width || 900);
      const h = Math.max(300, rect.height || 430);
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
        if (n.type === 'target') { n.x = cx; n.y = cy; n.r = 18; }
        else {
          const ang = (i / Math.max(1, nodes.length - 1)) * Math.PI * 2;
          const rad = 115 + (i % 3) * 42;
          n.x = cx + Math.cos(ang) * rad;
          n.y = cy + Math.sin(ang) * rad;
          n.r = n.type === 'package' ? 11 : 9.5;
        }
        n.vx = 0; n.vy = 0;
      });
      ticks = 200;
      startLoop();
    }

    function setData(g) {
      nodes = (g.nodes || []).map((n) => ({ ...n, x: 450, y: 210, vx: 0, vy: 0, r: n.type === 'target' ? 18 : 10 }));
      const nmap = new Map(nodes.map((n) => [n.id, n]));
      edges = (g.edges || []).map((e) => ({ ...e, s: nmap.get(e.source), t: nmap.get(e.target) })).filter((e) => e.s && e.t);
      $('#dalGraphStats').textContent = `${nodes.length} nodes · ${edges.length} edges`;
      layoutReset();
    }

    function step() {
      const w = canvas.width / devicePixelRatio, h = canvas.height / devicePixelRatio;
      const cx = w / 2, cy = h / 2;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          const dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy + 1;
          const f = 1400 / d2, d = Math.sqrt(d2);
          if (a !== dragging) { a.vx -= (dx / d) * f; a.vy -= (dy / d) * f; }
          if (b !== dragging) { b.vx += (dx / d) * f; b.vy += (dy / d) * f; }
        }
      }
      edges.forEach((e) => {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (dist - 125) * 0.038;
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
        ctx.fillStyle = '#6e6457';
        ctx.font = 'italic 14px Georgia, serif';
        ctx.textAlign = 'center';
        ctx.fillText('Enter a website or Android package above to spider Google Digital Asset Links.', w / 2, h / 2);
        return;
      }
      edges.forEach((e) => {
        const hi = selected && (e.s === selected || e.t === selected);
        ctx.lineWidth = hi ? 1.8 : 1.1;
        ctx.strokeStyle = hi ? 'rgba(142,36,32,0.82)' : 'rgba(84,70,54,0.3)';
        ctx.beginPath(); ctx.moveTo(e.s.x, e.s.y); ctx.lineTo(e.t.x, e.t.y); ctx.stroke();
      });
      ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
      ctx.textAlign = 'center';
      nodes.forEach((n) => {
        const col = NODE_COLORS[n.type] || '#6e6457';
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = col;
        ctx.shadowColor = 'rgba(42,30,18,0.24)';
        ctx.shadowBlur = selected === n ? 10 : 5;
        ctx.shadowOffsetY = 2;
        ctx.fill();
        ctx.shadowBlur = 0; ctx.shadowOffsetY = 0;
        ctx.strokeStyle = selected === n ? '#1c1814' : '#fffdf8';
        ctx.lineWidth = selected === n ? 2.5 : 2;
        ctx.stroke();
        const lbl = n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label;
        ctx.lineWidth = 3;
        ctx.strokeStyle = 'rgba(251,248,241,0.92)';
        ctx.strokeText(lbl, n.x, n.y + n.r + 14);
        ctx.fillStyle = n.type === 'target' ? '#1c1814' : '#3a332b';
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
        <span class="pill pill-cyan">${esc(hit.type.toUpperCase())}</span>
        <div style="font-weight:700;margin:6px 0;word-break:break-word">${esc(hit.label)}</div>
        ${hit.meta && hit.meta.fingerprint ? `<div class="muted" style="font-family:var(--mono);font-size:10.5px;word-break:break-all;margin-bottom:6px">${esc(hit.meta.fingerprint)}</div>` : ''}
        ${hit.url ? `<a href="${esc(hit.url)}" target="_blank" rel="noopener">Open Link ↗</a>` : ''}
      `;
      startLoop();
    });
    window.addEventListener('mousemove', (e) => {
      if (!dragging) return;
      const rect = canvas.getBoundingClientRect();
      dragging.x = e.clientX - rect.left;
      dragging.y = e.clientY - rect.top;
      ticks = Math.max(ticks, 25);
      draw();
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
    if (!url && !(pkg && fp)) return toast('Provide a website/domain OR Android package + SHA256 fingerprint.');
    const btn = $('#btnRunDal');
    btn.disabled = true; btn.textContent = 'Spidering…';
    $('#dalOutput').innerHTML = '';
    try {
      const r = await fetch('/api/ghunt/spiderdal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url, package: pkg, fingerprint: fp,
          strict: $('#dalStrict').checked,
          max_rounds: Number($('#dalRounds').value || 3),
        }),
      });
      const res = await r.json();
      if (!res.ok) {
        $('#dalOutput').innerHTML = renderErrorCard(res);
        return;
      }
      state.lastModule = 'spiderdal';
      state.lastTarget = res.target;
      state.lastResult = res;
      state.lastGraph = res.graph || { nodes: [], edges: [] };
      dalGraph.setData(state.lastGraph);

      const sites = (res.data && res.data.sites) || [];
      const pkgs = (res.data && res.data.packages) || [];
      $('#dalOutput').innerHTML = `
        <div class="card">
          <h4>Web Sites Found (${sites.length})</h4>
          ${sites.length ? `<div class="stack-gap">${sites.map((s) => `<div class="hit-item"><div><div class="hit-title"><a href="${esc(s.site)}" target="_blank">${esc(s.site)}</a></div><div class="hit-meta">${esc(s.relation || 'assetlink')}</div></div></div>`).join('')}</div>` : '<div class="muted">No linked websites returned.</div>'}
        </div>
        <div class="card">
          <h4>Android Packages Found (${pkgs.length})</h4>
          ${pkgs.length ? `<div class="stack-gap">${pkgs.map((p) => `<div class="intel-block"><strong>${esc(p.package_name)}</strong><div class="muted" style="font-family:var(--mono);font-size:10.5px;word-break:break-all;margin-top:3px">${esc(p.fingerprint)}</div></div>`).join('')}</div>` : '<div class="muted">No linked Android packages returned.</div>'}
        </div>`;
      toast(`SpiderDAL finished: ${sites.length} sites, ${pkgs.length} apps`);
    } catch (e) {
      $('#dalOutput').innerHTML = `<div class="card"><div class="info-box">${esc(e.message)}</div></div>`;
    } finally {
      btn.disabled = false; btn.textContent = 'Spider Asset Links';
    }
  });

  // --- Saved Dossiers & Exports ---
  async function loadDossiers(onlyRecent = false) {
    const r = await fetch('/api/dossiers');
    const d = await r.json();
    const list = d.dossiers || [];
    $('#kpiDossiers').textContent = list.length;
    $('#navDossiersCount').textContent = list.length;

    const renderList = (items) => {
      if (!items.length) return '<div class="empty-state">No saved dossiers yet. Run any GHunt module and click "Save Dossier".</div>';
      return items
        .map(
          (x) => `
          <div class="case-card">
            <div>
              <div class="hit-title">${esc(x.title)}</div>
              <div class="hit-meta">
                <span class="pill pill-cyan">${esc(x.module)}</span>
                <code>${esc(x.target)}</code>
                <span>${esc((x.created_at || '').slice(0, 19).replace('T', ' '))}</span>
              </div>
            </div>
            <div class="filter-row">
              <button class="btn btn-xs btn-ghost" onclick="window._openDossier('${x.id}')">Open</button>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=json">JSON</a>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=csv">CSV</a>
              <a class="btn btn-xs btn-ghost" href="/api/dossiers/${x.id}/export?fmt=md">MD</a>
              <button class="btn btn-xs btn-danger" onclick="window._delDossier('${x.id}')">Delete</button>
            </div>
          </div>`
        )
        .join('');
    };

    $('#overviewRecent').innerHTML = renderList(list.slice(0, 4));
    if (!onlyRecent) $('#dossiersList').innerHTML = renderList(list);
  }

  window._openDossier = async (id) => {
    const r = await fetch(`/api/dossiers/${id}`);
    const d = await r.json();
    state.lastModule = d.module;
    state.lastTarget = d.target;
    state.lastResult = d.data;
    state.lastGraph = d.graph || { nodes: [], edges: [] };
    if (d.module === 'email') { switchView('email'); $('#emailOutput').innerHTML = renderProfileDossier(d.data, 'email'); }
    else if (d.module === 'gaia') { switchView('gaia'); $('#gaiaOutput').innerHTML = renderProfileDossier(d.data, 'gaia'); }
    else if (d.module === 'drive') { switchView('drive'); $('#driveOutput').innerHTML = renderDriveDossier(d.data); }
    else if (d.module === 'geolocate') { switchView('geolocate'); $('#geoOutput').innerHTML = renderGeoDossier(d.data); }
    else if (d.module === 'spiderdal') {
      switchView('spiderdal');
      dalGraph.setData(d.graph || { nodes: [], edges: [] });
    }
    toast(`Opened dossier "${d.title}"`);
  };

  window._delDossier = async (id) => {
    await fetch(`/api/dossiers/${id}`, { method: 'DELETE' });
    toast('Dossier deleted.');
    loadDossiers();
  };

  $('#btnReloadDossiers').addEventListener('click', () => loadDossiers());

  $('#btnSaveDossier').addEventListener('click', async () => {
    if (!state.lastResult || !state.lastModule) return toast('Run a GHunt lookup first before saving.');
    const title = `${state.lastModule.toUpperCase()}: ${state.lastTarget}`;
    const r = await fetch('/api/dossiers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        module: state.lastModule,
        target: state.lastTarget,
        title,
        summary: { ok: Boolean(state.lastResult.ok) },
        data: state.lastResult,
        graph: state.lastGraph,
      }),
    });
    const saved = await r.json();
    toast(`Saved dossier #${saved.id}`);
    loadDossiers();
  });

  $('#btnExportJson').addEventListener('click', () => {
    if (!state.lastResult) return toast('Nothing to export yet — run a lookup first.');
    const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `ghunt-${state.lastModule || 'report'}-${Date.now()}.json`;
    a.click();
  });

  // Boot
  loadStatus();
})();
