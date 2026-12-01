/* BootGuard web application. Talks to the engine running inside BOSS Linux. */
(function () {
  const { esc, fmt, C } = Viz;
  const $ = (s, r = document) => r.querySelector(s);
  const content = $('#content');
  const S = { mode: 'CONNECTING', status: null, eventsSeq: 0, feedTimer: null, last: null, ml: null, attacks: null, selected: null };

  // ------------------------------------------------------------------ data layer
  const RECORD = { overview: 'overview', baseline: 'baseline', attacks: 'attacks', correlation: 'correlation', incidents: 'incidents', capabilities: 'capabilities', ml: 'ml', performance: 'performance' };
  async function fetchJSON(url, opts = {}, timeout = 0) {
    const ctl = new AbortController();
    const t = timeout ? setTimeout(() => ctl.abort(), timeout) : null;
    try {
      const r = await fetch(url, { ...opts, signal: ctl.signal, cache: 'no-store' });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      return j;
    } finally { if (t) clearTimeout(t); }
  }
  async function get(name) {
    if (S.mode === 'LIVE') {
      try { return await fetchJSON('/api/' + name, {}, 60000); }
      catch (e) { if (!(await probe())) return replay(name); throw e; }
    }
    return replay(name);
  }
  async function replay(name) {
    const rec = RECORD[name] || name;
    try { return await fetchJSON(`recorded/${rec}.json`); } catch { return null; }
  }
  async function post(path) {
    if (S.mode !== 'LIVE') throw new Error('Replay mode: start the BOSS VM to run live actions.');
    return fetchJSON('/api/' + path, { method: 'POST', headers: { 'X-BootGuard-Client': 'webapp' } }, 900000);
  }
  async function probe() {
    try { S.status = await fetchJSON('/api/status', {}, 3000); setMode('LIVE'); return true; }
    catch { const r = await replay('overview'); setMode(r ? 'REPLAY' : 'OFFLINE'); return false; }
  }
  function setMode(m) {
    S.mode = m;
    const b = $('#modeBadge');
    b.className = 'badge ' + (m === 'LIVE' ? 'live' : m === 'REPLAY' ? 'replay' : 'off');
    b.innerHTML = `<span class="dot"></span>${m === 'LIVE' ? 'LIVE · BOSS Linux' : m === 'REPLAY' ? 'REPLAY · recorded BOSS data' : 'OFFLINE'}`;
    const st = S.status;
    $('#sideFoot').innerHTML = m === 'LIVE' && st
      ? `<b style="color:var(--ink)">${esc(st.os)}</b><br>Kernel ${esc(st.kernel)}<br>Host ${esc(st.hostname)} · ${esc(st.monitor)}`
      : m === 'REPLAY' ? 'BOSS VM offline.<br>Showing the last session recorded on BOSS.' : 'No connection to BOSS.<br>Run scripts/start_demo.ps1';
  }
  function toast(msg, ms = 4000) {
    const d = document.createElement('div'); d.className = 'toast'; d.innerHTML = msg; document.body.appendChild(d);
    setTimeout(() => d.remove(), ms);
  }
  const ago = iso => { if (!iso) return '–'; const s = (Date.now() - new Date(iso)) / 1000; if (s < 60) return Math.round(s) + 's ago'; if (s < 3600) return Math.round(s / 60) + ' min ago'; if (s < 86400) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' d ago'; };
  const dt = iso => iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' }) : '–';
  const tm = iso => iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) + '.' + String(new Date(iso).getMilliseconds()).padStart(3, '0') : '';
  const bytes = n => n == null ? '–' : n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n > 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B';
  const short = h => h ? h.slice(0, 16) + '…' : '–';
  const pct = v => v == null ? '–' : (v * 100).toFixed(1) + '%';
  const sev = (s, label) => `<span class="sev ${esc(s)}">${esc(label || s)}</span>`;
  function hexDiff(a, b) {
    if (!a || !b) return [esc(a || '–'), esc(b || '–')];
    let x = '', y = '';
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const d = a[i] !== b[i];
      x += d ? `<span class="d">${esc(a[i] || '')}</span>` : esc(a[i] || '');
      y += d ? `<span class="d">${esc(b[i] || '')}</span>` : esc(b[i] || '');
    }
    return [x, y];
  }
  const loading = () => { content.innerHTML = '<div class="muted"><span class="spinner"></span> Loading from BOSS…</div>'; };
  const notAvail = what => `<div class="callout warn">No ${esc(what)} available yet. ${S.mode === 'LIVE' ? '' : 'Start the BOSS VM to load live data.'}</div>`;

  // ------------------------------------------------------------------ features
  const FEATURES = [
    ['SHA-256 boot-chain integrity', 'Every kernel, initramfs, GRUB file fingerprinted with streaming SHA-256.', 'integrity', 1],
    ['HMAC-signed baseline', 'RFC 8785 canonical JSON signed with a 256-bit HMAC-SHA256 key.', 'integrity', 1],
    ['Fail-closed trust root', 'Forged baseline or deleted key → scan refused, never silently trusted.', 'lab', 1],
    ['Metadata & permission watch', 'mode / uid / gid / symlink target compared, not just content.', 'lab', 1],
    ['File-type substitution', 'Regular file swapped for a symlink is reported as a content change.', 'lab', 1],
    ['Real-time inotify monitor', 'Kernel inotify events on the boot tree with measured latency.', 'realtime', 1],
    ['Attack-sequence detection', 'CREATE→MODIFY→DELETE droppers and multi-target bursts.', 'realtime', 1],
    ['Expected-change correlation', 'Changes matched against real dpkg/APT transactions.', 'correlation', 1],
    ['Lock-spoof resistance', 'An active dpkg lock alone never authorises a change.', 'correlation', 1],
    ['Explainable risk scoring', 'Bounded 0–100 score with human-readable reason codes.', 'risk', 1],
    ['Boot Trust Score', 'One number summarising the integrity of the whole boot chain.', 'overview', 1],
    ['Isolation Forest anomaly model', '29 contextual features, CPU-only, fully offline.', 'ml', 1],
    ['Explainable ML', 'Per-alert feature deviations versus normal BOSS behaviour.', 'ml', 1],
    ['Evaluation on real BOSS data', 'Precision / recall / F1 / ROC against the rule engine.', 'ml', 1],
    ['Multi-channel alerting', 'JSONL alert log + syslog/journald + optional webhook.', 'incidents', 1],
    ['Forensic incident store', 'SQLite (WAL) record of every scan session and finding.', 'incidents', 1],
    ['Verified remediation', 'Rollback from trusted copy, re-verified by hash; quarantine 0000.', 'lab', 1],
    ['Baseline lifecycle', 'Accept a verified legitimate update and re-sign the baseline.', 'lab', 1],
    ['Platform security audit', 'TPM 2.0, Secure Boot, IMA, auditd, lockdown, cmdline.', 'platform', 1],
    ['Low-overhead local engine', 'Measured scan time, throughput, RAM, CPU and latency.', 'performance', 1],
    ['Package provenance verification', 'Prove /boot files match the GPG-signed BOSS package.', 'research', 0],
    ['Initramfs deep inspection', 'Unpack initrd, flag files not owned by any package.', 'research', 0],
    ['TPM-sealed signing key', 'Key unseals only if PCR boot measurements match.', 'research', 0],
  ];

  // ------------------------------------------------------------------ pages
  const PAGES = {
    overview: { title: 'Overview', sub: 'Security posture of the BOSS Linux boot chain', render: pOverview },
    lab: { title: 'Attack Lab', sub: 'Run real attacks on a copy of /boot and watch every BootGuard layer respond', render: pLab },
    realtime: { title: 'Real-time Monitor', sub: 'Linux kernel inotify events on the protected boot tree', render: pRealtime },
    integrity: { title: 'Integrity & Hashing', sub: 'Cryptographic baseline of the boot chain', render: pIntegrity },
    correlation: { title: 'Context Correlation', sub: 'Why did it change? Matching boot changes with real dpkg transactions', render: pCorrelation },
    risk: { title: 'Risk Engine', sub: 'Transparent, bounded risk scoring with reason codes', render: pRisk },
    ml: { title: 'ML Model', sub: 'Isolation Forest anomaly detection trained and evaluated on BOSS Linux', render: pML },
    incidents: { title: 'Incidents & Timeline', sub: 'Forensic record from the SQLite incident store', render: pIncidents },
    platform: { title: 'Platform Security', sub: 'Hardware and kernel security capabilities of this BOSS host', render: pPlatform },
    performance: { title: 'Performance', sub: 'Measured resource cost of BootGuard on BOSS', render: pPerformance },
    research: { title: 'Limitations & Roadmap', sub: 'What BootGuard does not do yet — and how it will', render: pResearch },
  };

  async function route() {
    const page = (location.hash || '#overview').slice(1).split('?')[0];
    const P = PAGES[page] || PAGES.overview;
    document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === page));
    $('#pageTitle').textContent = P.title; $('#pageSub').textContent = P.sub;
    if (S.feedTimer) { clearInterval(S.feedTimer); S.feedTimer = null; }
    loading();
    try { await P.render(); } catch (e) { console.error(e); content.innerHTML = `<div class="callout bad">Failed to load: ${esc(e.message)}</div>`; }
  }

  // ---------------------------------------------------------------- overview
  async function pOverview() {
    const o = await get('overview');
    if (!o) { content.innerHTML = notAvail('overview data'); return; }
    const h = o.host || {};
    const t = o.trust;
    const capS = o.capabilities || {};
    const sevc = o.severity_counts || {};
    content.innerHTML = `
      <div class="grid g4">
        <div class="card" style="grid-row:span 2;display:flex;flex-direction:column;align-items:center;justify-content:center">
          <div class="muted" style="font-size:11.5px;text-transform:uppercase;letter-spacing:.8px">Boot Trust Score</div>
          ${Viz.gauge(t ? t.trust_score : 100, t ? t.status : 'NO SCAN YET')}
          <div class="muted" style="font-size:12px;text-align:center">${o.last_attack ? `Last scenario: <b style="color:var(--ink)">${esc(o.last_attack.name)}</b><br>${ago(o.last_attack.executed_at)}` : 'Run a scenario in the Attack Lab'}</div>
        </div>
        <div class="tile"><div class="k">Operating system</div><div class="v" style="font-size:18px">${esc(h.os || '–')}</div><div class="n">Kernel ${esc(h.kernel || '')} · ${esc(h.arch || '')}</div></div>
        <div class="tile"><div class="k">Real-time monitor</div><div class="v" style="font-size:18px">${esc(o.monitor)}</div><div class="n">${h.cpus} vCPU · ${h.mem_available_mb}/${h.mem_total_mb} MB free</div></div>
        <div class="tile"><div class="k">ML model (Isolation Forest)</div><div class="v">${o.ml ? o.ml.roc_auc : '–'} <small>ROC-AUC</small></div><div class="n">${o.ml ? `F1 ${o.ml.f1} · ${o.ml.samples} BOSS samples` : 'Not trained yet'}</div></div>
        <div class="tile"><div class="k">Scan sessions</div><div class="v">${o.sessions}</div><div class="n">stored in SQLite incident store</div></div>
        <div class="tile"><div class="k">Findings by severity</div><div class="v" style="font-size:18px"><span class="bad">${sevc.CRITICAL || 0}</span> <small>crit</small> · <span style="color:var(--serious)">${sevc.HIGH || 0}</span> <small>high</small> · ${sevc.MEDIUM || 0} <small>med</small></div><div class="n">${sevc.LOW || 0} low</div></div>
        <div class="tile"><div class="k">Hardware trust</div><div class="v" style="font-size:15px;line-height:1.7">TPM ${capBadge(capS.tpm)} · SB ${capBadge(capS.secure_boot)}<br>IMA ${capBadge(capS.ima)} · audit ${capBadge(capS.audit)}</div></div>
      </div>
      <div class="grid g2" style="margin-top:16px">
        <div class="card"><h3>Trust score per scan session</h3><p class="desc">Every Attack Lab scenario is a recorded scan session. Lower = more compromised.</p><div id="chTrust"></div></div>
        <div class="card"><h3>Recent security alerts</h3><p class="desc">Dispatched to the JSONL alert log and syslog/journald.</p>${alertList(o.alerts)}</div>
      </div>
      <div class="section-title">Capabilities — ${FEATURES.filter(f => f[3]).length} implemented, ${FEATURES.filter(f => !f[3]).length} in research</div>
      <div class="features">${FEATURES.map(f => `<div class="feat" data-go="${f[2]}"><div class="t">${esc(f[0])}<span class="st ${f[3] ? 'live' : 'plan'}">${f[3] ? 'LIVE' : 'NEXT'}</span></div><div class="d">${esc(f[1])}</div></div>`).join('')}</div>`;
    content.querySelectorAll('[data-go]').forEach(e => e.onclick = () => location.hash = e.dataset.go);
    Viz.line($('#chTrust'), [{ name: 'Trust score', color: C.s1, points: (o.trust_history || []).map((p, i) => ({ x: i + 1, y: p.score, label: p.session.replace(/^lab-/, '').replace(/-[0-9a-f]+$/, '') })) }], { yMax: 100, xFormat: v => '#' + Math.round(v), empty: 'No scans yet — open the Attack Lab' });
  }
  const capBadge = s => { const ok = s === 'AVAILABLE' || s === 'ENABLED' || s === 'ACTIVE'; return `<span class="${ok ? 'ok' : 'warnc'}" style="font-size:12px">${esc(s || '–')}</span>`; };
  function alertList(alerts) {
    if (!alerts || !alerts.length) return '<div class="viz-empty">No alerts yet</div>';
    return `<div class="tbl-wrap" style="max-height:250px"><table><tbody>${alerts.map(a => `<tr><td style="width:90px">${sev(a.severity)}</td><td><div class="mono">${esc(a.path)}</div><div class="muted" style="font-size:11.5px">${esc(a.category)} · risk ${a.risk_score} · ${esc((a.dispatched_channels || []).join(', '))}</div></td><td class="muted" style="white-space:nowrap">${ago(a.timestamp)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  // -------------------------------------------------------------- attack lab
  async function pLab() {
    const a = S.attacks || await get('attacks');
    if (!a) { content.innerHTML = notAvail('attack catalogue'); return; }
    S.attacks = a;
    const groups = {};
    a.attacks.forEach(x => (groups[x.group] = groups[x.group] || []).push(x));
    content.innerHTML = `<div class="lab">
      <div class="atk-list">
        <div class="row" style="margin-bottom:4px"><button class="btn" id="btnClean">✓ Clean scan</button><button class="btn" id="btnReset">↺ Reset lab</button></div>
        ${Object.entries(groups).map(([g, xs]) => `<div class="atk-group">${esc(g)}</div>` + xs.map(x => `
          <button class="atk" data-id="${x.id}"><div class="n">${esc(x.name)}<span class="tag ${x.label === 'benign' ? 'benign' : x.group === 'Research gap' ? 'gap' : ''}">${x.label === 'benign' ? 'BENIGN' : x.group === 'Research gap' ? 'GAP' : 'ATTACK'}</span></div><div class="s">${esc(x.summary)}</div></button>`).join('')).join('')}
      </div>
      <div id="labMain"><div class="card"><h3>Choose a scenario</h3><p class="desc">Each scenario performs a <b>real</b> operation on a copy of this machine's <span class="mono">/boot</span> (kernel ${esc(S.status ? S.status.kernel : '')}), then runs the complete BootGuard pipeline:</p>
        <div class="flow">${['Attack', 'inotify', 'Signature check', 'SHA-256 scan', 'dpkg correlation', 'Risk engine', 'Isolation Forest', 'Sequence detector', 'Verdict & response'].map((s, i) => (i ? '<span class="arr">→</span>' : '') + `<span class="box">${s}</span>`).join('')}</div>
        <p class="desc" style="margin-top:14px">The real <span class="mono">/boot</span> is never modified. ${S.mode !== 'LIVE' ? '<b class="warnc">Replay mode: results recorded on BOSS are shown.</b>' : ''}</p></div>
        <div class="card" style="margin-top:16px"><h3>Live kernel event feed</h3><p class="desc">Raw inotify events from the lab boot tree as they happen.</p><div class="feed" id="feed"><div class="muted">waiting for events…</div></div></div></div>
    </div>`;
    content.querySelectorAll('.atk').forEach(b => b.onclick = () => runAttack(b.dataset.id));
    $('#btnClean').onclick = () => runAttack('clean');
    $('#btnReset').onclick = async () => { try { const r = await post('lab/reset'); toast(`Lab reset from snapshot: ${r.files} objects, new signed baseline.`); } catch (e) { toast(esc(e.message)); } };
    startFeed();
    const auto = new URLSearchParams(location.hash.split('?')[1] || '').get('run');
    if (auto) { history.replaceState(null, '', '#lab'); runAttack(auto); }
    else if (S.selected && S.last && S.last.attack && S.last.attack.id === S.selected) { skeleton(S.selected); renderResult(S.last, false); }
  }

  function startFeed() {
    if (S.mode !== 'LIVE') return;
    const tick = async () => {
      const el = $('#feed'); if (!el) return;
      try {
        const r = await fetchJSON('/api/events?since=' + S.eventsSeq, {}, 3000);
        if (r.events.length) {
          if (el.querySelector('.muted')) el.innerHTML = '';
          for (const e of r.events) {
            const d = document.createElement('div'); d.className = 'new a-' + e.action;
            d.textContent = `${tm(e.timestamp)}  ${e.action.padEnd(7)} ${e.path}`;
            el.prepend(d);
          }
          while (el.children.length > 150) el.lastChild.remove();
        }
        S.eventsSeq = r.seq;
      } catch { }
    };
    fetchJSON('/api/events?since=999999999', {}, 3000).then(r => { S.eventsSeq = r.seq; }).catch(() => { });
    S.feedTimer = setInterval(tick, 700);
  }

  const STAGES = [
    ['attack', '⚔', 'Attack executed on BOSS'], ['rt', '⚡', 'Real-time detection (inotify)'], ['verify', '🔏', 'Baseline signature verification'],
    ['scan', '#', 'SHA-256 integrity scan'], ['corr', '⇄', 'Context correlation (dpkg)'], ['risk', '▲', 'Risk engine'],
    ['ml', '◈', 'Isolation Forest anomaly model'], ['seq', '⛓', 'Attack-sequence detector'], ['verdict', '⛨', 'Verdict & automated response'],
  ];

  function skeleton(id) {
    content.querySelectorAll('.atk').forEach(b => b.classList.toggle('sel', b.dataset.id === id));
    const meta = (S.attacks.attacks.find(x => x.id === id)) || { name: 'Clean system scan', summary: 'Control scan with no changes', technique: 'Control', real_world: '', bootguard: '' };
    const main = $('#labMain');
    main.innerHTML = `<div class="card"><div class="row" style="justify-content:space-between"><div><h3 style="font-size:16px">${esc(meta.name)}</h3><div class="muted" style="font-size:12px">${esc(meta.technique || '')}</div></div><span class="badge"><span class="spinner"></span>&nbsp;Running on BOSS…</span></div>
      ${meta.real_world ? `<div class="grid g2" style="margin-top:12px"><div class="callout bad"><b>Real-world threat</b><br>${esc(meta.real_world)}</div><div class="callout good"><b>What BootGuard should do</b><br>${esc(meta.bootguard)}</div></div>` : ''}</div>
      <div class="pipeline" style="margin-top:18px">${STAGES.map((s, i) => `<div class="stage ${i === 0 ? 'on run' : ''}" id="st-${s[0]}"><div class="rail"><div class="node">${s[1]}</div>${i < STAGES.length - 1 ? '<div class="wire"></div>' : ''}</div><div class="body"><div class="head"><b>${s[2]}</b><span class="meta"></span></div></div></div>`).join('')}</div>
      <div class="card" style="margin-top:6px"><h3>Live kernel event feed</h3><div class="feed" id="feed"><div class="muted">waiting for events…</div></div></div>`;
    startFeedOnce();
    return main;
  }

  async function runAttack(id) {
    S.selected = id;
    const main = skeleton(id);
    let r;
    try {
      r = S.mode === 'LIVE' ? await post('attack/' + id) : await replay('attack-' + id);
      if (!r) throw new Error('No recorded result for this scenario yet.');
    } catch (e) {
      main.querySelector('.badge').outerHTML = `<span class="sev CRITICAL">ERROR</span>`;
      $('#st-attack .body').insertAdjacentHTML('beforeend', `<div class="detail"><div class="callout bad">${esc(e.message)}</div></div>`);
      $('#st-attack').classList.remove('run'); return;
    }
    if (r.needs_action) {
      main.querySelector('.badge').outerHTML = `<span class="sev MEDIUM">ACTION NEEDED</span>`;
      const st = $('#st-attack'); st.classList.remove('run');
      st.querySelector('.body').insertAdjacentHTML('beforeend', `<div class="detail"><div class="callout warn">${esc(r.message)}</div>${r.command ? `<div class="cmd" style="margin-top:10px">${esc(r.command)}</div>` : ''}</div>`);
      return;
    }
    S.last = r;
    renderResult(r, true);
  }
  function startFeedOnce() { if (!S.feedTimer) startFeed(); }

  function renderResult(r, animate) {
    const main = $('#labMain');
    if (!main || !$('.pipeline', main)) return;
    const badge = main.querySelector('.badge, .sev');
    if (badge) badge.outerHTML = sev(r.verdict.level, r.verdict.level + (r.mode === 'REPLAY' ? ' (recorded)' : ''));
    const blocked = r.verdict.level === 'BLOCKED';
    const fill = (key, cls, meta, html) => {
      const st = $('#st-' + key); st.classList.remove('run');
      st.className = `stage on ${cls}`; st.querySelector('.meta').innerHTML = meta;
      st.querySelector('.body').insertAdjacentHTML('beforeend', `<div class="detail">${html}</div>`);
    };
    const steps = [];
    // 1 attack
    steps.push(() => fill('attack', r.attack.id === 'clean' ? 'good' : r.attack.label === 'benign' ? 'good' : 'crit', `${dt(r.executed_at)} · host ${esc(r.host)}`,
      (r.steps.length ? r.steps.map(s => `<div class="cmd">${esc(s.command)}</div><div class="muted" style="margin:3px 0 8px 4px;font-size:12px">${esc(s.note)}</div>`).join('') : '<div class="muted">No modification — control scan.</div>') + beforeAfter(r)));
    // 2 realtime
    const rt = r.realtime;
    steps.push(() => fill('rt', rt.events.length ? 'warn' : 'good', rt.events.length ? `${rt.events.length} event(s) · first after <b>${rt.latency_ms} ms</b>` : 'no events',
      rt.events.length ? `<div class="feed" style="max-height:150px">${rt.events.map(e => `<div class="a-${esc(e.action)}">${tm(e.timestamp)}  ${esc(e.action.padEnd(7))} ${esc(e.path)}</div>`).join('')}</div><div class="muted" style="margin-top:6px;font-size:12px">Monitor mode: ${esc(rt.mode)} — Linux kernel inotify via raw syscalls (ctypes)</div>` : '<div class="muted">The boot tree was not touched.</div>'));
    // 3 verify
    const v = r.verification;
    steps.push(() => fill('verify', v.status === 'VALID' ? 'good' : 'crit', `${esc(v.algorithm)} → ${sev(v.status === 'VALID' ? 'OK' : 'BLOCKED', v.status)}`,
      v.status === 'VALID' ? 'Baseline authenticated: signature over the RFC 8785 canonical JSON matches the HMAC key.' :
        `<div class="callout bad"><b>${esc(v.status)}</b> — ${esc(v.error || '')}<br>BootGuard <b>fails closed</b>: it will not compare the system against a reference it cannot authenticate.</div>`));
    if (blocked) {
      for (const k of ['scan', 'corr', 'risk', 'ml', 'seq']) steps.push(() => fill(k, 'skip', 'skipped', '<span class="muted">Not executed — trust root compromised.</span>'));
    } else {
      // 4 scan
      steps.push(() => fill('scan', r.findings.length ? 'crit' : 'good', `${r.inspected} objects hashed in ${r.scan_ms} ms · <b>${r.findings.length}</b> change(s)`,
        r.findings.length ? r.findings.map(f => findingHash(f)).join('') : '<div class="ok">✓ Every file matches its baseline fingerprint.</div>'));
      // 5 correlation
      const c = r.correlation;
      steps.push(() => fill('corr', !c ? 'good' : c.status === 'EXPECTED_PACKAGE_UPDATE' ? 'good' : 'crit', c ? sev(c.status === 'EXPECTED_PACKAGE_UPDATE' ? 'EXPECTED' : 'HIGH', c.status) : 'nothing to correlate',
        c ? `<div>${esc(c.rationale || '')}</div><div class="kv" style="margin-top:8px"><div>Matched package</div><div class="mono">${esc(c.matched_package || 'none')}</div><div>dpkg lock held</div><div>${c.lock_active ? 'yes' : 'no'}</div><div>Last boot-package tx</div><div>${c.recent_boot_tx ? `${dt(c.recent_boot_tx.last_boot_tx)} (${esc((c.recent_boot_tx.packages || []).join(', '))}) — ${fmtAge(c.recent_boot_tx.age_seconds)} ago` : '–'}</div><div>Window</div><div>±120 s</div></div>` : '<span class="muted">No changes.</span>'));
      // 6 risk
      steps.push(() => fill('risk', r.findings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'crit' : 'good', r.findings.length ? `max risk <b>${Math.max(...r.findings.map(f => f.risk_score))}</b>/100` : 'risk 0',
        r.findings.length ? r.findings.map(f => `<div style="margin-bottom:8px"><div class="row">${sev(f.severity)} <b>${f.risk_score}/100</b> <span class="mono muted">${esc(f.path)}</span></div><ul class="clean">${f.reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>`).join('') : '<span class="muted">No risk.</span>'));
      // 7 ml
      steps.push(() => fill('ml', r.findings.some(f => f.ml && f.ml.is_anomaly) ? 'crit' : 'good', mlMeta(r), mlDetail(r)));
      // 8 seq
      steps.push(() => fill('seq', r.sequence.length ? 'crit' : 'good', r.sequence.length ? `${r.sequence.length} pattern(s)` : 'no multi-step pattern',
        r.sequence.length ? r.sequence.map(s => `<div style="margin-bottom:6px">${sev(s.severity)} <b>${esc(s.pattern_name)}</b> <span class="mono muted">${esc(s.rel_path)}</span><div class="muted" style="font-size:12px">${esc(s.description)}</div></div>`).join('') + (r.findings.length ? '' : '<div class="callout warn" style="margin-top:6px">The file no longer exists — a periodic scanner would have seen <b>nothing</b>. Only real-time sequence analysis caught it.</div>') : '<span class="muted">No CREATE→MODIFY→DELETE, burst or multi-target pattern.</span>'));
    }
    // 9 verdict
    steps.push(() => {
      fill('verdict', ['CRITICAL', 'BLOCKED', 'WARNING'].includes(r.verdict.level) ? 'crit' : 'good', `${r.verdict.level}`, verdictHtml(r));
      const b1 = $('#btnRemediate'); if (b1) b1.onclick = remediate;
      const b2 = $('#btnAccept'); if (b2) b2.onclick = async () => { try { const x = await post('baseline/accept'); toast(`Baseline re-signed (${x.files} objects).`); } catch (e) { toast(esc(e.message)); } };
    });
    steps.forEach((fn, i) => animate ? setTimeout(fn, 380 * i) : fn());
  }
  const fmtAge = s => s == null ? '–' : s < 120 ? s + ' s' : s < 7200 ? Math.round(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' days';
  function beforeAfter(r) {
    const keys = Object.keys(r.after || {});
    if (!keys.length) return '';
    return `<div class="tbl-wrap" style="margin-top:6px"><table><thead><tr><th>Object</th><th>State</th><th>Size</th><th>Mode</th><th>Modified</th><th>SHA-256</th></tr></thead><tbody>${keys.map(k => {
      const b = r.before[k] || {}, a = r.after[k] || {};
      const [hb, ha] = hexDiff(b.sha256 ? b.sha256.slice(0, 24) : (b.exists ? (b.type || '') : 'absent'), a.sha256 ? a.sha256.slice(0, 24) : (a.exists ? (a.type + (a.symlink_target ? ' → ' + a.symlink_target.split('/').pop() : '')) : 'absent'));
      const cell = (x, y, f = v => v) => x === y ? `<td>${esc(f(y) ?? '–')}</td>` : `<td><span class="muted">${esc(f(x) ?? '–')}</span><br><b class="bad">${esc(f(y) ?? '–')}</b></td>`;
      return `<tr><td class="mono">${esc(k)}</td><td>${b.exists ? 'before' : '<span class="muted">—</span>'}<br>${a.exists ? 'after' : '<b class="bad">deleted</b>'}</td>${cell(b.size, a.size, bytes)}${cell(b.mode, a.mode)}${cell(b.mtime && dt(b.mtime), a.mtime && dt(a.mtime))}<td class="hash">${hb}<br>${ha}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }
  function findingHash(f) {
    const [a, b] = hexDiff(f.expected_sha256, f.observed_sha256);
    const md = Object.entries(f.metadata_diff || {}).filter(([k]) => k !== 'size_change').map(([k, v]) => `<span class="pill">${esc(k)}: ${esc(v.expected)} → ${esc(v.observed)}</span>`).join('');
    return `<div style="margin-bottom:10px"><div class="row">${sev(f.category === 'DELETED' || f.category === 'MODIFIED' ? 'CRITICAL' : f.category === 'ADDED' ? 'HIGH' : 'MEDIUM', f.category)} <span class="mono">${esc(f.path)}</span> <span class="muted">${esc(f.details || '')}</span></div>
      ${f.expected_sha256 || f.observed_sha256 ? `<div class="hash" style="margin-top:4px"><span class="muted">baseline </span>${a}<br><span class="muted">observed </span>${b}</div>` : ''}${md ? `<div style="margin-top:4px">${md}</div>` : ''}${f.metadata_diff && f.metadata_diff.size_change ? `<div class="muted" style="font-size:12px">size Δ ${f.metadata_diff.size_change > 0 ? '+' : ''}${f.metadata_diff.size_change} bytes</div>` : ''}</div>`;
  }
  function mlMeta(r) {
    const m = r.findings.map(f => f.ml).filter(Boolean);
    if (!m.length) return 'no findings';
    if (m[0].status !== 'AVAILABLE') return 'model not trained';
    const mx = Math.max(...m.map(x => x.anomaly_score));
    return `anomaly score <b>${mx}</b>/100 · ${m.some(x => x.is_anomaly) ? '<b class="bad">ANOMALY</b>' : 'within normal range'}`;
  }
  function mlDetail(r) {
    if (!r.findings.length) return '<span class="muted">Nothing to classify.</span>';
    return r.findings.map(f => {
      const m = f.ml || {};
      if (m.status !== 'AVAILABLE') return `<div class="muted">${esc(m.details || 'Model unavailable')} <a href="#ml">Open ML page →</a></div>`;
      const ex = m.explanation || [];
      return `<div style="margin-bottom:10px"><div class="row"><span class="mono muted">${esc(f.path)}</span> ${sev(m.is_anomaly ? 'CRITICAL' : 'LOW', m.is_anomaly ? 'ANOMALY' : 'NORMAL')} <span>score ${m.anomaly_score}/100 · decision ${m.decision_value}</span></div>
        ${ex.length ? `<div class="muted" style="font-size:12px;margin:6px 0 4px">Why: features furthest from normal BOSS behaviour (z-score vs training data)</div><div id="mlx-${Math.random().toString(36).slice(2)}" class="mlx" data-ex='${esc(JSON.stringify(ex))}'></div>` : ''}</div>`;
    }).join('');
  }
  function verdictHtml(r) {
    const t = r.trust;
    const resp = r.response || {};
    setTimeout(() => document.querySelectorAll('.mlx').forEach(el => { const ex = JSON.parse(el.dataset.ex); Viz.hbar(el, ex.map(e => ({ label: e.feature, value: Math.abs(e.z), color: e.z > 0 ? C.s2 : C.s1, note: `value ${e.value} vs normal mean ${e.normal_mean} (z = ${e.z})` })), { format: v => 'z ' + v.toFixed(1) }); }), 30);
    return `<div class="verdict ${esc(r.verdict.level)}"><div><h2>${esc(r.verdict.title)}</h2><p>${esc(r.verdict.text)}</p></div>${Viz.gauge(t.trust_score, t.status)}</div>
      <div class="grid g2" style="margin-top:12px">
        <div><b style="font-size:12.5px">Alerts dispatched</b>${resp.alerts && resp.alerts.length ? `<ul class="clean">${resp.alerts.map(a => `<li>${sev(a.severity)} <span class="mono">${esc(a.alert_id)}</span> → ${esc(a.channels.join(', '))}</li>`).join('')}</ul>` : '<div class="muted">None required.</div>'}
          <div class="muted" style="font-size:12px">Incident stored in SQLite forensic store.</div></div>
        <div><b style="font-size:12.5px">Recommended response</b><ul class="clean">${(resp.recommended || []).map(x => `<li><b>${esc(x.action)}</b> ${x.path ? `<span class="mono">${esc(x.path)}</span>` : ''} — ${esc(x.text)}</li>`).join('') || '<li>No action needed.</li>'}</ul>
          <div class="row">${resp.remediation_available && r.verdict.level !== 'EXPECTED' ? '<button class="btn good" id="btnRemediate">⟲ Auto-remediate now</button>' : ''}${r.verdict.level === 'EXPECTED' ? '<button class="btn good" id="btnAccept">✓ Accept update &amp; re-sign baseline</button>' : ''}</div><div id="remOut"></div></div>
      </div>`;
  }
  async function remediate() {
    const out = $('#remOut'); out.innerHTML = '<span class="spinner"></span> Restoring from verified snapshot…';
    try {
      const r = await post('remediate');
      if (r.status !== 'DONE') { out.innerHTML = `<div class="callout warn">${esc(r.error || r.status)}</div>`; return; }
      out.innerHTML = `<div class="callout good" style="margin-top:8px">${r.actions.map(a => `<div>${a.action === 'QUARANTINED' ? '🔒' : '⟲'} <b>${esc(a.action)}</b> <span class="mono">${esc(a.path)}</span>${a.verified != null ? (a.verified ? ' — <span class="ok">SHA-256 re-verified ✓</span>' : ' — <span class="bad">verification failed</span>') : ''}</div>`).join('')}
        <div style="margin-top:6px">Re-scan: <b>${esc(r.verdict_after.level)}</b> — trust score <b>${r.trust_after.trust_score}/100</b></div></div>`;
    } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
  }

  // ---------------------------------------------------------------- realtime
  async function pRealtime() {
    const st = S.mode === 'LIVE' ? await fetchJSON('/api/status') : null;
    content.innerHTML = `<div class="grid g3">
      <div class="tile"><div class="k">Monitor mode</div><div class="v" style="font-size:20px">${esc(st ? st.monitor : 'REPLAY')}</div><div class="n">IN_MODIFY · IN_CREATE · IN_DELETE · IN_ATTRIB · IN_MOVED_* · IN_CLOSE_WRITE</div></div>
      <div class="tile"><div class="k">Events this session</div><div class="v" id="evCount">0</div><div class="n">since page opened</div></div>
      <div class="tile"><div class="k">Quick tests</div><div class="row" style="margin-top:6px"><button class="btn" data-q="dropper_sequence">Dropper</button><button class="btn" data-q="rogue_kernel">Rogue kernel</button><button class="btn" data-q="permission_tamper">chmod 666</button></div></div>
    </div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h3>Kernel event stream</h3><p class="desc">Raw events read from the inotify file descriptor (no polling).</p><div class="feed" id="feed" style="max-height:420px"><div class="muted">${S.mode === 'LIVE' ? 'waiting for events… trigger a quick test →' : 'Live stream needs the BOSS VM.'}</div></div></div>
      <div class="card"><h3>Events per second</h3><p class="desc">Burst detection threshold: 5 events in 10 s.</p><div id="chRate"></div>
        <h3 style="margin-top:16px">Why real-time matters</h3>
        <div class="callout">A <b>dropper</b> creates a file in /boot, writes a payload and deletes it within milliseconds. A scheduled scan sees a clean disk. BootGuard's inotify monitor receives every event from the kernel and the <b>sequence detector</b> recognises CREATE → MODIFY → DELETE on a protected path.</div>
        <div id="qOut" style="margin-top:12px"></div></div></div>`;
    let count = 0; const rate = [];
    for (let i = 0; i < 30; i++) rate.push(0);
    const draw = () => Viz.vbar($('#chRate'), rate.map((v, i) => ({ label: `${i - 29}s`, value: v })), { height: 150, unit: 'events', color: C.s1, xFormat: l => l });
    draw();
    content.querySelectorAll('[data-q]').forEach(b => b.onclick = async () => {
      $('#qOut').innerHTML = '<span class="spinner"></span> running…';
      try { const r = await post('attack/' + b.dataset.q); S.last = r; $('#qOut').innerHTML = `<div class="verdict ${esc(r.verdict.level)}" style="grid-template-columns:1fr"><div><h2 style="font-size:15px">${esc(r.verdict.title)}</h2><p>${esc(r.verdict.text)}</p><p class="muted" style="margin-top:4px">First kernel event after ${r.realtime.latency_ms} ms · ${r.sequence.map(s => esc(s.pattern_name)).join(', ') || 'no sequence pattern'}</p></div></div>`; } catch (e) { $('#qOut').innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    });
    if (S.mode !== 'LIVE') return;
    const r0 = await fetchJSON('/api/events?since=999999999'); S.eventsSeq = r0.seq;
    let bucket = 0;
    S.feedTimer = setInterval(async () => {
      const el = $('#feed'); if (!el) return;
      try {
        const r = await fetchJSON('/api/events?since=' + S.eventsSeq, {}, 3000);
        S.eventsSeq = r.seq;
        if (r.events.length && el.querySelector('.muted')) el.innerHTML = '';
        for (const e of r.events) { const d = document.createElement('div'); d.className = 'new a-' + e.action; d.textContent = `${tm(e.timestamp)}  ${e.action.padEnd(7)} ${e.path}`; el.prepend(d); }
        count += r.events.length; bucket += r.events.length; $('#evCount').textContent = count;
      } catch { }
    }, 500);
    const t2 = setInterval(() => { if (!$('#chRate')) { clearInterval(t2); return; } rate.shift(); rate.push(bucket); bucket = 0; draw(); }, 1000);
  }

  // ---------------------------------------------------------------- integrity
  async function pIntegrity() {
    const b = await get('baseline');
    if (!b) { content.innerHTML = notAvail('baseline'); return; }
    const e = b.envelope, p = b.real_boot_proof;
    content.innerHTML = `<div class="grid g3">
      <div class="card"><h3>Signed baseline ${sev(b.verification.status === 'VALID' ? 'OK' : 'CRITICAL', b.verification.status)}</h3><p class="desc">The trusted reference every scan is compared against.</p>
        <div class="kv"><div>Algorithm</div><div>${esc(e.signature_algorithm)}</div><div>Canonical form</div><div>${esc(e.canonicalization)}</div><div>Signature</div><div class="mono" style="word-break:break-all">${esc((e.signature || '').slice(0, 32))}…</div><div>Key fingerprint</div><div class="mono">${esc(e.key_fingerprint || 'missing')}</div><div>Created</div><div>${dt(e.created_at)}</div><div>Operator</div><div>${esc(e.operator)}</div><div>Files</div><div>${e.file_count}</div></div></div>
      <div class="card"><h3>Proof: lab = real BOSS kernel</h3><p class="desc">The Attack Lab operates on a byte-identical copy of this machine's /boot.</p>
        ${p ? `<div class="kv"><div>File</div><div class="mono">${esc(p.file)}</div></div><div class="hash" style="margin-top:8px"><span class="muted">/boot (real)  </span>${esc(p.real_boot_sha256)}<br><span class="muted">lab snapshot  </span>${esc(p.lab_snapshot_sha256)}</div><div style="margin-top:8px">${p.real_boot_sha256 === p.lab_snapshot_sha256 ? '<span class="ok">✓ identical</span>' : '<span class="warnc">differs — real /boot changed since snapshot</span>'}</div>` : '<div class="muted">Not available</div>'}
        ${b.snapshot && !b.snapshot.complete ? `<div class="callout warn" style="margin-top:10px">Snapshot incomplete — root-only files missing: <span class="mono">${esc(b.snapshot.missing.join(', '))}</span>. Run <span class="mono">sudo bash scripts/boss_setup.sh</span> once.</div>` : ''}</div>
      <div class="card"><h3>How verification works</h3><div class="flow" style="flex-direction:column;align-items:stretch">
        <span class="box">1 · Read file in 64 KB chunks → SHA-256</span><span class="arr" style="text-align:center">↓</span>
        <span class="box">2 · Compare with signed baseline entry</span><span class="arr" style="text-align:center">↓</span>
        <span class="box">3 · Compare mode / uid / gid / type / symlink target</span><span class="arr" style="text-align:center">↓</span>
        <span class="box">4 · MODIFIED · DELETED · ADDED · METADATA_CHANGED</span></div></div>
    </div>
    <div class="card" style="margin-top:16px"><h3>Avalanche effect — try it</h3><p class="desc">Change a single bit of input and roughly half of the 256 output bits flip. That is why an attacker cannot make a "small" undetectable change to the kernel.</p>
      <textarea class="input" id="avIn" rows="2">linux /vmlinuz-6.1.0-51-amd64 root=/dev/sda1 ro quiet</textarea>
      <div class="grid g2" style="margin-top:10px"><div><div class="muted" style="font-size:12px">SHA-256(original)</div><div class="hash" id="avA"></div></div><div><div class="muted" style="font-size:12px">SHA-256(one bit flipped: <span class="mono" id="avFlip"></span>)</div><div class="hash" id="avB"></div></div></div>
      <div class="row" style="margin-top:10px"><b id="avBits"></b><span class="muted">of 256 output bits changed (red)</span></div><div class="bitgrid" id="avGrid"></div></div>
    <div class="card" style="margin-top:16px"><div class="row" style="justify-content:space-between"><div><h3>Baseline inventory</h3><p class="desc" style="margin:0">${b.files.length} protected objects</p></div><input class="input" id="flt" placeholder="filter… e.g. vmlinuz" style="width:240px"></div>
      <div class="tbl-wrap" style="margin-top:10px;max-height:480px"><table><thead><tr><th>Path</th><th>Type</th><th class="num">Size</th><th>Perms</th><th>SHA-256</th></tr></thead><tbody id="invBody"></tbody></table></div></div>`;
    const drawInv = q => { $('#invBody').innerHTML = b.files.filter(f => !q || f.path.includes(q)).map(f => `<tr><td class="mono">${esc(f.path)}</td><td>${esc(f.type)}</td><td class="num">${bytes(f.size)}</td><td class="mono">${esc(f.permissions)}</td><td class="mono" title="${esc(f.sha256)}">${esc(f.sha256 ? f.sha256.slice(0, 20) + '…' : (f.symlink_target ? '→ ' + f.symlink_target : '–'))}</td></tr>`).join(''); };
    drawInv(''); $('#flt').oninput = e => drawInv(e.target.value.trim());
    const av = async () => {
      const enc = new TextEncoder().encode($('#avIn').value);
      const flipped = enc.slice(); if (flipped.length) flipped[flipped.length - 1] ^= 1;
      const h = async d => new Uint8Array(await crypto.subtle.digest('SHA-256', d));
      const [a, c] = [await h(enc), await h(flipped)];
      const hex = u => [...u].map(x => x.toString(16).padStart(2, '0')).join('');
      const [x, y] = hexDiff(hex(a), hex(c));
      $('#avA').innerHTML = x; $('#avB').innerHTML = y;
      $('#avFlip').textContent = new TextDecoder().decode(flipped).slice(-12);
      let bits = 0, cells = '';
      for (let i = 0; i < 32; i++) for (let j = 7; j >= 0; j--) { const d = ((a[i] >> j) & 1) !== ((c[i] >> j) & 1); bits += d; cells += `<i class="${d ? 'x' : ''}"></i>`; }
      $('#avBits').textContent = bits; $('#avGrid').innerHTML = cells;
    };
    if (window.crypto && crypto.subtle) { av(); $('#avIn').oninput = av; } else $('#avBits').textContent = 'WebCrypto unavailable (open via localhost)';
  }

  // ------------------------------------------------------------- correlation
  async function pCorrelation() {
    const c = await get('correlation');
    if (!c) { content.innerHTML = notAvail('correlation data'); return; }
    const sc = c.status_counts || {};
    content.innerHTML = `<div class="grid g4">
      <div class="tile"><div class="k">dpkg events parsed</div><div class="v">${fmt(c.dpkg_total_events)}</div><div class="n">${esc((c.log_files || []).join(', '))}</div></div>
      <div class="tile"><div class="k">Boot-package transactions</div><div class="v">${c.transactions.length}</div><div class="n">linux-image · grub · initramfs · systemd · shim</div></div>
      <div class="tile"><div class="k">Correlation window</div><div class="v">±${c.window_seconds}<small> s</small></div><div class="n">dpkg lock held now: ${c.lock_active ? '<b class="warnc">yes</b>' : 'no'}</div></div>
      <div class="tile"><div class="k">Update demo</div><div class="v" style="font-size:16px">${c.sudo_for_update_demo ? '<span class="ok">enabled</span>' : '<span class="warnc">needs sudo</span>'}</div><div class="n">${c.recent_boot_event ? '<b class="ok">boot-package tx in last 2 min</b>' : 'no recent boot-package tx'}</div></div>
    </div>
    <div class="card" style="margin-top:16px"><h3>Decision logic — "why did this file change?"</h3>
      <div class="flow" style="margin-top:8px"><span class="box">/boot change detected</span><span class="arr">→</span><span class="box">boot-package dpkg event within ±120 s?</span><span class="arr">— yes →</span><span class="box" style="border-color:var(--good)">EXPECTED_PACKAGE_UPDATE<br><small class="muted">risk −50</small></span></div>
      <div class="flow" style="margin:8px 0 0 160px"><span class="arr">no ↓</span><span class="box">dpkg lock held?</span><span class="arr">— yes →</span><span class="box" style="border-color:var(--warn)">TRANSACTION_LOCK_UNCONFIRMED<br><small class="muted">lock alone is not proof · risk +10</small></span></div>
      <div class="flow" style="margin:8px 0 0 160px"><span class="arr">no ↓</span><span class="box" style="border-color:var(--crit)">UNEXPECTED_MODIFICATION<br><small class="muted">risk +25</small></span></div></div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h3>dpkg activity on this BOSS machine</h3><p class="desc">Package events per day from /var/log/dpkg.log*</p><div id="chDay"></div></div>
      <div class="card"><h3>Correlation outcomes</h3><p class="desc">Across all stored findings</p><div id="chSt"></div></div></div>
    <div class="card" style="margin-top:16px"><h3>Real boot-package transactions</h3><p class="desc">These timestamps are the ground truth BootGuard correlates against (and the benign anchors of the ML dataset).</p>
      <div class="tbl-wrap"><table><thead><tr><th>Start</th><th>Duration</th><th>Packages</th><th class="num">Events</th><th>Sample log lines</th></tr></thead><tbody>${c.transactions.slice().reverse().map(t => `<tr><td style="white-space:nowrap">${dt(t.start)}</td><td>${Math.round((new Date(t.end) - new Date(t.start)) / 1000)} s</td><td>${t.packages.map(p => `<span class="pill">${esc(p)}</span>`).join('')}</td><td class="num">${t.events}</td><td class="mono muted" style="font-size:11px">${t.sample.slice(0, 3).map(esc).join('<br>')}</td></tr>`).join('')}</tbody></table></div></div>
    <div class="card" style="margin-top:16px"><h3>Recent correlated findings</h3><div class="tbl-wrap"><table><thead><tr><th>When</th><th>Path</th><th>Change</th><th>Correlation</th><th class="num">Risk</th></tr></thead><tbody>${(c.recent || []).map(f => `<tr><td style="white-space:nowrap">${ago(f.timestamp)}</td><td class="mono">${esc(f.path)}</td><td>${esc(f.category)}</td><td>${sev(f.status === 'EXPECTED_PACKAGE_UPDATE' ? 'EXPECTED' : 'HIGH', f.status)}</td><td class="num">${f.risk}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No findings yet</td></tr>'}</tbody></table></div></div>`;
    Viz.vbar($('#chDay'), c.per_day.slice(-30).map(d => ({ label: d.day, value: d.events })), { unit: 'events', xFormat: l => l.slice(5) });
    const stColor = { EXPECTED_PACKAGE_UPDATE: C.good, UNEXPECTED_MODIFICATION: C.crit, TRANSACTION_LOCK_UNCONFIRMED: C.warn, UNRESOLVED_NO_LOGS: C.serious };
    Viz.hbar($('#chSt'), Object.entries(sc).map(([k, v]) => ({ label: k, value: v, color: stColor[k] || C.s1 })), { format: v => v });
  }

  // ------------------------------------------------------------------- risk
  async function pRisk() {
    const o = await get('overview');
    content.innerHTML = `<div class="grid g2">
      <div class="card"><h3>Interactive risk calculator</h3><p class="desc">Same formula as <span class="mono">src/core/risk.py</span>. Change the inputs to see how BootGuard reasons.</p>
        <div class="grid g3" style="gap:10px"><label>Asset<br><select class="input" id="rA"><option value="kernel">Kernel (vmlinuz)</option><option value="grub">GRUB</option><option value="initrd">Initramfs</option><option value="other">Other boot file</option></select></label>
        <label>Change<br><select class="input" id="rC"><option>MODIFIED</option><option>DELETED</option><option>ADDED</option><option>METADATA_CHANGED</option></select></label>
        <label>Context<br><select class="input" id="rX"><option value="none">No package activity</option><option value="lock">dpkg lock only</option><option value="pkg">Matching dpkg transaction</option></select></label></div>
        <label class="row" style="margin-top:10px"><input type="checkbox" id="rM"> permissions also changed</label>
        <div id="rOut" style="margin-top:14px"></div></div>
      <div class="card"><h3>Scoring model</h3><p class="desc">Deterministic and bounded 0–100 — every point has a reason code.</p>
        <table><thead><tr><th>Factor</th><th class="num">Points</th></tr></thead><tbody>
        <tr><td>Asset: kernel / GRUB / initramfs / other</td><td class="num">40 / 35 / 30 / 20</td></tr>
        <tr><td>Change: deleted / modified / added / metadata</td><td class="num">+35 / +30 / +25 / +15</td></tr>
        <tr><td>Permissions modified alongside</td><td class="num">+15</td></tr>
        <tr><td>No package transaction</td><td class="num">+25</td></tr><tr><td>Lock held but unconfirmed</td><td class="num">+10</td></tr>
        <tr><td>Verified package transaction</td><td class="num">−50 (min 5)</td></tr></tbody></table>
        <div class="row" style="margin-top:12px">${sev('LOW', 'LOW <25')} ${sev('MEDIUM', 'MEDIUM 25–49')} ${sev('HIGH', 'HIGH 50–74')} ${sev('CRITICAL', 'CRITICAL ≥75')}</div>
        <p class="desc" style="margin-top:12px">Trust score = 100 − Σ penalties (critical 40, high 25, medium 15, low change 5). It is a policy indicator, not a probability.</p></div></div>
    <div class="grid g2" style="margin-top:16px"><div class="card"><h3>Findings by severity</h3><p class="desc">All findings in the incident store.</p><div id="chSev"></div></div>
      <div class="card"><h3>Last scenario — score breakdown</h3><div id="lastRisk"></div></div></div>`;
    const calc = () => {
      const a = $('#rA').value, c = $('#rC').value, x = $('#rX').value, m = $('#rM').checked;
      const R = []; let s = { kernel: 40, grub: 35, initrd: 30, other: 20 }[a];
      R.push([`Asset is ${({ kernel: 'the Linux kernel', grub: 'the GRUB bootloader', initrd: 'the initramfs', other: 'a boot support file' })[a]}`, s]);
      const cw = { DELETED: 35, MODIFIED: 30, ADDED: 25, METADATA_CHANGED: 15 }[c]; s += cw; R.push([`Change type ${c}`, '+' + cw]);
      if (m) { s += 15; R.push(['Permissions modified', '+15']); }
      if (x === 'pkg') { const b = s; s = Math.max(5, s - 50); R.push(['Verified package transaction', '−' + (b - s)]); }
      else if (x === 'lock') { s += 10; R.push(['Lock held, package unconfirmed', '+10']); }
      else { s += 25; R.push(['No package transaction in window', '+25']); }
      s = Math.max(0, Math.min(100, s));
      const sv = s >= 75 ? 'CRITICAL' : s >= 50 ? 'HIGH' : s >= 25 ? 'MEDIUM' : 'LOW';
      $('#rOut').innerHTML = `<div class="row"><span style="font-size:32px;font-weight:800">${s}</span><span class="muted">/100</span>${sev(sv)}</div><table style="margin-top:8px"><tbody>${R.map(r => `<tr><td>${esc(r[0])}</td><td class="num">${esc(r[1])}</td></tr>`).join('')}</tbody></table>`;
    };
    ['rA', 'rC', 'rX', 'rM'].forEach(i => $('#' + i).onchange = calc); calc();
    const sc = (o && o.severity_counts) || {};
    Viz.hbar($('#chSev'), ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(k => ({ label: k, value: sc[k] || 0, color: { CRITICAL: C.crit, HIGH: C.serious, MEDIUM: C.warn, LOW: C.good }[k] })), { format: v => v });
    const L = S.last || (S.mode === 'LIVE' ? await fetchJSON('/api/last').catch(() => null) : null);
    $('#lastRisk').innerHTML = L && L.findings && L.findings.length ? `<p class="desc">${esc(L.attack.name)}</p>` + L.findings.map(f => `<div style="margin-bottom:10px"><div class="row">${sev(f.severity)} <b>${f.risk_score}</b> <span class="mono muted">${esc(f.path)}</span></div><ul class="clean">${f.reasons.map(r => `<li>${esc(r)}</li>`).join('')}</ul></div>`).join('') : '<div class="viz-empty">Run an attack in the Attack Lab to see its breakdown here.</div>';
  }

  // --------------------------------------------------------------------- ML
  async function pML() {
    const r = await get('ml');
    if (!r || !r.trained) {
      content.innerHTML = `<div class="card"><h3>Isolation Forest not trained yet</h3><p class="desc">Training builds a labelled dataset on this BOSS machine: every attack is executed on the lab copy of /boot and scanned for real; benign changes are anchored to the real dpkg transactions in /var/log/dpkg.log*. Takes about 30–60 seconds.</p><button class="btn primary" id="btnTrain">◈ Build dataset &amp; train on BOSS</button><div id="trOut" style="margin-top:10px"></div></div>`;
      $('#btnTrain').onclick = train; return;
    }
    S.ml = r;
    const m = r.metrics, ds = r.dataset;
    const mi = m.isolation_forest, mr = m.rule_engine, mh = m.hybrid;
    content.innerHTML = `
      <div class="row" style="justify-content:space-between;margin-bottom:12px"><div class="muted">Trained ${dt(r.generated_at)} on BOSS kernel ${esc(r.host)} · build time ${r.duration_s}s</div><div class="row"><a class="btn" href="/api/ml/dataset.csv">⬇ Dataset CSV</a><button class="btn primary" id="btnTrain">↻ Re-train on BOSS</button></div></div>
      <div id="trOut"></div>
      <div class="grid g5">
        <div class="tile"><div class="k">ROC-AUC</div><div class="v">${mi.roc_auc}</div><div class="n">ranking quality (1.0 = perfect)</div></div>
        <div class="tile"><div class="k">Precision</div><div class="v">${pct(mi.precision)}</div><div class="n">alerts that were real attacks</div></div>
        <div class="tile"><div class="k">Recall</div><div class="v">${pct(mi.recall)}</div><div class="n">attacks that were flagged</div></div>
        <div class="tile"><div class="k">F1-score</div><div class="v">${mi.f1}</div><div class="n">at the model's default threshold</div></div>
        <div class="tile"><div class="k">False-positive rate</div><div class="v">${pct(mi.false_positive_rate)}</div><div class="n">benign updates wrongly flagged</div></div></div>
      <div class="section-title">Training data — where it comes from</div>
      <div class="grid g3">
        <div class="card span2"><h3>Dataset composition</h3><p class="desc">${ds.total_samples} findings from ${ds.total_events} events · ${ds.benign_samples} benign / ${ds.attack_samples} attack · train ${ds.train_samples} (benign only) / test ${ds.test_samples}</p><div id="chComp"></div></div>
        <div class="card"><h3>Method</h3><ul class="clean" style="font-size:12.5px">${ds.method.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
          <div class="muted" style="font-size:12px;margin-top:8px">Real dpkg anchors: ${ds.real_transactions.length} transactions (${esc(ds.real_transactions.map(t => t.packages[0]).join(', '))})</div>
          ${ds.skipped && ds.skipped.length ? `<div class="callout warn" style="margin-top:8px;font-size:12px">Skipped: ${esc(ds.skipped.join('; '))}</div>` : ''}</div></div>
      <div class="card" style="margin-top:16px"><h3>29 features per finding</h3><p class="desc">Extracted by <span class="mono">extract_sample_vector()</span>; grouped by what they describe.</p>
        <div class="grid g4" style="gap:10px">${Object.entries(r.feature_groups).map(([g, fs]) => `<div><b style="font-size:12.5px">${esc(g)}</b><div style="margin-top:4px">${fs.map(f => `<span class="pill">${esc(f)}</span>`).join('')}</div></div>`).join('')}</div></div>
      <div class="section-title">Evaluation on held-out BOSS data</div>
      <div class="grid g3">
        <div class="card"><h3>ROC curves</h3><p class="desc">True-positive vs false-positive rate across all thresholds.</p><div id="chRoc"></div></div>
        <div class="card"><h3>Threshold explorer</h3><p class="desc">Drag to trade false alarms for detections.</p>
          <input type="range" class="slider" id="thr"><div class="row muted" style="justify-content:space-between;font-size:12px"><span>more alerts</span><span id="thrV" class="mono"></span><span>fewer alerts</span></div>
          <div class="cm" style="margin-top:12px" id="cm"></div><div class="grid g2" style="gap:8px;margin-top:10px" id="thrM"></div></div>
        <div class="card"><h3>Model vs rules vs hybrid</h3><p class="desc">Same test set, default operating points.</p>
          <table><thead><tr><th></th><th class="num">IForest</th><th class="num">Rules</th><th class="num">Hybrid</th></tr></thead><tbody>
          ${[['Precision', 'precision', pct], ['Recall', 'recall', pct], ['F1', 'f1', v => v], ['ROC-AUC', 'roc_auc', v => v], ['FPR', 'false_positive_rate', pct]].map(([l, k, f]) => `<tr><td>${l}</td><td class="num">${f(mi[k])}</td><td class="num">${f(mr[k])}</td><td class="num">${f(mh[k])}</td></tr>`).join('')}</tbody></table>
          <div class="callout" style="margin-top:12px;font-size:12.5px"><b>Finding:</b> the anomaly model ranks attacks well (AUC ${mi.roc_auc}) but at its cautious default threshold it misses many; the context-aware rules are stronger on known attack types. The model is a second opinion for <i>unknown</i> patterns. Neither catches the <b>piggyback</b> attack — evidence for the provenance-verification roadmap.</div></div></div>
      <div class="grid g2" style="margin-top:16px">
        <div class="card"><h3>Anomaly-score distribution</h3><p class="desc">Higher = more anomalous. Good separation means benign and attack clusters do not overlap.</p><div id="chHist"></div></div>
        <div class="card"><h3>Detection rate per scenario</h3><p class="desc">Share of test samples flagged. Benign rows should be near 0.</p><div id="chScen"></div></div></div>
      <div class="grid g2" style="margin-top:16px">
        <div class="card"><h3>Feature importance</h3><p class="desc">Permutation importance: drop in ROC-AUC when the feature is shuffled.</p><div id="chImp"></div></div>
        <div class="card"><h3>Normal vs attack — mean feature values</h3><p class="desc">Top features: average in benign training data vs attack test data.</p><div id="chFeat"></div></div></div>
      <div class="grid g3" style="margin-top:16px">
        <div class="card span2"><h3>Sample of the test data</h3><div class="tbl-wrap" style="max-height:360px"><table><thead><tr><th>Scenario</th><th>Label</th><th>Path</th><th>Change</th><th>Correlation</th><th class="num">Rule risk</th><th class="num">IF score</th><th>IF flag</th></tr></thead><tbody>${ds.preview.map(p => `<tr><td>${esc(p.scenario)}</td><td>${p.label === 'attack' ? '<span class="bad">attack</span>' : '<span class="ok">benign</span>'}</td><td class="mono">${esc(p.path)}</td><td>${esc(p.category)}</td><td style="font-size:11.5px">${esc(p.correlation)}</td><td class="num">${p.risk}</td><td class="num">${p.if_score}</td><td>${p.if_flag ? '⚑' : ''}</td></tr>`).join('')}</tbody></table></div></div>
        <div class="card"><h3>Model card</h3><div class="kv" style="grid-template-columns:120px 1fr">${Object.entries(r.model).map(([k, v]) => `<div>${esc(k.replace(/_/g, ' '))}</div><div class="mono">${esc(typeof v === 'number' ? fmt(v) : v)}</div>`).join('')}</div>
          <h3 style="margin-top:14px">Honest limitations</h3><ul class="clean" style="font-size:12.5px">${ds.limitations.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div></div>`;
    $('#btnTrain').onclick = train;
    const comp = ds.composition;
    Viz.groupedHbar($('#chComp'), comp.map(c => `${c.scenario} (${c.label})`), [{ name: 'train', color: C.s1, values: comp.map(c => c.train) }, { name: 'test', color: C.s2, values: comp.map(c => c.test) }], { format: v => v });
    Viz.roc($('#chRoc'), [{ name: 'Isolation Forest', color: C.s1, points: mi.roc }, { name: 'Rule engine', color: C.s2, points: mr.roc }, { name: 'Hybrid', color: C.s3, points: mh.roc }]);
    Viz.histogram($('#chHist'), r.histogram.edges, [{ name: 'Benign', color: C.s1, counts: r.histogram.benign }, { name: 'Attack', color: C.s2, counts: r.histogram.attack }], { threshold: r.histogram.threshold, xLabel: 'anomaly score (−decision function)' });
    const sc = r.per_scenario;
    Viz.groupedHbar($('#chScen'), sc.map(s => `${s.scenario}${s.label ? '' : ' (benign)'}`), [{ name: 'Isolation Forest', color: C.s1, values: sc.map(s => s.if_rate * 100) }, { name: 'Rule engine', color: C.s2, values: sc.map(s => s.rule_rate * 100) }], { max: 100, format: v => v.toFixed(0) + '%' });
    Viz.hbar($('#chImp'), r.importance.slice(0, 12).map(i => ({ label: i.feature, value: Math.max(0, i.importance) })), { color: C.s1, format: v => v.toFixed(3) });
    const top = r.importance.slice(0, 7).map(i => r.features.find(f => f.name === i.feature)).filter(Boolean);
    Viz.groupedHbar($('#chFeat'), top.map(f => f.name), [{ name: 'Benign (train)', color: C.s1, values: top.map(f => Math.abs(f.benign_mean)) }, { name: 'Attack (test)', color: C.s2, values: top.map(f => Math.abs(f.attack_mean)) }], { format: v => v.toFixed(2) });
    // threshold explorer
    const ts = r.test_scores || [];
    if (ts.length) {
      const ss = ts.map(t => t.s), lo = Math.min(...ss), hi = Math.max(...ss);
      const el = $('#thr'); el.min = lo; el.max = hi; el.step = (hi - lo) / 400; el.value = Math.min(hi, Math.max(lo, r.histogram.threshold));
      const upd = () => {
        const th = +el.value; let tp = 0, fp = 0, tn = 0, fn = 0;
        for (const t of ts) { const p = t.s >= th; if (p && t.y) tp++; else if (p) fp++; else if (t.y) fn++; else tn++; }
        const P = tp / Math.max(1, tp + fp), R = tp / Math.max(1, tp + fn), F = 2 * P * R / Math.max(1e-9, P + R), FPR = fp / Math.max(1, fp + tn);
        $('#thrV').textContent = 'threshold ' + th.toFixed(3);
        $('#cm').innerHTML = `<div class="h"></div><div class="h">predicted benign</div><div class="h">predicted attack</div><div class="h">actual benign</div><div class="tn"><b>${tn}</b>true neg.</div><div class="fp"><b>${fp}</b>false alarm</div><div class="h">actual attack</div><div class="fn"><b>${fn}</b>missed</div><div class="tp"><b>${tp}</b>detected</div>`;
        $('#thrM').innerHTML = [['Precision', pct(P)], ['Recall', pct(R)], ['F1', F.toFixed(3)], ['FPR', pct(FPR)]].map(([k, v]) => `<div class="tile" style="padding:8px 10px"><div class="k">${k}</div><div class="v" style="font-size:18px">${v}</div></div>`).join('');
        Viz.roc($('#chRoc'), [{ name: 'Isolation Forest', color: C.s1, points: mi.roc }, { name: 'Rule engine', color: C.s2, points: mr.roc }, { name: 'Hybrid', color: C.s3, points: mh.roc }], { marker: { fpr: FPR, tpr: R } });
      };
      el.oninput = upd; upd();
    }
  }
  async function train() {
    const out = $('#trOut'); if (!out) return;
    out.innerHTML = '<div class="callout"><span class="spinner"></span> Executing every attack on the BOSS lab, anchoring benign changes to real dpkg history, training and evaluating… (30–90 s)</div>';
    try { const x = await post('ml/train'); if (x.status === 'BUSY') { out.innerHTML = '<div class="callout warn">Training already running.</div>'; return; } toast(`Model trained on BOSS in ${x.duration_s}s`); route(); }
    catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
  }

  // --------------------------------------------------------------- incidents
  async function pIncidents() {
    const d = await get('incidents');
    if (!d) { content.innerHTML = notAvail('incident data'); return; }
    const L = S.last || (S.mode === 'LIVE' ? await fetchJSON('/api/last').catch(() => null) : null);
    content.innerHTML = `<div class="grid g3">
      <div class="card span2"><div class="row" style="justify-content:space-between"><h3>Findings</h3><select class="input" id="sevF"><option value="">all severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></div>
        <div class="tbl-wrap" style="margin-top:10px;max-height:460px"><table><thead><tr><th>When</th><th>Severity</th><th>Path</th><th>Change</th><th class="num">Risk</th><th>Session</th></tr></thead><tbody id="fBody"></tbody></table></div></div>
      <div class="card"><h3>Last incident timeline</h3>${L && L.timeline ? `<p class="desc">${esc(L.attack.name)}</p><div class="timeline">${L.timeline.map(t => `<div class="ev ${t.stage === 'ATTACK' || (t.stage === 'VERDICT' && /CRITICAL|refused|WARNING/.test(t.text)) ? 'crit' : t.stage === 'VERDICT' ? 'good' : ''}"><div class="t">${tm(t.t)} · ${esc(t.stage)}</div>${esc(t.text)}</div>`).join('')}</div>` : '<div class="viz-empty">Run a scenario to build a timeline</div>'}</div></div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h3>Scan sessions</h3><div class="tbl-wrap"><table><thead><tr><th>Session</th><th>Started</th><th class="num">Trust</th><th>Status</th><th class="num">Findings</th></tr></thead><tbody>${d.sessions.map(s => `<tr><td class="mono" style="font-size:11.5px">${esc(s.session_id)}</td><td style="white-space:nowrap">${ago(s.started_at)}</td><td class="num">${s.trust_score}</td><td>${sev(s.status === 'TRUSTED' ? 'OK' : s.status === 'ELEVATED_RISK' ? 'HIGH' : 'CRITICAL', s.status)}</td><td class="num">${s.findings_count}</td></tr>`).join('')}</tbody></table></div></div>
      <div class="card"><h3>Alert log</h3><p class="desc mono">${esc(d.db_path)}</p>${alertList(d.alerts)}</div></div>`;
    const draw = f => { $('#fBody').innerHTML = d.findings.filter(x => !f || x.severity === f).map(x => `<tr title="${esc((x.reasons || []).join(' · '))}"><td style="white-space:nowrap">${ago(x.timestamp)}</td><td>${sev(x.severity)}</td><td class="mono">${esc(x.path)}</td><td>${esc(x.category)}</td><td class="num">${x.risk_score}</td><td class="mono muted" style="font-size:11px">${esc(x.session_id.replace(/^lab-/, ''))}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No findings</td></tr>'; };
    draw(''); $('#sevF').onchange = e => draw(e.target.value);
  }

  // ---------------------------------------------------------------- platform
  async function pPlatform() {
    const d = await get('capabilities');
    if (!d) { content.innerHTML = notAvail('capability data'); return; }
    const c = d.capabilities, p = d.platform;
    const names = { tpm: ['TPM 2.0', 'Hardware root of trust; measured boot PCRs; key sealing'], secure_boot: ['UEFI Secure Boot', 'Firmware verifies the signed shim/GRUB/kernel'], ima: ['Linux IMA', 'Kernel-level integrity measurement & appraisal'], audit: ['Linux audit (auditd)', 'Kernel audit trail of file access & syscalls'] };
    content.innerHTML = `<div class="grid g4">${Object.entries(c).map(([k, v]) => { const ok = ['AVAILABLE', 'ENABLED', 'ACTIVE'].includes(v.status); return `<div class="card"><h3>${esc(names[k] ? names[k][0] : k)}</h3><p class="desc">${esc(names[k] ? names[k][1] : '')}</p>${sev(ok ? 'OK' : 'MEDIUM', v.status)}<p class="muted" style="font-size:12.5px;margin-top:10px">${esc(v.details || '')}</p></div>`; }).join('')}</div>
      <div class="grid g2" style="margin-top:16px">
        <div class="card"><h3>Kernel &amp; boot facts (live)</h3><div class="kv"><div>Firmware</div><div>${esc(p.firmware)}</div><div>Virtualization</div><div>${esc(p.virtualization || '–')}</div><div>AppArmor enabled</div><div>${esc(p.apparmor || '–')}</div><div>Kernel lockdown</div><div class="mono">${esc(p.lockdown || 'not available')}</div><div>Module sig enforce</div><div>${esc(p.module_sig_enforce || 'n/a')}</div><div>Kernel taint</div><div>${esc(p.kernel_taint)}</div></div>
          <h3 style="margin-top:14px">Booted kernel command line</h3><div class="cmd">${esc(p.cmdline || '')}</div>
          <p class="desc" style="margin-top:6px">Compare with the GRUB hijack scenario: an attacker adds <span class="mono">init=/bin/bash</span> or <span class="mono">apparmor=0</span> here.</p></div>
        <div class="card"><h3>Honest disclosure</h3><div class="callout warn">This VirtualBox VM boots in <b>legacy BIOS</b> mode without a virtual TPM. BootGuard therefore runs in <b>verified software-integrity mode</b> and says so, instead of pretending hardware trust exists.</div>
          <h3 style="margin-top:14px">Path to hardware-rooted trust</h3><ul class="clean"><li>VirtualBox 7 supports EFI + Secure Boot + virtual TPM 2.0 for this VM.</li><li>Read PCR 0–9 and replay the TPM event log against on-disk hashes.</li><li>Seal the baseline HMAC key to PCR values — a tampered boot chain cannot unseal it.</li><li>Correlate IMA measurement log with BootGuard findings.</li></ul></div></div>`;
  }

  // ------------------------------------------------------------- performance
  async function pPerformance() {
    const d = await get('performance');
    if (!d) { content.innerHTML = notAvail('performance data'); return; }
    const ls = d.latency_stats;
    content.innerHTML = `<div class="row" style="justify-content:flex-end;margin-bottom:10px"><button class="btn" id="rf">↻ Re-measure</button></div><div class="grid g5">
      <div class="tile"><div class="k">Full scan</div><div class="v">${fmt(d.scan_ms)}<small> ms</small></div><div class="n">${d.files} objects · ${bytes(d.bytes_hashed)}</div></div>
      <div class="tile"><div class="k">Hash throughput</div><div class="v">${d.throughput_mb_s}<small> MB/s</small></div><div class="n">streaming SHA-256, 64 KB chunks</div></div>
      <div class="tile"><div class="k">Detection latency</div><div class="v">${ls.median ?? '–'}<small> ms</small></div><div class="n">median, kernel event → BootGuard (n=${ls.n})</div></div>
      <div class="tile"><div class="k">Memory (RSS)</div><div class="v">${d.rss_mb}<small> MB</small></div><div class="n">server + engine + model</div></div>
      <div class="tile"><div class="k">ML inference</div><div class="v">${d.ml_inference_us ? fmt(d.ml_inference_us) : '–'}<small> µs</small></div><div class="n">per finding, CPU only</div></div></div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h3>CPU usage of BootGuard</h3><p class="desc">% of one core, sampled every 2 s</p><div id="chCpu"></div></div>
      <div class="card"><h3>Memory (RSS)</h3><p class="desc">MB, sampled every 2 s</p><div id="chRss"></div></div></div>
    <div class="card" style="margin-top:16px"><h3>Real-time detection latency per attack</h3><p class="desc">Time from the attacker's write to the first inotify event received by BootGuard.</p><div id="chLat"></div></div>
    <div class="callout" style="margin-top:16px">Load average ${esc(d.loadavg.join(' / '))} on ${d.cpus} vCPU · signature verification ${d.verify_ms} ms · monitor ${esc(d.monitor)}</div>`;
    $('#rf').onclick = route;
    const ph = d.perf_history || [];
    Viz.line($('#chCpu'), [{ name: 'CPU %', color: C.s1, points: ph.map((p, i) => ({ x: i, y: p.cpu_pct, label: tm(p.t) })) }], { unit: '%', xFormat: v => '', height: 170 });
    Viz.line($('#chRss'), [{ name: 'RSS MB', color: C.s3, points: ph.map((p, i) => ({ x: i, y: p.rss_mb, label: tm(p.t) })) }], { unit: ' MB', xFormat: v => '', height: 170 });
    Viz.hbar($('#chLat'), (d.latencies || []).slice(-20).map(l => ({ label: l.attack, value: l.latency_ms, note: dt(l.at) })), { color: C.s1, format: v => v.toFixed(1) + ' ms', empty: 'Run scenarios in the Attack Lab to measure latency' });
  }

  // ---------------------------------------------------------------- research
  async function pResearch() {
    content.innerHTML = `<div class="grid g2">
      <div class="card"><h3>Known limitations (disclosed)</h3><ul class="clean">
        <li><b>Piggyback attack:</b> a write inside a genuine update's 120 s window is classified as expected. Demonstrated live in the Attack Lab.</li>
        <li><b>Root adversary:</b> userspace cannot defend against an attacker with full root who stops the service and steals the key — needs TPM sealing.</li>
        <li><b>Kernel rootkits:</b> a compromised kernel can lie to userspace system calls.</li>
        <li><b>Detection, not prevention:</b> BootGuard alerts and remediates; inline blocking is the job of IMA appraisal / LSMs.</li>
        <li><b>Initial baseline must be clean:</b> hashes prove "unchanged", not "benign".</li>
        <li><b>ML dataset:</b> timing sampled around real transactions; needs months of live telemetry for stronger claims.</li></ul></div>
      <div class="card"><h3>Research roadmap</h3>
        <div class="timeline">
          <div class="ev good"><div class="t">DONE</div><b>Phase 1–3</b> · SHA-256 baseline, HMAC signing, dpkg correlation, risk engine, inotify, sequence detection, Isolation Forest, evaluation on BOSS, this web console.</div>
          <div class="ev"><div class="t">NEXT</div><b>Package provenance verification</b> · compare /boot files with the hashes inside the GPG-signed BOSS repository package (InRelease → Packages → .deb). Closes the piggyback gap.</div>
          <div class="ev"><div class="t">NEXT</div><b>Initramfs deep inspection</b> · unpack the cpio stack, flag any file not owned by an installed package (catches evil-maid hooks precisely).</div>
          <div class="ev"><div class="t">NEXT</div><b>Beyond /boot</b> · MBR + GRUB core.img sectors, /proc/cmdline vs grub.cfg, /lib/modules and loaded modules.</div>
          <div class="ev"><div class="t">RESEARCH</div><b>TPM 2.0 measured boot</b> · event-log replay, PCR-sealed signing key, remote attestation to a central C-DAC collector.</div>
          <div class="ev"><div class="t">EVALUATION</div><b>Comparative study vs AIDE/Tripwire</b> · same attack suite, false-positive rate on legitimate updates, detection latency, overhead.</div></div></div></div>
      <div class="card" style="margin-top:16px"><h3>Positioning</h3><p class="desc" style="font-size:13px">BootGuard is a prototype contribution to the BOSS security ecosystem: an additional, local, explainable intelligence layer that complements — not replaces — Secure Boot, IMA and existing BOSS integrity tooling. Claims are limited to what has been demonstrated on BOSS GNU/Linux 10 in this console.</p></div>`;
  }

  // ------------------------------------------------------------------ boot
  window.addEventListener('hashchange', route);
  (async () => { await probe(); route(); setInterval(async () => { const was = S.mode; await probe(); if (was !== S.mode) route(); }, 15000); })();
})();
