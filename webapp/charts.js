/* BootGuard chart kit: dependency-free SVG charts with hover tooltips (works offline). */
(function () {
  const C = {
    s1: '#338ced', s2: '#e76624', s3: '#00a888',
    good: '#0aac23', warn: '#fbb315', serious: '#f18a59', crit: '#dc3c3d',
    grid: '#2a313b', axis: '#475161', ink: '#e8edf3', ink2: '#9aa4b2', surface: '#151a21'
  };
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = v => (typeof v === 'number' ? (Math.abs(v) >= 100 || Number.isInteger(v) ? v.toLocaleString() : v.toFixed(Math.abs(v) < 1 ? 3 : 2)) : v);

  // ---- tooltip -------------------------------------------------------------
  let tip;
  function ensureTip() {
    if (!tip) { tip = document.createElement('div'); tip.className = 'viz-tip'; document.body.appendChild(tip); }
    return tip;
  }
  document.addEventListener('mousemove', e => {
    const t = e.target.closest && e.target.closest('[data-tip]');
    const el = ensureTip();
    if (!t) { el.style.opacity = 0; return; }
    el.innerHTML = t.getAttribute('data-tip');
    el.style.opacity = 1;
    const w = el.offsetWidth, h = el.offsetHeight;
    let x = e.clientX + 14, y = e.clientY + 14;
    if (x + w > innerWidth - 8) x = e.clientX - w - 14;
    if (y + h > innerHeight - 8) y = e.clientY - h - 14;
    el.style.left = x + 'px'; el.style.top = y + 'px';
  });

  function niceMax(v) {
    if (v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
    return 10 * p;
  }
  function ticks(min, max, n = 4) { const out = []; for (let i = 0; i <= n; i++) out.push(min + (max - min) * i / n); return out; }
  function legend(series) {
    if (series.length < 2) return '';
    return `<div class="viz-legend">${series.map(s => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join('')}</div>`;
  }

  // ---- line chart (single y-axis) -----------------------------------------
  function line(el, series, o = {}) {
    const W = el.clientWidth || 520, H = o.height || 200, m = { l: 44, r: 14, t: 10, b: 26 };
    const pts = series.flatMap(s => s.points);
    if (!pts.length) { el.innerHTML = `<div class="viz-empty">${esc(o.empty || 'No data yet')}</div>`; return; }
    const xs = pts.map(p => p.x), ys = pts.map(p => p.y);
    const x0 = Math.min(...xs), x1 = Math.max(...xs) || 1;
    const y0 = o.yMin ?? 0, y1 = o.yMax ?? niceMax(Math.max(...ys));
    const X = x => m.l + (x1 === x0 ? 0.5 : (x - x0) / (x1 - x0)) * (W - m.l - m.r);
    const Y = y => H - m.b - ((y - y0) / (y1 - y0 || 1)) * (H - m.t - m.b);
    let g = '';
    for (const t of ticks(y0, y1)) g += `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${C.grid}"/><text x="${m.l - 6}" y="${Y(t) + 4}" class="viz-tick" text-anchor="end">${fmt(+t.toFixed(2))}</text>`;
    g += `<line x1="${m.l}" x2="${W - m.r}" y1="${H - m.b}" y2="${H - m.b}" stroke="${C.axis}"/>`;
    const xl = o.xFormat || (v => v);
    for (const t of ticks(x0, x1, Math.min(4, xs.length - 1 || 1))) g += `<text x="${X(t)}" y="${H - 8}" class="viz-tick" text-anchor="middle">${esc(xl(t))}</text>`;
    for (const s of series) {
      if (!s.points.length) continue;
      const d = s.points.map((p, i) => `${i ? 'L' : 'M'}${X(p.x).toFixed(1)},${Y(p.y).toFixed(1)}`).join('');
      g += `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`;
      for (const p of s.points) {
        const tipTxt = `<b>${esc(s.name)}</b><br>${esc(p.label ?? xl(p.x))}: ${fmt(p.y)}${esc(o.unit || '')}`;
        g += `<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="${s.points.length > 40 ? 2 : 3.5}" fill="${s.color}" stroke="${C.surface}" stroke-width="2"/>`;
        g += `<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="9" fill="transparent" data-tip="${esc(tipTxt)}"/>`;
      }
    }
    if (o.refLine != null) g += `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(o.refLine)}" y2="${Y(o.refLine)}" stroke="${C.ink2}" stroke-dasharray="4 4"/>`;
    el.innerHTML = legend(series) + `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img">${g}</svg>`;
  }

  // ---- horizontal bars -----------------------------------------------------
  function hbar(el, items, o = {}) {
    if (!items.length) { el.innerHTML = `<div class="viz-empty">${esc(o.empty || 'No data yet')}</div>`; return; }
    const max = o.max ?? niceMax(Math.max(...items.map(i => Math.abs(i.value))));
    const vf = o.format || fmt;
    el.innerHTML = `<div class="hbars">${items.map(i => {
      const w = Math.max(0, Math.min(100, Math.abs(i.value) / max * 100));
      const tipTxt = `<b>${esc(i.label)}</b><br>${vf(i.value)}${i.note ? '<br>' + esc(i.note) : ''}`;
      return `<div class="hbar" data-tip="${esc(tipTxt)}"><div class="hbar-label" title="${esc(i.label)}">${esc(i.label)}</div>
        <div class="hbar-track"><div class="hbar-fill" style="width:${w}%;background:${i.color || o.color || C.s1}"></div></div>
        <div class="hbar-val">${vf(i.value)}</div></div>`;
    }).join('')}</div>`;
  }

  // ---- grouped horizontal bars (2-3 series) -------------------------------
  function groupedHbar(el, cats, series, o = {}) {
    const max = o.max ?? niceMax(Math.max(...series.flatMap(s => s.values)));
    const vf = o.format || fmt;
    el.innerHTML = legend(series) + `<div class="hbars grouped">${cats.map((c, ci) => `
      <div class="hgroup"><div class="hbar-label" title="${esc(c)}">${esc(c)}</div><div class="hgroup-bars">
      ${series.map(s => {
        const v = s.values[ci];
        return `<div class="hbar-row" data-tip="${esc(`<b>${esc(c)}</b><br>${esc(s.name)}: ${vf(v)}`)}"><div class="hbar-track"><div class="hbar-fill" style="width:${Math.min(100, v / max * 100)}%;background:${s.color}"></div></div><div class="hbar-val">${vf(v)}</div></div>`;
      }).join('')}</div></div>`).join('')}</div>`;
  }

  // ---- vertical bars (time buckets) ---------------------------------------
  function vbar(el, items, o = {}) {
    const W = el.clientWidth || 520, H = o.height || 180, m = { l: 40, r: 8, t: 10, b: 28 };
    if (!items.length) { el.innerHTML = `<div class="viz-empty">${esc(o.empty || 'No data yet')}</div>`; return; }
    const max = niceMax(Math.max(...items.map(i => i.value)));
    const bw = (W - m.l - m.r) / items.length;
    const Y = v => H - m.b - v / max * (H - m.t - m.b);
    let g = '';
    for (const t of ticks(0, max)) g += `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${C.grid}"/><text x="${m.l - 6}" y="${Y(t) + 4}" class="viz-tick" text-anchor="end">${fmt(Math.round(t))}</text>`;
    items.forEach((it, i) => {
      const x = m.l + i * bw + 1, w = Math.max(1, bw - 2), y = Y(it.value), h = H - m.b - y;
      const r = Math.min(4, w / 2, h);
      g += `<path d="M${x},${H - m.b}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${H - m.b}Z" fill="${it.color || o.color || C.s1}"/>`;
      g += `<rect x="${m.l + i * bw}" y="${m.t}" width="${bw}" height="${H - m.t - m.b}" fill="transparent" data-tip="${esc(`<b>${esc(it.label)}</b><br>${fmt(it.value)} ${esc(o.unit || '')}`)}"/>`;
      if (items.length <= 14 || i % Math.ceil(items.length / 8) === 0) g += `<text x="${x + w / 2}" y="${H - 9}" class="viz-tick" text-anchor="middle">${esc(o.xFormat ? o.xFormat(it.label) : it.label)}</text>`;
    });
    g += `<line x1="${m.l}" x2="${W - m.r}" y1="${H - m.b}" y2="${H - m.b}" stroke="${C.axis}"/>`;
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}">${g}</svg>`;
  }

  // ---- overlaid histogram (two classes) ------------------------------------
  function histogram(el, edges, series, o = {}) {
    const W = el.clientWidth || 520, H = o.height || 220, m = { l: 40, r: 10, t: 12, b: 34 };
    const n = edges.length - 1;
    const max = niceMax(Math.max(...series.flatMap(s => s.counts)));
    const x0 = edges[0], x1 = edges[n];
    const X = v => m.l + (v - x0) / (x1 - x0 || 1) * (W - m.l - m.r);
    const Y = v => H - m.b - v / max * (H - m.t - m.b);
    const bw = (W - m.l - m.r) / n, sub = (bw - 2) / series.length;
    let g = '';
    for (const t of ticks(0, max)) g += `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${C.grid}"/><text x="${m.l - 6}" y="${Y(t) + 4}" class="viz-tick" text-anchor="end">${Math.round(t)}</text>`;
    for (let i = 0; i < n; i++) {
      series.forEach((s, si) => {
        const v = s.counts[i]; if (!v) return;
        const x = m.l + i * bw + 1 + si * sub, y = Y(v);
        g += `<rect x="${x}" y="${y}" width="${Math.max(1, sub - 1)}" height="${H - m.b - y}" rx="2" fill="${s.color}" data-tip="${esc(`<b>${esc(s.name)}</b><br>score ${fmt(edges[i])} – ${fmt(edges[i + 1])}<br>${v} samples`)}"/>`;
      });
    }
    g += `<line x1="${m.l}" x2="${W - m.r}" y1="${H - m.b}" y2="${H - m.b}" stroke="${C.axis}"/>`;
    for (const t of ticks(x0, x1)) g += `<text x="${X(t)}" y="${H - 18}" class="viz-tick" text-anchor="middle">${fmt(+t.toFixed(3))}</text>`;
    g += `<text x="${(W + m.l) / 2}" y="${H - 3}" class="viz-tick" text-anchor="middle">${esc(o.xLabel || '')}</text>`;
    if (o.threshold != null) {
      const tx = X(o.threshold);
      g += `<line x1="${tx}" x2="${tx}" y1="${m.t}" y2="${H - m.b}" stroke="${C.ink}" stroke-dasharray="4 3"/><text x="${tx + 4}" y="${m.t + 10}" class="viz-tick" fill="${C.ink}">threshold</text>`;
    }
    el.innerHTML = legend(series) + `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}">${g}</svg>`;
  }

  // ---- ROC curves ------------------------------------------------------------
  function roc(el, curves, o = {}) {
    const S = Math.min(el.clientWidth || 320, 340), H = S, m = { l: 40, r: 10, t: 10, b: 34 };
    const X = v => m.l + v * (S - m.l - m.r), Y = v => H - m.b - v * (H - m.t - m.b);
    let g = '';
    for (const t of ticks(0, 1)) g += `<line x1="${m.l}" x2="${S - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${C.grid}"/><text x="${m.l - 6}" y="${Y(t) + 4}" class="viz-tick" text-anchor="end">${t}</text><text x="${X(t)}" y="${H - 18}" class="viz-tick" text-anchor="middle">${t}</text>`;
    g += `<line x1="${X(0)}" y1="${Y(0)}" x2="${X(1)}" y2="${Y(1)}" stroke="${C.axis}" stroke-dasharray="4 4"/>`;
    g += `<text x="${(S + m.l) / 2}" y="${H - 3}" class="viz-tick" text-anchor="middle">False-positive rate</text>`;
    for (const c of curves) {
      const d = c.points.map((p, i) => `${i ? 'L' : 'M'}${X(p.fpr).toFixed(1)},${Y(p.tpr).toFixed(1)}`).join('');
      g += `<path d="${d}" fill="none" stroke="${c.color}" stroke-width="2"/>`;
      for (const p of c.points) g += `<circle cx="${X(p.fpr)}" cy="${Y(p.tpr)}" r="7" fill="transparent" data-tip="${esc(`<b>${esc(c.name)}</b><br>FPR ${p.fpr} · TPR ${p.tpr}`)}"/>`;
    }
    if (o.marker) g += `<circle cx="${X(o.marker.fpr)}" cy="${Y(o.marker.tpr)}" r="6" fill="${C.ink}" stroke="${C.surface}" stroke-width="2"/>`;
    el.innerHTML = legend(curves) + `<svg viewBox="0 0 ${S} ${H}" width="${S}" height="${H}">${g}</svg>`;
  }

  // ---- gauge -------------------------------------------------------------------
  function gauge(score, status) {
    const s = Math.max(0, Math.min(100, score ?? 0));
    const color = s >= 85 ? C.good : s >= 60 ? C.warn : C.crit;
    const r = 52, c = Math.PI * r;
    return `<div class="gauge"><svg viewBox="0 0 130 76" width="190">
      <path d="M13,68 A52,52 0 0 1 117,68" fill="none" stroke="${C.grid}" stroke-width="11" stroke-linecap="round"/>
      <path d="M13,68 A52,52 0 0 1 117,68" fill="none" stroke="${color}" stroke-width="11" stroke-linecap="round"
        stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - s / 100)}" style="transition:stroke-dashoffset .8s ease"/>
      <text x="65" y="62" text-anchor="middle" class="gauge-num">${score ?? '–'}</text></svg>
      <div class="gauge-label">${esc(status || '')}</div></div>`;
  }

  window.Viz = { C, esc, fmt, line, hbar, groupedHbar, vbar, histogram, roc, gauge };
})();
