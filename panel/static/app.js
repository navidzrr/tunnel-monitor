/* Tunnel Monitor dashboard — no external dependencies. */
'use strict';

const SVG_NS = 'http://www.w3.org/2000/svg';

const state = {
  range: '1h',
  selected: null,       // target id the charts are showing
  status: null,
  series: [],           // samples for `selected`
  iface: [],            // counters for the primary interface
  primaryIface: null,
  ws: null,
  wsRetry: 1000,
};

/* ------------------------------------------------------------ helpers */

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

function fmtMs(v) {
  if (v === null || v === undefined) return '—';
  if (v < 10) return v.toFixed(2);
  if (v < 100) return v.toFixed(1);
  return Math.round(v).toString();
}

function fmtBps(v) {
  if (!v) return '0 bps';
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  let i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return `${v < 10 ? v.toFixed(2) : v.toFixed(1)} ${units[i]}`;
}

function fmtBytes(v) {
  if (!v) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v < 10 ? v.toFixed(2) : v.toFixed(1)} ${units[i]}`;
}

function fmtDur(s) {
  if (s === null || s === undefined) return '—';
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

function fmtTime(ts, withDate) {
  const d = new Date(ts * 1000);
  const t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  if (!withDate) return t;
  return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${t}`;
}

function toast(msg, isErr) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast on' + (isErr ? ' err' : '');
  clearTimeout(toast._h);
  toast._h = setTimeout(() => { t.className = 'toast'; }, 3600);
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  return r.json();
}

/* -------------------------------------------------------------- charts */

/**
 * Minimal SVG chart renderer.
 *
 * layers: [{ type: 'band'|'line'|'bars'|'area', keys/key, color, width, dash, fill }]
 * Redrawn in full on each update — the point counts here (<3k) are far
 * below where incremental patching would start to pay for itself.
 */
function drawChart(host, points, layers, opts = {}) {
  host.innerHTML = '';
  const W = host.clientWidth || 600;
  const H = host.clientHeight || 210;

  if (!points || points.length === 0) {
    host.appendChild(el('div', 'empty', opts.emptyText || 'no data in this window'));
    return;
  }

  const padL = opts.padL ?? 48, padR = 12, padT = 10, padB = 22;
  const plotW = Math.max(10, W - padL - padR);
  const plotH = Math.max(10, H - padT - padB);

  const xs = points.map(p => p.ts);
  const xMin = opts.xMin ?? Math.min(...xs);
  const xMax = opts.xMax ?? Math.max(...xs);
  const xSpan = Math.max(1, xMax - xMin);

  // Collect every value any layer will draw, to size the y axis once.
  const vals = [];
  for (const L of layers) {
    const keys = L.keys || [L.key];
    for (const p of points) {
      for (const k of keys) {
        const v = p[k];
        if (typeof v === 'number' && isFinite(v)) vals.push(v);
      }
    }
  }
  if (vals.length === 0) {
    host.appendChild(el('div', 'empty', opts.emptyText || 'no data in this window'));
    return;
  }

  let yMin = opts.yMin ?? Math.min(...vals);
  let yMax = opts.yMax ?? Math.max(...vals);
  if (opts.yMinZero) yMin = 0;
  if (yMax === yMin) yMax = yMin + 1;
  const headroom = (yMax - yMin) * 0.12;
  yMax += headroom;
  if (!opts.yMinZero) yMin = Math.max(0, yMin - headroom);

  const X = (ts) => padL + ((ts - xMin) / xSpan) * plotW;
  const Y = (v) => padT + plotH - ((v - yMin) / (yMax - yMin)) * plotH;

  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('preserveAspectRatio', 'none');

  const mk = (tag, attrs) => {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };

  // --- grid + y axis
  const g = mk('g', { class: 'grid' });
  const ticks = 4;
  for (let i = 0; i <= ticks; i++) {
    const v = yMin + (i / ticks) * (yMax - yMin);
    const y = Y(v);
    g.appendChild(mk('line', { x1: padL, y1: y, x2: W - padR, y2: y, opacity: i === 0 ? 0.9 : 0.45 }));
    const label = mk('text', { x: padL - 7, y: y + 3.5, 'text-anchor': 'end' });
    label.textContent = (opts.fmtY || fmtMs)(v);
    label.setAttribute('class', '');
    g.appendChild(label);
  }
  g.setAttribute('class', 'grid axis');
  svg.appendChild(g);

  // --- x axis labels
  const ax = mk('g', { class: 'axis' });
  const xTicks = Math.max(2, Math.min(6, Math.floor(plotW / 90)));
  const wide = xSpan > 86400;
  for (let i = 0; i <= xTicks; i++) {
    const ts = xMin + (i / xTicks) * xSpan;
    const t = mk('text', {
      x: X(ts), y: H - 6,
      'text-anchor': i === 0 ? 'start' : (i === xTicks ? 'end' : 'middle'),
    });
    t.textContent = fmtTime(ts, wide);
    ax.appendChild(t);
  }
  svg.appendChild(ax);

  // --- data layers
  const segs = (key) => {
    // Split into contiguous runs so gaps (nulls) aren't bridged by a line.
    const out = [];
    let cur = [];
    for (const p of points) {
      const v = p[key];
      if (typeof v === 'number' && isFinite(v)) cur.push(p);
      else if (cur.length) { out.push(cur); cur = []; }
    }
    if (cur.length) out.push(cur);
    return out;
  };

  for (const L of layers) {
    if (L.type === 'band') {
      const [kLo, kHi] = L.keys;
      for (const run of segs(kHi)) {
        const usable = run.filter(p => typeof p[kLo] === 'number');
        if (usable.length < 2) continue;
        let d = `M ${X(usable[0].ts)} ${Y(usable[0][kHi])}`;
        for (const p of usable.slice(1)) d += ` L ${X(p.ts)} ${Y(p[kHi])}`;
        for (let i = usable.length - 1; i >= 0; i--) {
          d += ` L ${X(usable[i].ts)} ${Y(usable[i][kLo])}`;
        }
        d += ' Z';
        svg.appendChild(mk('path', { d, fill: L.color, opacity: L.opacity ?? 0.22, stroke: 'none' }));
      }
    } else if (L.type === 'line' || L.type === 'area') {
      for (const run of segs(L.key)) {
        if (run.length === 1) {
          svg.appendChild(mk('circle', { cx: X(run[0].ts), cy: Y(run[0][L.key]), r: 2, fill: L.color }));
          continue;
        }
        let d = `M ${X(run[0].ts)} ${Y(run[0][L.key])}`;
        for (const p of run.slice(1)) d += ` L ${X(p.ts)} ${Y(p[L.key])}`;
        if (L.type === 'area') {
          const fill = d + ` L ${X(run[run.length - 1].ts)} ${Y(yMin)} L ${X(run[0].ts)} ${Y(yMin)} Z`;
          svg.appendChild(mk('path', { d: fill, fill: L.color, opacity: L.opacity ?? 0.18, stroke: 'none' }));
        }
        const attrs = {
          d, fill: 'none', stroke: L.color,
          'stroke-width': L.width || 1.6,
          'stroke-linejoin': 'round', 'stroke-linecap': 'round',
        };
        if (L.dash) attrs['stroke-dasharray'] = L.dash;
        svg.appendChild(mk('path', attrs));
      }
    } else if (L.type === 'bars') {
      const bw = Math.max(1, Math.min(10, plotW / Math.max(1, points.length) - 1));
      for (const p of points) {
        const v = p[L.key];
        if (typeof v !== 'number' || !isFinite(v) || v <= 0) continue;
        const y = Y(v);
        svg.appendChild(mk('rect', {
          x: X(p.ts) - bw / 2, y, width: bw,
          height: Math.max(1, Y(yMin) - y),
          fill: L.color, opacity: L.opacity ?? 0.85, rx: 1,
        }));
      }
    }
  }

  host.appendChild(svg);

  // --- crosshair + tooltip
  if (opts.tooltip !== false) {
    const tip = el('div', 'tooltip');
    host.appendChild(tip);
    const cross = mk('line', {
      x1: 0, y1: padT, x2: 0, y2: padT + plotH,
      stroke: 'var(--dim)', 'stroke-width': 1, 'stroke-dasharray': '3 3', opacity: 0,
    });
    svg.appendChild(cross);

    const overlay = mk('rect', {
      x: padL, y: padT, width: plotW, height: plotH, fill: 'transparent',
    });
    svg.appendChild(overlay);

    overlay.addEventListener('mousemove', (ev) => {
      const rect = host.getBoundingClientRect();
      const px = ev.clientX - rect.left;
      const ts = xMin + ((px - padL) / plotW) * xSpan;
      let best = points[0], bestD = Infinity;
      for (const p of points) {
        const d = Math.abs(p.ts - ts);
        if (d < bestD) { bestD = d; best = p; }
      }
      cross.setAttribute('x1', X(best.ts));
      cross.setAttribute('x2', X(best.ts));
      cross.setAttribute('opacity', 0.7);

      let html = `<div class="t-time">${fmtTime(best.ts, wide)}</div>`;
      for (const row of (opts.tipRows || [])) {
        const v = best[row.key];
        if (v === null || v === undefined) continue;
        html += `<div class="t-row"><span style="color:${row.color}">${row.label}</span>`
              + `<span>${row.fmt ? row.fmt(v) : fmtMs(v)}</span></div>`;
      }
      tip.innerHTML = html;
      tip.className = 'tooltip on';
      const tw = tip.offsetWidth || 120;
      let left = X(best.ts) + 12;
      if (left + tw > W) left = X(best.ts) - tw - 12;
      tip.style.left = `${Math.max(0, left)}px`;
      tip.style.top = `${Math.max(0, ev.clientY - rect.top - 12)}px`;
    });

    overlay.addEventListener('mouseleave', () => {
      tip.className = 'tooltip';
      cross.setAttribute('opacity', 0);
    });
  }
}

function drawSpark(host, points, key, color) {
  host.innerHTML = '';
  const vals = points.filter(p => typeof p[key] === 'number');
  if (vals.length < 2) return;
  const W = host.clientWidth || 260, H = host.clientHeight || 34;
  const xs = vals.map(p => p.ts);
  const xMin = Math.min(...xs), xMax = Math.max(...xs);
  const ys = vals.map(p => p[key]);
  const yMin = Math.min(...ys), yMax = Math.max(...ys) || 1;
  const span = (yMax - yMin) || 1;

  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('preserveAspectRatio', 'none');

  let d = '';
  vals.forEach((p, i) => {
    const x = ((p.ts - xMin) / Math.max(1, xMax - xMin)) * W;
    const y = H - 3 - ((p[key] - yMin) / span) * (H - 6);
    d += `${i === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)} `;
  });

  const area = document.createElementNS(SVG_NS, 'path');
  area.setAttribute('d', d + `L ${W} ${H} L 0 ${H} Z`);
  area.setAttribute('fill', color);
  area.setAttribute('opacity', '0.14');
  svg.appendChild(area);

  const line = document.createElementNS(SVG_NS, 'path');
  line.setAttribute('d', d);
  line.setAttribute('fill', 'none');
  line.setAttribute('stroke', color);
  line.setAttribute('stroke-width', '1.4');
  line.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(line);

  host.appendChild(svg);
}

/* ------------------------------------------------------------ rendering */

function renderCards(status) {
  const host = $('#cards');
  host.innerHTML = '';

  for (const t of status.targets) {
    const grade = t.grade || 'unknown';
    const card = el('div', `card ${grade}`);
    card.style.cursor = 'pointer';
    if (t.target_id === state.selected) card.style.borderColor = 'var(--accent)';

    const top = el('div', 'card-top');
    const left = el('div');
    left.appendChild(el('div', 'card-name', t.name || t.target_id));
    left.appendChild(el('div', 'card-host', t.host + (t.tcp_port ? ` :${t.tcp_port}` : '')));
    top.appendChild(left);
    top.appendChild(el('span', `badge ${grade}`, grade === 'good' ? 'healthy' : grade));
    card.appendChild(top);

    const main = el('div', 'card-main');
    main.appendChild(el('div', 'big', t.rtt_avg !== null && t.rtt_avg !== undefined ? fmtMs(t.rtt_avg) : '—'));
    main.appendChild(el('div', 'unit', 'ms avg rtt'));
    card.appendChild(main);

    const stats = el('div', 'card-stats');
    const lossCls = t.loss >= 100 ? 'down' : t.loss > 5 ? 'bad' : t.loss > 1 ? 'warn' : 'good';
    const jitCls = t.jitter > 60 ? 'bad' : t.jitter > 25 ? 'warn' : 'good';
    const mosCls = t.mos < 2.5 ? 'down' : t.mos < 3.5 ? 'warn' : 'good';
    for (const [k, v, cls] of [
      ['loss', t.loss !== undefined && t.loss !== null ? `${t.loss}%` : '—', lossCls],
      ['jitter', t.jitter !== undefined && t.jitter !== null ? `${fmtMs(t.jitter)}` : '—', jitCls],
      ['p95', t.rtt_p95 !== undefined && t.rtt_p95 !== null ? fmtMs(t.rtt_p95) : '—', ''],
      ['mos', t.mos !== undefined && t.mos !== null ? t.mos.toFixed(2) : '—', mosCls],
    ]) {
      const s = el('div', 'stat');
      s.appendChild(el('div', 'k', k));
      s.appendChild(el('div', `v ${cls}`, v));
      stats.appendChild(s);
    }
    card.appendChild(stats);

    const spark = el('div', 'spark');
    card.appendChild(spark);

    const foot = el('div', 'card-foot');
    if (t.rtt_min !== null && t.rtt_min !== undefined) {
      foot.appendChild(el('span', '', `min ${fmtMs(t.rtt_min)} / max ${fmtMs(t.rtt_max)} ms`));
    }
    if (t.tcp_ms) foot.appendChild(el('span', '', `tcp ${fmtMs(t.tcp_ms)} ms`));
    if (t.pmtu) foot.appendChild(el('span', '', `pmtu ${t.pmtu}`));
    if (t.route && t.route.dev) foot.appendChild(el('span', '', `via ${t.route.dev}`));
    if (t.recv !== undefined && t.sent) foot.appendChild(el('span', '', `${t.recv}/${t.sent} pkts`));
    card.appendChild(foot);

    if (t.err) card.appendChild(el('div', 'card-err', t.err));

    card.addEventListener('click', () => {
      state.selected = t.target_id;
      loadSeries();
      renderCards(state.status);
    });

    host.appendChild(card);

    // Sparkline for the currently-loaded series; other targets fetch lazily.
    if (t.target_id === state.selected && state.series.length) {
      requestAnimationFrame(() => drawSpark(spark, state.series, 'rtt_avg', 'var(--accent)'));
    } else {
      api(`/api/series/${t.target_id}?range=${state.range}`)
        .then(d => drawSpark(spark, d.points, 'rtt_avg', 'var(--accent)'))
        .catch(() => {});
    }
  }
}

function renderIfaces(status) {
  const host = $('#ifaces');
  host.innerHTML = '';

  if (!status.interfaces.length) {
    host.appendChild(el('div', 'empty-note', 'No interfaces configured — add them under `interfaces:` in config.yml'));
    return;
  }

  for (const i of status.interfaces) {
    const box = el('div', 'iface');
    const head = el('div', 'iface-head');
    const pill = el('span', 'pill' + (i.up ? ' up' : ''));
    head.appendChild(pill);
    head.appendChild(el('span', 'iface-name', i.label || i.iface));
    const d = i.detail || {};
    if (d.kind) head.appendChild(el('span', 'iface-kind', d.kind));
    box.appendChild(head);

    const rows = el('div', 'iface-rows');
    const add = (k, v) => {
      rows.appendChild(el('div', 'k', k));
      rows.appendChild(el('div', 'v', v));
    };

    if (!i.exists) {
      add('status', 'not present');
      if (i.err) add('error', i.err);
      box.appendChild(rows);
      host.appendChild(box);
      continue;
    }

    add('state', i.operstate || (i.up ? 'up' : 'down'));
    if (d.local || d.remote) add('endpoints', `${d.local || '?'} → ${d.remote || '?'}`);
    if (d.addresses && d.addresses.length) add('address', d.addresses.join(', '));
    add('mtu', String(i.mtu ?? '—'));
    add('in / out', `${fmtBps(i.rx_bps)} / ${fmtBps(i.tx_bps)}`);
    add('packets/s', `${Math.round(i.rx_pps || 0)} / ${Math.round(i.tx_pps || 0)}`);
    add('total', `${fmtBytes(i.rx_bytes)} / ${fmtBytes(i.tx_bytes)}`);
    add('errors', `${i.rx_errors ?? 0} / ${i.tx_errors ?? 0}`);
    add('dropped', `${i.rx_dropped ?? 0} / ${i.tx_dropped ?? 0}`);
    add('flaps', String(i.flaps ?? 0));
    box.appendChild(rows);
    host.appendChild(box);
  }

  const ips = status.ipsec || {};
  const hint = $('#ipsecHint');
  if (ips.available) {
    hint.textContent = `IPsec: ${ips.count || 0} SAs · ${ips.policies || 0} policies`;
  } else if (ips.err) {
    hint.textContent = `IPsec: ${ips.err}`;
  } else {
    hint.textContent = '';
  }
}

function renderRules(status) {
  const host = $('#rules');
  host.innerHTML = '';
  if (!status.alerts.length) {
    host.appendChild(el('div', 'empty-note', 'No alert rules configured'));
    return;
  }
  const sorted = [...status.alerts].sort((a, b) => (b.firing ? 1 : 0) - (a.firing ? 1 : 0));
  for (const a of sorted) {
    const r = el('div', 'rule' + (a.firing ? ' firing' : ''));
    r.appendChild(el('span', '', a.firing ? '🚨' : '✓'));
    r.appendChild(el('span', 'r-msg', a.message || a.id));
    r.appendChild(el('span', 'r-cond', `${a.target} ${a.metric} ${a.op} ${a.value}`));
    r.appendChild(el('span', 'r-val', a.last_value !== null && a.last_value !== undefined ? fmtMs(a.last_value) : '—'));
    host.appendChild(r);
  }
}

function renderEvents(events) {
  const host = $('#events');
  host.innerHTML = '';
  if (!events.length) {
    host.appendChild(el('div', 'empty-note', 'No events yet — that is good news'));
    return;
  }
  for (const e of events) {
    const row = el('div', `event ${e.severity || 'info'}`);
    row.appendChild(el('span', 'e-time', fmtTime(e.ts, true)));
    row.appendChild(el('span', 'e-msg', e.message));
    host.appendChild(row);
  }
}

function renderTgStatus(status) {
  const tg = status.telegram || {};
  const node = $('#tgStatus');
  if (!tg.enabled) { node.textContent = 'Telegram: disabled'; return; }
  const bits = [`Telegram: ${tg.sent} sent`];
  if (tg.queued) bits.push(`${tg.queued} queued`);
  if (tg.last_error) bits.push(`last error: ${tg.last_error.slice(0, 60)}`);
  else if (tg.last_ok) bits.push(`ok ${fmtTime(tg.last_ok)}`);
  node.textContent = bits.join(' · ');
}

function renderCharts() {
  const pts = state.series;

  drawChart($('#chartLatency'), pts, [
    { type: 'band', keys: ['rtt_min', 'rtt_max'], color: 'var(--accent)' },
    { type: 'line', key: 'rtt_p95', color: 'var(--p95)', width: 1.2, dash: '4 3' },
    { type: 'line', key: 'rtt_avg', color: 'var(--accent)', width: 1.8 },
  ], {
    fmtY: (v) => `${fmtMs(v)}`,
    tipRows: [
      { key: 'rtt_min', label: 'min', color: 'var(--muted)', fmt: v => `${fmtMs(v)} ms` },
      { key: 'rtt_avg', label: 'avg', color: 'var(--accent)', fmt: v => `${fmtMs(v)} ms` },
      { key: 'rtt_p95', label: 'p95', color: 'var(--p95)', fmt: v => `${fmtMs(v)} ms` },
      { key: 'rtt_max', label: 'max', color: 'var(--muted)', fmt: v => `${fmtMs(v)} ms` },
    ],
  });

  drawChart($('#chartLoss'), pts, [
    { type: 'bars', key: 'loss', color: 'var(--down)' },
  ], {
    yMinZero: true, yMax: Math.max(5, ...pts.map(p => p.loss || 0)),
    fmtY: (v) => `${v.toFixed(0)}%`,
    tipRows: [{ key: 'loss', label: 'loss', color: 'var(--down)', fmt: v => `${v}%` }],
  });

  drawChart($('#chartJitter'), pts, [
    { type: 'area', key: 'jitter', color: 'var(--warn)', width: 1.6 },
    { type: 'line', key: 'jitter_rfc', color: 'var(--bad)', width: 1.2, dash: '4 3' },
  ], {
    yMinZero: true,
    fmtY: (v) => fmtMs(v),
    tipRows: [
      { key: 'jitter', label: 'jitter', color: 'var(--warn)', fmt: v => `${fmtMs(v)} ms` },
      { key: 'jitter_rfc', label: 'rfc3550', color: 'var(--bad)', fmt: v => `${fmtMs(v)} ms` },
    ],
  });

  drawChart($('#chartThroughput'), state.iface, [
    { type: 'area', key: 'rx_bps', color: 'var(--rx)', width: 1.5 },
    { type: 'area', key: 'tx_bps', color: 'var(--tx)', width: 1.5 },
  ], {
    yMinZero: true, padL: 62,
    fmtY: fmtBps,
    emptyText: 'no interface data — check the `interfaces:` config',
    tipRows: [
      { key: 'rx_bps', label: 'in', color: 'var(--rx)', fmt: fmtBps },
      { key: 'tx_bps', label: 'out', color: 'var(--tx)', fmt: fmtBps },
    ],
  });
}

/* ------------------------------------------------------------- data flow */

async function loadStatus() {
  const s = await api('/api/status');
  state.status = s;
  $('#title').textContent = s.title;
  document.title = `${s.title} — Tunnel Monitor`;

  if (!state.selected) {
    const tunnel = s.targets.find(t => t.kind === 'tunnel') || s.targets[0];
    if (tunnel) state.selected = tunnel.target_id;
  }
  if (!state.primaryIface && s.interfaces.length) {
    state.primaryIface = s.interfaces[0].iface;
  }

  const firing = s.alerts.filter(a => a.firing).length;
  $('#subtitle').textContent =
    `${s.targets.length} targets · up ${fmtDur(s.uptime)} · `
    + (firing ? `${firing} alert${firing > 1 ? 's' : ''} firing` : 'all clear')
    + (s.muted ? ' · muted' : '');

  const mb = $('#muteBtn');
  mb.textContent = s.muted ? '🔕 Muted' : '🔔 Alerts on';
  mb.className = 'btn' + (s.muted ? ' muted' : '');

  renderCards(s);
  renderIfaces(s);
  renderRules(s);
  renderTgStatus(s);
}

async function loadSeries() {
  if (!state.selected) return;
  const [ser, ifs] = await Promise.all([
    api(`/api/series/${state.selected}?range=${state.range}`),
    state.primaryIface
      ? api(`/api/iface/${state.primaryIface}/series?range=${state.range}`).catch(() => ({ points: [] }))
      : Promise.resolve({ points: [] }),
  ]);
  state.series = ser.points;
  state.iface = ifs.points;
  renderCharts();
}

async function loadEvents() {
  renderEvents(await api('/api/events?limit=60'));
}

/* -------------------------------------------------------------- websocket */

async function connectWS() {
  let token = '';
  try {
    const t = await api('/api/wstoken');
    token = t.token || '';
  } catch (e) { /* auth disabled or unreachable */ }

  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const url = `${proto}://${location.host}/ws${token ? `?token=${encodeURIComponent(token)}` : ''}`;
  const ws = new WebSocket(url);
  state.ws = ws;

  ws.onopen = () => {
    state.wsRetry = 1000;
    $('#conn').className = 'conn live';
    $('#connText').textContent = 'live';
  };

  ws.onclose = () => {
    $('#conn').className = 'conn';
    $('#connText').textContent = 'reconnecting…';
    setTimeout(connectWS, state.wsRetry);
    state.wsRetry = Math.min(state.wsRetry * 1.8, 20000);
  };

  ws.onerror = () => ws.close();

  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }

    if (msg.type === 'sample') {
      const d = msg.data;
      if (state.status) {
        const idx = state.status.targets.findIndex(t => t.target_id === d.target_id);
        if (idx >= 0) {
          state.status.targets[idx] = { ...state.status.targets[idx], ...d };
          renderCards(state.status);
        }
      }
      if (d.target_id === state.selected) {
        state.series.push(d);
        trimSeries(state.series);
        renderCharts();
      }
    } else if (msg.type === 'iface') {
      const d = msg.data;
      if (state.status) {
        const idx = state.status.interfaces.findIndex(i => i.iface === d.iface);
        if (idx >= 0) {
          state.status.interfaces[idx] = { ...state.status.interfaces[idx], ...d };
          renderIfaces(state.status);
        }
      }
      if (d.iface === state.primaryIface && d.exists) {
        state.iface.push(d);
        trimSeries(state.iface);
        renderCharts();
      }
    } else if (msg.type === 'status') {
      state.status = msg.data;
    }
  };
}

function trimSeries(arr) {
  const span = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000 }[state.range] || 3600;
  const cutoff = Date.now() / 1000 - span;
  while (arr.length && arr[0].ts < cutoff) arr.shift();
}

/* ------------------------------------------------------------------ init */

function wireControls() {
  $('#range').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-range]');
    if (!btn) return;
    state.range = btn.dataset.range;
    [...$('#range').children].forEach(b => b.classList.toggle('active', b === btn));
    loadSeries();
    renderCards(state.status);
  });

  $('#muteBtn').addEventListener('click', async () => {
    const muted = state.status && state.status.muted;
    try {
      await api(muted ? '/api/unmute' : '/api/mute?minutes=60', { method: 'POST' });
      toast(muted ? 'Alerts resumed' : 'Alerts muted for 60 minutes');
      loadStatus();
    } catch (e) {
      toast(`Failed: ${e.message}`, true);
    }
  });

  $('#tgBtn').addEventListener('click', async () => {
    toast('Sending test message through the relay…');
    try {
      const r = await api('/api/telegram/test', { method: 'POST' });
      if (r.ok) toast('Test message delivered ✓');
      else toast(`Telegram failed: ${r.error || 'unknown'}`, true);
    } catch (e) {
      toast(`Telegram failed: ${e.message}`, true);
    }
    loadStatus();
  });

  let resizeTimer;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      renderCharts();
      if (state.status) renderCards(state.status);
    }, 180);
  });
}

async function init() {
  wireControls();
  try {
    await loadStatus();
    await loadSeries();
    await loadEvents();
  } catch (e) {
    toast(`Failed to load: ${e.message}`, true);
  }
  connectWS();

  // Periodic resync — the WebSocket carries deltas, this catches drift and
  // picks up anything published while the socket was down.
  setInterval(() => loadStatus().catch(() => {}), 30000);
  setInterval(() => loadSeries().catch(() => {}), 60000);
  setInterval(() => loadEvents().catch(() => {}), 30000);
}

init();
