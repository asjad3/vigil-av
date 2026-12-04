/* Vigil — front end. Vanilla JS, no dependencies. All text from disk or the network goes through
   textContent (never innerHTML), so file names cannot inject markup. */
(function () {
  'use strict';

  if (window.__VIGIL_NATIVE__) document.documentElement.classList.add('native');

  /* ───────── DOM helpers ───────── */
  const $ = (sel, el) => (el || document).querySelector(sel);
  const SVGNS = 'http://www.w3.org/2000/svg';

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) {
      for (const k in props) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'style') for (const s in v) el.style.setProperty(s, v[s]);
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : v);
      }
    }
    add(el, kids);
    return el;
  }
  function add(el, kids) {
    for (const k of kids) {
      if (k == null || k === false) continue;
      if (Array.isArray(k)) add(el, k);
      else el.append(k.nodeType ? k : document.createTextNode(String(k)));
    }
    return el;
  }
  // replaceChildren that tolerates null/false/nested arrays
  function fill(el, ...kids) {
    el.replaceChildren();
    return add(el, kids);
  }
  function sym(name, o) {
    const el = h('i', { class: 'sym' + (o && o.class ? ' ' + o.class : ''), 'aria-hidden': 'true' });
    el.style.setProperty('--img', 'url(/assets/sym/' + name + '.png)');
    if (o && o.size) el.style.setProperty('--sz', o.size + 'px');
    return el;
  }
  function spinner(size) {
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('viewBox', '0 0 16 16');
    s.setAttribute('class', 'spin');
    s.setAttribute('aria-hidden', 'true');
    if (size) s.style.setProperty('--sz', size + 'px');
    for (let i = 0; i < 12; i++) {
      const l = document.createElementNS(SVGNS, 'line');
      l.setAttribute('x1', '8'); l.setAttribute('y1', '1.4');
      l.setAttribute('x2', '8'); l.setAttribute('y2', '4.6');
      l.setAttribute('stroke', 'currentColor');
      l.setAttribute('stroke-width', '1.5');
      l.setAttribute('stroke-linecap', 'round');
      l.setAttribute('opacity', String(Math.max(0.12, 1 - i * 0.075)));
      l.setAttribute('transform', 'rotate(' + (-i * 30) + ' 8 8)');
      s.append(l);
    }
    return s;
  }

  /* ───────── Formatting ───────── */
  const nf = new Intl.NumberFormat();
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  const num = (n) => nf.format(n || 0);
  const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : many || one + 's');
  const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
  const basename = (p) => (p || '').replace(/\/+$/, '').split('/').pop() || p || '';
  const dirname = (p) => { const i = (p || '').lastIndexOf('/'); return i > 0 ? p.slice(0, i) : '/'; };
  const tilde = (p) => (p || '').replace(/^\/Users\/[^/]+(?=\/|$)/, '~');
  const KIND = { quick: 'Quick Scan', full: 'Full Scan', custom: 'Custom Scan', realtime: 'Real-time' };
  const kindLabel = (k) => KIND[k] || cap(k || 'Scan');

  function relTime(iso) {
    const t = Date.parse(iso);
    if (isNaN(t)) return '';
    const d = (t - Date.now()) / 1000, s = Math.abs(d);
    if (s < 45) return d < 0 ? 'just now' : 'in a moment';
    if (s < 3600) return rtf.format(Math.round(d / 60), 'minute');
    if (s < 86400) return rtf.format(Math.round(d / 3600), 'hour');
    if (s < 86400 * 30) return rtf.format(Math.round(d / 86400), 'day');
    return fmtDate(iso);
  }
  function fmtDate(iso) {
    const t = new Date(iso);
    if (isNaN(t)) return iso || '';
    const sameYear = t.getFullYear() === new Date().getFullYear();
    return t.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: sameYear ? undefined : 'numeric' });
  }
  function fmtDateTime(iso) {
    const t = new Date(iso);
    if (isNaN(t)) return iso || '';
    const now = new Date(), y = new Date(now.getTime() - 86400000);
    const time = t.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    if (t.toDateString() === now.toDateString()) return 'Today, ' + time;
    if (t.toDateString() === y.toDateString()) return 'Yesterday, ' + time;
    return fmtDate(iso) + ', ' + time;
  }
  function fmtDuration(ms) {
    const s = Math.round((ms || 0) / 1000);
    if (s < 60) return s + ' s';
    const m = Math.floor(s / 60);
    if (m < 60) return s % 60 ? m + ' min ' + (s % 60) + ' s' : m + ' min';
    const hr = Math.floor(m / 60);
    return m % 60 ? hr + ' hr ' + (m % 60) + ' min' : hr + ' hr';
  }
  function fmtClock(ms) {
    const s = Math.floor((ms || 0) / 1000), hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    const p = (n) => String(n).padStart(2, '0');
    return hh ? hh + ':' + p(mm) + ':' + p(ss) : mm + ':' + p(ss);
  }
  function fmtRemaining(sec) {
    if (sec < 45) return 'Under a minute';
    const m = Math.round(sec / 60);
    if (m < 60) return 'About ' + m + ' min';
    const hr = Math.floor(m / 60);
    return 'About ' + hr + ' hr' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
  }
  function humanSchedule(s) {
    if (!s) return '';
    if (typeof s === 'object') s = s.display || s.expr || s.cron || s.every || '';
    s = String(s).trim();
    let m = /^every\s+(\d+)\s*(m|min|minutes?|h|hr|hours?|d|days?)$/i.exec(s);
    if (m) {
      const n = +m[1], u = m[2][0].toLowerCase();
      const unit = u === 'm' ? 'minute' : u === 'h' ? 'hour' : 'day';
      return n === 1 ? 'Every ' + unit : 'Every ' + n + ' ' + unit + 's';
    }
    m = /^0\s+\*\/(\d+)\s+\*\s+\*\s+\*$/.exec(s);
    if (m) return +m[1] === 1 ? 'Every hour' : 'Every ' + m[1] + ' hours';
    m = /^(\d+)\s+(\d+)\s+\*\s+\*\s+\*$/.exec(s);
    if (m) {
      const d = new Date(); d.setHours(+m[2], +m[1], 0, 0);
      return 'Daily at ' + d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    }
    return cap(s);
  }

  /* Middle truncation measured with the real font, so paths keep both ends. */
  const measureCtx = document.createElement('canvas').getContext('2d');
  function truncMid(text, avail, font) {
    measureCtx.font = font;
    if (!text || avail <= 0 || measureCtx.measureText(text).width <= avail) return text;
    let lo = 1, hi = text.length - 1, best = 1;
    const make = (k) => { const head = Math.ceil(k * 0.38); return text.slice(0, head) + '…' + text.slice(text.length - (k - head)); };
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (measureCtx.measureText(make(mid)).width <= avail) { best = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return make(best);
  }
  function fontOf(el) {
    const cs = getComputedStyle(el);
    return cs.fontStyle + ' ' + cs.fontWeight + ' ' + cs.fontSize + ' ' + cs.fontFamily;
  }
  function fitMid(el) {
    const full = el.dataset.full;
    if (full == null) return;
    const cs = getComputedStyle(el);
    const avail = el.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    el.textContent = avail > 0 ? truncMid(full, avail, fontOf(el)) : full;
  }
  function midText(el, text) {
    el.dataset.full = text;
    el.title = text;
    return el;
  }
  let refitQueued = false;
  function refitAll() {
    if (refitQueued) return;
    refitQueued = true;
    requestAnimationFrame(() => {
      refitQueued = false;
      document.querySelectorAll('#view [data-full]').forEach(fitMid);
    });
  }
  window.addEventListener('resize', refitAll);

  /* ───────── API ───────── */
  async function api(method, path, body) {
    const opts = { method };
    if (method === 'POST') {
      opts.headers = { 'Content-Type': 'application/json' };
      opts.body = JSON.stringify(body || {});
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      const err = new Error('Vigil can’t reach its scanning service.');
      err.network = true;
      throw err;
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      const err = new Error((data && (data.error || data.message)) || 'Something went wrong (' + res.status + ').');
      err.status = res.status;
      throw err;
    }
    return data;
  }
  const errText = (e) => (e && e.message) || 'Something went wrong.';

  /* ───────── Event bus ───────── */
  const bus = {};
  function on(evt, fn) { (bus[evt] = bus[evt] || new Set()).add(fn); return () => bus[evt].delete(fn); }
  function emit(evt, arg) { (bus[evt] ? [...bus[evt]] : []).forEach((fn) => { try { fn(arg); } catch (e) { console.error(e); } }); }

  /* ───────── Motion (optional WebGL, see assets/motion.js) ─────────
     motion.js is a deferred module, so it usually arrives after the first screen has mounted.
     Every mount returns a proxy that remembers its latest state and attaches once the module is
     ready. If WebGL or the module is unavailable nothing happens and the static visuals stay. */
  const Motion = (() => {
    const waiting = new Set();
    const lib = () => (window.VigilMotion && window.VigilMotion.ready ? window.VigilMotion : null);
    window.addEventListener('vigil:motion', () => { [...waiting].forEach((go) => go()); waiting.clear(); });
    return {
      mount(el, kind, state) {
        const px = {
          st: Object.assign({}, state), h: null, dead: false,
          setState(s) { Object.assign(px.st, s); if (px.h) px.h.setState(s); },
          destroy() { px.dead = true; waiting.delete(go); if (px.h) { px.h.destroy(); px.h = null; } },
          get live() { return !!(px.h && px.h.live); },
        };
        function go() {
          const m = lib();
          if (px.dead || px.h || !m) return;
          try { px.h = m.mount(el, { kind, state: px.st }); } catch (e) { console.warn('motion:', e); }
        }
        if (lib()) go(); else waiting.add(go);
        return px;
      },
    };
  })();

  /* ───────── App state ───────── */
  const S = { status: null, statusError: null, quarantineCount: 0 };
  const scan = { p: null, timer: 0, busy: false, failures: 0, dismissed: false, choice: 'quick', customPath: '', lastBody: null };
  const isActive = (p) => !!p && (p.state === 'counting' || p.state === 'scanning');

  async function loadStatus() {
    try {
      const s = await api('GET', '/api/status');
      const changed = JSON.stringify(s) !== JSON.stringify(S.status);
      S.status = s; S.statusError = null;
      if (changed || S.statusError) emit('status', s);
    } catch (e) {
      S.statusError = e;
      emit('status', S.status);
    }
    updateNavAux();
    return S.status;
  }

  async function pollOnce() {
    if (scan.busy) return;
    scan.busy = true;
    try {
      const p = await api('GET', '/api/scan/progress');
      const was = isActive(scan.p);
      scan.p = p; scan.failures = 0;
      if (isActive(p)) ensurePolling();
      else { stopPolling(); if (was) loadStatus(); }
      emit('scan', p);
    } catch (e) {
      if (++scan.failures >= 15) {
        stopPolling();
        scan.p = Object.assign({}, scan.p || {}, { state: 'error', error: errText(e) });
        emit('scan', scan.p);
      }
    } finally { scan.busy = false; updateNavAux(); }
  }
  function ensurePolling() { if (!scan.timer) scan.timer = setInterval(pollOnce, 200); }
  function stopPolling() { clearInterval(scan.timer); scan.timer = 0; }

  async function startScan(body) {
    scan.lastBody = body;
    scan.dismissed = false;
    try { await api('POST', '/api/scan', body); }
    catch (e) { if (e.status !== 409) throw e; }
    await pollOnce();
    ensurePolling();
    location.hash = '#/scan';
  }

  /* ───────── Chrome: sidebar, toolbar, routing ───────── */
  const ROUTES = [
    { id: 'overview', title: 'Overview', icon: 'shield.lefthalf.filled', group: 'Protection' },
    { id: 'scan', title: 'Scan', icon: 'magnifyingglass' },
    { id: 'quarantine', title: 'Quarantine', icon: 'archivebox' },
    { id: 'history', title: 'History', icon: 'clock.arrow.circlepath' },
    { id: 'intel', title: 'Threat Intel', icon: 'antenna.radiowaves.left.and.right', group: 'Intelligence' },
    { id: 'agent', title: 'Agent', icon: 'sparkles' },
    { id: 'settings', title: 'Settings', icon: 'gearshape', bottom: true },
  ];
  const nav = $('#nav'), view = $('#view'), toolbar = $('#toolbar');

  function buildNav() {
    ROUTES.forEach((r, i) => {
      if (r.bottom) nav.append(h('div', { class: 'nav-spacer' }));
      else if (r.group) nav.append(h('div', { class: 'nav-group-title', text: r.group }));
      nav.append(h('button', {
        class: 'nav-item', 'data-route': r.id, title: r.title + '  ⌘' + (i + 1),
        onclick: () => { location.hash = '#/' + r.id; },
      }, sym(r.icon), h('span', { class: 'nav-label', text: r.title }), h('span', { class: 'nav-aux' })));
    });
  }
  function updateNav(id) {
    nav.querySelectorAll('.nav-item').forEach((b) => {
      if (b.dataset.route === id) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
  }
  function updateNavAux() {
    const q = $('[data-route="quarantine"] .nav-aux', nav), sc = $('[data-route="scan"] .nav-aux', nav);
    const n = S.status ? S.status.quarantine_count || 0 : 0;
    S.quarantineCount = n;
    if (q) q.textContent = n > 0 ? num(n) : '';
    if (sc) {
      const p = scan.p;
      if (isActive(p)) sc.textContent = p.files_total ? Math.min(99, Math.floor((100 * p.files_scanned) / p.files_total)) + '%' : '…';
      else sc.textContent = '';
    }
  }

  const tb = { title: null, subtitle: null, force: false };
  function setToolbar(o) {
    tb.force = !!o.rule;
    tb.title = h('div', { class: 'toolbar-title', 'data-drag': '', text: o.title });
    tb.subtitle = h('div', { class: 'toolbar-subtitle', 'data-drag': '', text: o.subtitle || '' });
    if (!o.subtitle) tb.subtitle.hidden = true;
    toolbar.replaceChildren(...[
      o.back ? h('button', { class: 'btn icon plain', title: o.back.label, 'aria-label': o.back.label, onclick: o.back.onclick }, sym('chevron.left')) : null,
      h('div', { class: 'toolbar-titles', 'data-drag': '' }, tb.title, tb.subtitle),
      o.actions && o.actions.length ? h('div', { class: 'toolbar-actions' }, o.actions) : null,
    ].filter(Boolean));
    toolbar.classList.toggle('rule', tb.force || view.scrollTop > 0);
  }
  function setSubtitle(text) {
    if (!tb.subtitle) return;
    tb.subtitle.textContent = text || '';
    tb.subtitle.hidden = !text;
  }
  // Buttons and fields in the toolbar must stay clickable: keep their mousedown away from the drag handler.
  toolbar.addEventListener('mousedown', (e) => {
    if (e.target.closest('button, input, a, select, [data-nodrag]')) e.stopPropagation();
  });
  view.addEventListener('scroll', () => { if (!tb.force) toolbar.classList.toggle('rule', view.scrollTop > 0); });

  let routeTok = 0, current = null;
  function parseHash() {
    const parts = location.hash.replace(/^#\/?/, '').split('/');
    return { id: parts[0] || 'overview', arg: parts.slice(1).join('/') };
  }
  function route() {
    const { id, arg } = parseHash();
    const def = SCREENS[id] || SCREENS.overview;
    const rid = SCREENS[id] ? id : 'overview';
    if (current && current.cleanup) current.cleanup();
    const tok = ++routeTok;
    const disposers = [];
    const ctx = {
      alive: () => tok === routeTok,
      on: (evt, fn) => { disposers.push(on(evt, fn)); },
      timer: (fn, ms) => { const t = setInterval(fn, ms); disposers.push(() => clearInterval(t)); return t; },
    };
    fill(view, );
    view.scrollTop = 0;
    toolbar.classList.remove('rule');
    view.classList.remove('enter'); void view.offsetWidth; view.classList.add('enter');
    updateNav(def.nav || rid);
    const cleanup = def.mount(ctx, arg);
    current = { cleanup: () => { disposers.forEach((d) => d()); if (cleanup) cleanup(); } };
    refitAll();
  }
  window.addEventListener('hashchange', route);
  new ResizeObserver(refitAll).observe(view);

  // No web-style context menu or file-drop navigation inside a native window.
  document.addEventListener('contextmenu', (e) => {
    if (!e.target.closest('input, textarea, .mono-sel, .explain, .thread, .log, .output')) e.preventDefault();
  });
  ['dragover', 'drop'].forEach((t) => window.addEventListener(t, (e) => e.preventDefault()));

  document.addEventListener('keydown', (e) => {
    if (e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey && /^[1-7]$/.test(e.key)) {
      e.preventDefault();
      location.hash = '#/' + ROUTES[+e.key - 1].id;
    }
  });

  /* ───────── Shared UI pieces ───────── */
  function errorBanner(text, retry) {
    return h('div', { class: 'banner', role: 'alert' },
      sym('exclamationmark.triangle.fill'),
      h('div', { class: 'grow', text }),
      retry ? h('button', { class: 'btn small', onclick: retry, text: 'Try Again' }) : null);
  }
  function inlineError(text) {
    return h('div', { class: 'inline-error', role: 'alert' }, sym('exclamationmark.triangle.fill'), h('span', { text }));
  }
  function statusDot(color, label) {
    return h('span', { class: 'status' }, h('span', { class: 'dot ' + color }), label);
  }
  function emptyState(icon, title, sub) {
    return h('div', { class: 'empty' }, sym(icon), h('div', { class: 'empty-title', text: title }), sub ? h('div', { class: 'empty-sub', text: sub }) : null);
  }
  function loadingState() { return h('div', { class: 'empty' }, spinner(20)); }

  function confirmSheet(o) {
    return new Promise((resolve) => {
      const host = $('#sheet-host');
      const prev = document.activeElement;
      const done = (v) => {
        document.removeEventListener('keydown', onKey, true);
        fill(host, );
        if (prev && prev.focus) prev.focus();
        resolve(v);
      };
      const ok = h('button', { class: 'btn primary', onclick: () => done(true), text: o.confirm });
      const cancel = h('button', { class: 'btn', onclick: () => done(false), text: 'Cancel' });
      const onKey = (e) => {
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); done(false); }
        else if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); done(document.activeElement === cancel ? false : true); }
        else if (e.key === 'Tab') { e.preventDefault(); (document.activeElement === ok ? cancel : ok).focus(); }
      };
      document.addEventListener('keydown', onKey, true);
      fill(host, h('div', { class: 'scrim' },
        h('div', { class: 'sheet', role: 'alertdialog', 'aria-labelledby': 'sheet-title' },
          h('img', { class: 'sheet-icon', src: '/assets/shield.png', alt: '' }),
          h('div', null, h('h2', { id: 'sheet-title', text: o.title }), h('p', { text: o.message })),
          h('div', { class: 'sheet-buttons' }, cancel, ok))));
      ok.focus();
    });
  }

  /* ───────── Overview ───────── */
  const attentionCache = { key: '', value: null };
  async function unresolvedThreats(st) {
    const ls = st.last_scan;
    if (!ls || !ls.threats) return 0;
    const key = ls.id + '|' + st.quarantine_count;
    if (attentionCache.key === key) return attentionCache.value;
    let n = ls.threats;
    try {
      const [rec, q] = await Promise.all([api('GET', '/api/history/' + encodeURIComponent(ls.id)), api('GET', '/api/quarantine')]);
      const held = new Set((q || []).map((i) => i.original_path));
      n = (rec.findings || []).filter((f) => !(f.kind === 'clamav' && held.has(f.path))).length;
    } catch (e) { /* fall back to the recorded count */ }
    attentionCache.key = key; attentionCache.value = n;
    return n;
  }

  async function setRealtime(on) {
    const s = await api('GET', '/api/settings');
    await api('POST', '/api/settings', Object.assign({}, s, { realtime: on }));
  }

  function overviewRow(label, valueNode, href) {
    return h('button', { class: 'row nav', onclick: () => { location.hash = href; } },
      h('span', { class: 'row-title grow', text: label }),
      h('span', { class: 'row-value' }, valueNode),
      sym('chevron.right', { class: 'chev' }));
  }
  const sigTotal = (st) => { const c = (st.intel && st.intel.counts) || {}; return (c.hashes || 0) + (c.packages || 0) + (c.domains || 0) + (c.yara || 0); };

  function mountOverview(ctx) {
    setToolbar({ title: 'Overview' });
    const root = h('div', { class: 'page center' });
    view.append(root);
    let busyToggle = false, toggleError = '';
    // The shield image is the static fallback; the 3D glass shield fades in over it once it is drawing.
    const heroImg = h('img', { class: 'hero-img', src: '/assets/shield.png', alt: '' });
    const heroEl = h('div', { class: 'hero-3d' }, heroImg);
    const hero3d = Motion.mount(heroEl, 'hero');

    async function render() {
      if (!ctx.alive()) return;
      const st = S.status;
      if (!st) {
        fill(root, S.statusError
          ? h('div', { class: 'col' }, errorBanner(errText(S.statusError), () => { loadStatus(); }))
          : loadingState());
        return;
      }
      const unresolved = await unresolvedThreats(st);
      if (!ctx.alive()) return;
      const ls = st.last_scan;
      let state = 'ok', title = 'Your Mac is protected', sub;
      const lastText = ls ? 'Last scanned ' + relTime(ls.finished) + '.' : 'You haven’t run a scan yet.';
      if (unresolved > 0) {
        state = 'attention'; title = 'Attention needed';
        sub = unresolved === 1 ? '1 threat from the last scan needs your review.' : num(unresolved) + ' threats from the last scan need your review.';
      } else if (!st.realtime) {
        state = 'off'; title = 'Real-time protection is off';
        sub = 'New and changed files aren’t being scanned.';
      } else if (!st.clamscan || !st.clamav_db) {
        state = 'attention'; title = 'Attention needed';
        sub = 'Virus definitions are missing. Update them in Settings.';
      } else {
        sub = ls ? lastText + (ls.threats ? ' Threats were quarantined.' : ' No threats found.') : 'Run a scan to check your Mac now.';
      }

      const quick = h('button', { class: 'btn' + (state === 'ok' ? ' primary' : ''), text: 'Quick Scan' });
      quick.addEventListener('click', async () => {
        quick.disabled = true;
        try { await startScan({ kind: 'quick' }); } catch (e) { quick.disabled = false; toggleError = errText(e); render(); }
      });
      const actions = h('div', { class: 'actions' });
      if (state === 'attention' && ls && ls.threats) {
        actions.append(h('button', { class: 'btn primary', text: 'Review Threats', onclick: () => { location.hash = '#/history/' + encodeURIComponent(ls.id); } }), quick);
      } else if (state === 'off') {
        const turnOn = h('button', { class: 'btn primary', text: 'Turn On', disabled: busyToggle });
        turnOn.addEventListener('click', async () => {
          busyToggle = true; toggleError = ''; render();
          try { await setRealtime(true); await loadStatus(); } catch (e) { toggleError = errText(e); }
          busyToggle = false; render();
        });
        actions.append(turnOn, quick);
      } else {
        actions.append(quick);
      }

      // Rows
      let lastVal;
      if (!ls) lastVal = h('span', { text: 'No scans yet' });
      else {
        const res = ls.threats ? (unresolved > 0 ? h('span', { class: 'red-text', text: num(unresolved) + ' to review' }) : h('span', { text: 'Threats quarantined' })) : h('span', { text: 'No threats' });
        lastVal = h('span', null, relTime(ls.finished) + ' · ', res);
      }
      const ag = st.agent || {};
      let agentVal;
      if (ag.running) agentVal = [spinner(14), h('span', { text: 'Running' })];
      else if (ag.learned_today > 0) agentVal = h('span', { text: 'Learned ' + plural(ag.learned_today, 'threat') + ' today' });
      else {
        const next = (ag.next_runs || []).map((r) => Date.parse(r.at)).filter((t) => !isNaN(t)).sort((a, b) => a - b)[0];
        agentVal = h('span', { text: next ? 'Next run ' + relTime(new Date(next).toISOString()) : 'Idle' });
      }
      const rtVal = st.realtime
        ? [h('span', { class: 'dot green' }), h('span', { text: 'On' })]
        : [h('span', { class: 'dot grey' }), h('span', { text: 'Off' })];
      const sigs = sigTotal(st);

      heroImg.classList.toggle('muted', state !== 'ok');
      hero3d.setState({ protection: state === 'ok' ? 'protected' : state === 'attention' ? 'attention' : 'off' });
      fill(root, h('div', { class: 'col' },
        h('div', { class: 'hero' },
          heroEl,
          h('h1', { text: title }),
          h('p', { text: sub }),
          actions,
          toggleError ? inlineError(toggleError) : null),
        h('div', { class: 'group' },
          overviewRow('Last scan', lastVal, '#/history'),
          overviewRow('Real-time protection', rtVal, '#/settings'),
          overviewRow('Threat intelligence', h('span', { text: num(sigs) + ' signatures' + (st.intel && st.intel.updated ? ' · updated ' + relTime(st.intel.updated) : '') }), '#/intel'),
          overviewRow('Agent', agentVal, '#/agent'))));
    }
    ctx.on('status', render);
    render();
    loadStatus();
    ctx.timer(() => { if (S.status && S.status.last_scan) render(); }, 30000);
    return () => hero3d.destroy();
  }

  /* ───────── Scan ───────── */
  const STAGES = [
    { id: 'clamav', label: 'Malware signatures (ClamAV)', status: 'Scanning for malware' },
    { id: 'packages', label: 'npm packages', status: 'Checking npm packages' },
    { id: 'iocs', label: 'Network indicators', status: 'Checking network indicators' },
  ];

  function mountScan(ctx) {
    setToolbar({ title: 'Scan' });
    const root = h('div', { class: 'page' });
    view.append(root);
    let mode = null, runUI = null, settleT = 0, settled = false;

    function sync() {
      if (!ctx.alive()) return;
      const p = scan.p;
      const m = isActive(p) ? 'running'
        : p && ['done', 'cancelled', 'error'].includes(p.state) && !scan.dismissed ? 'result' : 'select';
      if (m !== 'result') { clearTimeout(settleT); settleT = 0; settled = false; }
      if (m === 'result' && mode === 'running' && runUI && !settled) {
        // A finished scan lets the 3D core settle into its result colour before the summary replaces it.
        if (!settleT) {
          const wait = runUI.settle(p);
          if (wait > 0) settleT = setTimeout(() => { settleT = 0; settled = true; sync(); }, wait);
          else settled = true;
        }
        if (!settled) { runUI.update(p); return; }
      }
      if (m !== mode) {
        if (runUI) runUI.destroy();
        mode = m; runUI = null; settled = false;
        fill(root, );
        if (m === 'running') { runUI = buildRunning(); root.append(runUI.el); setSubtitle(kindLabel(p.kind)); }
        else if (m === 'result') { root.append(h('div', { class: 'col wide' }, buildResult(normalizeProgress(p), { live: true }))); setSubtitle(''); }
        else { root.append(buildSelect()); setSubtitle(''); }
        root.classList.toggle('center', m === 'select');
        refitAll();
      }
      if (runUI) runUI.update(scan.p);
    }
    ctx.on('scan', sync);
    ctx.on('status', () => { if (mode === 'select') { mode = null; sync(); } });
    sync();
    pollOnce().then(sync);
    loadStatus();
    return () => { clearTimeout(settleT); if (runUI) runUI.destroy(); };
  }

  function buildSelect() {
    const opts = [
      { id: 'quick', title: 'Quick Scan', sub: 'Downloads, Desktop, Documents, Applications and startup items' },
      { id: 'full', title: 'Full Scan', sub: 'Your home folder and Applications' },
      { id: 'custom', title: 'Custom Scan', sub: 'Choose a folder…' },
    ];
    const errSlot = h('div');
    const start = h('button', { class: 'btn primary', text: 'Start Scan' });
    const rows = {};
    const group = h('div', { class: 'group', role: 'radiogroup', 'aria-label': 'Scan type' });

    function paint() {
      opts.forEach((o) => {
        const r = rows[o.id];
        r.el.setAttribute('aria-checked', String(scan.choice === o.id));
        if (o.id === 'custom') {
          r.sub.className = 'row-sub' + (scan.customPath ? ' choice-path' : '');
          r.sub.textContent = scan.customPath ? tilde(scan.customPath) : o.sub;
          r.change.hidden = !scan.customPath;
        }
      });
      start.disabled = scan.choice === 'custom' && !scan.customPath;
    }
    async function choose() {
      fill(errSlot, );
      try {
        const r = await api('POST', '/api/choose');
        if (r && r.path) { scan.customPath = r.path; return true; }
      } catch (e) { fill(errSlot, inlineError(errText(e))); }
      return false;
    }
    opts.forEach((o) => {
      const sub = h('div', { class: 'row-sub', text: o.sub });
      const change = h('button', { class: 'btn small', text: 'Choose…', hidden: true, onclick: async (e) => { e.stopPropagation(); if (await choose()) { scan.choice = 'custom'; paint(); } } });
      const el = h('div', { class: 'row choice', role: 'radio', tabindex: '0', 'aria-checked': 'false' },
        h('span', { class: 'radio' }),
        h('div', { class: 'grow' }, h('div', { class: 'row-title', text: o.title }), sub),
        o.id === 'custom' ? change : null);
      const pick = async () => {
        if (o.id === 'custom' && !scan.customPath) { if (!(await choose())) return; }
        scan.choice = o.id; paint();
      };
      el.addEventListener('click', pick);
      el.addEventListener('keydown', (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); pick(); } });
      rows[o.id] = { el, sub, change };
      group.append(el);
    });

    start.addEventListener('click', async () => {
      fill(errSlot, );
      start.disabled = true;
      const body = { kind: scan.choice };
      if (scan.choice === 'custom') body.path = scan.customPath;
      try { await startScan(body); }
      catch (e) { fill(errSlot, inlineError('Vigil couldn’t start the scan. ' + errText(e))); paint(); }
    });
    paint();

    const ls = S.status && S.status.last_scan;
    const last = ls ? 'Last scan ' + fmtDateTime(ls.finished) + ' · ' + (ls.threats ? plural(ls.threats, 'threat') : 'No threats') : '';
    return h('div', { class: 'col' }, group, errSlot, h('div', { class: 'footer-bar' }, h('div', { class: 'grow', text: last }), start));
  }

  function buildRunning() {
    const R = 78, C = 2 * Math.PI * R;
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', '0 0 160 160');
    svg.setAttribute('class', 'ring indeterminate');
    svg.setAttribute('aria-hidden', 'true');
    const track = document.createElementNS(SVGNS, 'circle');
    const bar = document.createElementNS(SVGNS, 'circle');
    [track, bar].forEach((c, i) => { c.setAttribute('cx', '80'); c.setAttribute('cy', '80'); c.setAttribute('r', String(R)); c.setAttribute('class', i ? 'bar' : 'track'); svg.append(c); });
    bar.setAttribute('stroke-dasharray', C + ' ' + C);

    // Particles stream into a glass core behind the ring; the ring, numbers and path stay on top.
    const fxEl = h('div', { class: 'scan-fx', 'aria-hidden': 'true' });
    const fx = Motion.mount(fxEl, 'scan', { scanning: true });
    let fxPrev = null, fxFps = 0;

    const pct = h('div', { class: 'ring-pct' });
    const sub = h('div', { class: 'ring-sub' });
    const status = h('div', { class: 'run-status', 'aria-live': 'polite' });
    const path = h('div', { class: 'run-path mono-sel' });
    const vFiles = h('div', { class: 'stat-v' }), vThreats = h('div', { class: 'stat-v' }), vElapsed = h('div', { class: 'stat-v' }), vLeft = h('div', { class: 'stat-v' });
    const stat = (v, l) => h('div', { class: 'stat' }, v, h('div', { class: 'stat-l', text: l }));
    const stageEls = {};
    const stageGroup = h('div', { class: 'group' });
    STAGES.forEach((s) => {
      const glyph = h('span', { class: 'glyph' }), state = h('span', { class: 'stage-state' });
      const el = h('div', { class: 'row stage pending' }, glyph, h('span', { class: 'row-title grow', text: s.label }), state);
      stageEls[s.id] = { el, glyph, state, cur: '' };
      stageGroup.append(el);
    });
    const log = h('div', { class: 'log', role: 'log', 'aria-label': 'Files scanned' });
    const logBox = h('div', { class: 'log-box' }, log);
    let showLog = false;
    try { showLog = localStorage.getItem('vigil.details') === '1'; } catch (e) { /* ignore */ }
    const disclose = h('button', { class: 'disclose', 'aria-expanded': String(showLog) }, sym('chevron.right'), h('span', { text: showLog ? 'Hide Details' : 'Show Details' }));
    disclose.addEventListener('click', () => {
      showLog = !showLog;
      try { localStorage.setItem('vigil.details', showLog ? '1' : '0'); } catch (e) { /* ignore */ }
      disclose.setAttribute('aria-expanded', String(showLog));
      disclose.lastChild.textContent = showLog ? 'Hide Details' : 'Show Details';
      logBox.hidden = !showLog;
      if (showLog) { logLast = null; fill(log, ); renderLog(scan.p); log.scrollTop = log.scrollHeight; }
    });
    logBox.hidden = !showLog;
    const stop = h('button', { class: 'btn', text: 'Stop' });
    stop.addEventListener('click', async () => {
      stop.disabled = true; stop.textContent = 'Stopping…';
      try { await api('POST', '/api/scan/cancel', {}); } catch (e) { stop.disabled = false; stop.textContent = 'Stop'; }
      pollOnce();
    });

    let logLast = null, logFont = '';
    function renderLog(p) {
      if (!showLog || !p) return;
      const recent = p.recent || [];
      if (!recent.length) return;
      const pin = log.scrollHeight - log.scrollTop - log.clientHeight < 28;
      if (!logFont) logFont = '11px ' + getComputedStyle(log).fontFamily;
      const avail = log.clientWidth - 24;
      let from = 0;
      if (logLast != null) {
        const i = recent.lastIndexOf(logLast);
        from = i >= 0 ? i + 1 : 0;
        if (i < 0) fill(log, );
      }
      const hits = new Set((p.findings || []).map((f) => f.path));
      for (let i = from; i < recent.length; i++) {
        const line = h('div', { class: 'log-line' + (hits.has(recent[i]) ? ' hit' : ''), text: truncMid(recent[i], avail, logFont) });
        log.append(line);
      }
      while (log.childElementCount > 200) log.firstElementChild.remove();
      logLast = recent[recent.length - 1];
      if (pin) log.scrollTop = log.scrollHeight;
    }

    function update(p) {
      if (!p) return;
      const total = p.files_total, scanned = p.files_scanned || 0;
      const finished = p.state === 'done';
      const known = total > 0 && (p.state === 'scanning' || finished);
      svg.classList.toggle('indeterminate', !known);
      if (known) {
        const frac = finished ? 1 : Math.min(0.99, scanned / total);
        bar.setAttribute('stroke-dashoffset', String(C * (1 - frac)));
        bar.style.opacity = frac < 0.004 ? '0' : '1';
        fill(pct, String(Math.floor(frac * 100)), h('small', { text: '%' }));
        sub.textContent = '';
      } else {
        bar.setAttribute('stroke-dashoffset', '0');
        bar.style.opacity = '1';
        if (!scanned) { pct.textContent = ''; sub.textContent = ''; }
        else { pct.textContent = num(scanned); sub.textContent = scanned === 1 ? 'file' : 'files'; }
      }
      const cur = STAGES.find((s) => s.id === p.stage);
      status.textContent = finished ? 'Scan complete' : p.state === 'counting' ? 'Preparing to scan…' : cur ? cur.status : 'Scanning…';
      const font = '11px ' + getComputedStyle(path).fontFamily;
      path.textContent = p.current ? truncMid(p.current, path.clientWidth, font) : '';
      path.title = p.current || '';
      vFiles.textContent = num(scanned);
      vThreats.textContent = num(p.threats || 0);
      vThreats.style.color = p.threats ? 'var(--red)' : '';
      vElapsed.textContent = fmtClock(p.elapsed_ms);
      if (known && scanned >= 150 && p.elapsed_ms > 2000) vLeft.textContent = fmtRemaining(((total - scanned) * p.elapsed_ms) / scanned / 1000);
      else vLeft.textContent = '—';
      STAGES.forEach((s) => {
        const st = (p.stages && p.stages[s.id]) || 'pending', e = stageEls[s.id];
        if (e.cur === st) return;
        e.cur = st;
        e.el.classList.toggle('pending', st === 'pending');
        fill(e.glyph, 
          st === 'running' ? spinner(16)
            : st === 'done' ? sym('checkmark.circle.fill', { class: 'green-text' })
            : st === 'skipped' ? sym('minus.circle', { class: 'tertiary' })
            : h('span', { class: 'ring-empty' }));
        e.state.textContent = { pending: 'Waiting', running: 'Scanning', done: 'Done', skipped: 'Skipped' }[st] || '';
      });
      renderLog(p);

      if (isActive(p)) {
        const now = performance.now();
        if (!fxPrev) fxPrev = { t: now, f: scanned };
        else if (now - fxPrev.t >= 120) {
          const inst = Math.max(0, scanned - fxPrev.f) / ((now - fxPrev.t) / 1000);
          fxFps = fxFps ? fxFps * 0.55 + inst * 0.45 : inst;
          fxPrev = { t: now, f: scanned };
        }
        fx.setState({ scanning: true, progress: known ? Math.min(1, scanned / total) : 0, files: scanned, filesPerSec: fxFps, threats: p.threats || 0 });
      }
    }

    // On completion the core eases to the result colour; returns how long the caller should wait.
    function settle(p) {
      if (p.state !== 'done') return 0;
      const n = (p.findings || []).length || p.threats || 0;
      fx.setState({ done: true, files: p.files_scanned || 0, threats: n, result: n ? 'threat' : 'clean' });
      return fx.live ? 1300 : 0;
    }

    const el = h('div', { class: 'col' }, h('div', { class: 'run' },
      h('div', { class: 'ring-wrap' }, fxEl, svg, h('div', { class: 'ring-center' }, pct, sub)),
      status, path,
      h('div', { class: 'stats' }, stat(vFiles, 'Files scanned'), stat(vThreats, 'Threats'), stat(vElapsed, 'Elapsed'), stat(vLeft, 'Remaining')),
      stageGroup,
      h('div', { class: 'run-footer' }, disclose, h('div', { class: 'grow' }), stop),
      logBox));
    return { el, update, settle, destroy: () => fx.destroy() };
  }

  /* Normalise a progress object or a history record into one shape for the result view. */
  function normalizeProgress(p) {
    return { id: p.id, kind: p.kind, state: p.state, started: p.started, files: p.files_scanned || 0, duration_ms: p.elapsed_ms || 0, threats: (p.findings || []).length, findings: p.findings || [], error: p.error, live: true };
  }
  function normalizeRecord(r) {
    const f = r.findings || [];
    return { id: r.id, kind: r.kind, state: r.state || 'done', started: r.started, files: r.files || 0, duration_ms: r.duration_ms || 0, threats: f.length || r.threats || 0, findings: f, error: r.error };
  }

  const fstate = new Map();
  function findingTitle(f) {
    const d = f.detail || '';
    let m;
    if (f.kind === 'package' && (m = /^(?:npm )?package (\S+)/i.exec(d))) return m[1];
    if (f.kind === 'ioc' && (m = /references (\S+?):/.exec(d))) return m[1];
    return basename(f.path);
  }
  function findingDetail(f) {
    return (f.detail || '').replace(/\s*\(sha256 match[^)]*\)\s*$/, '').replace(/\s+FOUND$/, '');
  }

  function buildResult(rec) {
    const findings = rec.findings;
    const fileFindings = findings.filter((f) => f.kind === 'clamav');
    const rows = [];
    const bad = findings.some((f) => f.severity === 'MALICIOUS');
    let icon, tone, title, sub;
    if (rec.state === 'error') { icon = 'xmark.octagon.fill'; tone = 'red-text'; title = 'The scan couldn’t finish'; sub = rec.error || 'Something went wrong while scanning.'; }
    else if (rec.state === 'cancelled') { icon = 'stop.circle'; tone = 'secondary'; title = 'Scan stopped'; sub = plural(rec.files, 'file') + ' scanned before stopping' + (findings.length ? ' · ' + plural(findings.length, 'threat') + ' found' : ''); }
    else if (!findings.length) { icon = 'checkmark.circle.fill'; tone = 'green-text'; title = 'No threats found'; }
    else { icon = bad ? 'xmark.octagon.fill' : 'exclamationmark.triangle.fill'; tone = bad ? 'red-text' : 'orange-text'; title = plural(findings.length, 'threat') + ' found'; }
    if (!sub) sub = plural(rec.files, 'file') + ' scanned in ' + fmtDuration(rec.duration_ms) + ' · ' + kindLabel(rec.kind);

    const actions = h('div', { class: 'actions' });
    const qAll = h('button', { class: 'btn', text: 'Quarantine All', hidden: fileFindings.length < 2 });
    const errSlot = h('div');
    function refreshQAll() {
      const open = rows.filter((r) => r.f.kind === 'clamav' && !r.st.q);
      qAll.hidden = fileFindings.length < 2 || open.length < 1;
    }
    qAll.addEventListener('click', async () => {
      qAll.disabled = true; fill(errSlot, );
      const open = rows.filter((r) => r.f.kind === 'clamav' && !r.st.q);
      let failed = 0;
      for (let i = 0; i < open.length; i++) {
        qAll.textContent = 'Quarantining ' + (i + 1) + ' of ' + open.length + '…';
        if (!(await open[i].quarantine())) failed++;
      }
      qAll.disabled = false; qAll.textContent = 'Quarantine All'; refreshQAll();
      if (failed) fill(errSlot, inlineError(plural(failed, 'file') + ' couldn’t be moved to Quarantine. See the items marked below.'));
    });
    actions.append(qAll);
    if (rec.live) {
      actions.append(h('button', { class: 'btn', text: 'Scan Again', onclick: async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try { await startScan(scan.lastBody || { kind: rec.kind === 'custom' ? 'quick' : rec.kind || 'quick' }); }
        catch (err) { btn.disabled = false; fill(errSlot, inlineError(errText(err))); }
      } }), h('button', { class: 'btn primary', text: 'Done', onclick: () => { scan.dismissed = true; emit('scan', scan.p); } }));
    }

    const body = h('div');
    [['MALICIOUS', 'Malicious'], ['SUSPICIOUS', 'Suspicious']].forEach(([sev, label]) => {
      const list = findings.filter((f) => (f.severity === 'SUSPICIOUS' ? 'SUSPICIOUS' : 'MALICIOUS') === sev);
      if (!list.length) return;
      const g = h('div', { class: 'group' });
      list.forEach((f) => { const r = buildFinding(rec, f, refreshQAll); rows.push(r); g.append(r.el); });
      body.append(h('div', { class: 'group-title', text: label }), g);
    });

    return h('div', null,
      h('div', { class: 'result-head' }, sym(icon, { class: tone }), h('div', { class: 'grow' }, h('h1', { text: title }), h('p', { text: sub })), actions),
      errSlot, body);
  }

  function buildFinding(rec, f, onChange) {
    const key = rec.id + '|' + f.kind + '|' + f.path + '|' + f.detail;
    const st = fstate.get(key) || { q: null, qBusy: false, err: '', ex: null, exOpen: false };
    fstate.set(key, st);
    const sev = f.severity === 'SUSPICIOUS' ? 'SUSPICIOUS' : 'MALICIOUS';
    const el = h('div', { class: 'row finding ' + sev });
    const actions = h('div', { class: 'finding-actions' });
    const detail = findingDetail(f);
    const pathEl = midText(h('span', { class: 'mid mono-sel' }), tilde(f.path));
    const explainSlot = h('div', { class: 'explain-slot' });
    const errSlot = h('div', { class: 'err-slot' });

    const row = { f, st, el, quarantine };
    async function quarantine() {
      if (st.q || st.qBusy) return !!st.q;
      st.qBusy = true; st.err = ''; draw();
      try {
        const r = await api('POST', '/api/quarantine', { path: f.path });
        st.q = { id: r && r.id }; st.qBusy = false;
        loadStatus();
      } catch (e) { st.qBusy = false; st.err = 'Couldn’t quarantine this file. ' + errText(e); }
      draw(); onChange();
      return !!st.q;
    }
    async function undo() {
      if (!st.q || !st.q.id) return;
      st.qBusy = true; draw();
      try { await api('POST', '/api/quarantine/restore', { id: st.q.id }); st.q = null; loadStatus(); }
      catch (e) { st.err = 'Couldn’t restore this file. ' + errText(e); }
      st.qBusy = false; draw(); onChange();
    }
    async function explain() {
      if (st.ex && !st.ex.loading) { st.exOpen = !st.exOpen; draw(); return; }
      if (st.ex && st.ex.loading) return;
      st.ex = { loading: true }; st.exOpen = true; draw();
      try {
        const r = await api('POST', '/api/explain', { finding: f });
        st.ex = { text: (r && r.answer) || 'No explanation was returned.' };
      } catch (e) { st.ex = { error: 'Vigil Agent couldn’t explain this one. ' + errText(e) }; st.exOpen = true; }
      draw();
    }
    function draw() {
      el.classList.toggle('done', !!st.q);
      fill(actions, );
      if (st.q) {
        actions.append(h('span', { class: 'finding-state' }, sym('checkmark.circle.fill'), 'Quarantined'),
          st.q.id ? h('button', { class: 'btn small', text: 'Undo', disabled: st.qBusy, onclick: undo }) : null);
      } else {
        if (f.kind === 'clamav') actions.append(h('button', { class: 'btn small', text: st.qBusy ? 'Quarantining…' : 'Quarantine', disabled: st.qBusy, onclick: quarantine }));
        else if (/^https?:\/\//i.test(f.source || '')) actions.append(h('button', { class: 'btn small', text: 'View Source', title: f.source, onclick: () => api('POST', '/api/open-url', { url: f.source }).catch(() => {}) }));
        actions.append(h('button', { class: 'btn small', text: 'Show in Finder', onclick: () => api('POST', '/api/reveal', { path: f.path }).catch((e) => { st.err = 'Couldn’t show this file in Finder. ' + errText(e); draw(); }) }));
        actions.append(h('button', { class: 'btn small', text: st.ex && st.ex.loading ? 'Explaining…' : 'Explain', disabled: !!(st.ex && st.ex.loading), onclick: explain }));
      }
      fill(errSlot, st.err ? h('div', { class: 'inline-error', style: { padding: '6px 0 0' }, role: 'alert' }, sym('exclamationmark.triangle.fill'), h('span', { text: st.err })) : null);
      fill(explainSlot, );
      if (st.exOpen && st.ex) {
        if (st.ex.loading) explainSlot.append(h('div', { class: 'explain loading' }, spinner(14), 'Asking Vigil Agent…'));
        else if (st.ex.error) explainSlot.append(h('div', { class: 'explain error' }, st.ex.error));
        else explainSlot.append(h('div', { class: 'explain' }, st.ex.text, h('span', { class: 'explain-by', text: 'Explained by Vigil Agent' })));
      }
    }
    el.append(
      sym(sev === 'MALICIOUS' ? 'xmark.octagon.fill' : 'exclamationmark.triangle.fill'),
      h('div', { class: 'finding-main' },
        h('div', { class: 'finding-name', text: findingTitle(f) }),
        detail ? h('div', { class: 'finding-detail', text: detail }) : null),
      actions,
      h('div', { class: 'finding-extra' }, pathEl, errSlot, explainSlot));
    draw();
    return row;
  }

  /* ───────── Quarantine ───────── */
  function mountQuarantine(ctx) {
    setToolbar({ title: 'Quarantine', rule: true });
    const root = h('div', { class: 'table-view fill' }, loadingState());
    view.append(root);
    let items = [], error = '';

    async function load() {
      try { items = (await api('GET', '/api/quarantine')) || []; error = ''; }
      catch (e) { error = errText(e); }
      draw();
    }
    async function act(item, what, btn) {
      error = '';
      if (what === 'delete') {
        const ok = await confirmSheet({ title: 'Delete “' + item.name + '”?', message: 'This permanently deletes the quarantined file. You can’t undo this.', confirm: 'Delete' });
        if (!ok) return;
      }
      btn.disabled = true;
      try {
        await api('POST', '/api/quarantine/' + what, { id: item.id });
        items = items.filter((i) => i.id !== item.id);
        loadStatus();
      } catch (e) { error = (what === 'restore' ? 'Couldn’t restore “' : 'Couldn’t delete “') + item.name + '”. ' + errText(e); }
      draw();
    }
    function draw() {
      if (!ctx.alive()) return;
      setSubtitle(items.length ? plural(items.length, 'item') : '');
      const strip = error ? h('div', { style: { padding: '8px 20px 0' } }, inlineError(error)) : null;
      if (!items.length) { fill(root, strip, emptyState('archivebox', 'No quarantined items')); return; }
      const table = h('table', { class: 'table' },
        h('colgroup', null, h('col', { style: { width: '22%' } }), h('col'), h('col', { style: { width: '22%' } }), h('col', { style: { width: '128px' } }), h('col', { style: { width: '128px' } })),
        h('thead', null, h('tr', null, h('th', { text: 'Name' }), h('th', { text: 'Original Location' }), h('th', { text: 'Threat' }), h('th', { text: 'Date Quarantined' }), h('th', null))),
        h('tbody', null, items.map((it) => {
          const restore = h('button', { class: 'link-btn', text: 'Restore' });
          const del = h('button', { class: 'link-btn danger', text: 'Delete' });
          restore.addEventListener('click', () => act(it, 'restore', restore));
          del.addEventListener('click', () => act(it, 'delete', del));
          return h('tr', null,
            h('td', { title: it.name, text: it.name }),
            h('td', { class: 'dim' }, midText(h('span', { style: { display: 'block' } }), tilde(dirname(it.original_path)))),
            h('td', { title: it.threat || '', text: it.threat || '—' }),
            h('td', { class: 'dim', text: fmtDateTime(it.date) }),
            h('td', null, h('div', { class: 'row-actions' }, restore, del)));
        })));
      fill(root, strip, h('div', { class: 'table-wrap' }, table), h('div', { class: 'statusbar', text: plural(items.length, 'item') }));
      refitAll();
    }
    load();
  }

  /* ───────── History ───────── */
  function mountHistory(ctx) {
    setToolbar({ title: 'History', rule: true });
    const root = h('div', { class: 'table-view fill' }, loadingState());
    view.append(root);
    api('GET', '/api/history').then((list) => {
      if (!ctx.alive()) return;
      list = list || [];
      setSubtitle(list.length ? plural(list.length, 'scan') : '');
      if (!list.length) { fill(root, emptyState('clock.arrow.circlepath', 'No scans yet')); return; }
      const table = h('table', { class: 'table' },
        h('colgroup', null, h('col', { style: { width: '26%' } }), h('col', { style: { width: '18%' } }), h('col', { style: { width: '14%' } }), h('col', { style: { width: '12%' } }), h('col', { style: { width: '16%' } }), h('col', { style: { width: '12%' } }), h('col', { style: { width: '44px' } })),
        h('thead', null, h('tr', null, h('th', { text: 'Date' }), h('th', { text: 'Type' }), h('th', { class: 'num', text: 'Files' }), h('th', { class: 'num', text: 'Threats' }), h('th', { class: 'num', text: 'Duration' }), h('th', { text: 'Result' }), h('th', null))),
        h('tbody', null, list.map((r) => {
          const tr = h('tr', { class: 'clickable', tabindex: '0', role: 'link' },
            h('td', { text: fmtDateTime(r.started) }),
            h('td', { text: kindLabel(r.kind) }),
            h('td', { class: 'num', text: num(r.files) }),
            h('td', { class: 'num' + (r.threats ? ' red-text' : ''), text: num(r.threats) }),
            h('td', { class: 'num', text: fmtDuration(r.duration_ms) }),
            h('td', { class: 'glyph-cell' }, r.threats ? sym('exclamationmark.triangle.fill', { class: 'orange-text' }) : sym('checkmark.circle.fill', { class: 'green-text' })),
            h('td', { class: 'chev-cell' }, sym('chevron.right')));
          const open = () => { location.hash = '#/history/' + encodeURIComponent(r.id); };
          tr.addEventListener('click', open);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
          return tr;
        })));
      fill(root, h('div', { class: 'table-wrap' }, table), h('div', { class: 'statusbar', text: plural(list.length, 'scan') }));
    }).catch((e) => { if (ctx.alive()) fill(root, emptyState('exclamationmark.triangle.fill', 'Couldn’t load history', errText(e))); });
  }

  function mountHistoryDetail(ctx, id) {
    setToolbar({ title: 'Scan Details', back: { label: 'History', onclick: () => { location.hash = '#/history'; } } });
    const root = h('div', { class: 'page' }, loadingState());
    view.append(root);
    api('GET', '/api/history/' + encodeURIComponent(id)).then((r) => {
      if (!ctx.alive()) return;
      const rec = normalizeRecord(r);
      setToolbar({ title: fmtDateTime(rec.started), subtitle: kindLabel(rec.kind), back: { label: 'History', onclick: () => { location.hash = '#/history'; } } });
      fill(root, h('div', { class: 'col wide' }, buildResult(rec)));
      refitAll();
    }).catch((e) => { if (ctx.alive()) fill(root, h('div', { class: 'col' }, errorBanner('Couldn’t load this scan. ' + errText(e)))); });
  }

  /* ───────── Threat Intel ───────── */
  const intel = { data: null, tab: 'packages', q: '' };
  const normStatus = (s) => (/^verified$/i.test(String(s || '').trim()) ? 'verified' : 'unverified');
  const joinV = (v) => (Array.isArray(v) ? v.join(', ') : v || '');

  function sourceCell(src) {
    if (!src) return h('span', { class: 'tertiary', text: '—' });
    if (/^agent:/i.test(src)) return h('span', { text: 'Vigil Agent', title: src });
    if (/^https?:\/\//i.test(src)) {
      let label = src;
      try { const u = new URL(src); label = u.hostname.replace(/^www\./, ''); } catch (e) { /* keep */ }
      return h('a', { href: src, title: src, text: label, onclick: (e) => { e.preventDefault(); api('POST', '/api/open-url', { url: src }).catch(() => {}); } });
    }
    return h('span', { title: src, text: src });
  }
  const T = {
    packages: {
      noun: ['package', 'packages'],
      cols: [['Package', '20%'], ['Ecosystem', '84px', 'eco'], ['Versions', '15%'], ['Advisory', ''], ['Status', '104px'], ['Added', '92px', 'added'], ['Source', '128px']],
      cells: (r) => [r.package, r.ecosystem, joinV(r.versions), r.advisory, statusCell(r.status), fmtDate(r.added), sourceCell(r.source)],
      text: (r) => [r.package, r.ecosystem, joinV(r.versions), r.advisory, r.source, r.status].join(' '),
    },
    hashes: {
      noun: ['hash', 'hashes'],
      cols: [['Name', '24%'], ['SHA-256', ''], ['Status', '104px'], ['Added', '92px', 'added'], ['Source', '128px']],
      cells: (r) => [r.name, { mono: true, v: r.sha256 }, statusCell(r.status), fmtDate(r.added), sourceCell(r.source)],
      text: (r) => [r.name, r.sha256, r.source, r.status].join(' '),
    },
    domains: {
      noun: ['domain', 'domains'],
      cols: [['Domain', ''], ['Status', '104px'], ['Added', '92px', 'added'], ['Source', '160px']],
      cells: (r) => [domainOf(r), statusCell(r.status), fmtDate(r.added), sourceCell(r.source)],
      text: (r) => [domainOf(r), r.source, r.status].join(' '),
    },
    yara: {
      noun: ['rule', 'rules'],
      cols: [['Rule', ''], ['Status', '104px'], ['Added', '92px', 'added'], ['Source', '160px']],
      cells: (r) => [r.name, statusCell(r.status), fmtDate(r.added), sourceCell(r.source)],
      text: (r) => [r.name, r.source, r.status].join(' '),
    },
  };
  const domainOf = (r) => (typeof r === 'string' ? r : r.domain || r.host || r.name || r.value || r.indicator || '');
  function statusCell(s) {
    return normStatus(s) === 'verified'
      ? { node: statusDot('green', 'Verified') }
      : { node: statusDot('orange', 'Unverified') };
  }
  const TABS = [['packages', 'Packages'], ['hashes', 'Hashes'], ['domains', 'Domains'], ['yara', 'Rules']];

  function mountIntel(ctx) {
    const search = h('input', { type: 'search', placeholder: 'Search', 'aria-label': 'Search threat intelligence', value: intel.q, autocomplete: 'off', spellcheck: 'false' });
    const clear = h('button', { class: 'clear', 'aria-label': 'Clear search', hidden: !intel.q, onclick: () => { search.value = ''; intel.q = ''; clear.hidden = true; draw(); search.focus(); } }, sym('xmark.circle.fill'));
    const update = h('button', { class: 'btn', text: 'Update Now' });
    setToolbar({ title: 'Threat Intel', rule: true, actions: [h('div', { class: 'search' }, sym('magnifyingglass', { class: 'lead' }), search, clear), update] });

    const seg = h('div', { class: 'segmented', role: 'tablist' });
    const summary = h('div', { class: 'summary grow' });
    const body = h('div', { class: 'table-view fill' }, loadingState());
    view.append(h('div', { class: 'filter-strip' }, seg, summary), body);
    let note = '', noteTimer = 0, error = '';

    function setNote(text) {
      note = text; clearTimeout(noteTimer);
      header();
      if (text) noteTimer = setTimeout(() => { note = ''; header(); }, 7000);
    }
    function header() {
      const d = intel.data;
      if (note) { summary.textContent = note; return; }
      if (!d) { summary.textContent = ''; return; }
      const c = (S.status && S.status.intel && S.status.intel.counts) || d.counts || {
        hashes: (d.hashes || []).length, packages: (d.packages || []).length, domains: (d.domains || []).length, yara: (d.yara || []).length,
      };
      const total = (c.hashes || 0) + (c.packages || 0) + (c.domains || 0) + (c.yara || 0);
      summary.textContent = num(total) + ' signatures' + (d.updated ? ' · Updated ' + relTime(d.updated) : '');
    }
    function drawSeg() {
      fill(seg, ...TABS.map(([id, label]) => h('button', {
        role: 'tab', 'aria-selected': String(intel.tab === id), text: label,
        onclick: () => { intel.tab = id; drawSeg(); draw(); },
      })));
    }

    let rendered = 0, rowsAll = [], io = null;
    function draw() {
      if (!ctx.alive()) return;
      if (io) io.disconnect();
      if (error) { fill(body, emptyState('exclamationmark.triangle.fill', 'Couldn’t load threat intelligence', error)); return; }
      const d = intel.data;
      if (!d) return;
      const T0 = T[intel.tab];
      let list = (d[intel.tab] || []).slice();
      const total = list.length;
      const q = intel.q.trim().toLowerCase();
      if (q) list = list.filter((r) => T0.text(typeof r === 'string' ? { domain: r } : r).toLowerCase().includes(q));
      const noun = T0.noun[list.length === 1 ? 0 : 1];
      const countText = q ? num(list.length) + ' of ' + num(total) + ' ' + T0.noun[1] : num(list.length) + ' ' + noun;
      if (!list.length) {
        fill(body, emptyState('magnifyingglass', q ? 'No results' : 'Nothing here yet', q ? 'No ' + T0.noun[1] + ' match “' + intel.q.trim() + '”.' : ''));
        return;
      }
      const cols = h('colgroup', null, T0.cols.map((c) => h('col', { style: c[1] ? { width: c[1] } : {}, class: c[2] || '' })));
      const tbody = h('tbody');
      const table = h('table', { class: 'table', 'data-cols': intel.tab },
        cols,
        h('thead', null, h('tr', null, T0.cols.map((c) => h('th', { class: c[2] || '', text: c[0] })))),
        tbody);
      rowsAll = list; rendered = 0;
      const sentinel = h('div', { style: { height: '1px' } });
      const wrap = h('div', { class: 'table-wrap' }, table, sentinel);
      function more() {
        const end = Math.min(rowsAll.length, rendered + 300);
        const frag = document.createDocumentFragment();
        for (let i = rendered; i < end; i++) {
          const r = typeof rowsAll[i] === 'string' ? { domain: rowsAll[i] } : rowsAll[i];
          const cells = T0.cells(r);
          frag.append(h('tr', null, cells.map((c, ci) => {
            const cls = [T0.cols[ci][2] || '', ci === 0 ? '' : ''].join(' ').trim();
            if (c && c.node) return h('td', { class: cls }, c.node);
            if (c && c.mono) return h('td', { class: 'mono ' + cls, title: c.v || '', text: c.v || '' });
            if (c && c.nodeType) return h('td', { class: cls }, c);
            return h('td', { class: cls, title: c || '', text: c == null || c === '' ? '—' : String(c) });
          })));
        }
        tbody.append(frag);
        rendered = end;
        if (rendered >= rowsAll.length && io) io.disconnect();
      }
      fill(body, wrap, h('div', { class: 'statusbar', text: countText }));
      more();
      io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting) && rendered < rowsAll.length) more(); }, { root: wrap, rootMargin: '400px' });
      io.observe(sentinel);
    }

    async function load() {
      try { intel.data = await api('GET', '/api/intel'); error = ''; } catch (e) { error = errText(e); }
      header(); draw();
    }
    search.addEventListener('input', () => { intel.q = search.value; clear.hidden = !search.value; draw(); });
    update.addEventListener('click', async () => {
      update.disabled = true; fill(update, spinner(14), 'Updating…');
      try {
        const r = await api('POST', '/api/update');
        await load();
        await loadStatus();
        setNote(r && typeof r.summary === 'string' && r.summary ? r.summary : r && r.ok === false ? 'The update didn’t complete.' : 'Threat intelligence is up to date.');
      } catch (e) { setNote('Update failed. ' + errText(e)); }
      update.disabled = false; fill(update, 'Update Now');
    });
    const onKey = (e) => { if (e.metaKey && e.key === 'f') { e.preventDefault(); search.focus(); search.select(); } };
    document.addEventListener('keydown', onKey);
    drawSeg();
    if (intel.data) { header(); draw(); }
    load();
    return () => { document.removeEventListener('keydown', onKey); clearTimeout(noteTimer); if (io) io.disconnect(); };
  }

  /* ───────── Agent ───────── */
  const askThread = [];
  function joinList(parts) {
    if (parts.length <= 1) return parts.join('');
    return parts.slice(0, -1).join(', ') + ' and ' + parts[parts.length - 1];
  }
  function humanizeActivity(a) {
    const ad = a.added || {}, parts = [];
    const solo = [ad.packages, ad.hashes, ad.domains].filter(Boolean).length === 1;
    if (ad.packages) parts.push(plural(ad.packages, (solo ? 'malicious ' : '') + 'npm package'));
    if (ad.hashes) parts.push(plural(ad.hashes, 'file hash', 'file hashes'));
    if (ad.domains) parts.push(plural(ad.domains, 'domain'));
    let s;
    if (parts.length) {
      s = 'Added ' + joinList(parts);
      if (a.actor === 'agent') s += ', pending verification';
    } else if (a.promoted) s = '';
    else if (a.message) s = cap(String(a.message).replace(/^intel:\s*/i, '').replace(/\s*\[[^\]]*\]\s*$/, ''));
    else s = 'Checked the threat feeds';
    if (a.promoted) s += (s ? ', promoted ' : 'Promoted ') + a.promoted + ' to verified';
    return s;
  }
  function diffRows(data) {
    let rows = Array.isArray(data) ? data : data && (data.rows || data.added || data.entries || data.items) || [];
    if (rows && !Array.isArray(rows) && typeof rows === 'object') {
      rows = Object.entries(rows).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => ({ _kind: k, _v: x })) : []));
    }
    return rows.map((r) => {
      if (r && r._v !== undefined) r = Object.assign({}, typeof r._v === 'object' ? r._v : { name: r._v }, { _kind: r._kind });
      if (typeof r === 'string') {
        const cells = r.split('|').map((c) => c.trim()).filter(Boolean);
        return { name: cells[0] || r, detail: cells.slice(1, 3).join(' · '), kind: '' };
      }
      if (Array.isArray(r)) return { name: String(r[0] || ''), detail: r.slice(1, 3).join(' · '), kind: '' };
      const kind = r._kind || r.type || r.table || (r.sha256 ? 'hash' : r.package ? 'package' : r.domain ? 'domain' : '');
      const name = r.package ? (r.ecosystem ? r.ecosystem + ' · ' : '') + r.package + (r.versions ? '@' + joinV(r.versions) : '')
        : r.name || r.domain || r.sha256 || r.value || r.line || '';
      return { name: String(name), detail: r.sha256 && r.name ? String(r.sha256).slice(0, 12) + '…' : '', kind: ({ packages: 'package', hashes: 'hash', domains: 'domain', yara: 'rule', rules: 'rule' })[String(kind)] || String(kind) };
    });
  }

  function mountAgent(ctx) {
    const feedsBtn = h('button', { class: 'btn', text: 'Check Feeds Now' });
    const scoutBtn = h('button', { class: 'btn', text: 'Research Now' });
    setToolbar({ title: 'Agent', actions: [feedsBtn, scoutBtn] });
    // A small glass orb replaces the sparkles glyph (kept underneath as the static fallback).
    const orbEl = h('div', { class: 'orb-3d', 'aria-hidden': 'true' }, sym('sparkles'));
    const orb = Motion.mount(orbEl, 'orb');
    const scroll = h('div', { class: 'page', style: { flex: '1', 'min-height': '0', overflow: 'auto' } }, loadingState());
    scroll.addEventListener('scroll', () => { toolbar.classList.toggle('rule', scroll.scrollTop > 0); });
    const thread = h('div', { class: 'thread', hidden: true });
    const input = h('input', { type: 'text', placeholder: 'Ask Vigil about your Mac or the threat list', 'aria-label': 'Ask Vigil', autocomplete: 'off', spellcheck: 'false' });
    const send = h('button', { class: 'send', 'aria-label': 'Send', disabled: true }, sym('arrow.up.circle.fill'));
    const composer = h('div', { class: 'composer-wrap' }, h('div', { class: 'composer' }, thread, h('div', { class: 'compose-field' }, input, send)));
    view.append(h('div', { class: 'fill', style: { display: 'flex', 'flex-direction': 'column' } }, scroll, composer));

    let data = null, error = '', pending = '', runErr = '', pollT = 0;
    const expanded = new Map();

    async function load() {
      try { data = await api('GET', '/api/agent'); error = ''; } catch (e) { error = errText(e); }
      draw();
      clearTimeout(pollT);
      if (data && data.running && ctx.alive()) pollT = setTimeout(load, 2500);
    }
    async function run(job, btn) {
      runErr = ''; pending = job;
      fill(btn, spinner(14), job === 'update' ? 'Checking…' : 'Researching…');
      draw();
      try { await api('POST', '/api/agent/run', { job }); }
      catch (e) { runErr = errText(e); pending = ''; }
      await load();
      pending = '';
      draw();
      loadStatus();
    }
    feedsBtn.addEventListener('click', () => run('update', feedsBtn));
    scoutBtn.addEventListener('click', () => run('scout', scoutBtn));

    function jobLabel(j) {
      const n = (j.name || j.id || '').toString();
      if (/scout|research/i.test(n)) return 'Research';
      if (/update|feed|intel/i.test(n)) return 'Threat feeds';
      return cap(n);
    }
    function draw() {
      if (!ctx.alive()) return;
      const busy = !!(data && data.running) || !!pending;
      orb.setState({ running: !!(data && data.running) });
      feedsBtn.disabled = busy; scoutBtn.disabled = busy;
      if (pending !== 'update') fill(feedsBtn, 'Check Feeds Now');
      if (pending !== 'scout') fill(scoutBtn, 'Research Now');
      if (!data) { fill(scroll, error ? h('div', { class: 'col wide' }, errorBanner(error, load)) : loadingState()); return; }
      const provider = data.provider ? ({ openrouter: 'OpenRouter' }[data.provider] || (data.provider === data.provider.toLowerCase() ? cap(data.provider) : data.provider)) : 'Hermes';
      const idGroup = h('div', { class: 'group' },
        h('div', { class: 'row agent-id' },
          h('div', { class: 'avatar' }, orbEl),
          h('div', { class: 'grow' }, h('div', { class: 'row-title', style: { 'font-weight': '600' }, text: 'Vigil Agent' }), h('div', { class: 'row-sub', text: provider + (data.model ? ' · ' + data.model : '') })),
          h('div', { class: 'row-value' }, busy ? [spinner(14), h('span', { text: 'Running' })] : [h('span', { class: 'dot grey' }), h('span', { text: 'Idle' })])),
        (data.jobs || []).map((j) => h('div', { class: 'row job' },
          h('div', { class: 'grow' },
            h('div', { class: 'row-title', text: jobLabel(j) }),
            h('div', { class: 'row-sub', text: [humanSchedule(j.schedule), j.last_run ? 'Last run ' + relTime(j.last_run) + (j.last_status && !/^(ok|success)$/i.test(j.last_status) ? ' (' + j.last_status + ')' : '') : 'Hasn’t run yet'].filter(Boolean).join(' · ') })),
          h('div', { class: 'row-value', text: j.next_run ? 'Next run ' + relTime(j.next_run) : '' }))));
      const act = data.activity || [];
      const tl = h('div', { class: 'group timeline' });
      if (!act.length) tl.append(h('div', { class: 'list-empty', text: 'No activity yet.' }));
      act.forEach((a) => tl.append(timelineRow(a)));
      fill(scroll, h('div', { class: 'col wide' },
        runErr ? inlineError(runErr) : null,
        idGroup,
        h('div', { class: 'group-title', text: 'Activity' }), tl));
    }
    function timelineRow(a) {
      const head = h('button', { class: 'tl-main tl-head', 'aria-expanded': String(!!expanded.get(a.commit)) },
        h('span', { class: 'tl-glyph' }, sym(a.actor === 'agent' ? 'sparkles' : 'antenna.radiowaves.left.and.right')),
        h('div', { class: 'grow' },
          h('div', { class: 'row-title', text: humanizeActivity(a) }),
          h('div', { class: 'row-sub', text: (a.actor === 'agent' ? 'Agent research' : 'Feeds') + ' · ' + relTime(a.at) })),
        sym('chevron.right', { class: 'chev' }));
      const body = h('div', { class: 'tl-body' + (expanded.get(a.commit) ? ' open' : '') });
      let loaded = false;
      async function fill() {
        if (loaded) return; loaded = true;
        fill(body, h('div', { class: 'diff' }, h('div', { class: 'diff-empty' }, 'Loading…')));
        try {
          const rows = diffRows(await api('GET', '/api/agent/activity/' + encodeURIComponent(a.commit)));
          fill(body, h('div', { class: 'diff' }, rows.length
            ? rows.slice(0, 200).map((r) => h('div', { class: 'diff-row' }, h('span', { class: 'plus', text: '+' }), h('span', { class: 'name', title: r.name, text: r.name }), r.detail ? h('span', { class: 'kind', text: r.detail }) : null, r.kind ? h('span', { class: 'kind', text: r.kind }) : null))
            : h('div', { class: 'diff-empty', text: 'No entries were added in this run.' })));
        } catch (e) { loaded = false; fill(body, h('div', { class: 'diff' }, h('div', { class: 'diff-empty red-text', text: 'Couldn’t load the entries. ' + errText(e) }))); }
      }
      head.addEventListener('click', () => {
        const open = !expanded.get(a.commit);
        expanded.set(a.commit, open);
        head.setAttribute('aria-expanded', String(open));
        body.classList.toggle('open', open);
        if (open) fill();
      });
      if (expanded.get(a.commit)) fill();
      return h('div', { class: 'row' }, head, body);
    }

    // Ask Vigil
    function drawThread() {
      thread.hidden = !askThread.length;
      fill(thread, ...askThread.map((t) => h('div', { class: 'turn' },
        h('div', { class: 'q', text: t.q }),
        t.loading ? h('div', { class: 'a loading' }, spinner(14), 'Thinking…')
          : h('div', { class: 'a' + (t.error ? ' error' : ''), text: t.a }))));
      thread.scrollTop = thread.scrollHeight;
    }
    async function ask() {
      const q = input.value.trim();
      if (!q || askThread.some((t) => t.loading)) return;
      input.value = ''; send.disabled = true;
      const turn = { q, loading: true };
      askThread.push(turn); drawThread();
      try { const r = await api('POST', '/api/agent/ask', { question: q }); turn.a = (r && r.answer) || 'No answer was returned.'; }
      catch (e) { turn.error = true; turn.a = 'Vigil couldn’t answer that. ' + errText(e); }
      turn.loading = false; drawThread();
    }
    input.addEventListener('input', () => { send.disabled = !input.value.trim(); });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); ask(); } });
    send.addEventListener('click', ask);
    drawThread();
    load();
    return () => { clearTimeout(pollT); orb.destroy(); };
  }

  /* ───────── Settings ───────── */
  function mountSettings(ctx) {
    setToolbar({ title: 'Settings' });
    const root = h('div', { class: 'page' }, loadingState());
    view.append(root);
    let cfg = null, agent = null, error = '', defsBusy = false, defsOut = null, defsNote = '';
    const sel = { watched: null, exclusions: null };

    async function load() {
      try {
        const [c, a] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/agent').catch(() => null)]);
        cfg = c; agent = a; error = '';
      } catch (e) { error = errText(e); }
      draw();
      loadStatus();
    }
    async function save(patch) {
      const prev = cfg;
      cfg = Object.assign({}, cfg, patch);
      error = ''; draw();
      try { cfg = Object.assign({}, cfg, (await api('POST', '/api/settings', cfg)) || {}); loadStatus(); }
      catch (e) { cfg = prev; error = 'Couldn’t save that change. ' + errText(e); }
      draw();
    }
    function toggleRow(title, sub, key) {
      const sw = h('button', { class: 'switch', role: 'switch', 'aria-checked': String(!!cfg[key]), 'aria-label': title });
      sw.addEventListener('click', () => save({ [key]: !cfg[key] }));
      return h('div', { class: 'row' }, h('div', { class: 'grow' }, h('div', { class: 'row-title', text: title }), sub ? h('div', { class: 'row-sub', text: sub }) : null), sw);
    }
    async function addPath(key) {
      try {
        const r = await api('POST', '/api/choose');
        if (r && r.path && !(cfg[key] || []).includes(r.path)) save({ [key]: (cfg[key] || []).concat(r.path) });
      } catch (e) { error = errText(e); draw(); }
    }
    function listGroup(key, empty) {
      const items = cfg[key] || [];
      const rows = items.map((p) => h('div', { class: 'row compact path-row', 'aria-selected': String(sel[key] === p), onclick: () => { sel[key] = sel[key] === p ? null : p; draw(); } },
        h('span', { class: 'row-lead' }, sym('folder', { size: 16 })),
        midText(h('span', { class: 'grow mid', style: { 'font-family': 'var(--font)', 'font-size': '13px' } }), tilde(p))));
      const minus = h('button', { class: 'btn', 'aria-label': 'Remove', title: 'Remove', disabled: !sel[key] || !items.includes(sel[key]) }, sym('minus'));
      minus.addEventListener('click', () => { const p = sel[key]; sel[key] = null; save({ [key]: items.filter((x) => x !== p) }); });
      const plus = h('button', { class: 'btn', 'aria-label': 'Add', title: 'Add', onclick: () => addPath(key) }, sym('plus'));
      return h('div', { class: 'group' }, rows.length ? rows : h('div', { class: 'list-empty', text: empty }), h('div', { class: 'list-bar' }, plus, minus));
    }
    async function updateDefs() {
      defsBusy = true; defsOut = null; defsNote = ''; draw();
      try {
        const r = await api('POST', '/api/definitions/update');
        if (r && r.ok === false) defsOut = r.output || 'freshclam didn’t finish.';
        else defsNote = 'Just now';
        await loadStatus();
      } catch (e) { defsOut = errText(e); }
      defsBusy = false; draw();
    }

    function draw() {
      if (!ctx.alive()) return;
      if (!cfg) { fill(root, error ? h('div', { class: 'col' }, errorBanner(error, load)) : loadingState()); return; }
      const st = S.status || {};
      const jobs = (agent && agent.jobs) || [];
      const jobLine = (re, label) => { const j = jobs.find((x) => re.test(String(x.name || x.id))); return j ? h('div', { class: 'row' }, h('span', { class: 'row-title grow', text: label }), h('span', { class: 'row-value', text: humanSchedule(j.schedule) })) : null; };
      const intelPath = (cfg.intel_path) || (st.intel && st.intel.path) || '';
      const defsBtn = h('button', { class: 'btn', disabled: defsBusy || !st.clamscan && st.clamscan !== undefined }, defsBusy ? [spinner(14), 'Updating…'] : 'Update Definitions');
      defsBtn.addEventListener('click', updateDefs);
      fill(root, h('div', { class: 'col' },
        error ? h('div', { style: { 'margin-bottom': '12px' } }, errorBanner(error)) : null,
        h('div', { class: 'group' },
          toggleRow('Real-time protection', 'Scan new and changed files in watched folders.', 'realtime'),
          toggleRow('Notifications', 'Notify me when a threat is found.', 'notifications')),
        h('div', { class: 'group-title', text: 'Watched Folders' }),
        listGroup('watched', 'No watched folders'),
        h('div', { class: 'group-title', text: 'Exclusions' }),
        listGroup('exclusions', 'No exclusions'),
        h('div', { class: 'group-title', text: 'Virus Definitions' }),
        h('div', { class: 'group' },
          h('div', { class: 'row' }, h('span', { class: 'row-title grow', text: 'ClamAV' }), h('span', { class: 'row-value', text: st.clamscan === false ? 'Not installed' : st.clamav_version || '—' })),
          h('div', { class: 'row' }, h('span', { class: 'row-title grow', text: 'Last updated' }), h('span', { class: 'row-value', text: defsNote || (st.sigs_date ? fmtSigs(st.sigs_date) : '—') }), defsBtn),
          defsOut ? h('pre', { class: 'output', text: defsOut.trim() }) : null),
        h('div', { class: 'group-title', text: 'Threat Intelligence' }),
        h('div', { class: 'group' },
          intelPath ? h('div', { class: 'row' }, h('span', { class: 'row-title', text: 'File' }), midText(h('span', { class: 'grow mid secondary', style: { 'text-align': 'right' } }), tilde(intelPath))) : null,
          h('div', { class: 'row' }, h('span', { class: 'row-title grow', text: 'Signatures' }), h('span', { class: 'row-value', text: st.intel && st.intel.counts ? num(sigTotal(st)) : '—' })),
          jobLine(/update|feed|intel/i, 'Feed updates'),
          jobLine(/scout|research/i, 'Agent research'))));
      refitAll();
    }
    function fmtSigs(s) { const t = Date.parse(s); return isNaN(t) ? String(s) : fmtDateTime(new Date(t).toISOString()); }
    ctx.on('status', draw);
    load();
  }

  /* ───────── Screens table and boot ───────── */
  const SCREENS = {
    overview: { mount: mountOverview },
    scan: { mount: mountScan },
    quarantine: { mount: mountQuarantine },
    history: { mount: (ctx, arg) => (arg ? mountHistoryDetail(ctx, decodeURIComponent(arg)) : mountHistory(ctx)) },
    intel: { mount: mountIntel },
    agent: { mount: mountAgent },
    settings: { mount: mountSettings },
  };

  buildNav();
  ['shield.lefthalf.filled', 'magnifyingglass', 'archivebox', 'clock.arrow.circlepath', 'antenna.radiowaves.left.and.right', 'sparkles', 'gearshape', 'chevron.right', 'checkmark.circle.fill', 'exclamationmark.triangle.fill', 'xmark.octagon.fill']
    .forEach((n) => { new Image().src = '/assets/sym/' + n + '.png'; });
  route();
  loadStatus();
  pollOnce();
  setInterval(loadStatus, 15000);
})();
