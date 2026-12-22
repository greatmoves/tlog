'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const enc = encodeURIComponent;
  const FONT = '"DejaVu Sans Mono", "Ubuntu Mono", Menlo, Consolas, "Liberation Mono", monospace';
  const UI_FONT = '-apple-system, "Segoe UI", Ubuntu, Cantarell, sans-serif';

  const state = {
    csrf: null, user: null, mustChange: false,
    sessions: [], sid: null, header: null, cfg: null, builtins: [],
    items: [], offset: 0, matched: 0, cmdId: null, rec: null,
    mode: 'token', showOriginal: false, titleDirty: false, seq: 0, hideMarker: false, lastEdits: null,
  };
  try { state.hideMarker = localStorage.getItem('tlog.hideMarker') === '1'; } catch (_) { /* private mode */ }
  let term = null;

  // ------------------------------------------------------------------ themes
  const ansi = (a) => ({
    black: a[0], red: a[1], green: a[2], yellow: a[3], blue: a[4], magenta: a[5], cyan: a[6], white: a[7],
    brightBlack: a[8], brightRed: a[9], brightGreen: a[10], brightYellow: a[11],
    brightBlue: a[12], brightMagenta: a[13], brightCyan: a[14], brightWhite: a[15],
  });
  const THEMES = {
    kali: { name: 'Kali (dark)', bg: '#0f111a', fg: '#e0e0e0', ansi: ['#000000', '#cd3131', '#0dbc79', '#e5e510', '#2472c8', '#bc3fbc', '#11a8cd', '#e5e5e5', '#666666', '#f14c4c', '#23d18b', '#f5f543', '#3b8eea', '#d670d6', '#29b8db', '#ffffff'] },
    ubuntu: { name: 'Ubuntu (aubergine)', bg: '#300a24', fg: '#eeeeec', ansi: ['#2e3436', '#cc0000', '#4e9a06', '#c4a000', '#3465a4', '#75507b', '#06989a', '#d3d7cf', '#555753', '#ef2929', '#8ae234', '#fce94f', '#729fcf', '#ad7fa8', '#34e2e2', '#eeeeec'] },
    macdark: { name: 'macOS Pro (dark)', bg: '#000000', fg: '#f2f2f2', ansi: ['#000000', '#c23621', '#25bc24', '#adad27', '#492ee1', '#d338d3', '#33bbc8', '#cbcccd', '#818383', '#fc391f', '#31e722', '#eaec23', '#5833ff', '#f935f8', '#14f0f0', '#e9ebeb'] },
    maclight: { name: 'macOS Basic (light)', bg: '#ffffff', fg: '#000000', ansi: ['#000000', '#990000', '#00a600', '#999900', '#0000b2', '#b200b2', '#00a6b2', '#bfbfbf', '#666666', '#e50000', '#00d900', '#e5e500', '#0000ff', '#e500e5', '#00e5e5', '#e5e5e5'] },
    solar: { name: 'Solarized dark', bg: '#002b36', fg: '#839496', ansi: ['#073642', '#dc322f', '#859900', '#b58900', '#268bd2', '#d33682', '#2aa198', '#eee8d5', '#002b36', '#cb4b16', '#586e75', '#657b83', '#839496', '#6c71c4', '#93a1a1', '#fdf6e3'] },
  };
  const xtermTheme = (t) => Object.assign({
    background: t.bg, foreground: t.fg, cursor: t.fg,
    selectionBackground: 'rgba(76,194,255,0.35)',
  }, ansi(t.ansi));

  // ------------------------------------------------------------------ helpers
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  let toastTimer = null;
  function toast(msg, bad) {
    const t = $('toast');
    t.textContent = msg;
    t.className = 'toast' + (bad ? ' bad' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add('hidden'), bad ? 6000 : 2800);
  }
  async function api(method, path, body, o = {}) {
    const opt = { method, credentials: 'same-origin', headers: {} };
    if (method !== 'GET') {
      opt.headers['Content-Type'] = 'application/json';
      if (state.csrf) opt.headers['X-CSRF-Token'] = state.csrf;
      opt.body = JSON.stringify(body || {});
    }
    const r = await fetch(path, opt);
    let j = null;
    try { j = await r.json(); } catch (_) { /* no body */ }
    if (r.status === 401 && !o.quiet) {
      showLogin('Session expired - please sign in again.');
      throw new Error('unauthorized');
    }
    if (!r.ok) {
      const e = new Error((j && j.error) || ('HTTP ' + r.status));
      e.status = r.status;
      throw e;
    }
    return j;
  }
  const sapi = (suffix) => `/api/sessions/${enc(state.sid)}${suffix}`;
  const clamp = (n, a, b) => Math.max(a, Math.min(b, n));

  // ------------------------------------------------------------------ auth
  function applyMode() {
    const link = state.mode === 'token';
    $('loginFields').classList.toggle('hidden', link);
    $('loginBtn').classList.toggle('hidden', link);
    $('tokenMsg').classList.toggle('hidden', !link);
    $('accountBtn').classList.toggle('hidden', link);
  }
  function showLogin(msg) {
    applyMode();
    $('app').classList.add('hidden');
    $('login').classList.remove('hidden');
    $('loginErr').textContent = msg || '';
    $('loginPass').value = '';
    // do not leave sensitive data sitting in the DOM / canvas after logout
    $('list').textContent = '';
    state.rec = null; state.items = []; state.sid = null;
    if (term) term.reset();
    if ($('pwDialog').open) $('pwDialog').close();
    if (state.mode !== 'token') ($('loginUser').value ? $('loginPass') : $('loginUser')).focus();
  }
  async function doLogin() {
    $('loginErr').textContent = '';
    $('loginBtn').disabled = true;
    try {
      const me = await api('POST', '/api/login',
        { username: $('loginUser').value.trim(), password: $('loginPass').value }, { quiet: true });
      onLoggedIn(me);
    } catch (e) {
      $('loginErr').textContent = e.message;
      $('loginPass').value = '';
    } finally {
      $('loginBtn').disabled = false;
    }
  }
  function updateBanner() { $('banner').classList.toggle('hidden', !state.mustChange); }
  async function onLoggedIn(me) {
    state.csrf = me.csrf; state.user = me.user; state.mustChange = !!me.must_change;
    $('login').classList.add('hidden');
    $('app').classList.remove('hidden');
    $('userLabel').textContent = me.user;
    updateBanner();
    initTerm();
    try {
      state.builtins = await api('GET', '/api/builtins');
      await loadSessions();
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
    if (state.mustChange) openPwDialog(true);
  }
  function openPwDialog(forced) {
    $('pwUser').value = state.user || '';
    ['pwCur', 'pwNew', 'pwNew2'].forEach((i) => { $(i).value = ''; });
    $('pwErr').textContent = '';
    $('pwForced').classList.toggle('hidden', !forced);
    $('pwTitle').textContent = forced ? 'Change the default password' : 'Change password';
    $('pwLater').textContent = forced ? 'Remind me later' : 'Cancel';
    if (!$('pwDialog').open) $('pwDialog').showModal();
    $('pwCur').focus();
  }
  async function savePw() {
    const n1 = $('pwNew').value, n2 = $('pwNew2').value;
    if (n1 !== n2) { $('pwErr').textContent = 'New passwords do not match.'; return; }
    try {
      const r = await api('POST', '/api/password',
        { current: $('pwCur').value, new_password: n1, new_username: $('pwUser').value.trim() });
      state.user = r.user; state.mustChange = false;
      $('userLabel').textContent = r.user;
      updateBanner();
      $('pwDialog').close();
      toast('Credentials updated.');
    } catch (e) {
      if (e.message !== 'unauthorized') $('pwErr').textContent = e.message;
    }
  }

  // ------------------------------------------------------------------ terminal
  function initTerm() {
    if (term) return;
    term = new Terminal({
      cols: 100, rows: 10, scrollback: 0, disableStdin: true, cursorBlink: false,
      allowProposedApi: true, fontFamily: FONT, fontSize: 14, convertEol: false,
      theme: xtermTheme(THEMES.kali),
    });
    term.open($('term'));
    if (location.hash === '#debug') window.__term = term;   // test hook only
    try { term.loadAddon(new CanvasAddon.CanvasAddon()); }
    catch (e) { console.warn('canvas renderer unavailable; PNG export disabled', e); }
    const sel = $('themeSel');
    Object.keys(THEMES).forEach((k) => { const o = el('option', '', THEMES[k].name); o.value = k; sel.appendChild(o); });
    applyTheme();
  }
  function applyTheme() {
    const t = THEMES[$('themeSel').value] || THEMES.kali;
    term.options.theme = xtermTheme(t);
    $('term').style.background = t.bg;
    term.options.fontSize = clamp(parseInt($('fontSize').value, 10) || 14, 9, 28);
  }
  const termWrite = (data) => new Promise((res) => term.write(data, res));
  function bufferText() {
    const b = term.buffer.active, out = [];
    for (let y = 0; y < b.length; y++) {
      const l = b.getLine(y);
      if (!l) continue;
      const t = l.translateToString(true);
      if (l.isWrapped && out.length) out[out.length - 1] += t; else out.push(t);
    }
    return out.join('\n');
  }

  // Turn a terminal cell into an SGR escape (so the redrawn screen keeps its colours).
  function sgrOf(c) {
    const p = [];
    if (c.isBold()) p.push(1);
    if (c.isDim()) p.push(2);
    if (c.isItalic()) p.push(3);
    if (c.isUnderline()) p.push(4);
    if (c.isBlink()) p.push(5);
    if (c.isInverse()) p.push(7);
    if (c.isInvisible()) p.push(8);
    if (c.isStrikethrough()) p.push(9);
    if (!c.isFgDefault()) {
      const v = c.getFgColor();
      if (c.isFgRGB()) p.push(`38;2;${(v >> 16) & 255};${(v >> 8) & 255};${v & 255}`);
      else if (c.isFgPalette()) p.push(`38;5;${v}`);
    }
    if (!c.isBgDefault()) {
      const v = c.getBgColor();
      if (c.isBgRGB()) p.push(`48;2;${(v >> 16) & 255};${(v >> 8) & 255};${v & 255}`);
      else if (c.isBgPalette()) p.push(`48;5;${v}`);
    }
    return p.length ? `\x1b[${p.join(';')}m` : '';
  }

  // Read the FINISHED screen (after all cursor movement / backspaces / redraws have happened)
  // as logical lines of code points + per-character attributes. Wrapped rows are joined, so a
  // secret that wraps across two rows is still one contiguous string.
  function captureScreen() {
    const b = term.buffer.active, cols = term.cols;
    const T = [], A = [], cellIdx = [];
    for (let y = 0; y < b.length; y++) {
      const line = b.getLine(y);
      if (!line) continue;
      const next = y + 1 < b.length ? b.getLine(y + 1) : null;
      const wrapsOn = !!(next && next.isWrapped);
      let limit = cols;
      if (!wrapsOn) {
        while (limit > 0) {
          const c = line.getCell(limit - 1);
          const ch = c ? c.getChars() : '';
          if (c && (ch === '' || ch === ' ') && c.isBgDefault() && !c.isInverse() && !c.isUnderline()) limit--;
          else break;
        }
      }
      const rowMap = new Array(cols);
      for (let x = 0; x < cols; x++) {
        if (x >= limit) { rowMap[x] = T.length; continue; }
        const c = line.getCell(x);
        if (!c || c.getWidth() === 0) { rowMap[x] = Math.max(0, T.length - 1); continue; }
        rowMap[x] = T.length;
        const attr = sgrOf(c);
        for (const cp of Array.from(c.getChars() || ' ')) { T.push(cp); A.push(attr); }
      }
      cellIdx[y] = rowMap;
      if (!wrapsOn) { T.push('\n'); A.push(''); }
    }
    while (T.length && T[T.length - 1] === '\n') { T.pop(); A.pop(); }
    return { T, A, cellIdx, text: T.join('') };
  }

  // Apply the server's [start, end, replacement] edits and serialise back to a clean stream.
  function applyEdits(cap, edits) {
    const T = cap.T.slice(), A = cap.A.slice(), M = cap.T.map((_, i) => i);
    for (let i = edits.length - 1; i >= 0; i--) {
      const [s, e, repl] = edits[i];
      const attr = (s < T.length && T[s] !== '\n') ? A[s] : '';
      const cps = Array.from(repl);
      T.splice(s, e - s, ...cps);
      A.splice(s, e - s, ...cps.map((ch) => (ch === '\n' ? '' : attr)));
      M.splice(s, e - s, ...cps.map(() => s));
    }
    let out = '', cur = '';
    for (let i = 0; i < T.length; i++) {
      const ch = T[i];
      if (ch === '\n') { out += (cur ? '\x1b[0m' : '') + '\r\n'; cur = ''; continue; }
      if (A[i] !== cur) { out += '\x1b[0m' + A[i]; cur = A[i]; }
      out += ch;
    }
    return { stream: out + '\x1b[0m', map: M, T };
  }

  async function writeAndFit(data, cols) {
    const est = Math.min(3000, data.split('\n').reduce((n, l) => n + Math.max(1, Math.ceil(l.length / cols)), 0) + 4);
    term.reset();
    term.resize(cols, est);
    await termWrite(data + '\x1b[?25l\x1b[H');
    const b = term.buffer.active;
    let last = 0;
    for (let y = b.length - 1; y >= 0; y--) {
      const l = b.getLine(y);
      if (l && l.translateToString(true).trim() !== '') { last = y; break; }
    }
    term.resize(cols, Math.max(1, last + 1));
  }

  async function renderTerminal() {
    const rec = state.rec;
    if (!rec) return;
    const mySeq = ++state.seq;
    $('empty').classList.add('hidden');
    $('termWrap').classList.remove('hidden');
    applyTheme();

    const cols = clamp(parseInt($('cols').value, 10) || rec.cols || 100, 20, 300);
    $('cols').placeholder = String(rec.cols || 100);

    // optional line window over the output (limits very long outputs)
    const MAXL = 1200;
    const out = rec.output || '';
    const lines = out.split('\n');
    const total = lines.length - (out.endsWith('\n') ? 1 : 0);
    const from = Math.max(1, parseInt($('lineFrom').value, 10) || 1);
    let to = parseInt($('lineTo').value, 10) || 0;
    if (!to) to = Math.min(total, from - 1 + MAXL);
    to = Math.min(to, total, from - 1 + MAXL * 2);
    let shown = lines.slice(from - 1, to).join('\n');
    if (shown && !shown.endsWith('\n')) shown += '\n';

    const notes = [];
    if (rec.interactive) notes.push('Full-screen program (editor/pager): its output was not stored, only the command line.');
    if (rec.incomplete) notes.push('This command was cut off when the recording stopped (terminal closed or tlog killed); its output may be incomplete.');
    if (rec.truncated) notes.push('This command produced a lot of output; tlog kept the beginning and end only.');
    if (total > to || from > 1) notes.push(`Showing output lines ${from}-${to} of ${total}. Use the "lines" fields to choose a window.`);
    const nb = $('notice');
    nb.textContent = notes.join(' ');
    nb.classList.toggle('hidden', notes.length === 0);

    // Pass 1: let the terminal draw the command exactly as it looked (cursor moves, backspaces,
    // redraws all resolve). The canvas is hidden meanwhile so unredacted text is never shown.
    const needProcess = state.hideMarker || !state.showOriginal;
    $('term').style.visibility = needProcess ? 'hidden' : 'visible';
    await writeAndFit((rec.prompt || '') + shown, cols);
    if (mySeq !== state.seq) return;

    // Pass 2: redact / strip the marker on the finished screen, then redraw it.
    state.lastEdits = { redactions: 0, stripped: 0, groups: [] };
    state.screen = null;
    if (needProcess) {
      try {
        const cap = captureScreen();
        const r = await api('POST', sapi('/screen'), {
          text: cap.text, redact: !state.showOriginal, strip_marker: state.hideMarker,
          mode: $('modeSel').value,
        });
        if (mySeq !== state.seq) return;
        let map = null, expect = cap.text;
        if (r.edits.length) {
          const res = applyEdits(cap, r.edits);
          await writeAndFit(res.stream, cols);
          map = res.map; expect = res.T.join('');
        }
        if (mySeq !== state.seq) return;
        const fin = captureScreen();
        state.screen = { text: cap.text, map, cellIdx: fin.cellIdx, ok: fin.text === expect };
        state.lastEdits = r;
      } catch (e) {
        // fail closed: never show the unredacted screen if redaction could not be applied
        if (mySeq === state.seq) {
          term.reset();
          nb.textContent = 'Redaction failed (' + e.message + '); nothing is shown.';
          nb.classList.remove('hidden');
        }
        return;
      }
      if (mySeq !== state.seq) return;
      $('term').style.visibility = 'visible';
    } else {
      const fin = captureScreen();
      state.screen = { text: fin.text, map: null, cellIdx: fin.cellIdx, ok: true };
    }
    renderGroups(state.lastEdits.groups);
    updateBadge();
    runCoverage(mySeq);
  }

  async function applyCfg(cfg) {
    state.cfg = cfg;
    renderRules();
    await loadList(true);
    if (state.cmdId !== null) await openCommand(state.cmdId);
  }
  async function setInstances(spans, action) {
    if (!state.screen) return;
    try {
      await applyCfg(await api('POST', sapi('/instance'), { text: state.screen.text, spans, action }));
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
  }
  // Panel listing every secret value that occurs more than once on this screen, so each
  // occurrence can be redacted or left visible on its own (e.g. username == password).
  function renderGroups(groups) {
    const box = $('groups');
    box.textContent = '';
    if (state.showOriginal) { box.textContent = 'Original view: nothing is redacted.'; return; }
    if (!groups || !groups.length) { box.textContent = 'No repeated secret values on this screen.'; return; }
    groups.forEach((g) => {
      const wrap = el('div', 'grp');
      const n = g.instances.filter((i) => i.redacted).length;
      const head = el('label', 'grp-head');
      const all = el('input'); all.type = 'checkbox';
      all.checked = n === g.instances.length; all.indeterminate = n > 0 && n < g.instances.length;
      all.addEventListener('change', () => setInstances(g.instances.map((i) => [i.s, i.e]), all.checked ? 'unkeep' : 'keep'));
      head.appendChild(all);
      head.appendChild(document.createTextNode(` ${g.label}: same value ${g.count}x - redact all instances`));
      wrap.appendChild(head);
      g.instances.forEach((i) => {
        const row = el('label', 'inst');
        const cb = el('input'); cb.type = 'checkbox'; cb.checked = i.redacted;
        cb.addEventListener('change', () => setInstances([[i.s, i.e]], cb.checked ? 'unkeep' : 'keep'));
        row.appendChild(cb);
        row.appendChild(el('span', 'ctx', i.ctx));
        wrap.appendChild(row);
      });
      if (g.count > g.instances.length) wrap.appendChild(el('div', 'muted tiny', `(+${g.count - g.instances.length} more not listed)`));
      box.appendChild(wrap);
    });
  }
  // Map the mouse selection in the terminal back to a span of the ORIGINAL screen text.
  function selectionSpan() {
    const scr = state.screen;
    const raw = term ? term.getSelection() : '';
    const pos = term ? term.getSelectionPosition() : null;
    const value = raw.replace(/^\s+|\s+$/g, '');
    if (!value || !pos) return { error: 'Select the text to hide in the terminal first (drag with the mouse).' };
    if (!scr || !scr.ok) return { error: 'Cannot locate this selection on the screen; use "Redact all matches" instead.' };
    const row = scr.cellIdx[pos.start.y];
    if (!row || row[pos.start.x] === undefined) return { error: 'Cannot locate this selection; try selecting again.' };
    const T = Array.from(scr.text), v = Array.from(value);
    let os = scr.map ? scr.map[row[pos.start.x]] : row[pos.start.x];
    while (os < T.length && /\s/.test(T[os]) && !/\s/.test(v[0])) os++;
    if (T.slice(os, os + v.length).join('') !== value) {
      return { error: 'That selection includes redacted or edited text. Select plain visible text only.' };
    }
    return { span: [os, os + v.length], value };
  }

  function updateBadge() {
    const b = $('viewBadge'), e = state.lastEdits || { redactions: 0 };
    if (state.showOriginal) { b.textContent = 'ORIGINAL - unredacted'; b.className = 'badge warn'; }
    else if (e.redactions > 0) {
      b.textContent = `redacted view - ${e.redactions} item${e.redactions === 1 ? '' : 's'} hidden`;
      b.className = 'badge ok';
    } else { b.textContent = 'redacted view - nothing matched'; b.className = 'badge'; }
  }
  async function runCoverage(mySeq) {
    const box = $('coverage');
    if (state.showOriginal) {
      box.className = 'coverage muted'; box.textContent = 'Original view: nothing is redacted.'; return;
    }
    try {
      const r = await api('POST', sapi('/check'), { text: bufferText() });
      if (mySeq !== undefined && mySeq !== state.seq) return;
      if (r.remaining === 0) {
        box.className = 'coverage ok';
        box.textContent = 'Check passed: no known secret patterns visible in this screen.';
      } else {
        box.className = 'coverage bad';
        const parts = Object.entries(r.by_label).map(([k, v]) => `${k} x${v}`).join(', ');
        box.textContent = `Warning: ${r.remaining} possible secret(s) still visible (${parts}). Select them and use "Redact this one only" or "Redact all matches".`;
      }
    } catch (e) { if (e.message !== 'unauthorized') { box.className = 'coverage muted'; box.textContent = 'Check unavailable.'; } }
  }

  // ------------------------------------------------------------------ sessions & list
  async function loadSessions(keep) {
    state.sessions = await api('GET', '/api/sessions');
    const sel = $('sessionSel');
    sel.textContent = '';
    if (!state.sessions.length) {
      sel.appendChild(el('option', '', 'no sessions found'));
      $('list').textContent = '';
      $('count').textContent = '';
      $('empty').classList.remove('hidden'); $('termWrap').classList.add('hidden');
      $('empty').textContent = 'No sessions yet. Record one with: tlog start';
      return;
    }
    state.sessions.forEach((s) => {
      const label = `${s.name} - ${(s.start || '').slice(0, 16).replace('T', ' ')} - ${s.commands} cmds${{ recording: ' (recording)', interrupted: ' (INTERRUPTED)', unknown: ' (no end marker)' }[s.status] || ''}`;
      const o = el('option', '', label); o.value = s.id; sel.appendChild(o);
    });
    const want = keep && state.sessions.some((s) => s.id === keep) ? keep : state.sessions[0].id;
    sel.value = want;
    await selectSession(want);
  }
  async function selectSession(id) {
    state.sid = id; state.cmdId = null; state.rec = null; state.titleDirty = false;
    $('empty').textContent = 'Select a command on the left.';
    $('empty').classList.remove('hidden'); $('termWrap').classList.add('hidden');
    $('integrity').textContent = 'integrity: checking...'; $('integrity').className = 'badge';
    try {
      const [info, cfg] = await Promise.all([api('GET', sapi('/info')), api('GET', sapi('/redactions'))]);
      state.header = info.header; state.cfg = cfg; state.status = info.status;
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); return; }
    updateStatus();
    $('modeSel').value = state.cfg.mode;
    $('propChk').checked = state.cfg.propagate !== false;
    $('propMin').value = state.cfg.propagate_min || 4;
    renderRules();
    api('GET', sapi('/verify')).then((v) => {
      const b = $('integrity');
      if (v.ok) {
        b.textContent = `integrity OK (${v.records} records)` + (v.warning ? ' - ' + v.warning : '');
        b.className = 'badge ' + (v.warning ? 'warn' : 'ok'); b.title = 'head hash ' + v.head;
      }
      else { b.textContent = 'INTEGRITY FAILED: ' + v.error; b.className = 'badge bad'; }
    }).catch(() => {});
    await loadList(true);
    if (state.items.length) openCommand(state.items[0].id);
  }

  function updateStatus() {
    const b = $('statusBadge'), btn = $('stopBtn');
    const m = {
      recording: ['recording', 'badge ok live', 'Stop recording'],
      interrupted: ['interrupted - recorder is gone', 'badge warn', 'Close interrupted session'],
      unknown: ['no end marker', 'badge', 'Close session'],
    }[state.status];
    b.classList.toggle('hidden', !m); btn.classList.toggle('hidden', !m);
    if (!m) return;
    b.textContent = m[0]; b.className = m[1]; btn.textContent = m[2];
  }
  async function stopSession() {
    const live = state.status === 'recording';
    const msg = live
      ? 'tlog is still running for this session.\n\nStopping it ends that terminal\'s shell, exactly as if the terminal window were closed. Continue?'
      : 'This session has no end marker because tlog was killed or its terminal was closed.\n\nClose it now? A command that was running will be saved as incomplete. This only appends an end record; nothing already recorded is changed.';
    if (!confirm(msg)) return;
    $('stopBtn').disabled = true;
    try {
      const r = await api('POST', sapi('/stop'), { confirm: true });
      toast(r.action === 'recovered'
        ? 'Session closed.' + (r.recovered_command ? ' The command that was running was saved as incomplete.' : '')
        : 'Recording stopped.');
      await loadSessions(state.sid);
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
    finally { $('stopBtn').disabled = false; }
  }

  function highlight(node, text, q, isRx) {
    node.textContent = '';
    let rx = null;
    if (q) {
      try { rx = new RegExp(isRx ? q : q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'); } catch (_) { rx = null; }
    }
    if (!rx) { node.textContent = text; return; }
    let last = 0, m, guard = 0;
    while ((m = rx.exec(text)) && guard++ < 200) {
      if (m[0] === '') { rx.lastIndex++; continue; }
      if (m.index > last) node.appendChild(document.createTextNode(text.slice(last, m.index)));
      node.appendChild(el('mark', '', m[0]));
      last = m.index + m[0].length;
    }
    node.appendChild(document.createTextNode(text.slice(last)));
  }
  function addItem(it, q, isRx) {
    const d = el('div', 'item');
    d.dataset.id = it.id;
    const meta = el('div', 'meta');
    meta.appendChild(el('span', '', '#' + it.id));
    meta.appendChild(el('span', '', (it.start || '').slice(11, 19)));
    const ex = el('span', 'ex' + (it.exit ? ' bad' : ''), it.exit === null ? 'cut off' : 'exit ' + it.exit);
    meta.appendChild(ex);
    d.appendChild(meta);
    const c = el('div', 'cmd');
    highlight(c, it.cmd || '', q, isRx);
    d.appendChild(c);
    if (it.snippet) { const s = el('div', 'snip'); highlight(s, it.snippet, q, isRx); d.appendChild(s); }
    d.addEventListener('click', () => openCommand(it.id));
    $('list').appendChild(d);
  }
  async function loadList(reset) {
    if (!state.sid) return;
    if (reset) { state.offset = 0; state.items = []; $('list').textContent = ''; }
    const q = $('q').value, isRx = $('rx').checked;
    const p = new URLSearchParams({
      q, regex: isRx ? '1' : '0', exit: $('exitSel').value, offset: String(state.offset),
      limit: '100', redacted: state.showOriginal ? '0' : '1',
    });
    try {
      const r = await api('GET', sapi('/commands?' + p.toString()));
      r.items.forEach((it) => { state.items.push(it); addItem(it, q, isRx); });
      state.offset += r.items.length; state.matched = r.matched;
      $('count').textContent = q || $('exitSel').value ? `${r.matched} of ${r.total}` : `${r.total} commands`;
      $('more').classList.toggle('hidden', state.offset >= r.matched);
      markSelected();
    } catch (e) {
      if (e.message !== 'unauthorized') $('count').textContent = e.message;
    }
  }
  function markSelected() {
    document.querySelectorAll('#list .item').forEach((n) => n.classList.toggle('sel', +n.dataset.id === state.cmdId));
  }
  async function openCommand(id) {
    state.cmdId = id; markSelected();
    const mySeq = ++state.seq;
    try {
      const rec = await api('GET', sapi(`/commands/${id}?redacted=0`));
      if (mySeq !== state.seq) return;
      state.rec = rec;
      if (!state.titleDirty) {
        const h = state.header || {};
        $('titleInput').value = `${h.user || 'user'}@${h.host || 'host'}: ${rec.cwd || '~'}`;
      }
      await renderTerminal();
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
  }
  function stepSelection(dir) {
    const ids = state.items.map((i) => i.id);
    const i = ids.indexOf(state.cmdId);
    const n = ids[clamp(i + dir, 0, ids.length - 1)];
    if (n !== undefined && n !== state.cmdId) {
      openCommand(n);
      const node = document.querySelector(`#list .item[data-id="${n}"]`);
      if (node) node.scrollIntoView({ block: 'nearest' });
    }
  }

  // ------------------------------------------------------------------ redaction rules
  async function saveCfg() {
    try {
      state.cfg = await api('PUT', sapi('/redactions'), state.cfg);
      renderRules();
      await loadList(true);
      if (state.cmdId !== null) await openCommand(state.cmdId);
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
  }
  function renderRules() {
    const cfg = state.cfg;
    const rl = $('rulesList');
    rl.textContent = '';
    if (!cfg.rules.length) rl.appendChild(el('div', 'muted tiny', 'None yet. Select text in the terminal and click "Redact selection".'));
    cfg.rules.forEach((r, idx) => {
      const row = el('div', 'rule');
      const cb = el('input'); cb.type = 'checkbox'; cb.checked = r.enabled !== false; cb.title = 'enabled';
      cb.addEventListener('change', () => { cfg.rules[idx].enabled = cb.checked; saveCfg(); });
      row.appendChild(cb);
      row.appendChild(el('span', 'tag', { regex: 'rx', literal: 'txt', instance: '1x', keep: 'keep' }[r.type] || r.type));
      const shown = (r.type === 'instance' || r.type === 'keep') ? `${r.before || ''}\u27e6${r.pattern}\u27e7${r.after || ''}` : r.pattern;
      const pat = el('span', 'pat', shown.replace(/\s+/g, ' ')); pat.title = shown + '  [' + r.label + ']';
      row.appendChild(pat);
      const del = el('button', '', '\u00d7'); del.title = 'remove rule';
      del.addEventListener('click', () => { cfg.rules.splice(idx, 1); saveCfg(); });
      row.appendChild(del);
      rl.appendChild(row);
    });
    const bl = $('builtins');
    bl.textContent = '';
    state.builtins.forEach((b) => {
      const row = el('label', 'bi');
      const cb = el('input'); cb.type = 'checkbox';
      cb.checked = (b.id in cfg.builtins) ? cfg.builtins[b.id] : b.default;
      cb.addEventListener('change', () => { cfg.builtins[b.id] = cb.checked; saveCfg(); });
      const d = el('div');
      d.appendChild(document.createTextNode(b.label));
      d.appendChild(el('small', '', b.description));
      row.appendChild(cb); row.appendChild(d);
      bl.appendChild(row);
    });
  }
  async function addRule(type, pattern, label, ic) {
    if (!pattern) return;
    state.cfg.rules.push({ type, pattern, label: label || 'CUSTOM', ignore_case: !!ic, enabled: true });
    // adding a rule while looking at the original: jump back to the safe view
    if (state.showOriginal) { state.showOriginal = false; $('origChk').checked = false; }
    await saveCfg();
  }

  // ------------------------------------------------------------------ PNG export
  function rr(g, x, y, w, h, r) {
    g.beginPath(); g.moveTo(x + r, y);
    g.arcTo(x + w, y, x + w, y + h, r); g.arcTo(x + w, y + h, x, y + h, r);
    g.arcTo(x, y + h, x, y, r); g.arcTo(x, y, x + w, y, r); g.closePath();
  }
  function drawBar(g, frame, W, barH, s, title) {
    const cy = barH / 2;
    g.textBaseline = 'middle';
    if (frame === 'mac') {
      const gr = g.createLinearGradient(0, 0, 0, barH);
      gr.addColorStop(0, '#ececec'); gr.addColorStop(1, '#d2d2d2');
      g.fillStyle = gr; g.fillRect(0, 0, W, barH);
      g.fillStyle = '#b5b5b5'; g.fillRect(0, barH - s, W, s);
      ['#ff5f57', '#febc2e', '#28c840'].forEach((c, i) => {
        g.fillStyle = c; g.beginPath(); g.arc((20 + i * 20) * s, cy, 6 * s, 0, Math.PI * 2); g.fill();
      });
      g.fillStyle = '#4d4d4d'; g.font = `${13 * s}px ${UI_FONT}`; g.textAlign = 'center';
      g.fillText(title, W / 2, cy);
    } else if (frame === 'gnome') {
      g.fillStyle = '#2e2e2e'; g.fillRect(0, 0, W, barH);
      g.fillStyle = '#eeeeec'; g.font = `bold ${13 * s}px ${UI_FONT}`; g.textAlign = 'center';
      g.fillText(title, W / 2, cy);
      [0, 1, 2].forEach((i) => {
        g.fillStyle = '#454545'; g.beginPath(); g.arc(W - (20 + i * 28) * s, cy, 10 * s, 0, Math.PI * 2); g.fill();
      });
      g.strokeStyle = '#eeeeec'; g.lineWidth = 1.5 * s;
      const cx = W - 20 * s;                               // close (x)
      g.beginPath(); g.moveTo(cx - 4 * s, cy - 4 * s); g.lineTo(cx + 4 * s, cy + 4 * s);
      g.moveTo(cx + 4 * s, cy - 4 * s); g.lineTo(cx - 4 * s, cy + 4 * s); g.stroke();
      const mx = W - 48 * s;                               // maximise (box)
      g.strokeRect(mx - 4 * s, cy - 4 * s, 8 * s, 8 * s);
      const nx = W - 76 * s;                               // minimise (dash)
      g.beginPath(); g.moveTo(nx - 4 * s, cy + 3 * s); g.lineTo(nx + 4 * s, cy + 3 * s); g.stroke();
    } else if (frame === 'xfce') {
      g.fillStyle = '#2b2e3b'; g.fillRect(0, 0, W, barH);
      g.fillStyle = '#dcdcdc'; g.font = `${13 * s}px ${UI_FONT}`; g.textAlign = 'left';
      g.fillText(title, 14 * s, cy);
      g.strokeStyle = '#dcdcdc'; g.lineWidth = 1.5 * s;
      const x3 = W - 18 * s, x2 = W - 44 * s, x1 = W - 70 * s;
      g.beginPath(); g.moveTo(x3 - 4 * s, cy - 4 * s); g.lineTo(x3 + 4 * s, cy + 4 * s);
      g.moveTo(x3 + 4 * s, cy - 4 * s); g.lineTo(x3 - 4 * s, cy + 4 * s); g.stroke();
      g.strokeRect(x2 - 4 * s, cy - 4 * s, 8 * s, 8 * s);
      g.beginPath(); g.moveTo(x1 - 4 * s, cy + 4 * s); g.lineTo(x1 + 4 * s, cy + 4 * s); g.stroke();
    }
  }
  function buildPNG() {
    const textCanvas = $('term').querySelector('canvas.xterm-text-layer');
    if (!textCanvas || !state.rec) throw new Error('Nothing to export yet.');
    const th = THEMES[$('themeSel').value] || THEMES.kali;
    const frame = $('frameSel').value;
    const cssW = parseFloat(textCanvas.style.width) || textCanvas.width;
    const s = textCanvas.width / cssW;
    const pad = 12 * s;
    const barH = frame === 'none' ? 0 : 38 * s;
    const footH = $('footerChk').checked ? 24 * s : 0;
    const W = Math.round(textCanvas.width + 2 * pad);
    const H = Math.round(barH + pad + textCanvas.height + pad + footH);
    const c = document.createElement('canvas'); c.width = W; c.height = H;
    const g = c.getContext('2d');
    if (frame !== 'none') { rr(g, 0, 0, W, H, 9 * s); g.clip(); }
    g.fillStyle = th.bg; g.fillRect(0, 0, W, H);
    if (frame !== 'none') drawBar(g, frame, W, barH, s, $('titleInput').value || 'Terminal');
    g.drawImage(textCanvas, pad, barH + pad);
    if (footH) {
      const rec = state.rec, h = state.header || {};
      const txt = `tlog | ${h.name || state.sid} | cmd #${rec.id} | record ${(rec.hash || '').slice(0, 12)} | ${state.showOriginal ? 'ORIGINAL' : ((state.lastEdits && state.lastEdits.redactions) ? 'redacted view' : 'no redactions')}`;
      g.globalAlpha = 0.55; g.fillStyle = th.fg; g.font = `${11 * s}px ${FONT}`;
      g.textAlign = 'left'; g.textBaseline = 'middle';
      g.fillText(txt, pad, H - footH / 2 - 2 * s); g.globalAlpha = 1;
    }
    return c;
  }
  function pngBlob() {
    return new Promise((res, rej) => buildPNG().toBlob((b) => (b ? res(b) : rej(new Error('PNG encoding failed'))), 'image/png'));
  }
  async function downloadPng() {
    if (state.showOriginal && !confirm('You are about to export the ORIGINAL (unredacted) view. Continue?')) return;
    try {
      const blob = await pngBlob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${(state.header && state.header.name) || 'tlog'}-cmd${state.rec.id}.png`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    } catch (e) { toast(e.message, true); }
  }
  async function copyPng() {
    if (state.showOriginal && !confirm('You are about to copy the ORIGINAL (unredacted) view. Continue?')) return;
    try {
      const blob = await pngBlob();
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
      toast('Copied to clipboard.');
    } catch (e) { toast('Copy failed: ' + e.message, true); }
  }

  // ------------------------------------------------------------------ wiring
  function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
  const rerender = debounce(() => { if (state.rec) renderTerminal(); }, 150);

  $('loginBtn').addEventListener('click', doLogin);
  ['loginUser', 'loginPass'].forEach((i) => $(i).addEventListener('keydown', (e) => { if (e.key === 'Enter') doLogin(); }));
  $('logoutBtn').addEventListener('click', async () => {
    try { await api('POST', '/api/logout', {}); } catch (_) { /* ignore */ }
    showLogin('Signed out.');
  });
  $('accountBtn').addEventListener('click', () => openPwDialog(false));
  $('bannerBtn').addEventListener('click', () => openPwDialog(true));
  $('pwSave').addEventListener('click', savePw);
  $('pwLater').addEventListener('click', () => $('pwDialog').close());
  $('pwForm').addEventListener('submit', (e) => { e.preventDefault(); savePw(); });

  $('sessionSel').addEventListener('change', (e) => selectSession(e.target.value));
  $('stopBtn').addEventListener('click', stopSession);
  $('refreshBtn').addEventListener('click', () => loadSessions(state.sid).catch(() => {}));
  $('q').addEventListener('input', debounce(() => loadList(true), 250));
  $('rx').addEventListener('change', () => loadList(true));
  $('exitSel').addEventListener('change', () => loadList(true));
  $('more').addEventListener('click', () => loadList(false));
  $('list').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); stepSelection(1); }
    if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); stepSelection(-1); }
  });

  $('origChk').addEventListener('change', async (e) => {
    state.showOriginal = e.target.checked;
    await loadList(true);
    if (state.cmdId !== null) openCommand(state.cmdId);
  });
  $('modeSel').addEventListener('change', () => { state.cfg.mode = $('modeSel').value; saveCfg(); });
  $('propChk').addEventListener('change', () => { state.cfg.propagate = $('propChk').checked; saveCfg(); });
  $('propMin').addEventListener('change', () => {
    state.cfg.propagate_min = clamp(parseInt($('propMin').value, 10) || 4, 3, 32);
    saveCfg();
  });
  $('hideLog').checked = state.hideMarker;
  $('hideLog').addEventListener('change', (e) => {
    state.hideMarker = e.target.checked;
    try { localStorage.setItem('tlog.hideMarker', state.hideMarker ? '1' : '0'); } catch (_) { /* ignore */ }
    if (state.rec) renderTerminal();
  });
  $('btnRedactSel').addEventListener('click', () => {
    const sel = term ? term.getSelection().replace(/\s+$/, '').replace(/^\s+/, '') : '';
    if (!sel) { toast('Select the text to hide in the terminal first (drag with the mouse).', true); return; }
    if (/<REDACTED-|\u2588/.test(sel)) { toast('That selection is already redacted.', true); return; }
    addRule('literal', sel, 'CUSTOM', false);
  });
  $('btnRedactOne').addEventListener('click', async () => {
    const r = selectionSpan();
    if (r.error) { toast(r.error, true); return; }
    if (/<REDACTED-|\u2588/.test(r.value)) { toast('That selection is already redacted.', true); return; }
    if (state.showOriginal) { state.showOriginal = false; $('origChk').checked = false; }
    try {
      await applyCfg(await api('POST', sapi('/instance'), { text: state.screen.text, spans: [r.span], action: 'redact' }));
    } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
  });
  $('btnAddRule').addEventListener('click', async () => {
    await addRule($('newType').value, $('newPattern').value, $('newLabel').value.trim(), $('newIC').checked);
    if (!$('count').textContent.startsWith('invalid')) { $('newPattern').value = ''; }
  });

  ['themeSel', 'fontSize'].forEach((i) => $(i).addEventListener('change', rerender));
  ['cols', 'lineFrom', 'lineTo'].forEach((i) => $(i).addEventListener('input', rerender));
  $('titleInput').addEventListener('input', () => { state.titleDirty = true; });
  $('btnPng').addEventListener('click', downloadPng);
  $('btnCopy').addEventListener('click', copyPng);

  // boot
  (async () => {
    try {
      const m = await fetch('/api/mode', { credentials: 'same-origin' }).then((r) => r.json());
      state.mode = m.mode === 'password' ? 'password' : 'token';
    } catch (_) { /* keep default */ }
    applyMode();
    try {
      const me = await api('GET', '/api/me', null, { quiet: true });
      await onLoggedIn(me);
    } catch (_) { showLogin(''); }
  })();
})();
