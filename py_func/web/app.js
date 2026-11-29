/* pycapmap workbench. Capture-derived text only ever goes through textContent. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var token = location.hash.slice(1);
  var S = { q: '', sort: 'bytes', desc: true, group: '', flow: -1, frame: -1, summary: null, hexMode: false, stream: false };

  // ------------------------------------------------------------------ helpers
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function api(name, params, post) {
    var qs = [];
    for (var k in params || {}) if (params[k] !== undefined && params[k] !== null) qs.push(k + '=' + encodeURIComponent(params[k]));
    var opt = { headers: { 'X-Pycapmap': token } };
    if (post) { opt.method = 'POST'; opt.body = JSON.stringify(params || {}); opt.headers['Content-Type'] = 'application/json'; }
    return fetch('/api/' + name + (post || !qs.length ? '' : '?' + qs.join('&')), opt).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || r.status); return j; });
    });
  }
  function unit(n, units) {
    n = Number(n) || 0;
    for (var i = 0; i < units.length; i++) {
      if (Math.abs(n) < 999.5 || i === units.length - 1) return i === 0 ? Math.round(n) + units[0] : (n >= 99.95 ? n.toFixed(0) : n.toFixed(1)) + units[i];
      n /= 1000;
    }
  }
  function fBytes(n) { return unit(n, [' B', ' kB', ' MB', ' GB', ' TB']); }
  function fCount(n) { return n < 10000 ? String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ',') : unit(n, ['', 'K', 'M', 'B']); }
  function fDur(s) {
    if (s < 0.0005) return '0';
    if (s < 1) return Math.round(s * 1000) + 'ms';
    if (s < 60) return s.toFixed(s < 10 ? 2 : 1) + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm' + ('0' + Math.floor(s % 60)).slice(-2);
    if (s < 86400) return Math.floor(s / 3600) + 'h' + ('0' + Math.floor(s % 3600 / 60)).slice(-2);
    return Math.floor(s / 86400) + 'd' + Math.floor(s % 86400 / 3600) + 'h';
  }
  function p2(n) { return ('0' + n).slice(-2); }
  function fClock(ts, ms) {
    var d = new Date(ts * 1000);
    return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()) + (ms ? '.' + ('00' + d.getMilliseconds()).slice(-3) : '');
  }
  function fDate(ts) { var d = new Date(ts * 1000); return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + fClock(ts); }
  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  var TLSV = { 0x0300: 'ssl3', 0x0301: '1.0', 0x0302: '1.1', 0x0303: '1.2', 0x0304: '1.3' };
  var FLAGS = [[1, 'noise'], [2, 'bad'], [4, 'badfp'], [8, 'rare'], [16, 'beacon'], [32, 'rarefp'], [64, 'thin'], [128, 'scan'], [256, 'syn']];
  var HOT = { bad: 1, badfp: 1, scan: 1, beacon: 1 };

  // ------------------------------------------------------------------ filter terms
  // The filter is an ordered list of terms; each can be switched off without removing it.
  S.terms = [];
  var dragFrom = -1;
  function split(q) { return q.match(/[-!]?\([^)]*\)|(?:[^\s"()]+|"[^"]*")+|[()]/g) || []; }
  function isOr(t) { return t.toLowerCase() === 'or'; }
  function apply() {
    var out = [];
    S.terms.forEach(function (x) { if (x.on && !(isOr(x.t) && (!out.length || isOr(out[out.length - 1])))) out.push(x.t); });
    while (out.length && isOr(out[out.length - 1])) out.pop();
    S.q = out.join(' ');
    drawTerms(); refresh();
  }
  function setQ(q) { S.terms = split(q).map(function (t) { return { t: t, on: true }; }); apply(); }
  function hasTerm(t) { return S.terms.some(function (x) { return x.on && x.t === t; }); }
  function dropTerms(test) { S.terms = S.terms.filter(function (x) { return !test(x.t); }); }
  function addTerms(list) {
    list.forEach(function (t) {
      var neg = t[0] === '-' ? t.slice(1) : '-' + t;
      dropTerms(function (x) { return x === t || x === neg; });
      S.terms.push({ t: t, on: true });
    });
    apply();
  }
  function toggleTerm(t, on) {
    if (on === undefined ? !hasTerm(t) : on) addTerms([t]);
    else { dropTerms(function (x) { return x === t; }); apply(); }
  }
  function addTerm(key, value, negate) { addTerms([(negate ? '-' : '') + key + ':' + quote(value)]); }
  function moveTerm(from, to) {
    if (from < 0) return;
    var x = S.terms.splice(from, 1)[0];
    S.terms.splice(to > from ? to - 1 : to, 0, x);
    dragFrom = -1; apply();
  }
  var HINT = $('q').placeholder;
  function drawTerms() {
    var box = $('terms');
    box.textContent = '';
    $('q').placeholder = S.terms.length ? '' : HINT;
    S.terms.forEach(function (x, i) {
      var chip = el('span', 'term' + (x.on ? '' : ' off')), text = el('span', '', x.t), del = el('button', '', '\u00d7');
      function side(ev) { var r = chip.getBoundingClientRect(); return ev.clientX >= r.left + r.width / 2; }
      chip.draggable = true;
      text.addEventListener('click', function () { x.on = !x.on; apply(); });
      del.addEventListener('click', function () { S.terms.splice(i, 1); apply(); });
      chip.addEventListener('dragstart', function (ev) { dragFrom = i; ev.dataTransfer.effectAllowed = 'move'; ev.dataTransfer.setData('text/plain', x.t); });
      chip.addEventListener('dragover', function (ev) { if (dragFrom < 0) return; ev.preventDefault(); chip.classList.toggle('after', side(ev)); chip.classList.toggle('before', !side(ev)); });
      chip.addEventListener('dragleave', function () { chip.classList.remove('before', 'after'); });
      chip.addEventListener('drop', function (ev) { ev.preventDefault(); moveTerm(dragFrom, i + (side(ev) ? 1 : 0)); });
      chip.addEventListener('dragend', function () { dragFrom = -1; });
      chip.appendChild(text); chip.appendChild(del); box.appendChild(chip);
    });
  }

  // ------------------------------------------------------------------ virtual list
  function VList(box, rowH, load, draw) {
    this.box = box; this.space = box.querySelector('.space'); this.rows = box.querySelector('.rows');
    this.rowH = rowH; this.load = load; this.draw = draw; this.total = 0; this.pages = {}; this.gen = 0; this.sel = -1;
    var self = this;
    box.addEventListener('scroll', function () { self.paint(); });
    window.addEventListener('resize', function () { self.paint(); });
  }
  VList.PAGE = 200; VList.MAXH = 12e6;
  VList.prototype.reset = function () {
    this.gen++; this.pages = {}; this.total = 0; this.box.scrollTop = 0; this.rows.textContent = ''; this.fetch(0);
  };
  VList.prototype.fetch = function (page) {
    if (this.pages[page]) return;
    var self = this, gen = this.gen;
    this.pages[page] = 'wait';
    this.load(page * VList.PAGE, VList.PAGE).then(function (res) {
      if (gen !== self.gen) return;
      self.pages[page] = res.rows; self.total = res.total; self.paint();
      if (self.onTotal) self.onTotal(res);
    }).catch(function (e) { if (gen === self.gen) { delete self.pages[page]; if (self.onError) self.onError(e); } });
  };
  VList.prototype.at = function (i) {
    var rows = this.pages[Math.floor(i / VList.PAGE)];
    return rows && rows !== 'wait' ? rows[i % VList.PAGE] : null;
  };
  VList.prototype.step = function (isCurrent, delta) {
    // the row next to the selected one, scrolled into view
    for (var page in this.pages) {
      var rows = this.pages[page];
      if (rows === 'wait') continue;
      for (var j = 0; j < rows.length; j++) {
        if (!isCurrent(rows[j])) continue;
        var i = page * VList.PAGE + j + delta;
        if (i < 0 || i >= this.total) return null;
        var top = i * this.rowH;
        if (this.total * this.rowH <= VList.MAXH) {
          if (top < this.box.scrollTop) this.box.scrollTop = top;
          else if (top + this.rowH > this.box.scrollTop + this.box.clientHeight) this.box.scrollTop = top + this.rowH - this.box.clientHeight;
        }
        return this.at(i);
      }
    }
    return null;
  };
  VList.prototype.paint = function () {
    var h = this.box.clientHeight, full = this.total * this.rowH, spaceH = Math.min(full, VList.MAXH);
    this.space.style.height = spaceH + 'px';
    var per = Math.ceil(h / this.rowH) + 1;
    var top = this.box.scrollTop, first;
    if (full <= VList.MAXH) first = Math.floor(top / this.rowH);
    else first = Math.floor(top / Math.max(1, spaceH - h) * Math.max(0, this.total - per + 1));
    first = Math.max(0, Math.min(first, Math.max(0, this.total - per + 1)));
    this.rows.style.top = (full <= VList.MAXH ? first * this.rowH : top) + 'px';
    this.rows.textContent = '';
    for (var i = first; i < Math.min(this.total, first + per); i++) {
      var page = Math.floor(i / VList.PAGE), rows = this.pages[page];
      if (!rows) { this.fetch(page); continue; }
      if (rows === 'wait') continue;
      var node = this.draw(rows[i - page * VList.PAGE], i);
      this.rows.appendChild(node);
    }
  };

  // ------------------------------------------------------------------ table
  function fp(i, name) { return { k: name, t: name, w: name === 'ja4h' ? 380 : name === 'ja3' || name === 'ja3s' ? 250 : 270, f: function (r) { return r[i]; }, sort: name, off: name !== 'ja4' }; }
  var FPCOL = { ja4: 15, ja3: 16, ja4s: 17, ja3s: 18, ja4h: 19, ja4x: 20, ja4t: 21, ja4ts: 22, ja4ssh: 23 };
  var COLS = [
    { k: 'time', t: 'time', w: 96, f: function (r) { return fClock(r[1], true); }, sort: 'time' },
    { k: 'client', t: 'client', w: 150, sort: 'client', f: function (r) { return r[2]; }, cls: function (r) { return 'k' + r[28]; } },
    { k: 'cport', t: 'cport', w: 52, f: function (r) { return r[3] || ''; }, sort: 'cport', num: 1, off: 1 },
    { k: 'server', t: 'server', w: 150, sort: 'server', f: function (r) { return r[4]; }, cls: function (r) { return 'k' + r[29]; } },
    { k: 'port', t: 'port', w: 52, f: function (r) { return r[5] || ''; }, sort: 'port', num: 1 },
    { k: 'name', t: 'name', w: 190, sort: 'name', f: function (r) { return r[6]; } },
    { k: 'svc', t: 'proto', w: 96, sort: 'svc', f: function (r) { return r[8] || r[7]; } },
    { k: 'cc', t: 'cc', w: 40, sort: 'cc', f: function (r) { return r[9]; } },
    { k: 'up', t: '\u2191', w: 68, f: function (r) { return fBytes(r[10]); }, sort: 'up', num: 1 },
    { k: 'down', t: '\u2193', w: 68, f: function (r) { return fBytes(r[11]); }, sort: 'down', num: 1 },
    { k: 'pkts', t: 'pkts', w: 58, f: function (r) { return fCount(r[12]); }, sort: 'pkts', num: 1 },
    { k: 'dur', t: 'dur', w: 62, f: function (r) { return fDur(r[13]); }, sort: 'dur', num: 1 },
    { k: 'tls', t: 'tls', w: 44, sort: 'tls', f: function (r) { return TLSV[r[14]] || ''; }, off: 1 },
    fp(15, 'ja4'), fp(16, 'ja3'), fp(17, 'ja4s'), fp(18, 'ja3s'), fp(19, 'ja4h'), fp(20, 'ja4x'), fp(21, 'ja4t'), fp(22, 'ja4ts'), fp(23, 'ja4ssh'),
    { k: 'flags', t: '', w: 190, flags: 1 }
  ];
  var GCOLS = [
    { t: '', group: 1, w: 300, f: function (r) { return r[0] || '–'; }, sort: 'value' }, { t: '', w: 190, f: function (r) { return r[7]; }, dim: 1 },
    { t: 'flows', w: 64, f: function (r) { return fCount(r[1]); }, sort: 'flows', num: 1 },
    { t: 'bytes', w: 74, f: function (r) { return fBytes(r[2]); }, sort: 'bytes', num: 1 },
    { t: 'pkts', w: 64, f: function (r) { return fCount(r[3]); }, sort: 'pkts', num: 1 },
    { t: 'clients', w: 60, f: function (r) { return r[4]; }, sort: 'clients', num: 1 },
    { t: 'first', w: 78, f: function (r) { return fClock(r[5]); }, sort: 'time' }, { t: 'last', w: 78, f: function (r) { return fClock(r[6]); } }
  ];
  try { (JSON.parse(localStorage.getItem('pcm-cols')) || []).forEach(function (c) { COLS.forEach(function (x) { if (x.k === c[0]) x.off = !c[1]; }); }); } catch (e) { /* no storage */ }
  function shown() { return S.group ? GCOLS : COLS.filter(function (c) { return !c.off; }); }

  function drawHead() {
    var head = $('ghead');
    head.textContent = '';
    shown().forEach(function (c) {
      var d = el('div', c.num ? 'num' : '', (c.group ? S.group : c.t) + (c.sort && c.sort === S.sort ? (S.desc ? ' ↓' : ' ↑') : ''));
      d.style.width = c.w + 'px';
      if (c.sort) {
        d.dataset.sort = c.sort;
        if (c.sort === S.sort) d.classList.add('sorted');
        d.addEventListener('click', function () {
          if (S.sort === c.sort) S.desc = !S.desc; else { S.sort = c.sort; S.desc = !!c.num; }
          clearSel(); drawHead(); table.reset();
        });
      }
      head.appendChild(d);
    });
  }
  function drawRow(r, i) {
    var row = el('div', 'row');
    row._r = r;
    if (!S.group && r[0] === S.flow) row.classList.add('sel');
    if (S.group && SEL['g|' + r[0]]) row.classList.add('cs');
    shown().forEach(function (c) {
      var d = el('div', (c.num ? 'num ' : '') + (c.dim ? 'dim ' : '') + (c.cls ? c.cls(r) : ''));
      d.style.width = c.w + 'px';
      if (c.k) { d.dataset.c = c.k; if (SEL[r[0] + '|' + c.k]) d.classList.add('cs'); }
      if (c.flags) {
        FLAGS.forEach(function (f) {
          if (!(r[24] & f[0])) return;
          var t = el('span', 'tag' + (HOT[f[1]] ? ' hot' : ''), f[1] === 'beacon' && r[25] ? 'beacon ' + fDur(r[25]) : f[1]);
          t.addEventListener('click', function (ev) { ev.stopPropagation(); toggleTerm('is:' + f[1], true); });
          d.appendChild(t);
        });
      } else d.textContent = c.f(r);
      row.appendChild(d);
    });
    row.addEventListener('click', function (ev) {
      var cell = ev.target.closest('[data-c]'), k = S.group ? S.group : cell ? cell.dataset.c : '';
      if ((ev.metaKey || ev.ctrlKey || ev.shiftKey) && k && k !== 'flags') { pickCell(r, k, i, ev.shiftKey); return; }
      clearSel();
      if (S.group) { drill(r); return; }
      S.keys = 'flows'; selectFlow(r);
    });
    return row;
  }
  function drill(r) {
    var by = S.group, v = r[0];
    if (v === '' || v === undefined) return;
    S.group = ''; $('group').value = ''; S.sort = 'bytes'; S.desc = true;
    drawHead();
    toggleTerm(groupTerm(by, v), true);
  }
  var table = new VList($('gbody'), 21, function (offset, limit) {
    var p = { q: S.q, sort: S.sort, desc: S.desc ? 1 : 0, offset: offset, limit: limit };
    if (S.group) { p.by = S.group; return api('groups', p); }
    return api('flows', p);
  }, drawRow);
  table.onError = function (e) { $('err').textContent = e.message; $('fbox').classList.add('bad'); };
  $('gbody').addEventListener('scroll', function () { $('ghead').scrollLeft = $('gbody').scrollLeft; });

  // ------------------------------------------------------------------ right-click menu
  var ctx = $('ctx');
  function quote(v) { v = String(v); return /[\s()]/.test(v) ? '"' + v + '"' : v; }
  function rel(ts) { return String(Math.max(0, Math.round((ts - S.summary.first) * 1000) / 1000)); }
  function ipTerms(side, ip) {
    if (!ip) return [];
    var out = [side + ':' + ip, '-' + side + ':' + ip, 'ip:' + ip, '-ip:' + ip], m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
    if (m) out.push('ip:' + m[1] + '.0/24', '-ip:' + m[1] + '.0/24');
    return out;
  }
  function cmp(key, v) { return [key + ':' + v, '-' + key + ':' + v, key + '>' + v, key + '<' + v]; }
  function span(key, v) { return [key + '>=' + v, key + '<=' + v, key + '>' + v, key + '<' + v]; }
  function groupTerm(by, v) {
    if (by === 'name') return 'name:=' + v;
    if (by === 'svc') return 'svc:' + quote('=' + v);
    return by + ':' + quote(v);
  }
  function cellTerms(k, r) {
    var out, v;
    switch (k) {
      case 'time': return ['t>' + rel(r[1]), 't<' + rel(r[1]), 't:' + rel(r[1] - 1) + '-' + rel(r[1] + 1), 't:' + rel(r[1] - 60) + '-' + rel(r[1] + 60)];
      case 'client': return ipTerms('client', r[2]);
      case 'server': return ipTerms('server', r[4]);
      case 'cport': return r[3] ? cmp('cport', r[3]) : [];
      case 'port': return r[5] ? cmp('port', r[5]) : [];
      case 'name':
        if (!r[6]) return [];
        out = ['name:=' + r[6], '-name:=' + r[6]]; v = r[6].split('.');
        if (v.length > 2) out.push('name:*.' + v.slice(-2).join('.'), '-name:*.' + v.slice(-2).join('.'));
        return out;
      case 'svc': v = r[8] || r[7]; return v ? [groupTerm('svc', v), '-' + groupTerm('svc', v)] : [];
      case 'cc': return r[9] ? ['cc:' + r[9], '-cc:' + r[9]] : [];
      case 'up': return span('up', r[10]);
      case 'down': return span('down', r[11]);
      case 'pkts': return span('pkts', r[12]);
      case 'dur': return span('dur', Math.round(r[13] * 1000) / 1000);
      case 'tls': v = TLSV[r[14]]; return v ? ['tls:' + v, '-tls:' + v, 'tls<' + v, 'tls>' + v] : [];
      case 'flags':
        out = [];
        FLAGS.forEach(function (f) { if (r[24] & f[0]) out.push('is:' + f[1], '-is:' + f[1]); });
        return out;
    }
    v = r[FPCOL[k]];
    if (!v) return [];
    out = [k + ':' + v, '-' + k + ':' + v];
    if (v.indexOf('_') > 0 && k.indexOf('ja4') === 0 && k !== 'ja4t' && k !== 'ja4ts') out.push(k + ':' + v.split('_')[0] + '_', '-' + k + ':' + v.split('_')[0] + '_');
    return out;
  }
  var RAW = { time: function (r) { return fDate(r[1]); }, up: function (r) { return r[10]; }, down: function (r) { return r[11]; }, pkts: function (r) { return r[12]; }, dur: function (r) { return r[13]; } };
  var GROUPABLE = { client: 1, server: 1, name: 1, svc: 1, port: 1, cc: 1, tls: 1, ja4: 1, ja3: 1, ja4s: 1, ja3s: 1, ja4h: 1, ja4x: 1, ja4t: 1, ja4ts: 1, ja4ssh: 1 };
  // cmd/ctrl-click adds a value to the selection, shift-click extends it down the column
  var SEL = {}, anchor = null;
  function clearSel() { SEL = {}; anchor = null; }
  function selKey(r, k) { return S.group ? 'g|' + r[0] : r[0] + '|' + k; }
  function pickCell(r, k, i, extend) {
    if (S.group && (r[0] === '' || r[0] === undefined)) return;
    if (extend && anchor && anchor.k === k) {
      for (var j = Math.min(anchor.i, i); j <= Math.max(anchor.i, i); j++) { var rr = table.at(j); if (rr) SEL[selKey(rr, k)] = { k: k, r: rr }; }
    } else {
      var key = selKey(r, k);
      if (SEL[key]) delete SEL[key]; else SEL[key] = { k: k, r: r };
      anchor = { k: k, i: i };
    }
    table.paint();
  }
  var VALUE = { client: function (r) { return r[2]; }, server: function (r) { return r[4]; }, cport: function (r) { return r[3]; }, port: function (r) { return r[5]; },
    name: function (r) { return r[6]; }, svc: function (r) { return r[8] || r[7]; }, cc: function (r) { return r[9]; }, tls: function (r) { return TLSV[r[14]]; } };
  var RANGE = { time: function (r) { return r[1]; }, up: function (r) { return r[10]; }, down: function (r) { return r[11]; }, pkts: function (r) { return r[12]; }, dur: function (r) { return Math.round(r[13] * 1000) / 1000; } };
  function listTerm(k, vals) {
    if (k === 'name' || k === 'svc') return k + ':' + quote(vals.map(function (v) { return '=' + v; }).join(','));
    return k + ':' + quote(vals.join(','));
  }
  function selectionTerms() {
    // one term per column: its values are alternatives; the columns together must all hold
    var cols = {}, order = [], parts = [], copy = [];
    Object.keys(SEL).forEach(function (key) { var e = SEL[key]; if (!cols[e.k]) { cols[e.k] = []; order.push(e.k); } cols[e.k].push(e.r); });
    order.forEach(function (k) {
      var rows = cols[k], vals;
      if (!S.group && RANGE[k]) {
        vals = rows.map(RANGE[k]);
        var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals);
        if (k === 'time') parts.push('t:' + rel(lo) + '-' + rel(hi)); else parts.push(k + '>=' + lo, k + '<=' + hi);
        copy = copy.concat(vals);
        return;
      }
      vals = rows.map(S.group ? function (r) { return r[0]; } : VALUE[k] || function (r) { return r[FPCOL[k]]; }).filter(function (v, n, all) { return v && all.indexOf(v) === n; });
      if (vals.length) { parts.push(listTerm(k, vals)); copy = copy.concat(vals); }
    });
    return { parts: parts, copy: copy.join('\n') };
  }
  function openMenu(ev, items, copy, group) {
    ev.preventDefault();
    ctx.textContent = '';
    function add(text, run) { var b = el('button', '', text); b.addEventListener('click', run); ctx.appendChild(b); }
    items.forEach(function (t) { if (t.label) add(t.label, t.run); else add(t, function () { toggleTerm(t, true); }); });
    if (items.length) { ctx.appendChild(el('hr')); add('only ' + (items[0].label || items[0]), function () { setQ(items[0].label || items[0]); }); }
    if (group) add('group by ' + group, function () { $('group').value = group; $('group').dispatchEvent(new Event('change')); });
    if (copy !== undefined && copy !== '') add('copy', function () { if (navigator.clipboard) navigator.clipboard.writeText(String(copy)); });
    if (!ctx.firstChild) return;
    ctx.hidden = false;
    var r = ctx.getBoundingClientRect();
    ctx.style.left = Math.max(4, Math.min(ev.clientX, window.innerWidth - r.width - 6)) + 'px';
    ctx.style.top = Math.max(4, Math.min(ev.clientY, window.innerHeight - r.height - 6)) + 'px';
  }
  function closeMenu() { ctx.hidden = true; }
  document.addEventListener('click', closeMenu);
  window.addEventListener('blur', closeMenu);
  document.addEventListener('scroll', closeMenu, true);
  $('gbody').addEventListener('mousedown', function (ev) { if (ev.shiftKey || ev.metaKey || ev.ctrlKey) ev.preventDefault(); });   // picking values, not text
  $('gbody').addEventListener('contextmenu', function (ev) {
    var row = ev.target.closest('.row');
    if (!row || !row._r) return;
    var r = row._r, cell = ev.target.closest('[data-c]'), k = cell ? cell.dataset.c : '';
    if (Object.keys(SEL).length > 1 && SEL[selKey(r, S.group || k)]) {
      var sel = selectionTerms(), all = sel.parts.join(' ');
      if (!sel.parts.length) { ev.preventDefault(); return; }
      openMenu(ev, [{ label: all, run: function () { addTerms(sel.parts); } }, sel.parts.length > 1 ? '-(' + all + ')' : '-' + all], sel.copy);
      return;
    }
    if (Object.keys(SEL).length) { clearSel(); table.paint(); }
    if (S.group) {
      if (r[0] === '' || r[0] === undefined) return;
      openMenu(ev, [groupTerm(S.group, r[0]), '-' + groupTerm(S.group, r[0])], r[0]);
    } else openMenu(ev, cellTerms(k, r), RAW[k] ? RAW[k](r) : cell ? cell.textContent : '', GROUPABLE[k] ? k : '');
  });

  (function () {
    var sel = $('group');
    sel.appendChild(new Option('flows', ''));
    ['client', 'server', 'name', 'svc', 'port', 'cc', 'proto', 'app', 'tls', 'ja3', 'ja3s', 'ja4', 'ja4s', 'ja4h', 'ja4x', 'ja4t', 'ja4ts', 'ja4ssh'].forEach(function (g) { sel.appendChild(new Option('by ' + g, g)); });
    sel.addEventListener('change', function () {
      S.group = sel.value; S.sort = 'bytes'; S.desc = true; $('cols').hidden = !!S.group; $('colmenu').hidden = true; clearSel();
      drawHead(); table.reset();
    });
    var menu = $('colmenu');
    COLS.forEach(function (c) {
      if (!c.t) return;
      var lab = el('label'), box = el('input');
      box.type = 'checkbox'; box.checked = !c.off;
      box.addEventListener('change', function () {
        c.off = !box.checked;
        try { localStorage.setItem('pcm-cols', JSON.stringify(COLS.map(function (x) { return [x.k, !x.off]; }))); } catch (e) { /* no storage */ }
        drawHead(); table.paint();
      });
      lab.appendChild(box); lab.appendChild(document.createTextNode(' ' + c.t)); menu.appendChild(lab);
    });
    $('cols').addEventListener('click', function () { menu.hidden = !menu.hidden; });
  })();

  // ------------------------------------------------------------------ timeline
  var TL = { data: null, drag: null };
  function drawTimeline() {
    var cv = $('tl'), d = TL.data, dpr = window.devicePixelRatio || 1, w = cv.clientWidth, h = cv.clientHeight;
    cv.width = w * dpr; cv.height = h * dpr;
    var c = cv.getContext('2d');
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    if (!d || !d.all.length) return;
    var n = d.all.length, max = Math.max.apply(null, d.all) || 1, bw = w / n;
    c.fillStyle = css('--axis');
    for (var i = 0; i < n; i++) { var v = d.all[i] / max * (h - 4); if (v > 0) c.fillRect(i * bw, h - Math.max(1, v), Math.max(1, bw - 0.5), Math.max(1, v)); }
    if (d.match) {
      c.fillStyle = css('--s1');
      for (i = 0; i < n; i++) { v = d.match[i] / max * (h - 4); if (v > 0) c.fillRect(i * bw, h - Math.max(1.5, v), Math.max(1, bw - 0.5), Math.max(1.5, v)); }
    }
    if (TL.drag) {
      c.fillStyle = css('--sel');
      c.fillRect(Math.min(TL.drag[0], TL.drag[1]), 0, Math.abs(TL.drag[1] - TL.drag[0]), h);
    }
    c.fillStyle = css('--muted'); c.font = '10px system-ui, sans-serif'; c.textBaseline = 'top';
    c.textAlign = 'left'; c.fillText(fClock(d.t0), 4, 2);
    c.textAlign = 'right'; c.fillText(fClock(d.t0 + d.step * n) + '  ' + fBytes(max / d.step * 8).replace('B', 'bit/s'), w - 4, 2);
  }
  (function () {
    var cv = $('tl');
    function x(ev) { return ev.clientX - cv.getBoundingClientRect().left; }
    cv.addEventListener('pointerdown', function (ev) { TL.drag = [x(ev), x(ev)]; cv.setPointerCapture(ev.pointerId); });
    cv.addEventListener('pointermove', function (ev) {
      if (TL.drag) { TL.drag[1] = x(ev); drawTimeline(); return; }
      var d = TL.data;
      if (!d || !d.all.length) return;
      var i = Math.max(0, Math.min(d.all.length - 1, Math.floor(x(ev) / cv.clientWidth * d.all.length)));
      tip(ev, fClock(d.t0 + i * d.step) + '  ' + fBytes(d.all[i]) + (d.match ? '  • ' + fBytes(d.match[i]) : ''));
    });
    cv.addEventListener('pointerleave', function () { $('tip').hidden = true; });
    cv.addEventListener('pointerup', function () {
      var g = TL.drag, d = TL.data; TL.drag = null;
      if (!g || !d || Math.abs(g[1] - g[0]) < 4) { drawTimeline(); return; }
      var span = d.step * d.all.length, base = d.t0 - S.summary.first;
      var a = base + Math.min(g[0], g[1]) / cv.clientWidth * span, b = base + Math.max(g[0], g[1]) / cv.clientWidth * span;
      dropTerms(function (t) { return /^-?t(ime)?[:<>=]/.test(t); });
      addTerms(['t:' + Math.max(0, a).toFixed(a < 100 ? 2 : 0) + '-' + b.toFixed(b < 100 ? 2 : 0)]);
    });
    cv.addEventListener('dblclick', function () { dropTerms(function (t) { return /^-?t(ime)?[:<>=]/.test(t); }); apply(); });
  })();

  // ------------------------------------------------------------------ map
  var AX = 1.2;   // x stretch; follows the pane's shape
  var M = { nodes: [], edges: [], pos: {}, sel: {}, k: 1, tx: 0, ty: 0, alpha: 0, raf: 0, moved: false, hover: -1, max: 1, emax: 1 };
  function mapData(g) {
    M.nodes.forEach(function (n) { M.pos[n.id] = [n.x, n.y]; });
    var n = g.nodes.length, golden = Math.PI * (3 - Math.sqrt(5));
    M.max = 1; M.emax = 1;
    g.nodes.forEach(function (nd) { nd.bytes = nd.tx + nd.rx; if (nd.bytes > M.max) M.max = nd.bytes; });
    g.nodes.forEach(function (nd, i) {
      var p = M.pos[nd.id], rr = 34 * Math.sqrt(n) * Math.sqrt((i + 0.5) / n);
      nd.r = 4 + 17 * Math.sqrt(nd.bytes / M.max); if (nd.other) nd.r = Math.max(nd.r, 10);
      nd.x = p ? p[0] : rr * Math.cos(i * golden); nd.y = p ? p[1] : rr * Math.sin(i * golden);
      nd.vx = nd.vy = 0; nd.deg = 0;
    });
    var seen = new Array(n).fill(0);
    M.edges = g.edges.map(function (e, i) {
      var o = { a: e[0], b: e[1], ab: e[2], ba: e[3], bytes: e[2] + e[3] };
      if (i === 0) M.emax = o.bytes || 1;
      o.strong = g.edges.length <= Math.max(30, 1.5 * n) || o.bytes >= M.emax * 0.05 || seen[o.a] < 2 || seen[o.b] < 2;
      seen[o.a]++; seen[o.b]++;
      if (o.strong) { g.nodes[o.a].deg++; g.nodes[o.b].deg++; }
      return o;
    });
    M.nodes = g.nodes; M.hover = -1; M.sel = {};
    M.alpha = 1;
    for (var t = 0; t < 180; t++) tick();
    if (!M.moved) fit();
    heat(0.1);
  }
  function tick() {
    var ns = M.nodes, n = ns.length, a = M.alpha, i, j, p, q, dx, dy, d2, d, f;
    for (i = 0; i < n; i++) {
      p = ns[i];
      for (j = i + 1; j < n; j++) {
        q = ns[j]; dx = q.x - p.x; dy = q.y - p.y; d2 = dx * dx + dy * dy;
        if (d2 > 202500) continue;
        if (d2 < 1e-4) { dx = 0.1 * (i - j); dy = 0.07; d2 = dx * dx + dy * dy; }
        f = (420 + 30 * (p.r + q.r)) * a / d2;
        p.vx -= dx * f; p.vy -= dy * f; q.vx += dx * f; q.vy += dy * f;
        var gap = p.r + q.r + 30;
        if (d2 < gap * gap) { d = Math.sqrt(d2); f = (gap - d) / d * 0.35; p.vx -= dx * f; p.vy -= dy * f; q.vx += dx * f; q.vy += dy * f; }
      }
    }
    M.edges.forEach(function (e) {
      if (!e.strong) return;
      p = ns[e.a]; q = ns[e.b];
      dx = q.x + q.vx - p.x - p.vx; dy = q.y + q.vy - p.y - p.vy; d = Math.sqrt(dx * dx + dy * dy) || 1e-3;
      f = (d - (80 + p.r + q.r)) / d * a * (0.9 / Math.min(Math.max(1, p.deg), Math.max(1, q.deg)) + 0.06);
      var bias = p.deg / (p.deg + q.deg || 1);
      q.vx -= dx * f * bias; q.vy -= dy * f * bias; p.vx += dx * f * (1 - bias); p.vy += dy * f * (1 - bias);
    });
    for (i = 0; i < n; i++) {
      p = ns[i]; f = (p.deg ? 0.034 : 0.12) * a;
      p.vx -= p.x * f; p.vy -= p.y * f;
      if (p.fixed) { p.vx = p.vy = 0; continue; }
      p.vx *= 0.6; p.vy *= 0.6; p.x += p.vx; p.y += p.vy;
    }
    M.alpha += (0 - a) * 0.022;
  }
  function heat(a) {
    M.alpha = Math.max(M.alpha, a);
    if (M.raf) return;
    (function frame() {
      M.raf = 0;
      if (M.alpha > 0.004) { tick(); if (!M.moved) fit(); drawMap(); M.raf = requestAnimationFrame(frame); } else { M.alpha = 0; drawMap(); }
    })();
  }
  function fit() {
    var cv = $('map'), w = cv.clientWidth, h = cv.clientHeight, x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    if (!M.nodes.length || !w) return;
    AX = Math.max(0.8, Math.min(1.7, w / h));
    M.nodes.forEach(function (n) { x0 = Math.min(x0, n.x * AX); x1 = Math.max(x1, n.x * AX); y0 = Math.min(y0, n.y); y1 = Math.max(y1, n.y); });
    var px = Math.min(90, w * 0.14);
    M.k = Math.min((w - 2 * px) / Math.max(1, x1 - x0), (h - 80) / Math.max(1, y1 - y0), 2.2);
    M.tx = w / 2 - M.k * (x0 + x1) / 2; M.ty = (30 + h - 50) / 2 - M.k * (y0 + y1) / 2;
  }
  function nodeColor(n, C) { return n.bad || n.flags & 6 ? C.critical : n.flags & 128 ? C.serious : C[n.kind] || C.special; }
  function drawMap() {
    var cv = $('map'), dpr = window.devicePixelRatio || 1, w = cv.clientWidth, h = cv.clientHeight;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); }
    var c = cv.getContext('2d'), k = M.k, ns = M.nodes;
    var C = { internal: css('--s1'), external: css('--s2'), special: css('--special'), critical: css('--critical'), serious: css('--serious'), ink: css('--ink'), ink2: css('--ink2'), page: css('--page') };
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    function X(n) { return n.x * AX * k + M.tx; } function Y(n) { return n.y * k + M.ty; }
    c.lineCap = 'round';
    for (var i = M.edges.length - 1; i >= 0; i--) {
      var e = M.edges[i], a = ns[e.a], b = ns[e.b], touch = M.hover === e.a || M.hover === e.b;
      if (!e.strong && !touch) continue;
      var fr = Math.sqrt(e.bytes / M.emax), hot = a.bad || b.bad;
      c.globalAlpha = touch ? 0.9 : hot ? 0.7 : (0.2 + 0.55 * fr) * (M.hover >= 0 ? 0.25 : 1);
      c.strokeStyle = hot ? C.critical : touch ? C.ink : C.ink2;
      c.lineWidth = 0.6 + 5 * fr;
      c.setLineDash(a.other || b.other ? [1.5, 5] : []);
      var x1 = X(a), y1 = Y(a), x2 = X(b), y2 = Y(b), len = Math.hypot(x2 - x1, y2 - y1) || 1;
      c.beginPath(); c.moveTo(x1, y1);
      c.quadraticCurveTo((x1 + x2) / 2 - (y2 - y1) / len * len * 0.1, (y1 + y2) / 2 + (x2 - x1) / len * len * 0.1, x2, y2); c.stroke();
    }
    c.setLineDash([]); c.globalAlpha = 1;
    var placed = [];
    c.textAlign = 'center'; c.textBaseline = 'top'; c.lineJoin = 'round';
    ns.forEach(function (n, i) {
      var x = X(n), y = Y(n), r = Math.max(2.5, n.r * Math.min(1.8, Math.max(0.55, k))), col = nodeColor(n, C);
      n.sr = r;
      c.beginPath(); c.arc(x, y, r, 0, 6.2832);
      if (n.other) { c.fillStyle = C.page; c.fill(); c.setLineDash([3, 3]); c.lineWidth = 1.5; c.strokeStyle = col; c.stroke(); c.setLineDash([]); }
      else {
        c.fillStyle = col; c.fill(); c.lineWidth = 2; c.strokeStyle = C.page; c.stroke();
        if (n.bad || n.flags & 150) {
          c.beginPath(); c.arc(x, y, r + 4, 0, 6.2832); c.lineWidth = 1.4; c.strokeStyle = col; c.stroke();
          if (r >= 5) { c.fillStyle = '#fff'; c.font = '700 ' + Math.round(Math.min(15, r * 1.3)) + 'px system-ui'; c.textBaseline = 'middle'; c.fillText('!', x, y); c.textBaseline = 'top'; }
        }
      }
      if (i === M.hover || M.sel[n.id]) { c.beginPath(); c.arc(x, y, r + 6, 0, 6.2832); c.lineWidth = M.sel[n.id] ? 2.4 : 1.6; c.strokeStyle = M.sel[n.id] ? C.internal : C.ink; c.stroke(); }
      var main = n.other ? '+' + fCount(n.other) + ' ' + n.kind : (n.name || n.id);
      if (main.length > 28) main = '…' + main.slice(-27);
      var sub = !n.other && n.name ? n.id + (n.cc ? ' ' + n.cc : '') : (n.cc || '');
      c.font = (i < 12 ? '600 ' : '') + '11.5px system-ui, sans-serif';
      var tw = c.measureText(main).width, top = y + r + (n.bad || n.flags & 150 ? 7 : 3), two = sub && (i < 12 || k > 1.3 || i === M.hover);
      var rect = [x - tw / 2 - 3, top, x + tw / 2 + 3, top + (two ? 26 : 14)];
      if (i !== M.hover) for (var q = 0; q < placed.length; q++) { var o = placed[q]; if (rect[0] < o[2] && rect[2] > o[0] && rect[1] < o[3] && rect[3] > o[1]) return; }
      placed.push(rect);
      c.lineWidth = 3.2; c.strokeStyle = C.page; c.strokeText(main, x, top); c.fillStyle = C.ink; c.fillText(main, x, top);
      if (two) { c.font = '10.5px system-ui, sans-serif'; c.strokeText(sub, x, top + 13); c.fillStyle = C.ink2; c.fillText(sub, x, top + 13); }
    });
  }
  (function () {
    var cv = $('map'), drag = null;
    function at(ev) { var r = cv.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; }
    function pick(p) {
      var best = -1, bd = 1e9;
      M.nodes.forEach(function (n, i) {
        var d = Math.hypot(n.x * AX * M.k + M.tx - p[0], n.y * M.k + M.ty - p[1]);
        if (d <= Math.max((n.sr || n.r) + 4, 12) && d < bd) { bd = d; best = i; }
      });
      return best;
    }
    cv.addEventListener('contextmenu', function (ev) {
      var hit = pick(at(ev));
      if (hit < 0 || M.nodes[hit].other) { ev.preventDefault(); return; }
      var id = M.nodes[hit].id, ids = Object.keys(M.sel);
      if (ids.length > 1 && M.sel[id]) { openMenu(ev, ['ip:' + ids.join(','), '-ip:' + ids.join(','), 'client:' + ids.join(','), 'server:' + ids.join(',')], ids.join('\n')); return; }
      M.sel = {};
      openMenu(ev, ipTerms('ip', id).slice(2).concat(['client:' + id, 'server:' + id]), id);
    });
    cv.addEventListener('pointerdown', function (ev) { if (ev.button) return; var p = at(ev); drag = { p: p, n: pick(p), tx: M.tx, ty: M.ty, moved: false }; cv.setPointerCapture(ev.pointerId); $('tip').hidden = true; });
    cv.addEventListener('pointermove', function (ev) {
      var p = at(ev);
      if (drag) {
        if (!drag.moved && Math.hypot(p[0] - drag.p[0], p[1] - drag.p[1]) < 4) return;
        drag.moved = true; M.moved = true;
        if (drag.n >= 0) { var n = M.nodes[drag.n]; n.fixed = true; n.x = (p[0] - M.tx) / M.k / AX; n.y = (p[1] - M.ty) / M.k; heat(0.08); }
        else { M.tx = drag.tx + p[0] - drag.p[0]; M.ty = drag.ty + p[1] - drag.p[1]; drawMap(); }
        return;
      }
      var hit = pick(p);
      if (hit !== M.hover) { M.hover = hit; drawMap(); }
      cv.style.cursor = hit >= 0 ? 'pointer' : 'grab';
      if (hit >= 0) { var n2 = M.nodes[hit]; tip(ev, (n2.other ? '+' + fCount(n2.other) + ' ' + n2.kind : n2.id + (n2.name ? '  ' + n2.name : '') + (n2.cc ? '  ' + n2.cc : '')) + '\n↑ ' + fBytes(n2.tx) + '  ↓ ' + fBytes(n2.rx)); }
      else $('tip').hidden = true;
    });
    cv.addEventListener('pointerup', function (ev) {
      var d = drag; drag = null;
      if (!d) return;
      if (d.n >= 0 && d.moved) { M.nodes[d.n].fixed = false; return; }
      if (d.moved || d.n < 0 || M.nodes[d.n].other) return;
      var id = M.nodes[d.n].id;
      if (ev.metaKey || ev.ctrlKey) { if (M.sel[id]) delete M.sel[id]; else M.sel[id] = 1; drawMap(); }
      else addTerm('ip', id, ev.shiftKey || ev.altKey);
    });
    cv.addEventListener('pointerleave', function () { if (!drag) { M.hover = -1; $('tip').hidden = true; drawMap(); } });
    cv.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      var p = at(ev), f = Math.exp(-ev.deltaY * (ev.deltaMode ? 0.05 : 0.0016)), k = Math.min(8, Math.max(0.15, M.k * f));
      f = k / M.k; M.tx = p[0] - (p[0] - M.tx) * f; M.ty = p[1] - (p[1] - M.ty) * f; M.k = k; M.moved = true; drawMap();
    }, { passive: false });
    $('fit').addEventListener('click', function () { M.moved = false; fit(); drawMap(); });
    $('nodes').addEventListener('change', loadGraph);
  })();
  function loadGraph() {
    api('graph', { q: S.q, nodes: $('nodes').value }).then(mapData).catch(function () { /* filter error is shown by the table */ });
  }

  // ------------------------------------------------------------------ packets, decode, hex, stream
  var plist = new VList($('plist'), 19, function (offset, limit) { return api('packets', { flow: S.flow, offset: offset, limit: limit }); }, function (r) {
    var row = el('div', 'row' + (r[0] === S.frame ? ' sel' : ''));
    [[String(r[0] + 1), 62, 'num dim'], [(r[1] - S.flowT0).toFixed(6), 82, 'num'], [r[2] ? '→' : '←', 20, r[2] ? 'k1' : 'k2'], [String(r[3]), 46, 'num'], [r[4], 50, ''], [r[5], 700, '']].forEach(function (c) {
      var d = el('div', c[2], c[0]); d.style.width = c[1] + 'px'; row.appendChild(d);
    });
    row.addEventListener('click', function () { S.keys = 'packets'; showPacket(r[0]); });
    return row;
  });
  function selectFlow(r) {
    S.flow = r[0]; S.flowT0 = r[1]; S.frame = -1;
    $('detail').hidden = false; $('split-detail').hidden = false;
    $('dtitle').textContent = r[2] ? r[2] + (r[3] ? ':' + r[3] : '') + ' → ' + r[4] + (r[5] ? ':' + r[5] : '') + '  ' + (r[8] || r[7]) : r[8];
    var box = $('dfp'); box.textContent = '';
    [['ja4', 15], ['ja3', 16], ['ja4s', 17], ['ja3s', 18], ['ja4h', 19], ['ja4x', 20], ['ja4t', 21], ['ja4ts', 22], ['ja4ssh', 23]].forEach(function (f) {
      if (!r[f[1]]) return;
      var t = el('span', 'tag', f[0] + ' ' + r[f[1]]);
      t.addEventListener('click', function (ev) { addTerm(f[0], r[f[1]], ev.shiftKey || ev.altKey); });
      t.addEventListener('contextmenu', function (ev) { openMenu(ev, cellTerms(f[0], r), r[f[1]], f[0]); });
      box.appendChild(t);
    });
    $('ptree').textContent = ''; $('phex').textContent = '';
    table.paint(); plist.reset(); drawTimeline();
    if (S.stream) loadStream();
    window.dispatchEvent(new Event('resize'));
  }
  plist.onTotal = function (res) { if (S.frame < 0 && res.rows.length) showPacket(res.rows[0][0]); };
  function showPacket(n) {
    S.frame = n; plist.paint();
    api('packet', { n: n }).then(function (p) {
      if (p.frame !== S.frame) return;
      var hex = $('phex'), tree = $('ptree'), bytes = p.hex.length / 2, cells = [], asc = [], shown = Math.min(bytes, 8192);
      hex.textContent = '';
      for (var o = 0; o < shown; o += 16) {
        hex.appendChild(el('i', '', ('000' + o.toString(16)).slice(-4) + '  '));
        var tail = document.createDocumentFragment();
        for (var i = o; i < o + 16; i++) {
          if (i < shown) {
            var v = parseInt(p.hex.substr(i * 2, 2), 16), hb = el('b', '', p.hex.substr(i * 2, 2)), ab = el('b', '', v >= 32 && v < 127 ? String.fromCharCode(v) : '.');
            cells.push(hb); asc.push(ab); hex.appendChild(hb); tail.appendChild(ab);
          } else hex.appendChild(document.createTextNode('  '));
          hex.appendChild(document.createTextNode(i % 16 === 7 ? '  ' : ' '));
        }
        hex.appendChild(document.createTextNode(' ')); hex.appendChild(tail); hex.appendChild(document.createTextNode('\n'));
      }
      if (shown < bytes) hex.appendChild(el('i', '', '… ' + (bytes - shown) + ' more bytes'));
      var lit = [], onNode = null;
      function light(off, len, node) {
        lit.forEach(function (b) { b.classList.remove('hl'); }); lit = [];
        if (onNode) onNode.classList.remove('on');
        onNode = node; if (node) node.classList.add('on');
        for (var i = off; i < Math.min(off + len, shown); i++) { cells[i].classList.add('hl'); asc[i].classList.add('hl'); lit.push(cells[i], asc[i]); }
        if (lit.length) lit[0].scrollIntoView({ block: 'nearest' });
      }
      function build(nodes, depth) {
        var frag = document.createDocumentFragment();
        nodes.forEach(function (nd) {
          var line = el('span', 'f'); line.appendChild(el('span', '', nd[0])); if (nd[1] !== '') line.appendChild(el('span', 'v', nd[1]));
          line.addEventListener('click', function (ev) { light(nd[2], nd[3], line); if (nd[4].length) ev.stopPropagation(); });
          line.addEventListener('mouseenter', function () { if (!onNode || !onNode.dataset.pin) light(nd[2], nd[3], line); });
          if (nd[4].length) {
            var det = el('details'), sum = el('summary'); sum.appendChild(line); det.appendChild(sum); det.open = depth === 0 ? false : false;
            det.appendChild(build(nd[4], depth + 1)); frag.appendChild(det);
          } else { var leaf = el('div', 'leaf'); leaf.appendChild(line); frag.appendChild(leaf); }
        });
        return frag;
      }
      tree.textContent = '';
      tree.appendChild(el('div', 'leaf dim', '#' + (p.frame + 1) + '  ' + fDate(p.ts) + '  ' + p.wire + ' B' + (p.captured < p.wire ? ' (' + p.captured + ' captured)' : '') + '  ' + p.linktype));
      tree.appendChild(build(p.tree, 0));
      var last = tree.querySelectorAll(':scope > details'); if (last.length) last[last.length - 1].open = true;
    });
  }
  function loadStream() {
    var body = $('sbody'); body.textContent = '';
    api('stream', { flow: S.flow }).then(function (st) {
      $('sinfo').textContent = fBytes(st.bytes) + (st.cut ? ' …' : '');
      st.chunks.forEach(function (ch) {
        var text = '', h = ch[1], i, v;
        if (S.hexMode) {
          for (i = 0; i < h.length; i += 32) {
            var line = h.substr(i, 32), a = '';
            for (var j = 0; j < line.length; j += 2) { v = parseInt(line.substr(j, 2), 16); a += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
            text += ('00000' + (i / 2).toString(16)).slice(-6) + '  ' + line.replace(/(..)/g, '$1 ') + ' '.repeat((32 - line.length) / 2 * 3) + ' ' + a + '\n';
          }
        } else {
          for (i = 0; i < h.length; i += 2) { v = parseInt(h.substr(i, 2), 16); text += v === 10 || v === 9 || (v >= 32 && v < 127) ? String.fromCharCode(v) : v === 13 ? '' : '.'; }
        }
        body.appendChild(el('div', ch[0] ? 'up' : 'down', text));
      });
    });
  }
  $('dmode').addEventListener('click', function () {
    S.stream = !S.stream; $('dmode').textContent = S.stream ? 'packets' : 'stream';
    $('stream').hidden = !S.stream; $('dbody').hidden = S.stream;
    if (S.stream) loadStream(); else plist.paint();
  });
  $('shex').addEventListener('click', function () { S.hexMode = !S.hexMode; $('shex').textContent = S.hexMode ? 'text' : 'hex'; loadStream(); });
  $('dclose').addEventListener('click', function () { S.flow = -1; $('detail').hidden = true; $('split-detail').hidden = true; table.paint(); window.dispatchEvent(new Event('resize')); });

  // ------------------------------------------------------------------ splitters, tip, theme
  function tip(ev, text) {
    var t = $('tip'); t.textContent = text; t.hidden = false;
    var r = t.getBoundingClientRect();
    t.style.left = Math.min(window.innerWidth - r.width - 6, ev.clientX + 14) + 'px';
    t.style.top = Math.min(window.innerHeight - r.height - 6, ev.clientY + 14) + 'px';
  }
  function splitter(bar, target, horizontal) {
    bar.addEventListener('pointerdown', function (ev) {
      bar.setPointerCapture(ev.pointerId);
      function move(e) {
        if (horizontal) target.style.flexBasis = Math.max(90, Math.min(window.innerHeight - 220, window.innerHeight - e.clientY)) + 'px';
        else target.style.flexBasis = Math.max(120, Math.min(window.innerWidth - 240, e.clientX)) + 'px';
        window.dispatchEvent(new Event('resize'));
      }
      function up() { bar.removeEventListener('pointermove', move); bar.removeEventListener('pointerup', up); }
      bar.addEventListener('pointermove', move); bar.addEventListener('pointerup', up);
    });
  }
  splitter($('split-map'), $('mapbox'), false);
  splitter($('split-detail'), $('detail'), true);
  window.addEventListener('resize', function () { drawTimeline(); if (!M.moved) fit(); drawMap(); });
  (function () {
    var order = ['auto', 'dark', 'light'], cur = 'auto';
    try { cur = localStorage.getItem('pcm-theme') || 'auto'; } catch (e) { /* no storage */ }
    function apply() {
      if (cur === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', cur);
      $('theme').textContent = cur; drawTimeline(); drawMap();
    }
    $('theme').addEventListener('click', function () { cur = order[(order.indexOf(cur) + 1) % 3]; try { localStorage.setItem('pcm-theme', cur); } catch (e) { /* no storage */ } apply(); });
    apply();
  })();

  // ------------------------------------------------------------------ filter bar
  function refresh() {
    $('err').textContent = ''; $('fbox').classList.remove('bad'); clearSel();
    $('noise').classList.toggle('on', hasTerm('-is:noise'));
    Array.prototype.forEach.call($('lenses').children, function (b) { b.classList.toggle('on', hasTerm('is:' + b.dataset.l)); });
    table.reset(); loadGraph();
    api('timeline', { q: S.q, bins: Math.max(60, Math.min(1200, Math.floor($('tl').clientWidth / 2))) }).then(function (d) { TL.data = d; drawTimeline(); }).catch(function () { /* shown by the table */ });
    api('totals', { q: S.q }).then(function (t) { $('hits').textContent = fCount(t.flows) + ' flows  ' + fCount(t.packets) + ' pkts  ' + fBytes(t.bytes); }).catch(function () { $('hits').textContent = ''; });
  }
  $('q').addEventListener('keydown', function (ev) {
    var q = $('q');
    if (ev.key === 'Enter' && q.value.trim()) { var typed = split(q.value); q.value = ''; typed.forEach(function (t) { S.terms.push({ t: t, on: true }); }); apply(); }
    else if (ev.key === 'Backspace' && !q.value && S.terms.length) { ev.preventDefault(); q.value = S.terms.pop().t; apply(); }   // edit the last term
  });
  $('fbox').addEventListener('click', function (ev) { if (ev.target === $('fbox')) $('q').focus(); });
  $('clear').addEventListener('click', function () { $('q').value = ''; setQ(''); $('q').focus(); });
  $('noise').addEventListener('click', function () { toggleTerm('-is:noise'); });
  document.addEventListener('keydown', function (ev) {
    if (ev.key === '/' && document.activeElement !== $('q') && document.activeElement.tagName !== 'INPUT') { ev.preventDefault(); $('q').focus(); $('q').select(); }
    if (ev.key === 'Escape') { $('colmenu').hidden = true; closeMenu(); if (Object.keys(SEL).length || Object.keys(M.sel).length) { clearSel(); M.sel = {}; table.paint(); drawMap(); } if (!$('overlay').hidden && S.summary) $('overlay').hidden = true; }
    if ((ev.key === 'ArrowDown' || ev.key === 'ArrowUp') && !/INPUT|SELECT/.test(document.activeElement.tagName) && $('overlay').hidden) {
      var d = ev.key === 'ArrowDown' ? 1 : -1, r;
      if (S.keys === 'packets' && !S.stream) { r = plist.step(function (x) { return x[0] === S.frame; }, d); if (r) showPacket(r[0]); ev.preventDefault(); }
      else if (S.keys === 'flows' && !S.group) { r = table.step(function (x) { return x[0] === S.flow; }, d); if (r) selectFlow(r); ev.preventDefault(); }
    }
  });

  // ------------------------------------------------------------------ open, progress, start
  function ready(sum) {
    S.summary = sum;
    document.title = sum.file.split(/[\\/]/).pop() + ' – pycapmap';
    $('file').textContent = sum.file.split(/[\\/]/).pop(); $('file').title = sum.file;
    $('counts').textContent = fCount(sum.packets) + ' pkts  ' + fBytes(sum.bytes) + '  ' + fCount(sum.flows) + ' flows  ' + fCount(sum.hosts) + ' hosts  ' + fDur(sum.last - sum.first) + '  ' + sum.engine + (sum.warnings.length ? '  ⚠ ' + sum.warnings.join('; ') : '') + (sum.overflow ? '  ⚠ flow limit' : '');
    var box = $('lenses'); box.textContent = '';
    [['rare', 'rare'], ['beacon', 'beacon'], ['rarefp', 'rare fp'], ['thin', 'thin'], ['scan', 'scan'], ['bad', 'bad ip'], ['badfp', 'bad fp']].forEach(function (l) {
      if (!sum.lenses[l[0]]) return;
      var b = el('button', 'chip', l[1]); b.dataset.l = l[0]; b.appendChild(el('small', '', fCount(sum.lenses[l[0]])));
      b.addEventListener('click', function () { toggleTerm('is:' + l[0]); });
      box.appendChild(b);
    });
    $('noise').textContent = 'noise'; $('noise').appendChild(el('small', '', fCount(sum.lenses.noise)));
    S.flow = -1; $('detail').hidden = true; $('split-detail').hidden = true;
    M.pos = {}; M.nodes = []; M.moved = false;
    $('overlay').hidden = true;
    drawHead(); setQ('');
  }
  function poll() {
    api('status').then(function (st) {
      if (st.state === 'loading') {
        var p = st.progress || {};
        $('overlay').hidden = false; $('progress').hidden = false; $('picker').hidden = true;
        $('pstage').textContent = { read: 'reading', unpack: 'decompressing', index: 'indexing' }[p.stage] || '';
        $('pbar').firstChild.style.width = (p.total ? Math.min(100, 100 * p.done / p.total) : 0) + '%';
        $('pnum').textContent = (p.total ? fBytes(p.done) + ' / ' + fBytes(p.total) : '') + (p.packets ? '   ' + fCount(p.packets) + ' pkts' : '');
        setTimeout(poll, 200);
      } else if (st.state === 'ready' && st.summary && (!S.summary || S.loading)) {
        S.loading = false; if (st.error) pick(st, st.error); else ready(st.summary);
      } else if (st.state !== 'ready' || !S.summary) { S.loading = false; pick(st, st.error); }
      else { S.loading = false; if (st.error) pick(st, st.error); }
    }).catch(function (e) {
      if (e.message !== 'forbidden') { setTimeout(poll, 1000); return; }
      $('overlay').hidden = false; $('progress').hidden = true; $('picker').hidden = false;
      $('path').hidden = true; $('lserr').textContent = 'open the link pycapmap printed';   // no or wrong token
    });
  }
  function pick(st, error) {
    $('overlay').hidden = false; $('progress').hidden = true; $('picker').hidden = false;
    $('lserr').textContent = error || '';
    list(st && st.root ? st.root : $('path').value);
  }
  function list(dir) {
    api('ls', { dir: dir }).then(function (res) {
      $('path').value = res.dir;
      var box = $('ls'); box.textContent = '';
      if (res.error) $('lserr').textContent = res.error;
      var up = el('div', 'd'); up.appendChild(el('span', '', '..')); up.addEventListener('click', function () { list(res.parent); }); box.appendChild(up);
      res.entries.forEach(function (e) {
        var row = el('div', e.dir ? 'd' : ''); row.appendChild(el('span', '', e.name + (e.dir ? '/' : '')));
        if (!e.dir) row.appendChild(el('small', '', fBytes(e.size)));
        var full = res.dir.replace(/[\\/]$/, '') + '/' + e.name;
        row.addEventListener('click', function () { if (e.dir) list(full); else openFile(full); });
        box.appendChild(row);
      });
    });
  }
  function openFile(path) { S.loading = true; api('open', { path: path }, true).then(function () { setTimeout(poll, 100); }); }
  $('path').addEventListener('keydown', function (ev) {
    if (ev.key !== 'Enter') return;
    var v = $('path').value.trim();
    if (/\.(pcap|pcapng|cap|dmp|gz|bz2|xz|zst)$/i.test(v)) openFile(v); else list(v);
  });
  $('open').addEventListener('click', function () { api('status').then(function (st) { pick(st, ''); }); });
  $('overlay').addEventListener('click', function (ev) { if (ev.target === $('overlay') && S.summary && $('progress').hidden) $('overlay').hidden = true; });
  $('pcancel').addEventListener('click', function () { api('cancel', {}, true); });
  poll();
})();
