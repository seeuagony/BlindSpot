(function () {
  'use strict';
  var app = document.getElementById('app');

  // ---- helpers
  function h(tag, props) {
    var el = document.createElement(tag), k, i;
    for (k in props || {}) {
      var v = props[k];
      if (v === undefined || v === null || v === false) continue;
      if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else if (k === 'value' || k === 'disabled' || k === 'checked') el[k] = v;
      else if (k === 'style') el.style.cssText = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === undefined || c === null || c === false) return;
    if (Array.isArray(c)) c.forEach(function (x) { add(el, x); });
    else el.appendChild(c.nodeType ? c : document.createTextNode(String(c)));
  }
  function fill(el) { el.textContent = ''; for (var i = 1; i < arguments.length; i++) add(el, arguments[i]); return el; }
  var NS = 'http://www.w3.org/2000/svg';
  function svg(vb, cls, parts) {
    var s = document.createElementNS(NS, 'svg'); s.setAttribute('viewBox', vb); s.setAttribute('class', cls); s.setAttribute('aria-hidden', 'true');
    parts.forEach(function (p) { var e = document.createElementNS(NS, p[0]); for (var k in p[1]) e.setAttribute(k, p[1][k]); s.appendChild(e); });
    return s;
  }
  var ICON = {
    home: 'M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z', peers: 'M9 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM11 17.6h2',
    nodes: 'M5.5 4h13A1.5 1.5 0 0 1 20 5.500v4a1.500 1.500 0 0 1-1.500 1.500h-13A1.500 1.500 0 0 1 4 9.500v-4A1.500 1.500 0 0 1 5.500 4zM5.500 13h13a1.500 1.500 0 0 1 1.500 1.500v4a1.500 1.500 0 0 1-1.500 1.500h-13A1.500 1.500 0 0 1 4 18.500v-4A1.500 1.500 0 0 1 5.500 13zM7.500 7.500h.01M7.500 16.500h.01',
    network: 'M4 7h9M17 7h3M4 17h3M11 17h9M13 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0M7 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0', security: 'M6.500 11h11a1.500 1.500 0 0 1 1.500 1.500v6a1.500 1.500 0 0 1-1.500 1.500h-11A1.500 1.500 0 0 1 5 18.500v-6A1.500 1.500 0 0 1 6.500 11zM8 11V8a4 4 0 0 1 8 0v3',
    out: 'M10 4H6a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h4M15 8l4 4-4 4M19 12H9', plus: 'M12 5v14M5 12h14', x: 'M6 6l12 12M18 6L6 18', key: 'M4 15a4 4 0 1 0 8 0 4 4 0 1 0-8 0M11 12l8-8M16 7l2.500 2.500',
    power: 'M12 4v8M7 7a7 7 0 1 0 10 0', trash: 'M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13', copy: 'M9 9h11v11H9zM5 15H4V4h11v1', down: 'M12 4v11M7 11l5 5 5-5M5 20h14', pulse: 'M3 12h4l3-7 4 14 3-7h4',
    clock: 'M4 12a8 8 0 1 0 16 0 8 8 0 1 0-16 0M12 8v4l3 2', bars: 'M5 20V11M12 20V4M19 20v-7', up: 'M5 16l5-5 3 3 6-7M19 12V7h-5', off: 'M4 12a8 8 0 1 0 16 0 8 8 0 1 0-16 0M6.500 6.500l11 11', edit: 'M4 20h4L19 9l-4-4L4 16z'
  };
  function ic(n) { return svg('0 0 24 24', 'i', [['path', { d: ICON[n] }]]); }
  function logo() { return svg('0 0 40 26', 'logo', [['path', { d: 'M2 13S9 2 20 2s18 11 18 11-7 11-18 11S2 13 2 13z', fill: 'none', stroke: '#E9E7E3', 'stroke-width': 2.2 }], ['circle', { cx: 20, cy: 13, r: 7, fill: '#A5162A' }]]); }

  function api(method, path, body) {
    return fetch('/api' + path, { method: method, credentials: 'same-origin', headers: method === 'GET' ? {} : { 'X-Blindspot': '1', 'Content-Type': 'application/json' }, body: method === 'GET' ? undefined : JSON.stringify(body || {}) })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (r.ok) return j;
          var e = new Error(j.error || 'Request failed'); e.status = r.status;
          if (r.status === 401 && path !== '/login') signIn();
          throw e;
        });
      }, function () { throw new Error('No connection to the panel'); });
  }
  var toastTimer;
  function toast(msg, bad) {
    var old = document.querySelector('.toast'); if (old) old.remove();
    document.body.appendChild(h('div', { class: 'toast' + (bad ? ' bad' : ''), role: 'status' }, msg));
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { var t = document.querySelector('.toast'); if (t) t.remove(); }, 4000);
  }
  function oops(e) { if (e.status !== 401) toast(e.message, true); }
  function copy(text) {
    var ok = function () { toast('Copied'); };
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(ok, oops);
    var t = h('textarea', { style: 'position:fixed;opacity:0' }); t.value = text; document.body.appendChild(t); t.select();
    if (document.execCommand('copy')) ok(); else toast('Copy failed', true);
    t.remove();
  }
  function bytes(n) { var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0; n = n || 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i && n < 100 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i]; }
  function bits(n) { return n >= 1e6 ? (n / 1e6).toFixed(1) + ' Mbit/s' : Math.round((n || 0) / 1e3) + ' kbit/s'; }
  function span(s) { s = Math.max(0, Math.round(s)); var d = Math.floor(s / 86400), hh = Math.floor(s / 3600) % 24, m = Math.floor(s / 60) % 60; return d ? d + 'd ' + hh + 'h' : hh ? hh + 'h ' + m + 'm' : m ? m + 'm ' + s % 60 + 's' : s + 's'; }
  function ago(t, now) { return t ? span(now - t) : '-'; }
  function when(t) { var d = new Date(t * 1000); return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }); }
  function day(t) { return t ? new Date(t * 1000).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : 'Never'; }
  var COLOR = { Online: 'green', OK: 'green', Up: 'green', Pass: 'green', Current: 'green', Offline: 'gray', Disabled: 'gray', Expired: 'amber', Limited: 'amber', Reverted: 'amber', Warning: 'amber', Applying: 'amber', Waiting: 'amber', Updating: 'amber' };
  function tag(t) { return h('span', { class: 'tag ' + (COLOR[t] || 'rose') }, t); }
  function mono(t) { return h('span', { class: 'm s13' }, t === undefined || t === null || t === '' ? '-' : t); }
  function table(cols, rows, min) {
    return h('div', { class: 'scroll' }, h('table', { style: min ? 'min-width:' + min + 'px' : '' }, h('thead', {}, h('tr', {}, cols.map(function (c) { return h('th', { scope: 'col' }, c); }))),
      h('tbody', {}, rows.map(function (r) { return h('tr', {}, r.map(function (c, i) { return i ? h('td', {}, c) : h('th', { scope: 'row' }, c); })); }))));
  }
  function bar(title) { return h('div', { class: 'bar' }, h('h2', {}, title), h('div', { class: 'row' }, [].slice.call(arguments, 1))); }
  function kv(rows) { return h('dl', { class: 'kv' }, rows.map(function (r) { return h('div', {}, h('dt', {}, r[0]), h('dd', { class: 'm' }, r[1] === '' || r[1] === undefined || r[1] === null ? '-' : r[1])); })); }
  function stat(i, l, v) { return h('dl', { class: 'panel stat' }, h('span', {}, ic(i)), h('div', { class: 'grow' }, h('dt', {}, l), h('dd', { class: 'm' }, v))); }
  function btn(label, fn, cls, icon) { return h('button', { type: 'button', class: 'b ' + (cls || ''), onclick: fn }, icon && ic(icon), label); }
  function tool(label, icon, fn, style) { return h('button', { type: 'button', class: 'b i g', 'aria-label': label, title: label, onclick: fn, style: style }, ic(icon)); }
  var uid = 0;
  function field(label, props, opts) {
    var id = 'f' + (++uid), el;
    props = Object.assign({ id: id, class: 'f' + (props && props.sans ? '' : ' m') }, props); delete props.sans;
    if (opts) { el = h('select', Object.assign(props, { class: 'f' }), opts.map(function (o) { return h('option', { value: o[0] }, o[1]); })); if (props.value !== undefined) el.value = props.value; }
    else el = h('input', Object.assign({ type: 'text', autocomplete: 'off', spellcheck: 'false' }, props));
    return { el: h('div', {}, h('label', { class: 'l', for: id }, label), el), in: el };
  }
  function toggle(label, on, fn) {
    var id = 'f' + (++uid), b = h('button', { type: 'button', role: 'switch', 'aria-checked': String(!!on), 'aria-labelledby': id, onclick: function () { var v = b.getAttribute('aria-checked') !== 'true'; b.setAttribute('aria-checked', String(v)); fn(v); } }, h('i', {}));
    return h('div', { class: 'sw' }, h('span', { id: id }, label), b);
  }
  function modal(title, body, foot) {
    var back = document.activeElement;
    function close() { c.remove(); document.removeEventListener('keydown', esc); if (back && back.focus) back.focus(); }
    function esc(e) { if (e.key === 'Escape') close(); }
    var c = h('div', { class: 'cover' }, h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('header', {}, h('h2', {}, title), tool('Close', 'x', function () { close(); })), h('section', {}, body), h('footer', {}, foot(close))));
    document.body.appendChild(c); document.addEventListener('keydown', esc);
    var f = c.querySelector('section input, section select, footer .k'); if (f) f.focus();
    return close;
  }
  function confirm(title, text, label, fn) {
    var err = h('div', { class: 'err' });
    modal(title, [text && h('div', { style: 'overflow-wrap:anywhere' }, text), err], function (close) {
      return [btn('Cancel', close), btn(label, function () { fn().then(close, function (e) { err.textContent = e.message; }); }, 'k')];
    });
  }

  // ---- client config
  function config(priv, ip, psk, p) {
    return '[Interface]\nPrivateKey = ' + priv + '\nAddress = ' + ip + '/32\n' + (p.dns ? 'DNS = ' + p.dns + '\n' : '') + 'MTU = ' + p.mtu + '\n\n[Peer]\nPublicKey = ' + p.server +
      '\nPresharedKey = ' + psk + '\nEndpoint = ' + p.endpoint + '\nAllowedIPs = ' + p.allowed_ips + (p.keepalive ? '\nPersistentKeepalive = ' + p.keepalive : '') + '\n';
  }
  function qr(text) {
    var q = qrcode(0, 'L'); q.addData(text); q.make();
    var n = q.getModuleCount(), d = '', y, x;
    for (y = 0; y < n; y++) for (x = 0; x < n; x++) if (q.isDark(y, x)) d += 'M' + x + ' ' + y + 'h1v1h-1z';
    var s = svg('0 0 ' + n + ' ' + n, '', [['path', { d: d, fill: '#0B0B0B' }]]); s.setAttribute('shape-rendering', 'crispEdges');
    return h('div', { class: 'qr', role: 'img', 'aria-label': 'QR code' }, s);
  }
  function showConfig(name, conf) {
    var file = name.replace(/[^A-Za-z0-9_=+.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 15) || 'bs-' + conf.match(/Address = [\d.]+\.(\d+)\//)[1];
    modal(name, h('div', { style: 'display:flex;flex-wrap:wrap;gap:20px' }, qr(conf), h('pre', { class: 'm f', style: 'flex:1 1 260px;min-width:0;width:auto;padding:14px' }, conf.replace(/((?:Private|Preshared)Key = ).*/g, '$1••••••••'))),
      function (close) {
        return [btn('Copy', function () { copy(conf); }, '', 'copy'), btn('Download', function () {
          var u = URL.createObjectURL(new Blob([conf], { type: 'application/octet-stream' })), a = h('a', { href: u, download: file + '.conf' });
          document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 1000);
        }, '', 'down'), btn('Done', close, 'k')];
      });
  }

  // ---- sign in
  var eye, timer, page = 0;
  function reset() { page++; clearInterval(timer); if (eye) { eye.destroy(); eye = null; } }
  function mountEye(c, o) { eye = window.BSEye.mount(c, o); }
  function authScreen(fields, label, submit) {
    reset(); document.querySelectorAll('.cover').forEach(function (c) { c.remove(); });
    var cv = h('canvas', { 'aria-hidden': 'true' }), err = h('div', { class: 'err', role: 'alert' }), go = h('button', { class: 'b k', style: 'min-height:40px' }, label);
    var form = h('form', { onsubmit: function (e) {
      e.preventDefault(); if (go.disabled) return; go.disabled = true; err.textContent = '';
      submit().catch(function (x) { err.textContent = x.message; if (eye) { eye.set({ threat: 1 }); eye.alarm(); setTimeout(function () { if (eye) eye.set({ threat: 0 }); }, 1500); } }).then(function () { go.disabled = false; });
    } }, h('div', { class: 'brand' }, logo(), h('h1', { style: 'font-size:19px' }, 'Blindspot')), fields, err, go);
    fill(app, h('div', { class: 'login' }, cv, form));
    form.querySelectorAll('input[type=password]').forEach(function (i) { i.addEventListener('focus', function () { if (eye) eye.set({ shut: 1 }); }); i.addEventListener('blur', function () { if (eye) eye.set({ shut: 0 }); }); });
    mountEye(cv, { scale: .84, x: 0, y: .02, cell: 6, dim: .82, small: { x: 0, y: .05, scale: .5, cell: 5, dim: .82 } });
  }
  var CODE = { inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 };
  function signIn() {
    if (document.querySelector('.login')) return;
    var pw = field('Password', { type: 'password', sans: 1, autocomplete: 'current-password' }), code = field('2FA code', CODE);
    authScreen([pw.el, code.el], 'Sign in', function () {
      return api('POST', '/login', { password: pw.in.value, code: code.in.value }).then(function (r) { if (r.setup) setup(); else start(); });
    });
  }
  function setup() {
    fill(app);
    api('GET', '/setup').then(function (s) {
      var a = field('New password', { type: 'password', sans: 1, autocomplete: 'new-password' }), b = field('Repeat password', { type: 'password', sans: 1, autocomplete: 'new-password' }), c = field('2FA code', CODE);
      authScreen([h('div', { style: 'display:flex;justify-content:center' }, h('div', { style: 'width:180px' }, function () { var q = qr(s.uri); q.style.cssText = 'width:180px;height:180px;padding:12px'; return q; }())),
        h('button', { type: 'button', class: 'b g m s13', style: 'white-space:normal;overflow-wrap:anywhere;min-height:44px', 'aria-label': 'Copy 2FA key', onclick: function () { copy(s.secret); } }, s.secret.replace(/(.{4})/g, '$1 ').trim()), c.el, a.el, b.el], 'Save', function () {
        if (a.in.value !== b.in.value) return Promise.reject(new Error('Passwords do not match'));
        return api('POST', '/setup', { password: a.in.value, code: c.in.value }).then(start);
      });
      document.querySelector('.login').style.justifyContent = 'flex-start'; document.querySelector('.login form').style.paddingTop = '40px'; document.querySelector('.login canvas').style.display = 'none';
    }).catch(function (e) { toast(e.message, true); });
  }

  // ---- shell
  var PAGES = { home: ['Overview', 'Home', home], peers: ['Management', 'Peers', peers], nodes: ['Management', 'Nodes', nodes], network: ['Configuration', 'Network', network], security: ['Configuration', 'Security', security] };
  var version = '';
  function start() { app.textContent = ''; route(); }
  function route() {
    reset();
    var id = location.hash.slice(2); if (!PAGES[id]) id = 'home';
    var p = PAGES[id], body = h('div', { style: 'display:contents' }), act = h('div', { class: 'row' }), groups = {};
    Object.keys(PAGES).forEach(function (k) { (groups[PAGES[k][0]] = groups[PAGES[k][0]] || []).push(k); });
    fill(app, h('div', { class: 'shell' }, h('aside', { class: 'side' }, h('div', { class: 'brand' }, logo(), 'Blindspot'),
      Object.keys(groups).map(function (g) { return h('div', {}, h('h2', {}, g.toUpperCase()), h('nav', { 'aria-label': g }, groups[g].map(function (k) { return h('a', { href: '#/' + k, 'aria-current': k === id ? 'page' : null }, ic(k), PAGES[k][1]); }))); }),
      h('div', { class: 'ver m' }, version && 'v' + version)),
      h('main', {}, h('header', { class: 'row between' }, h('div', {}, h('h1', {}, p[1]), h('div', { class: 'crumb' }, p[0] + ' / ' + p[1])), h('div', { class: 'row' }, act,
        h('button', { type: 'button', class: 'b i', 'aria-label': 'Sign out', title: 'Sign out', onclick: function () { api('POST', '/logout').then(signIn, oops); } }, ic('out')))), body)));
    document.title = p[1] + ' · Blindspot';
    p[2](body, act, page);
  }
  // Loads now and every five seconds while the page stays open.
  function poll(path, my, fn) {
    var last = '';
    function get() { return api('GET', path).then(function (d) { if (my === page) { last = ''; fn(d); } }, function (e) { if (my === page && e.message !== last) { last = e.message; oops(e); } }); }
    get(); timer = setInterval(function () { if (!document.hidden) get(); }, 5000);
    return get;
  }

  // ---- home
  function home(body, act, my) {
    fill(act, h('a', { class: 'b k', href: '#/peers', onclick: function () { wantNew = true; } }, ic('plus'), 'Create peer'));
    var cv = h('canvas', { role: 'img', 'aria-label': 'Tunnel state' }), tun = h('div', { class: 'panel', style: 'flex:2 1 560px' }), warn = h('div', { style: 'display:contents' }), rest = h('div', { style: 'display:contents' });
    fill(body, warn, h('div', { class: 'wrap' }, h('div', { class: 'panel eye' }, cv), tun), rest);
    mountEye(cv, { scale: .92, x: 0, y: 0, cell: 4, dim: .82 });
    poll('/overview', my, function (d) {
      var t = d.tunnel; version = d.version; document.querySelector('.ver').textContent = 'v' + version;
      if (eye) eye.set({ shut: t.up ? 0 : 1 });
      fill(warn, t.error && h('div', { class: 'note' }, t.error));
      fill(tun, bar('Tunnel', tag(t.up ? 'Up' : t.joined ? 'Down' : 'No exit node')),
        table(['Node', 'Role', 'Address', 'CPU', 'RAM', 'Uptime'], d.nodes.filter(Boolean).map(function (n) { var s = n.sys || {}; return [n.name, n.role, mono(n.ip), mono(Math.round(s.cpu || 0) + '%'), mono(Math.round((s.ram_used || 0) / 1048576) + ' / ' + Math.round((s.ram_total || 0) / 1048576) + ' MB'), mono(span(s.uptime || 0))]; }), 560),
        h('div', { style: 'border-top:1px solid var(--line)' }, t.joined ? kv([['Handshake', t.handshake ? ago(t.handshake, d.now) + ' ago' : 'never'], ['Latency', t.up ? Math.round(t.rtt || 0) + ' ms' : '-'], ['Loss, 1h', ((t.loss || 0) * 100).toFixed(1) + '%'], ['MTU', t.mtu]]) : h('div', { style: 'padding:14px 16px' }, h('a', { class: 'b', href: '#/nodes' }, ic('plus'), 'Add node'))));
      var p = d.peers, f = d.traffic;
      fill(rest, section('Bandwidth', stat('bars', 'Today', bytes(f.day)), stat('bars', 'Last 7 days', bytes(f.week)), stat('bars', 'Last 30 days', bytes(f.month)), stat('up', 'Current rate', bits(f.rate))),
        section('Peers', stat('peers', 'Total', p.total || 0), stat('pulse', 'Online', p.online || 0), stat('clock', 'Offline', p.offline || 0), stat('off', 'Disabled', p.disabled || 0)),
        h('section', { class: 'panel' }, bar('Recent events', h('a', { href: '#/security', class: 's13', style: 'text-decoration:none' }, 'Audit log')), events(d.events)));
    });
  }
  function section(t) { return h('section', { class: 'sec' }, h('h2', {}, t), h('div', { class: 'wrap' }, [].slice.call(arguments, 1))); }
  function events(list) {
    if (!list.length) return h('div', { class: 'empty' }, 'No events');
    return table(['Time', 'Event', 'Subject', 'Source', 'Result'], list.map(function (e) { return [mono(when(e.time)), e.event, e.subject || '-', mono(e.source), tag(e.result)]; }), 760);
  }

  // ---- peers
  var wantNew = false;
  function peers(body, act, my) {
    var data, q = '', f = 'All', tabs = h('div', { class: 'row', style: 'gap:2px', role: 'group', 'aria-label': 'Status' }), list = h('div', {});
    var group = function (p) { return p.status === 'Online' || p.status === 'Offline' ? p.status : 'Disabled'; };
    fill(act, btn('Create peer', function () { edit(); }, 'k', 'plus'));
    fill(body, h('section', { class: 'panel' }, h('div', { class: 'bar', style: 'justify-content:flex-start' }, h('input', { class: 'f', type: 'search', 'aria-label': 'Search peers', placeholder: 'Search', style: 'flex:1 1 200px;max-width:280px', oninput: function (e) { q = e.target.value.toLowerCase().trim(); draw(); } }), tabs), list));
    var load = poll('/peers', my, function (d) { data = d; draw(); if (wantNew) { wantNew = false; edit(); } });

    function draw() {
      if (!data) return;
      fill(tabs, ['All', 'Online', 'Offline', 'Disabled'].map(function (l) {
        var n = data.peers.filter(function (p) { return l === 'All' || group(p) === l; }).length;
        return h('button', { type: 'button', class: 'b g', 'aria-pressed': String(f === l), style: 'padding:0 10px;gap:6px', onclick: function () { f = l; draw(); } }, l, h('span', { class: 'm', style: 'font-size:12px' }, n));
      }));
      var rows = data.peers.filter(function (p) { return (f === 'All' || group(p) === f) && (p.name + ' ' + p.ip + ' ' + p.endpoint).toLowerCase().indexOf(q) >= 0; });
      if (!rows.length) return fill(list, h('div', { class: 'empty' }, 'No peers'));
      fill(list, table(['Name', 'Status', 'Address', 'Endpoint', 'Traffic', 'Handshake', 'Expires', ''], rows.map(function (p) {
        var dead = p.status === 'Disabled' || p.status === 'Suspended', u = h('i', {}); u.style.width = p.limit ? Math.min(100, p.used / p.limit * 100) + '%' : '0';
        return [p.name, tag(p.status), mono(p.ip), mono(p.endpoint), h('div', {}, h('div', { class: 'm s13' }, bytes(p.used), h('span', { class: 'mute' }, ' / ' + (p.limit ? bytes(p.limit) : '∞'))), h('div', { class: 'use' }, u)), mono(ago(p.handshake, data.now)), mono(day(p.expires)),
          h('div', { style: 'display:flex;justify-content:flex-end;gap:2px' }, tool('Edit', 'edit', function () { edit(p); }), tool('Rotate key', 'key', function () { rotate(p); }),
            tool(dead ? 'Enable' : 'Disable', 'power', function () { api('PATCH', '/peers/' + p.id, { disabled: !dead }).then(load, oops); }, dead ? 'color:var(--mute)' : 'color:var(--green)'),
            tool('Delete', 'trash', function () { confirm('Delete ' + p.name, '', 'Delete', function () { return api('DELETE', '/peers/' + p.id).then(load); }); }))];
      }), 1080));
    }
    function rotate(p) {
      confirm('Rotate key: ' + p.name, 'The current config stops working.', 'Rotate', function () {
        var k = BSKeys.pair(), psk = BSKeys.psk();
        return api('PATCH', '/peers/' + p.id, { pub: k.pub, psk: psk }).then(function () { load(); showConfig(p.name, config(k.priv, p.ip, psk, data.params)); });
      });
    }
    function edit(p) {
      if (!data) return;
      var par = data.params, name = field('Name', { value: p ? p.name : '', sans: 1, maxlength: 40 }), ip = field('Address', { value: p ? p.ip : data.next_ip, disabled: !!p });
      var exp = field('Expires', { type: 'date', value: p && p.expires ? local(p.expires) : '' }), gb = field('Traffic limit, GB', { type: 'number', min: 0, step: 'any', placeholder: '∞', value: p && p.limit ? p.limit / 1e9 : '' });
      var per = field('Reset', { value: p ? p.reset : 'monthly' }, [['monthly', 'Monthly'], ['weekly', 'Weekly'], ['never', 'Never']]), err = h('div', { class: 'err', role: 'alert' });
      var dns = field('DNS', { value: par.dns }), mtu = field('MTU', { value: par.mtu, inputmode: 'numeric' }), ka = field('Keepalive, s', { value: par.keepalive, inputmode: 'numeric' }), ips = field('Allowed IPs', { value: par.allowed_ips });
      modal(p ? 'Edit ' + p.name : 'Create peer', [h('fieldset', {}, h('legend', {}, 'Identity'), h('div', { class: 'grid', style: '--w:210px' }, name.el, ip.el)), h('fieldset', {}, h('legend', {}, 'Limits'), h('div', { class: 'grid' }, exp.el, gb.el, per.el)),
        !p && h('fieldset', {}, h('legend', {}, 'Client'), h('div', { class: 'grid' }, dns.el, mtu.el, ka.el), h('div', { style: 'margin-top:14px' }, ips.el)), err], function (close) {
        var ok = btn(p ? 'Save' : 'Create', function () {
          var lim = parseFloat(gb.in.value || '0'); if (!(lim >= 0)) { err.textContent = 'Bad traffic limit'; return; }
          var v = { name: name.in.value, expires: exp.in.value ? Math.floor(new Date(exp.in.value + 'T23:59:59').getTime() / 1000) : 0, limit: Math.round(lim * 1e9), reset: per.in.value };
          ok.disabled = true; err.textContent = '';
          var k, psk, done = p ? api('PATCH', '/peers/' + p.id, v) : (k = BSKeys.pair(), psk = BSKeys.psk(), api('POST', '/peers', Object.assign(v, { ip: ip.in.value.trim(), pub: k.pub, psk: psk })));
          done.then(function (r) {
            close(); load();
            if (!p) showConfig(r.name, config(k.priv, r.ip, psk, Object.assign({}, par, { dns: dns.in.value.trim(), mtu: parseInt(mtu.in.value, 10) || par.mtu, keepalive: parseInt(ka.in.value, 10) || 0, allowed_ips: ips.in.value.trim() || par.allowed_ips })));
          }, function (e) { ok.disabled = false; err.textContent = e.message; });
        }, 'k');
        return [btn('Cancel', close), ok];
      });
    }
    function local(t) { var d = new Date(t * 1000), z = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()); }
  }

  // ---- nodes
  function nodes(body, act, my) {
    var cards = h('div', { class: 'wrap' }), joinBox = h('div', { style: 'display:contents' }), res = h('div', {}, h('div', { class: 'empty' }, 'Not run yet')), who = h('select', { class: 'f', 'aria-label': 'Peer', style: 'width:160px' }), names = '';
    var run = btn('Run', function () {
      if (!who.value) return; run.disabled = true; fill(res, h('div', { class: 'empty' }, 'Running'));
      api('POST', '/diag', { peer: who.value }).then(function (l) {
        fill(res, table(['Check', 'Path', 'Result', 'Status'], l.map(function (c) { return [c.name, mono(c.path), mono(c.result), tag(c.ok ? 'Pass' : 'Fail')]; }), 640));
      }, function (e) { fill(res, h('div', { class: 'empty' }, e.message)); }).then(function () { run.disabled = false; });
    }, '', 'pulse');
    fill(body, joinBox, cards, h('section', { class: 'panel' }, bar('Diagnostics', who, run), res));
    poll('/nodes', my, show);
    function show(d) {
      var a = d.entry, b = d.exit, s = JSON.stringify(d.peers);
      if (s !== names) { names = s; fill(who, d.peers.map(function (p) { return h('option', { value: p.id }, p.name); })); }
      fill(act, !b && !d.join && btn('Add node', addNode, 'k', 'plus'));
      fill(cards, card(a.name, a.role, a.online, [['Endpoint', a.endpoint], ['IPv4', a.ip], ['Peers port', a.clients_port + '/udp'], ['Tunnel port', a.tunnel_port + '/udp'], ['Tunnel IP', a.tunnel_ip], ['Uptime', span(a.sys.uptime || 0)]]),
        b ? card(b.name, b.role, b.online, [['IPv4', b.ip], ['WAN', b.wan], ['NAT', b.nat], ['Tunnel IP', b.tunnel_ip], ['Internet', b.internet ? 'reachable' : 'unreachable'], ['Uptime', span(b.sys.uptime || 0)]], tool('Remove', 'trash', function () {
          confirm('Remove ' + b.name, 'Peers lose internet access. Then run on that server: blindspot uninstall', 'Remove', function () { return api('DELETE', '/nodes/exit').then(show); });
        })) : h('section', { class: 'panel empty', style: 'flex:1 1 420px;display:flex;align-items:center;justify-content:center' }, 'No exit node'));
      fill(joinBox, d.join && h('section', { class: 'panel' }, bar('Add node', tag('Waiting'), mono(span(d.join.expires - d.now)), btn('Cancel', function () { api('DELETE', '/nodes/join').then(show, oops); })),
        h('div', { style: 'display:flex;flex-direction:column;gap:14px;padding:16px' }, line('Join code', d.join.code), line('Or one command', d.join.command))));
    }
    function line(label, text) {
      return h('div', {}, h('div', { class: 'l', style: 'margin-bottom:6px;font-size:13px;color:var(--soft)' }, label), h('div', { style: 'display:flex;gap:8px' }, h('code', { class: 'm f s13', style: 'padding:11px 12px;overflow-wrap:anywhere;line-height:1.6' }, text),
        h('button', { type: 'button', class: 'b i', style: 'height:auto', 'aria-label': 'Copy ' + label.toLowerCase(), onclick: function () { copy(text); } }, ic('copy'))));
    }
    function card(name, role, on, rows, extra) { return h('section', { class: 'panel', style: 'flex:1 1 420px' }, h('div', { class: 'bar' }, h('div', { class: 'row' }, h('h2', { style: 'font-size:15px' }, name), tag(on ? 'Online' : 'Offline')), h('div', { class: 'row s13 mute' }, role, extra)), kv(rows)); }
    function addNode() {
      var n = field('Name', { value: 'vps-b', sans: 1, maxlength: 40 }), err = h('div', { class: 'err' });
      modal('Add exit node', [n.el, err], function (close) { return [btn('Cancel', close), btn('Create code', function () { api('POST', '/nodes/join', { name: n.in.value }).then(function (d) { close(); show(d); }, function (e) { err.textContent = e.message; }); }, 'k')]; });
    }
  }

  // ---- network
  function network(body, act, my) {
    var cur, s, rules = {}, node = 'exit', left = h('div', { style: 'flex:1 1 520px;min-width:0;display:flex;flex-direction:column;gap:14px' }), note = h('div', { style: 'display:contents' });
    var pre = h('pre', { class: 'm', style: 'padding:16px;min-height:330px' }), ea = btn('Entry', function () { node = 'entry'; paint(); }), eb = btn('Exit', function () { node = 'exit'; paint(); });
    var err = h('div', { class: 'err' }), apply = btn('Apply', save, 'k'), undo = btn('Discard', function () { s = Object.assign({}, cur.settings); form(); preview(); }), state = h('div', { class: 'row' }), roll = field('Auto-rollback, s', { inputmode: 'numeric', oninput: function () { set('rollback', num(roll.in.value)); } });
    fill(body, note, h('div', { style: 'display:flex;flex-wrap:wrap;align-items:flex-start;gap:16px' }, left, h('section', { class: 'panel', style: 'flex:1 1 440px' }, bar('Generated rules', ea, eb), pre,
      h('div', { class: 'row between', style: 'padding:14px 16px;border-top:1px solid var(--line);align-items:flex-end' }, h('div', { style: 'width:130px' }, roll.el), h('div', { class: 'row' }, state, undo, apply)), h('div', { style: 'padding:0 16px 14px' }, err))));
    function num(v) { return parseInt(v, 10) || 0; }
    function set(k, v) { s[k] = v; clearTimeout(t); t = setTimeout(preview, 250); dirty(); }
    var t, list = h('div', { class: 'row between s13', style: 'min-height:44px' });
    function lists() {
      var d = cur.direct;
      fill(list, h('span', { class: 'm' }, d.count.toLocaleString('en-US').replace(/,/g, ' ') + ' networks, ' + day(d.date)), d.busy ? tag('Updating') : h('div', { class: 'row' }, d.error && tag('Error'), btn('Update', function () { api('POST', '/network/list').then(function (x) { got(x, true); }, oops); })));
      list.title = d.error || '';
    }
    function same() { return JSON.stringify(s) === JSON.stringify(cur.settings); }
    function dirty() { apply.disabled = undo.disabled = same() || cur.pending; }
    function paint() { ea.setAttribute('aria-pressed', String(node === 'entry')); eb.setAttribute('aria-pressed', String(node === 'exit')); pre.textContent = rules[node] || ''; }
    function preview() { api('POST', '/network/preview', s).then(function (r) { if (my === page) { rules = r; err.textContent = ''; paint(); } }, function (e) { err.textContent = e.message; }); dirty(); }
    function text(k, label, n, hint) { var f = field(label, { value: s[k], placeholder: hint, inputmode: n ? 'numeric' : null, oninput: function () { set(k, n ? num(f.in.value) : f.in.value.trim()); } }); return f.el; }
    function lock(label, v) { return field(label, { value: v, disabled: true }).el; }
    function sw(k, label) { return toggle(label, s[k], function (v) { set(k, v); }); }
    function form() {
      var f = cur.fixed, mode = field('Mode', { value: s.nat_mode, onchange: function () { set('nat_mode', mode.in.value); } }, [['masquerade', 'masquerade'], ['snat', 'snat']]);
      roll.in.value = s.rollback;
      fill(left, h('fieldset', {}, h('legend', {}, 'NAT'), sw('nat', 'Enabled'), h('div', { class: 'grid', style: 'margin-top:10px' }, mode.el, text('snat_addr', 'SNAT address'), function () { var e = text('wan', 'WAN interface'); e.querySelector('input').placeholder = 'auto'; return e; }())),
        h('fieldset', {}, h('legend', {}, 'Traffic'), sw('isolation', 'Client isolation'), sw('mss_clamp', 'MSS clamping'), sw('guard', 'Protect servers from peers'), h('div', { class: 'grid', style: 'margin-top:10px' }, text('mtu', 'MTU', 1))),
        h('fieldset', {}, h('legend', {}, 'Direct access'), sw('direct', 'Russian sites leave from entry'), list,
          h('div', { style: 'display:flex;flex-direction:column;gap:12px;margin-top:10px' }, text('direct_addr', 'Source address', 0, 'auto'), text('direct_add', 'Always direct', 0, 'example.com, 203.0.113.0/24'), text('direct_skip', 'Never direct', 0, 'example.com, 203.0.113.0/24'))),
        h('fieldset', {}, h('legend', {}, 'New configs'), h('div', { class: 'grid' }, text('endpoint', 'Endpoint'), text('dns', 'DNS'), text('keepalive', 'Keepalive, s', 1)), h('div', { style: 'margin-top:14px' }, text('allowed_ips', 'Allowed IPs'))),
        h('fieldset', {}, h('legend', {}, 'Addressing'), h('div', { class: 'grid', style: '--w:118px' }, lock('Peers subnet', f.clients_net), lock('Tunnel subnet', f.tunnel_net), lock('Peers port', f.clients_port), lock('Tunnel port', f.tunnel_port))));
    }
    function got(d, keep) {
      cur = d; lists(); if (!keep) { s = Object.assign({}, d.settings); form(); rules = d.rules; paint(); }
      fill(state, d.pending && [tag('Applying'), mono(Math.max(0, d.left) + 's')]);
      fill(note, d.error && h('div', { class: 'note' }, 'Reverted: ' + d.error)); dirty();
    }
    function save() { err.textContent = ''; api('PUT', '/network', s).then(function (d) { got(d); }, function (e) { err.textContent = e.message; }); }
    poll('/network', my, function (d) { var was = cur; got(d, was && !same() && !was.pending ? true : was && !was.pending && !d.pending); });
  }

  // ---- security
  function security(body, act, my) {
    var form = h('div', { class: 'grid', style: '--w:320px' }), sess = h('section', { class: 'panel' }), log = h('section', { class: 'panel' }), s, base, err = h('div', { class: 'err' });
    var save = btn('Save', function () { api('PUT', '/security', s).then(function (d) { base = null; show(d); toast('Saved'); }, function (e) { err.textContent = e.message; }); }, 'k'); save.disabled = true;
    fill(act, save);
    fill(body, err, form, sess, log, h('section', { class: 'panel row between', style: 'border-color:#4A1119;padding:12px 16px' }, h('h2', { style: 'font-size:14px;font-weight:600' }, 'Disable all peers'), btn('Disable all', function () {
      confirm('Disable all peers', h('div', {}, 'You will be disconnected too. To undo, on the entry server: ', h('code', { class: 'm' }, 'blindspot unfreeze')), 'Disable all', function () { return api('POST', '/freeze').then(function () { toast('All peers disabled'); }); });
    }, 'k', 'power')));
    function set(k, v) { s[k] = v; err.textContent = ''; save.disabled = JSON.stringify(s) === base; }
    function n(k, l) { var f = field(l, { value: s[k], inputmode: 'numeric', oninput: function () { set(k, parseInt(f.in.value, 10) || 0); } }); return f.el; }
    function show(d) {
      if (!base) {
        s = d.security; base = JSON.stringify(s); save.disabled = true;
        fill(form, h('fieldset', {}, h('legend', {}, 'Access'), h('div', { class: 'grid' }, n('session_hours', 'Session, h'))), h('fieldset', {}, h('legend', {}, 'Brute force'), h('div', { class: 'grid', style: '--w:110px' }, n('max_attempts', 'Max attempts'), n('ban_minutes', 'Ban, min'))),
          h('fieldset', {}, h('legend', {}, 'Key reuse'), toggle('Suspend peer', s.suspend_reuse, function (v) { set('suspend_reuse', v); }), h('div', { class: 'grid', style: 'margin-top:10px' }, n('reuse_per_min', 'Threshold, per min'))));
      }
      fill(sess, bar('Sessions', btn('Revoke all', function () { api('DELETE', '/sessions').then(show, oops); })), table(['Device', 'Address', 'Method', 'Last seen', ''], d.sessions.map(function (x) {
        return [x.agent, mono(x.ip), x.method, mono(ago(x.seen, d.now)), x.current ? tag('Current') : btn('Revoke', function () { api('DELETE', '/sessions/' + x.id).then(show, oops); })];
      }), 680));
      fill(log, bar('Audit log', btn('Export', function () { var u = URL.createObjectURL(new Blob([d.audit.map(function (e) { return JSON.stringify(e); }).join('\n') + '\n'], { type: 'application/x-ndjson' })), a = h('a', { href: u, download: 'blindspot-audit.jsonl' }); document.body.appendChild(a); a.click(); a.remove(); }, '', 'down')), h('div', { style: 'max-height:560px;overflow:auto' }, events(d.audit)));
    }
    poll('/security', my, show);
  }

  window.addEventListener('hashchange', function () { if (!document.querySelector('.login')) route(); });
  api('GET', '/overview').then(start, function (e) { if (e.status !== 401) { signIn(); toast(e.message, true); } });
})();
