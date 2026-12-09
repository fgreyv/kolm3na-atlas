/* Atlas Kolm3na de Complejidad Cibernética — KCRCI. Sin dependencias externas en tiempo de ejecución salvo los feeds públicos. */
(function () {
  'use strict';
  var FEEDS = {
    kev: [
      { url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', label: 'CISA (directo)', live: true },
      { url: 'https://cdn.jsdelivr.net/gh/cisagov/kev-data@main/known_exploited_vulnerabilities.json', label: 'CISA kev-data vía jsDelivr (caché ≤12 h)', live: true },
      { url: 'data/kev.json', label: 'instantánea del repositorio', live: false }
    ],
    cfSummary: [
      { url: 'https://www.cloudflarestatus.com/api/v2/summary.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-summary.json', label: 'instantánea del repositorio', live: false }
    ],
    cfIncidents: [
      { url: 'https://www.cloudflarestatus.com/api/v2/incidents.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-incidents.json', label: 'instantánea del repositorio', live: false }
    ]
  };
  var SA = ['ARG', 'BOL', 'BRA', 'CHL', 'COL', 'ECU', 'GUY', 'PRY', 'PER', 'SUR', 'URY', 'VEN'];
  var W = { ncsi: 0.55, gci: 0.40 };
  var IMPACT = { none: 0.5, minor: 1, major: 2, critical: 3 };
  var POP = { major_outage: 1, partial_outage: 0.5, degraded_performance: 0.25, under_maintenance: 0, operational: 0 };
  var STOPS = ['#5a2a1c', '#8a4b23', '#b9822f', '#e2b15a', '#f3f1ea'];

  var state = { rank: null, geo: null, iso: null, kev: null, cfs: null, cfi: null, rows: {}, sel: null, globe: null, scope: 'sa', sortK: 'kcrci', sortDir: -1 };
  var $ = function (id) { return document.getElementById(id); };
  var fmt = function (v, d) { return v === null || v === undefined || isNaN(v) ? '<span class="nodata">sin dato</span>' : Number(v).toFixed(d === undefined ? 1 : d); };
  var esc = function (s) { return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var tz = 'America/Santiago';
  var when = function (iso) {
    if (!iso) return '—';
    var d = new Date(iso); if (isNaN(d)) return esc(iso);
    return d.toLocaleString('es-CL', { timeZone: tz, dateStyle: 'medium', timeStyle: 'short' }) + ' (hora de Chile)';
  };

  function fetchJSON(url, ms) {
    var ctl = 'AbortController' in window ? new AbortController() : null;
    var t = ctl ? setTimeout(function () { ctl.abort(); }, ms || 12000) : null;
    return fetch(url, { signal: ctl ? ctl.signal : undefined, cache: 'no-cache', credentials: 'omit', referrerPolicy: 'no-referrer' })
      .then(function (r) { if (t) clearTimeout(t); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
  }
  function firstOk(list) {
    var errors = [];
    return list.reduce(function (p, src) {
      return p.catch(function () {
        return fetchJSON(src.url).then(function (data) { return { data: data, src: src, errors: errors }; })
          .catch(function (e) { errors.push(src.label + ': ' + (e.name === 'TypeError' ? 'bloqueado (CORS/red)' : e.message)); throw e; });
      });
    }, Promise.reject()).catch(function () { return { data: null, src: null, errors: errors }; });
  }

  function color(v, alpha) {
    if (v === null || v === undefined) return 'rgba(58,63,57,0.85)';
    var x = Math.max(0, Math.min(100, v)) / 25, i = Math.min(3, Math.floor(x)), f = x - i;
    var a = hex(STOPS[i]), b = hex(STOPS[i + 1]);
    var c = a.map(function (av, k) { return Math.round(av + (b[k] - av) * f); });
    return 'rgba(' + c.join(',') + ',' + (alpha || 1) + ')';
  }
  function hex(h) { return [1, 3, 5].map(function (i) { return parseInt(h.substr(i, 2), 16); }); }

  /* ---------- señales ---------- */
  function kevSignals() {
    var k = state.kev && state.kev.data; if (!k) return null;
    var ref = state.kev.src.live ? new Date() : new Date(k.snapshotRetrieved || k.dateReleased || Date.now());
    var d30 = new Date(ref.getTime() - 30 * 864e5), d7 = new Date(ref.getTime() - 7 * 864e5);
    var v = k.vulnerabilities || [];
    var r30 = v.filter(function (x) { return new Date(x.dateAdded + 'T00:00:00Z') >= d30; });
    var rr = r30.filter(function (x) { return x.knownRansomwareCampaignUse === 'Known'; });
    var r7 = v.filter(function (x) { return new Date(x.dateAdded + 'T00:00:00Z') >= d7; });
    var recent = v.slice().sort(function (a, b) { return a.dateAdded < b.dateAdded ? 1 : -1; }).slice(0, 6);
    var vend = {}; r30.forEach(function (x) { vend[x.vendorProject] = (vend[x.vendorProject] || 0) + 1; });
    var topV = Object.keys(vend).sort(function (a, b) { return vend[b] - vend[a]; }).slice(0, 3).map(function (n) { return n + ' (' + vend[n] + ')'; });
    var pen = Math.min(8, 0.15 * r30.length + 0.35 * rr.length);
    return { total: v.length, n30: r30.length, r30: rr.length, n7: r7.length, recent: recent, topV: topV, pen: pen, ref: ref, released: k.dateReleased };
  }
  function cfSignals() {
    var s = state.cfs && state.cfs.data, inc = state.cfi && state.cfi.data;
    if (!s && !inc) return null;
    var open = ((s && s.incidents) || []).filter(function (i) { return ['resolved', 'postmortem'].indexOf(i.status) < 0; });
    var g = Math.min(4, open.reduce(function (a, i) { return a + (IMPACT[i.impact] || 0.5); }, 0));
    var now = Date.now(), resolved7 = ((inc && inc.incidents) || []).filter(function (i) { return i.resolved_at && now - new Date(i.resolved_at) < 7 * 864e5; });
    var maint = ((s && s.scheduled_maintenances) || []).filter(function (m) { return m.status !== 'completed'; });
    var byC = {}, counts = { major_outage: 0, partial_outage: 0, degraded_performance: 0, under_maintenance: 0 };
    ((s && s.components) || []).forEach(function (c) {
      if (c.group) return;
      var m = /,\s*([^,]+?)\s*-\s*\(([A-Z0-9]{3})\)\s*$/.exec(c.name); if (!m) return;
      var iso = isoFromName(m[1]); if (!iso) return;
      if (counts[c.status] !== undefined) counts[c.status]++;
      (byC[iso] = byC[iso] || []).push({ name: c.name, status: c.status });
    });
    return { open: open, global: g, resolved7: resolved7, maint: maint, byC: byC, counts: counts, indicator: s && s.status, updated: s && s.page && s.page.updated_at };
  }
  var ALIAS = { 'united states': 'USA', 'usa': 'USA', 'united kingdom': 'GBR', 'uk': 'GBR', 'russia': 'RUS', 'south korea': 'KOR', 'korea': 'KOR', 'republic of korea': 'KOR', 'vietnam': 'VNM', 'turkey': 'TUR', 'türkiye': 'TUR', 'czech republic': 'CZE', 'czechia': 'CZE', 'bolivia': 'BOL', 'venezuela': 'VEN', 'iran': 'IRN', 'taiwan': 'TWN', 'moldova': 'MDA', 'tanzania': 'TZA', 'laos': 'LAO', 'macau': 'MAC', 'macao': 'MAC', 'hong kong': 'HKG', 'ivory coast': 'CIV', "côte d'ivoire": 'CIV', 'dr congo': 'COD', 'democratic republic of the congo': 'COD', 'republic of the congo': 'COG', 'congo': 'COG', 'palestine': 'PSE', 'syria': 'SYR', 'kosovo': 'KOS', 'uae': 'ARE', 'the netherlands': 'NLD', 'netherlands': 'NLD', 'brunei': 'BRN', 'cape verde': 'CPV', 'eswatini': 'SWZ', 'reunion': 'REU', 'réunion': 'REU', 'curacao': 'CUW', 'curaçao': 'CUW' };
  var nameIdx = null;
  function isoFromName(n) {
    if (!nameIdx) {
      nameIdx = {};
      (state.iso || []).forEach(function (c) { nameIdx[c.name.toLowerCase()] = c['alpha-3']; nameIdx[c.name.replace(/\s*\(.*?\)\s*/g, '').toLowerCase()] = c['alpha-3']; });
      (state.geo ? state.geo.features : []).forEach(function (f) { nameIdx[f.properties.name.toLowerCase()] = f.properties.id; });
      Object.keys(ALIAS).forEach(function (k) { nameIdx[k] = ALIAS[k]; });
    }
    return nameIdx[n.toLowerCase()] || null;
  }

  /* ---------- índice ---------- */
  function compute() {
    var ks = kevSignals(), cs = cfSignals();
    state.ks = ks; state.cs = cs;
    var C = state.rank.countries;
    Object.keys(C).forEach(function (id) {
      var c = C[id], base = null, partial = false;
      if (c.ncsi !== null && c.gci !== null) base = (W.ncsi * c.ncsi + W.gci * c.gci) / (W.ncsi + W.gci);
      else if (c.ncsi !== null) { base = c.ncsi; partial = true; }
      else if (c.gci !== null) { base = c.gci; partial = true; }
      var pops = (cs && cs.byC[id]) || [];
      var local = Math.min(3, pops.reduce(function (a, p) { return a + (POP[p.status] || 0); }, 0));
      var pcf = cs ? cs.global + local : 0, pkev = ks ? ks.pen : 0;
      state.rows[id] = { id: id, name: c.name, c: c, base: base, partial: partial, pcf: base === null ? null : pcf, pcfLocal: local, pops: pops, pkev: base === null ? null : pkev,
        kcrci: base === null ? null : Math.max(0, base - pcf - pkev), ncsi: c.ncsi, ncsi_rank: c.ncsi_rank, gci: c.gci, gci_tier: c.gci_tier };
    });
  }

  /* ---------- UI ---------- */
  function badge(feed) {
    if (!feed || !feed.src) return '<span class="badge err">sin datos</span>';
    return feed.src.live ? '<span class="badge live">en línea · ' + esc(feed.src.label) + '</span>' : '<span class="badge snap">' + esc(feed.src.label) + '</span>';
  }
  function renderSignals() {
    var ks = state.ks, cs = state.cs, h = '';
    h += '<div class="sig-h">CISA KEV ' + badge(state.kev) + '</div>';
    if (ks) {
      h += '<div class="sig">' +
        '<span class="k real">Añadidas últimos 30 días (señal)</span><span class="v real">' + ks.n30 + '</span>' +
        '<span class="k real">…con uso conocido en ransomware (señal fuerte)</span><span class="v real">' + ks.r30 + '</span>' +
        '<span class="k real">Añadidas últimos 7 días</span><span class="v real">' + ks.n7 + '</span>' +
        '<span class="k noise">Total histórico del catálogo (ruido de fondo)</span><span class="v noise">' + ks.total + '</span>' +
        '<span class="k">Penalización global P_amenazas</span><span class="v">−' + ks.pen.toFixed(2) + '</span></div>';
      if (ks.topV.length) h += '<div class="small muted">Proveedores más frecuentes (30 d): ' + esc(ks.topV.join(', ')) + '</div>';
      h += '<ul class="recent">' + ks.recent.map(function (v) {
        return '<li><a class="cve" href="https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v.cveID) + '">' + esc(v.cveID) + '</a> · ' + esc(v.dateAdded) + (v.knownRansomwareCampaignUse === 'Known' ? ' · <strong>ransomware</strong>' : '') + '<br>' + esc(v.vendorProject + ' ' + v.product) + '</li>';
      }).join('') + '</ul>';
      h += '<div class="small muted">Catálogo publicado: ' + when(ks.released) + '. Ventana calculada al ' + when(ks.ref.toISOString()) + '.</div>';
    }
    h += '<div class="sig-h">Cloudflare (plataforma crítica) ' + badge(state.cfs) + '</div>';
    if (cs) {
      h += '<div class="sig">' +
        '<span class="k real">Incidentes sin resolver (señal)</span><span class="v real">' + cs.open.length + '</span>' +
        '<span class="k real">PoPs con caída mayor / parcial / degradación</span><span class="v real">' + cs.counts.major_outage + ' / ' + cs.counts.partial_outage + ' / ' + cs.counts.degraded_performance + '</span>' +
        '<span class="k noise">Incidentes resueltos últimos 7 días (contexto)</span><span class="v noise">' + cs.resolved7.length + '</span>' +
        '<span class="k noise">Mantenimientos programados / PoPs en mantenimiento (ruido)</span><span class="v noise">' + cs.maint.length + ' / ' + cs.counts.under_maintenance + '</span>' +
        '<span class="k">Penalización global P_plataforma</span><span class="v">−' + cs.global.toFixed(2) + '</span></div>';
      if (cs.open.length) h += '<ul class="recent">' + cs.open.slice(0, 5).map(function (i) { return '<li>' + esc(i.name) + ' · <em>' + esc(i.impact) + '</em> · ' + esc(i.status) + '</li>'; }).join('') + '</ul>';
      h += '<div class="small muted">Estado: ' + esc(cs.indicator ? cs.indicator.description : '—') + ' · actualizado ' + when(cs.updated) + '.</div>';
      h += '<div class="small muted">Nota: “partial outage” en un PoP suele indicar tráfico re-enrutado; pesa poco (0,5).</div>';
    }
    $('signals').innerHTML = h;
  }
  function renderDetail(id) {
    var r = state.rows[id]; state.sel = id;
    if (!r) { $('detail').innerHTML = '<p class="muted">Sin datos para este país en NCSI ni en los perfiles GCI transcritos.</p>'; return; }
    var c = r.c, pil = c.gci_pillars;
    var h = '<h2>' + esc(r.name) + (r.partial ? '<span class="badge snap">parcial</span>' : '') + '</h2>' +
      '<div class="big">' + fmt(r.kcrci) + '</div><div class="small muted">KCRCI (0–100)</div><dl>' +
      '<dt>Base (NCSI/GCI)</dt><dd>' + fmt(r.base) + '</dd>' +
      '<dt>NCSI</dt><dd>' + fmt(c.ncsi, 2) + (c.ncsi_rank ? ' · rank ' + c.ncsi_rank + '/' + state.ncsiN : '') + '</dd>' +
      '<dt>GCI 2024</dt><dd>' + fmt(c.gci, 2) + (c.gci_tier ? ' · ' + esc(c.gci_tier) : '') + '</dd>' +
      (pil ? '<dt>Pilares GCI</dt><dd class="small">Leg ' + pil[0] + ' · Téc ' + pil[1] + ' · Org ' + pil[2] + ' · Cap ' + pil[3] + ' · Coop ' + pil[4] + '</dd>' : '') +
      '<dt>P_plataforma</dt><dd>' + (r.pcf === null ? '—' : '−' + r.pcf.toFixed(2)) + (r.pcfLocal ? ' <span class="small">(local −' + r.pcfLocal.toFixed(2) + ')</span>' : '') + '</dd>' +
      '<dt>P_amenazas (global)</dt><dd>' + (r.pkev === null ? '—' : '−' + r.pkev.toFixed(2)) + '</dd>' +
      '<dt>PoPs Cloudflare</dt><dd class="small">' + (r.pops.length ? r.pops.length + ' (' + r.pops.filter(function (p) { return p.status !== 'operational'; }).length + ' no operativos)' : '—') + '</dd></dl>';
    var bad = r.pops.filter(function (p) { return p.status !== 'operational'; });
    if (bad.length) h += '<ul class="recent">' + bad.map(function (p) { return '<li>' + esc(p.name) + ' · ' + esc(p.status) + '</li>'; }).join('') + '</ul>';
    if (c.note) h += '<p class="small muted">' + esc(c.note) + '</p>';
    h += '<p class="small muted">Fuentes: <a href="https://ncsi.ega.ee/ncsi-index/">NCSI</a> · <a href="' + esc(state.rank.sources.gci.url) + '">ITU GCI 2024</a>' + (c.gci_page !== null && c.gci_page !== undefined ? ' (perfil, pág. PDF ' + (c.gci_page + 1) + ')' : '') + '</p>';
    $('detail').innerHTML = h;
    $('country').value = id;
  }
  function renderTop() {
    var ids = Object.keys(state.rows).filter(function (id) { return state.rows[id].kcrci !== null && (state.scope === 'world' || SA.indexOf(id) >= 0); });
    ids.sort(function (a, b) { var A = state.rows[a], B = state.rows[b]; if (A.partial !== B.partial) return A.partial ? 1 : -1; return B.kcrci - A.kcrci; });
    if (state.scope === 'world') ids = ids.filter(function (id) { return !state.rows[id].partial; });
    $('top').innerHTML = ids.slice(0, state.scope === 'sa' ? 12 : 15).map(function (id) {
      var r = state.rows[id];
      return '<li data-id="' + id + '">' + esc(r.name) + (r.partial ? ' <span class="small muted">(parcial)</span>' : '') + '<span class="val">' + r.kcrci.toFixed(1) + '</span></li>';
    }).join('');
  }
  function renderTable() {
    var k = state.sortK, d = state.sortDir;
    var ids = Object.keys(state.rows).sort(function (a, b) {
      var x = state.rows[a][k], y = state.rows[b][k];
      if (x === null || x === undefined) return 1; if (y === null || y === undefined) return -1;
      return (typeof x === 'string' ? x.localeCompare(y, 'es') : x - y) * d;
    });
    document.querySelector('#table tbody').innerHTML = ids.map(function (id) {
      var r = state.rows[id];
      return '<tr data-id="' + id + '"><td>' + esc(r.name) + (r.partial ? ' <span class="small muted">(parcial)</span>' : '') + '</td><td>' + fmt(r.kcrci) + '</td><td>' + fmt(r.base) + '</td><td>' + fmt(r.ncsi, 2) + '</td><td>' + (r.ncsi_rank || '<span class="nodata">sin dato</span>') + '</td><td>' + fmt(r.gci, 2) + '</td><td>' + (r.gci_tier || '<span class="nodata">sin dato</span>') + '</td><td>' + (r.pcf === null ? '—' : r.pcf.toFixed(2)) + '</td><td>' + (r.pkev === null ? '—' : r.pkev.toFixed(2)) + '</td></tr>';
    }).join('');
  }
  function renderSelect() {
    var ids = Object.keys(state.rows).sort(function (a, b) { return state.rows[a].name.localeCompare(state.rows[b].name, 'es'); });
    var sa = ids.filter(function (id) { return SA.indexOf(id) >= 0; });
    var opt = function (id) { return '<option value="' + id + '">' + esc(state.rows[id].name) + '</option>'; };
    $('country').innerHTML = '<optgroup label="América del Sur">' + sa.map(opt).join('') + '</optgroup><optgroup label="Todos los países">' + ids.map(opt).join('') + '</optgroup>';
  }
  function stamps() {
    var s = state.rank.sources;
    $('stamps').innerHTML = 'NCSI recuperado: ' + when(s.ncsi.retrieved) + ' · GCI 2024 transcrito: ' + esc(s.gci.transcribed) + ' · rankings.json generado: ' + when(state.rank.generated) +
      ' · KEV: ' + (state.kev.src ? esc(state.kev.src.label) : 'sin datos') + ' · Cloudflare: ' + (state.cfs.src ? esc(state.cfs.src.label) : 'sin datos') +
      ((state.kev.errors.length || state.cfs.errors.length) ? '<br>Intentos fallidos: ' + esc(state.kev.errors.concat(state.cfs.errors, state.cfi.errors).join(' · ')) : '');
  }

  /* ---------- globo ---------- */
  function webglOK() {
    try { var c = document.createElement('canvas'); return !!(window.WebGLRenderingContext && (c.getContext('webgl2') || c.getContext('webgl'))); } catch (e) { return false; }
  }
  function capColor(f) { var r = state.rows[f.properties.id]; return r ? color(r.kcrci, r.partial ? 0.55 : 0.95) : color(null); }
  function label(f) {
    var r = state.rows[f.properties.id];
    var n = esc(r ? r.name : f.properties.name_es);
    return '<div style="background:#1a1e1a;border:1px solid #e2b15a;padding:6px 8px;border-radius:6px;color:#f3f1ea;font:12px system-ui"><b>' + n + '</b><br>KCRCI: ' + (r && r.kcrci !== null ? r.kcrci.toFixed(1) : 'sin dato') + (r && r.partial ? ' (parcial)' : '') + '</div>';
  }
  function initGlobe() {
    var el = $('globe');
    var g = new window.Globe(el, { animateIn: true })
      .backgroundColor('#10120f')
      .showAtmosphere(true).atmosphereColor('#e2b15a').atmosphereAltitude(0.12)
      .showGraticules(true)
      .polygonsData(state.geo.features)
      .polygonAltitude(function (f) { var r = state.rows[f.properties.id]; return r && r.kcrci !== null ? 0.006 + r.kcrci / 100 * 0.07 : 0.004; })
      .polygonCapColor(capColor)
      .polygonSideColor(function () { return 'rgba(226,177,90,0.18)'; })
      .polygonStrokeColor(function () { return '#10120f'; })
      .polygonLabel(label)
      .onPolygonClick(function (f) { select(f.properties.id, false); })
      .polygonsTransitionDuration(400);
    try { g.globeMaterial().color.set('#1a1e1a'); } catch (e) { /* opcional */ }
    var resize = function () { g.width(el.clientWidth).height(el.clientHeight); };
    window.addEventListener('resize', resize); resize();
    g.controls().autoRotate = true; g.controls().autoRotateSpeed = 0.35;
    g.pointOfView({ lat: -22, lng: -62, altitude: 1.9 }, 0);
    state.globe = g;
  }
  function centroid(f) {
    var pts = [], walk = function (c) { if (typeof c[0] === 'number') pts.push(c); else c.forEach(walk); };
    var geom = f.geometry, coords = geom.type === 'Polygon' ? geom.coordinates[0] : geom.coordinates.reduce(function (a, p) { return p[0].length > a.length ? p[0] : a; }, []);
    walk(coords);
    var s = pts.reduce(function (a, p) { return [a[0] + p[0], a[1] + p[1]]; }, [0, 0]);
    return { lng: s[0] / pts.length, lat: s[1] / pts.length };
  }
  function init2D(reason) {
    $('globe').hidden = true; var m = $('map2d'); m.hidden = false;
    var Wd = 1000, Hd = 500, P = function (c) { return ((c[0] + 180) / 360 * Wd).toFixed(1) + ',' + ((90 - c[1]) / 180 * Hd).toFixed(1); };
    var ring = function (r) { return 'M' + r.map(P).join('L') + 'Z'; };
    var paths = state.geo.features.map(function (f) {
      var g = f.geometry, polys = g.type === 'Polygon' ? [g.coordinates] : g.coordinates;
      var d = polys.map(function (p) { return p.map(ring).join(''); }).join('');
      return '<path data-id="' + f.properties.id + '" d="' + d + '" fill="' + capColor(f) + '"><title>' + esc((state.rows[f.properties.id] || {}).name || f.properties.name_es) + '</title></path>';
    }).join('');
    m.innerHTML = '<svg viewBox="0 0 1000 500" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Mapa 2D KCRCI">' + paths + '</svg>';
    m.addEventListener('click', function (e) { var id = e.target.getAttribute && e.target.getAttribute('data-id'); if (id) select(id, false); });
    $('loading').textContent = 'Vista 2D (' + reason + ').'; $('loading').hidden = false;
    $('btn-rotate').hidden = true; $('btn-sa').hidden = true; $('btn-world').hidden = true;
    setTimeout(function () { $('loading').hidden = true; }, 4000);
  }
  function select(id, fly) {
    renderDetail(id);
    if (state.globe && fly !== false) {
      var f = state.geo.features.filter(function (x) { return x.properties.id === id; })[0];
      if (f) { var c = centroid(f); state.globe.controls().autoRotate = false; $('btn-rotate').setAttribute('aria-pressed', 'false'); state.globe.pointOfView({ lat: c.lat, lng: c.lng, altitude: 1.6 }, 900); }
    }
  }
  function refreshColors() {
    if (state.globe) state.globe.polygonCapColor(capColor).polygonAltitude(state.globe.polygonAltitude());
  }

  /* ---------- arranque ---------- */
  function bind() {
    $('country').addEventListener('change', function (e) { select(e.target.value, true); });
    $('top').addEventListener('click', function (e) { var li = e.target.closest('li'); if (li) select(li.getAttribute('data-id'), true); });
    document.querySelector('#table tbody').addEventListener('click', function (e) { var tr = e.target.closest('tr'); if (tr) { select(tr.getAttribute('data-id'), true); window.scrollTo({ top: 0, behavior: 'smooth' }); } });
    document.querySelectorAll('#table th').forEach(function (th) { th.addEventListener('click', function () { var k = th.getAttribute('data-k'); state.sortDir = state.sortK === k ? -state.sortDir : (k === 'name' ? 1 : -1); state.sortK = k; renderTable(); }); });
    document.querySelectorAll('.tab').forEach(function (t) { t.addEventListener('click', function () { document.querySelectorAll('.tab').forEach(function (x) { x.classList.remove('active'); }); t.classList.add('active'); state.scope = t.getAttribute('data-scope'); renderTop(); }); });
    $('btn-sa').addEventListener('click', function () { if (state.globe) state.globe.pointOfView({ lat: -22, lng: -62, altitude: 1.9 }, 900); });
    $('btn-world').addEventListener('click', function () { if (state.globe) state.globe.pointOfView({ lat: 10, lng: -30, altitude: 2.6 }, 900); });
    $('btn-rotate').addEventListener('click', function () { if (!state.globe) return; var c = state.globe.controls(); c.autoRotate = !c.autoRotate; this.setAttribute('aria-pressed', String(c.autoRotate)); });
  }
  function renderAll() { compute(); renderSignals(); renderTop(); renderTable(); stamps(); renderDetail(state.sel || 'CHL'); }

  Promise.all([fetchJSON('data/rankings.json'), fetchJSON('data/countries.geojson'), fetchJSON('data/iso3166.json'), fetchJSON('data/ncsi.json')])
    .then(function (r) {
      state.rank = r[0]; state.geo = r[1]; state.iso = r[2]; state.ncsiN = r[3].count;
      state.kev = { data: null, src: null, errors: [] }; state.cfs = { data: null, src: null, errors: [] }; state.cfi = { data: null, src: null, errors: [] };
      compute(); renderSelect(); bind();
      var force2d = /[?&]modo=2d\b/.test(location.search);
      try {
        if (force2d) init2D('forzada por parámetro');
        else if (typeof window.Globe !== 'function') init2D('no se pudo cargar globe.gl');
        else if (!webglOK()) init2D('WebGL no disponible');
        else { initGlobe(); $('loading').hidden = true; }
      } catch (e) { init2D('error del globo: ' + e.message); }
      renderAll();
      return Promise.all([firstOk(FEEDS.kev), firstOk(FEEDS.cfSummary), firstOk(FEEDS.cfIncidents)]);
    })
    .then(function (f) {
      if (!f) return;
      state.kev = f[0]; state.cfs = f[1]; state.cfi = f[2];
      renderAll(); refreshColors();
      if (!state.globe) { var m = $('map2d'); m.querySelectorAll('path').forEach(function (p) { var r = state.rows[p.getAttribute('data-id')]; p.setAttribute('fill', r ? color(r.kcrci, r.partial ? 0.55 : 0.95) : color(null)); }); }
      document.body.setAttribute('data-ready', '1');
    })
    .catch(function (e) { $('loading').textContent = 'Error al cargar datos base: ' + e.message; console.error(e); });
})();
