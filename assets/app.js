/* Atlas K de Complejidad Cibernética — KCRCI y capacidades. Sin dependencias en tiempo de ejecución salvo feeds públicos. */
(function () {
  'use strict';
  var Q = new URLSearchParams(location.search);
  var KEV_DIRECT = { url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', label: 'CISA (directo)', label_en: 'CISA (direct)', live: true };
  var FEEDS = {
    // cisa.gov no envía CORS (probado 2026-12-09): solo se intenta con ?kev=directo para no generar errores de consola.
    kev: (Q.get('kev') === 'directo' ? [KEV_DIRECT] : []).concat([
      { url: 'https://cdn.jsdelivr.net/gh/cisagov/kev-data@main/known_exploited_vulnerabilities.json', label: 'CISA kev-data vía jsDelivr (caché ≤12 h)', label_en: 'CISA kev-data via jsDelivr (cache ≤12 h)', live: true },
      { url: 'data/kev.json', label: 'instantánea del repositorio', label_en: 'repository snapshot', live: false }]),
    cfSummary: [
      { url: 'https://www.cloudflarestatus.com/api/v2/summary.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-summary.json', label: 'instantánea del repositorio', label_en: 'repository snapshot', live: false }],
    cfIncidents: [
      { url: 'https://www.cloudflarestatus.com/api/v2/incidents.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-incidents.json', label: 'instantánea del repositorio', label_en: 'repository snapshot', live: false }]
  };
  var SA = ['ARG', 'BOL', 'BRA', 'CHL', 'COL', 'ECU', 'GUY', 'PRY', 'PER', 'SUR', 'URY', 'VEN'];
  var W = { ncsi: 0.55, gci: 0.40 };
  var IMPACT = { none: 0.5, minor: 1, major: 2, critical: 3 };
  var POP = { major_outage: 1, partial_outage: 0.5, degraded_performance: 0.25, under_maintenance: 0, operational: 0 };
  var SEQ = ['#5a2a1c', '#8a4b23', '#b9822f', '#e2b15a', '#f3f1ea'];
  var DIV = ['#5f8fb0', '#3b5566', '#2a2f2a', '#8a6a33', '#e2b15a'];
  var PRESS = ['#3b5566', '#5d6b4a', '#b9822f', '#d1603d', '#f0a07a'];
  var LAYERS = {
    kcrci: { name: 'KCRCI', min: 0, max: 100, pal: SEQ },
    rob: { name: 'Robustecimiento', en: { name: 'Robustening' }, min: 0, max: 100, pal: SEQ }, ada: { name: 'Adaptabilidad', en: { name: 'Adaptability' }, min: 0, max: 100, pal: SEQ },
    con: { name: 'Conservación', en: { name: 'Conservation' }, min: 0, max: 100, pal: SEQ }, ant: { name: 'Antifragilidad', en: { name: 'Antifragility' }, min: 0, max: 100, pal: SEQ },
    carbono: { name: 'Carbono (lo humano)', en: { name: 'Carbon (the human)' }, min: 0, max: 100, pal: SEQ }, silicio: { name: 'Silicio (lo tecnológico)', en: { name: 'Silicon (the technological)' }, min: 0, max: 100, pal: SEQ },
    balance: { name: 'Balance carbono − silicio', en: { name: 'Carbon − silicon balance', lo: '← more silicon', hi: 'more carbon →' }, min: -50, max: 50, pal: DIV, lo: '← más silicio', hi: 'más carbono →' },
    criticalidad: { name: 'Equilibrio adaptación − robustez', en: { name: 'Adaptation − robustness balance', lo: '← more robustness', hi: 'more adaptation →' }, min: -50, max: 50, pal: DIV, lo: '← más robustez', hi: 'más adaptación →' },
    eci: { name: 'ECI · complejidad económica (Harvard)', en: { name: 'ECI · economic complexity (Harvard)', lo: '← less complexity', hi: 'more complexity →' }, min: -2.5, max: 2.5, pal: SEQ, dec: 2, lo: '← menos complejidad', hi: 'más complejidad →', econ: true },
    exposicion: { name: 'Exposición sectorial a amenazas (0–100)', en: { name: 'Sector threat exposure (0–100)', lo: '← less attacked sectors', hi: 'more attacked →' }, min: 0, max: 100, pal: PRESS, lo: '← rubros menos atacados', hi: 'más atacados →', econ: true }
  };
  var state = { rows: {}, sel: null, globe: null, scope: 'sa', layer: 'kcrci', sortK: 'kcrci', sortDir: -1 };
  /* Idioma: ?lang=en|es (prioridad, no se guarda) → localStorage 'k3-lang' → inglés por defecto. */
  var LANG_KEY = 'k3-lang';
  state.lang = (function () {
    var q = (Q.get('lang') || '').toLowerCase(); if (q === 'en' || q === 'es') return q;
    try { var v = localStorage.getItem(LANG_KEY); if (v === 'en' || v === 'es') return v; } catch (e) { /* almacenamiento bloqueado */ }
    return 'en';
  })();
  var $ = function (id) { return document.getElementById(id); };
  var isNum = function (v) { return typeof v === 'number' && !isNaN(v); };
  var fmt = function (v, d) { return isNum(v) ? v.toFixed(d === undefined ? 1 : d) : '<span class="nodata">' + (state.lang === 'en' ? 'no data' : 'sin dato') + '</span>'; };
  var esc = function (s) { return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var L2 = function (es, en) { return state.lang === 'en' ? en : es; };
  var LN = function (L, k) { return state.lang === 'en' && L.en && L.en[k] || L[k]; };
  var dname = function (d) { return state.lang === 'en' ? d.name_en || d.name : d.name; };
  var gname = function (f) { return state.lang === 'en' ? f.properties.name : f.properties.name_es; };
  var flabel = function (src) { return state.lang === 'en' && src.label_en || src.label; };
  var pname = function (p) { return state.lang === 'en' ? p.name_en || p.name_es : p.name_es; };
  var sname = function (k) { var x = state.econ.sectors[k]; return state.lang === 'en' ? x.name_en + (k === '2' ? ' (excl. HS 71)' : '') : x.name_es; };
  var when = function (iso) {
    if (!iso) return '—';
    var d = new Date(iso); if (isNaN(d)) return esc(iso);
    return d.toLocaleString(state.lang === 'en' ? 'en-GB' : 'es-CL', { timeZone: 'America/Santiago', dateStyle: 'medium', timeStyle: 'short' }) + (state.lang === 'en' ? ' (Chile time)' : ' (hora de Chile)');
  };
  var mean = function (a) { a = a.filter(isNum); return a.length ? a.reduce(function (x, y) { return x + y; }, 0) / a.length : null; };

  function fetchJSON(url, ms) {
    var ctl = 'AbortController' in window ? new AbortController() : null;
    var t = ctl ? setTimeout(function () { ctl.abort(); }, ms || 15000) : null;
    return fetch(url, { signal: ctl ? ctl.signal : undefined, cache: 'no-cache', credentials: 'omit', referrerPolicy: 'no-referrer' })
      .then(function (r) { if (t) clearTimeout(t); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
  }
  function firstOk(list) {
    var errors = [];
    return list.reduce(function (p, src) {
      return p.catch(function () {
        return fetchJSON(src.url).then(function (data) { return { data: data, src: src, errors: errors }; })
          .catch(function (e) { errors.push(flabel(src) + ': ' + (e.name === 'TypeError' ? L2('bloqueado (CORS/red)', 'blocked (CORS/network)') : e.name === 'AbortError' ? L2('tiempo agotado', 'timed out') : e.message)); throw e; });
      });
    }, Promise.reject(new Error('inicio'))).catch(function () { return { data: null, src: null, errors: errors }; });
  }

  function hex(h) { return [1, 3, 5].map(function (i) { return parseInt(h.substr(i, 2), 16); }); }
  function color(v, alpha, L) {
    L = L || LAYERS[state.layer];
    if (!isNum(v)) return 'rgba(58,63,57,0.85)';
    var pal = L.pal, n = pal.length - 1, x = (Math.max(L.min, Math.min(L.max, v)) - L.min) / (L.max - L.min) * n;
    var i = Math.min(n - 1, Math.floor(x)), f = x - i, a = hex(pal[i]), b = hex(pal[i + 1]);
    return 'rgba(' + a.map(function (av, k) { return Math.round(av + (b[k] - av) * f); }).join(',') + ',' + (alpha || 1) + ')';
  }

  /* ---------- señales ---------- */
  function kevSignals() {
    var k = state.kev && state.kev.data; if (!k) return null;
    var ref = state.kev.src.live ? new Date() : new Date(k.snapshotRetrieved || k.dateReleased || Date.now());
    var d30 = ref.getTime() - 30 * 864e5, d7 = ref.getTime() - 7 * 864e5, v = k.vulnerabilities || [];
    var t = function (x) { return new Date(x.dateAdded + 'T00:00:00Z').getTime(); };
    var r30 = v.filter(function (x) { return t(x) >= d30; }), rr = r30.filter(function (x) { return x.knownRansomwareCampaignUse === 'Known'; });
    var vend = {}; r30.forEach(function (x) { vend[x.vendorProject] = (vend[x.vendorProject] || 0) + 1; });
    return { total: v.length, n30: r30.length, r30: rr.length, n7: v.filter(function (x) { return t(x) >= d7; }).length,
      recent: v.slice().sort(function (a, b) { return a.dateAdded < b.dateAdded ? 1 : -1; }).slice(0, 6),
      topV: Object.keys(vend).sort(function (a, b) { return vend[b] - vend[a]; }).slice(0, 3).map(function (n) { return n + ' (' + vend[n] + ')'; }),
      pen: Math.min(8, 0.15 * r30.length + 0.35 * rr.length), ref: ref, released: k.dateReleased };
  }
  var ALIAS = { 'united states': 'USA', 'usa': 'USA', 'united kingdom': 'GBR', 'russia': 'RUS', 'south korea': 'KOR', 'korea': 'KOR', 'republic of korea': 'KOR', 'vietnam': 'VNM', 'turkey': 'TUR', 'türkiye': 'TUR', 'czech republic': 'CZE', 'czechia': 'CZE', 'bolivia': 'BOL', 'venezuela': 'VEN', 'iran': 'IRN', 'taiwan': 'TWN', 'moldova': 'MDA', 'tanzania': 'TZA', 'laos': 'LAO', 'macau': 'MAC', 'macao': 'MAC', 'hong kong': 'HKG', 'ivory coast': 'CIV', "côte d'ivoire": 'CIV', 'dr congo': 'COD', 'democratic republic of the congo': 'COD', 'republic of the congo': 'COG', 'congo': 'COG', 'palestine': 'PSE', 'syria': 'SYR', 'kosovo': 'KOS', 'uae': 'ARE', 'the netherlands': 'NLD', 'netherlands': 'NLD', 'brunei': 'BRN', 'cape verde': 'CPV', 'eswatini': 'SWZ', 'reunion': 'REU', 'réunion': 'REU', 'curacao': 'CUW', 'curaçao': 'CUW', 'north macedonia': 'MKD', 'bosnia and herzegovina': 'BIH', 'trinidad and tobago': 'TTO', 'guadeloupe': 'GLP', 'martinique': 'MTQ', 'french guiana': 'GUF', 'puerto rico': 'PRI', 'guam': 'GUM', 'congo - kinshasa': 'COD', 'congo - brazzaville': 'COG', 'côte d’ivoire': 'CIV', 'macedonia': 'MKD', 'trinidad & tobago': 'TTO', 'bosnia & herzegovina': 'BIH', 'antigua & barbuda': 'ATG', 'st. kitts & nevis': 'KNA', 'st. lucia': 'LCA', 'st. vincent & grenadines': 'VCT', 'myanmar (burma)': 'MMR', 'macao sar china': 'MAC', 'hong kong sar china': 'HKG' };
  var nameIdx = null;
  function isoFromName(n) {
    if (!nameIdx) {
      nameIdx = {};
      (state.iso || []).forEach(function (c) { nameIdx[c.name.toLowerCase()] = c['alpha-3']; nameIdx[c.name.replace(/\s*\(.*?\)\s*/g, '').toLowerCase()] = c['alpha-3']; });
      state.geo.features.forEach(function (f) { nameIdx[f.properties.name.toLowerCase()] = f.properties.id; });
      Object.keys(ALIAS).forEach(function (k) { nameIdx[k] = ALIAS[k]; });
    }
    return nameIdx[n.toLowerCase()] || null;
  }
  function cfSignals() {
    var s = state.cfs && state.cfs.data, inc = state.cfi && state.cfi.data;
    if (!s && !inc) return null;
    var open = ((s && s.incidents) || []).filter(function (i) { return ['resolved', 'postmortem'].indexOf(i.status) < 0; });
    var now = Date.now(), byC = {}, unmatched = [], counts = { major_outage: 0, partial_outage: 0, degraded_performance: 0, under_maintenance: 0 };
    ((s && s.components) || []).forEach(function (c) {
      if (c.group) return;
      var m = /,\s*([^,]+?)\s*-\s*\(([A-Z0-9]{3})\)\s*$/.exec(c.name); if (!m) return;
      var iso = isoFromName(m[1]); if (!iso) { unmatched.push(m[1]); return; }
      if (counts[c.status] !== undefined) counts[c.status]++;
      (byC[iso] = byC[iso] || []).push({ name: c.name, status: c.status });
    });
    state.cfUnmatched = unmatched;
    return { open: open, global: Math.min(4, open.reduce(function (a, i) { return a + (IMPACT[i.impact] || 0.5); }, 0)),
      resolved7: ((inc && inc.incidents) || []).filter(function (i) { return i.resolved_at && now - new Date(i.resolved_at) < 7 * 864e5; }),
      maint: ((s && s.scheduled_maintenances) || []).filter(function (m) { return m.status !== 'completed'; }),
      byC: byC, counts: counts, indicator: s && s.status, updated: s && s.page && s.page.updated_at };
  }

  /* ---------- índice y capacidades ---------- */
  function capScore(c, def) {
    var g = c.gci_sub ? mean(def.gci.map(function (k) { return isNum(c.gci_sub[k]) ? 100 * c.gci_sub[k] : null; })) : null;
    var n = c.ncsi_cats ? mean(def.ncsi.map(function (k) { return c.ncsi_cats[k]; })) : null;
    return { v: mean([g, n]), g: g, n: n, partial: (g === null) !== (n === null) };
  }
  function compute() {
    var ks = kevSignals(), cs = cfSignals(), C = state.rank.countries;
    state.ks = ks; state.cs = cs;
    Object.keys(C).forEach(function (id) {
      var c = C[id], base = null, partial = false;
      if (isNum(c.ncsi) && isNum(c.gci)) base = (W.ncsi * c.ncsi + W.gci * c.gci) / (W.ncsi + W.gci);
      else if (isNum(c.ncsi)) { base = c.ncsi; partial = true; } else if (isNum(c.gci)) { base = c.gci; partial = true; }
      var pops = (cs && cs.byC[id]) || [];
      var local = Math.min(3, pops.reduce(function (a, p) { return a + (POP[p.status] || 0); }, 0));
      var pcf = cs ? cs.global + local : 0, pkev = ks ? ks.pen : 0;
      var r = { id: id, name: state.lang === 'en' ? c.name_en || c.name : c.name, c: c, base: base, partial: partial, pops: pops, pcfLocal: local,
        pcf: base === null ? null : pcf, pkev: base === null ? null : pkev, kcrci: base === null ? null : Math.max(0, base - pcf - pkev),
        ncsi: c.ncsi, ncsi_rank: c.ncsi_rank, gci: c.gci, gci_tier: c.gci_tier, caps: {}, capPartial: {} };
      state.cap.capabilities.concat(state.cap.lenses).forEach(function (d) {
        var s = capScore(c, d), pen = d.penalty === 'kev' ? pkev : d.penalty === 'platform' ? pcf : 0;
        r.caps[d.id] = s; r[d.id] = s.v === null ? null : Math.max(0, s.v - pen); r.capPartial[d.id] = s.partial;
      });
      r.balance = isNum(r.carbono) && isNum(r.silicio) ? r.carbono - r.silicio : null;
      r.criticalidad = isNum(r.ada) && isNum(r.rob) ? r.ada - r.rob : null;
      r.capPartial.balance = r.capPartial.carbono || r.capPartial.silicio;
      r.capPartial.criticalidad = r.capPartial.ada || r.capPartial.rob;
      var e = econOf(id), ex = exposure(e);
      r.eci = e && isNum(e.eci) ? e.eci : null; r.eci_rank = e ? e.eci_rank : null;
      r.exposicion = ex ? 100 * ex.v : null; r.expCov = ex ? ex.cov : null;
      r.capPartial.eci = false; r.capPartial.exposicion = !!ex && ex.cov < 0.75;
      state.rows[id] = r;
    });
    state.tierMean = tierMeans();
  }
  function val(r) { return r ? r[state.layer] : null; }
  function isPartial(r) { return r && (state.layer === 'kcrci' ? r.partial : r.capPartial[state.layer]); }

  /* ---------- complejidad económica + amenazas por rubro (exploratorio) ---------- */
  function econOf(id) { return state.econ && state.econ.countries[id] || null; }
  function pressOf(key) { var s = state.press && state.press.sectors[key]; return s && isNum(s.pressure) ? s.pressure : null; }
  function exposure(e) {
    if (!e || !state.press) return null;
    var num = 0, cov = 0, best = null;
    Object.keys(e.sector_shares).forEach(function (k) {
      var p = pressOf(k), sh = e.sector_shares[k]; if (p === null) return;
      num += sh * p; cov += sh; if (!best || sh * p > best.c) best = { k: k, c: sh * p, share: sh, p: p };
    });
    return cov > 0 ? { v: num / cov, cov: cov, best: best } : null;
  }
  function pressColor(p) { return isNum(p) ? color(p * 100, 1, LAYERS.exposicion) : '#3a3f39'; }
  function inkFor(rgb) {
    var m = /(\d+),(\d+),(\d+)/.exec(rgb); if (!m) return '#f3f1ea';
    return (0.299 * m[1] + 0.587 * m[2] + 0.114 * m[3]) > 150 ? '#10120f' : '#f3f1ea';
  }
  function squarify(items, W, H) {
    var out = [], x = 0, y = 0, w = W, h = H, total = items.reduce(function (a, i) { return a + i.v; }, 0), sc = W * H / total;
    var rest = items.map(function (i) { return { it: i, a: i.v * sc }; }), row = [];
    var worst = function (r, side) {
      if (!r.length) return Infinity; var s = 0, mx = 0, mn = Infinity;
      r.forEach(function (q) { s += q.a; mx = Math.max(mx, q.a); mn = Math.min(mn, q.a); });
      return Math.max(side * side * mx / (s * s), s * s / (side * side * mn));
    };
    var place = function (r) {
      var s = r.reduce(function (a, q) { return a + q.a; }, 0);
      if (w >= h) { var cw = s / h, cy = y; r.forEach(function (q) { var ch = q.a / cw; out.push({ it: q.it, x: x, y: cy, w: cw, h: ch }); cy += ch; }); x += cw; w -= cw; }
      else { var rh = s / w, cx = x; r.forEach(function (q) { var qw = q.a / rh; out.push({ it: q.it, x: cx, y: y, w: qw, h: rh }); cx += qw; }); y += rh; h -= rh; }
    };
    while (rest.length) {
      var side = Math.min(w, h);
      if (!row.length || worst(row.concat([rest[0]]), side) <= worst(row, side)) row.push(rest.shift());
      else { place(row); row = []; }
    }
    if (row.length) place(row);
    return out;
  }
  function tercile(list, v) {
    var a = list.filter(isNum).sort(function (x, y) { return x - y; }); if (!a.length || !isNum(v)) return null;
    var lo = a[Math.floor(a.length / 3)], hi = a[Math.floor(2 * a.length / 3)];
    return v >= hi ? 'alta' : v >= lo ? 'media' : 'baja';
  }
  function econReading(id, e, ex) {
    var parts = [], nR = state.econNRanked, TL = { alta: L2('alta', 'high'), media: L2('media', 'medium'), baja: L2('baja', 'low') };
    if (isNum(e.eci) && e.eci_rank) {
      var t = e.eci_rank <= nR / 3 ? 'alta' : e.eci_rank <= 2 * nR / 3 ? 'media' : 'baja';
      parts.push(L2('Complejidad económica ', 'Economic complexity ') + '<strong>' + TL[t] + '</strong> (ECI ' + e.eci.toFixed(2) + L2(', puesto ', ', rank ') + e.eci_rank + L2(' de ', ' of ') + nR + '): ' +
        (t === 'alta' ? L2('canasta exportadora que sugiere una <strong>gran variedad de capacidades productivas</strong>, lectura afín al <em>carbono</em> (saber hacer acumulado en personas y redes).', 'an export basket suggesting a <strong>wide variety of productive capabilities</strong>, a reading akin to <em>carbon</em> (know-how accumulated in people and networks).')
          : t === 'media' ? L2('variedad intermedia de capacidades productivas (<em>carbono</em>).', 'intermediate variety of productive capabilities (<em>carbon</em>).')
            : L2('canasta poco diversificada: <strong>menos capacidades productivas</strong> acumuladas (<em>carbono</em> por desarrollar).', 'a poorly diversified basket: <strong>fewer accumulated productive capabilities</strong> (<em>carbon</em> still to develop).')));
    } else parts.push(L2('Sin ECI oficial: el país no está en el ranking de complejidad de Harvard; la lectura de capacidades productivas no aplica.', 'No official ECI: the country is not in Harvard\'s complexity ranking; the productive-capabilities reading does not apply.'));
    var t1 = e.top[0];
    if (t1 && t1.share >= 0.3) parts.push(L2('Alta concentración: ', 'High concentration: ') + esc(pname(t1)) + L2(' representa el ', ' accounts for ') + (t1.share * 100).toFixed(0) + L2(' % de lo exportado.', '% of exports.'));
    if (ex) {
      var all = Object.keys(state.rows).map(function (k) { var r = state.rows[k]; return r.expCov >= 0.75 ? r.exposicion : null; });
      var te = tercile(all, ex.v * 100);
      parts.push(L2('Exposición sectorial ', 'Sector exposure ') + '<strong>' + (te ? TL[te] : 'n/a') + '</strong>' + L2(' frente al resto de países (', ' relative to other countries (') + (ex.v * 100).toFixed(0) + '/100)' +
        (ex.best ? L2('; el mayor aporte viene de <em>', '; the largest contribution comes from <em>') + esc(sname(ex.best.k)) + '</em> (' + (ex.best.share * 100).toFixed(0) + L2(' % de lo exportado, presión ', '% of exports, pressure ') + ex.best.p.toFixed(2) + ')' : '') +
        (te === 'alta' ? L2('. La dependencia de rubros muy atacados sugiere <strong>mayor exposición de <em>silicio</em></strong>.', '. Dependence on heavily attacked sectors suggests <strong>greater <em>silicon</em> exposure</strong>.') : te === 'baja' ? L2('. Los rubros dominantes son relativamente menos atacados a nivel global (<em>silicio</em> menos expuesto, no inmune).', '. The dominant sectors are relatively less attacked globally (<em>silicon</em> less exposed, not immune).') : '.') +
        (ex.cov < 0.75 ? L2(' Cobertura baja (', ' Low coverage (') + (ex.cov * 100).toFixed(0) + L2(' % de lo exportado tiene presión sectorial): leer con cautela.', '% of exports have a sector pressure): read with caution.') : ''));
    }
    return '<p class="small econ-read">' + parts.join(' ') + '</p><p class="small muted">' + L2('Lectura exploratoria generada solo a partir de los datos: exportaciones ≠ huella digital; la presión por rubro es global, no del país; correlación no implica causalidad.', 'Exploratory reading generated from the data only: exports ≠ digital footprint; sector pressure is global, not country-specific; correlation does not imply causation.') + '</p>';
  }
  function econHTML(id) {
    if (!state.econ) return state.econErr ? '<p class="small muted">' + L2('Capa económica no disponible: ', 'Economic layer unavailable: ') + esc(state.econErr) + '</p>' : '';
    var e = econOf(id), nd = L2('sin dato', 'no data'), na = L2('s/d', 'n/a');
    var head = '<details class="econ" id="econbox"' + (state.econOpen ? ' open' : '') + '><summary><span class="econ-t">' + L2('Complejidad económica + amenazas por rubro', 'Economic complexity + threats by sector') + '</span>';
    if (!e) return head + '<span class="small muted"> · ' + nd + '</span></summary><p class="small muted">' + L2('Harvard Growth Lab no publica comercio por producto para este territorio en ', 'Harvard Growth Lab does not publish trade by product for this territory in ') + esc(state.econ.source.year) + ': ' + nd + '.</p></details>';
    var ex = exposure(e);
    head += '<span class="small muted"> · ECI ' + (isNum(e.eci) ? e.eci.toFixed(2) + ' (#' + e.eci_rank + ')' : na) + L2(' · exposición ', ' · exposure ') + (ex ? (ex.v * 100).toFixed(0) : na) + '</span></summary>';
    var h = head + '<dl class="econ-dl"><dt>ECI ' + esc(e.year) + ' (Harvard)</dt><dd>' + (isNum(e.eci) ? e.eci.toFixed(2) + L2(' · puesto ', ' · rank ') + e.eci_rank + '/' + state.econNRanked : '<span class="nodata">' + L2('fuera del ranking oficial', 'outside the official ranking') + '</span>') + '</dd>' +
      '<dt>' + L2('Exportaciones ', 'Exports ') + esc(e.year) + '</dt><dd>US$ ' + (e.exports_usd / 1e9).toFixed(e.exports_usd < 1e10 ? 2 : 1) + L2(' mil millones', ' billion') + (e.services_reported === false ? ' <span class="small muted">(' + L2('sin servicios informados', 'no services reported') + ')</span>' : '') + '</dd>' +
      '<dt>Top ' + e.top.length + L2(' productos', ' products') + '</dt><dd>' + (e.top_share * 100).toFixed(0) + L2(' % de lo exportado', '% of exports') + '</dd>' +
      '<dt>' + L2('Exposición sectorial', 'Sector exposure') + '</dt><dd>' + (ex ? (ex.v * 100).toFixed(1) + '/100 <span class="small muted">(' + L2('cobertura ', 'coverage ') + (ex.cov * 100).toFixed(0) + ' %)</span>' : '<span class="nodata">' + nd + '</span>') + '</dd></dl>';
    var items = e.top.map(function (p) { return { v: p.share, p: p }; }), rest = 1 - e.top_share;
    if (rest > 0.005) items.push({ v: rest, rest: true });
    var cells = squarify(items, 100, 62).map(function (c) {
      var p = c.it.p, pr = p ? pressOf(p.sector) : null, bg = c.it.rest ? 'rgba(58,63,57,0.6)' : pressColor(pr), big = c.w * c.h > 120 && c.w > 14;
      var label = c.it.rest ? L2('Resto', 'Rest') : pname(p), tt = c.it.rest ? L2('Resto de la canasta: ', 'Rest of the basket: ') + (rest * 100).toFixed(1) + ' %' :
        pname(p) + (state.lang === 'es' && p.name_es_full ? ' — ' + p.name_es_full : '') + ' (HS ' + p.code + ') · ' + sname(p.sector) + ' · ' + (p.share * 100).toFixed(1) + ' % · PCI ' + (isNum(p.pci) ? p.pci.toFixed(2) : na) + L2(' · presión ', ' · pressure ') + (pr === null ? nd : pr.toFixed(2));
      return '<div class="tm-c" data-x="' + c.x.toFixed(2) + '" data-y="' + (c.y / 0.62).toFixed(2) + '" data-w="' + c.w.toFixed(2) + '" data-h="' + (c.h / 0.62).toFixed(2) + '" data-bg="' + bg + '" title="' + esc(tt) + '">' +
        (big ? '<span>' + esc(label) + '<br>' + ((c.it.v) * 100).toFixed(1) + ' %</span>' : '') + '</div>';
    }).join('');
    h += '<div class="treemap" role="img" aria-label="' + esc(L2('Mapa de árbol de los principales productos exportados por ', 'Treemap of the main products exported by ') + (state.rows[id] ? state.rows[id].name : id) + L2(', coloreados por presión de amenazas del rubro; el detalle está en la tabla siguiente', ', coloured by sector threat pressure; details are in the following table')) + '">' + cells + '</div>';
    h += '<div class="press-legend small"><span>' + L2('presión del rubro:', 'sector pressure:') + '</span><span>0</span><span class="press-bar" id="press-bar"></span><span>1</span><span class="sw sw-none"></span><span>' + nd + '</span></div>';
    h += '<div class="scroll"><table class="econ-t"><caption class="sr">' + L2('Principales productos exportados', 'Main exported products') + '</caption><thead><tr><th scope="col">' + L2('Producto (HS92)', 'Product (HS92)') + '</th><th scope="col">' + L2('Peso', 'Share') + '</th><th scope="col">PCI</th><th scope="col">' + L2('Presión', 'Pressure') + '</th></tr></thead><tbody>' +
      e.top.map(function (p) {
        var pr = pressOf(p.sector);
        return '<tr><th scope="row" title="' + esc(state.lang === 'es' ? (p.name_es_full || p.name_es) : (p.name_en || p.name_es)) + '"><span class="dot" data-bg="' + pressColor(pr) + '"></span>' + esc(pname(p)) + '<br><span class="small muted">' + esc(p.code) + ' · ' + esc(sname(p.sector)) + '</span></th><td>' + (p.share * 100).toFixed(1) + ' %</td><td>' + (isNum(p.pci) ? p.pci.toFixed(2) : '<span class="nodata">' + na + '</span>') + '</td><td>' + (pr === null ? '<span class="nodata">' + nd + '</span>' : pr.toFixed(2)) + '</td></tr>';
      }).join('') + '</tbody></table></div>';
    h += econReading(id, e, ex);
    h += '<p class="small muted">' + L2('Fuente: ', 'Source: ') + '<a href="https://atlas.hks.harvard.edu/">Harvard Growth Lab, Atlas of Economic Complexity</a> (' + L2('HS92 4 dígitos + servicios, ', 'HS92 4-digit + services, ') + esc(e.year) + L2('). Presión por rubro: ', '). Sector pressure: ') + 'IBM X-Force 2026, Verizon DBIR 2026, ransomware.live 2025 (' + L2('ver <a href="#met-econ">metodología</a>', 'see <a href="#met-econ">methodology</a>') + ').</p></details>';
    return h;
  }
  function paintEcon() {
    var box = $('econbox'); if (!box) return;
    box.querySelectorAll('.tm-c').forEach(function (c) {
      c.style.left = c.getAttribute('data-x') + '%'; c.style.top = c.getAttribute('data-y') + '%';
      c.style.width = c.getAttribute('data-w') + '%'; c.style.height = c.getAttribute('data-h') + '%';
      c.style.background = c.getAttribute('data-bg'); c.style.color = inkFor(c.getAttribute('data-bg'));
    });
    box.querySelectorAll('.dot').forEach(function (d) { d.style.background = d.getAttribute('data-bg'); });
    var pb = $('press-bar'); if (pb) pb.style.background = 'linear-gradient(90deg,' + PRESS.join(',') + ')';
    box.addEventListener('toggle', function () { state.econOpen = box.open; });
  }
  function renderPressTable() {
    var P = state.press, S = state.econ && state.econ.sectors, en = state.lang === 'en'; if (!P || !S || !$('presstable')) return;
    var src = Object.keys(P.sources);
    document.querySelector('#presstable thead tr').innerHTML = '<th scope="col">' + L2('Rubro (Harvard)', 'Sector (Harvard)') + '</th>' + src.map(function (k) { return '<th scope="col">' + esc(P.sources[k].name.split(' — ')[0].replace('Threat Intelligence Index', 'X-Force').replace('Data Breach Investigations Report (DBIR)', 'DBIR')) + '</th>'; }).join('') + '<th scope="col">' + L2('Presión', 'Pressure') + '</th><th scope="col">' + L2('Cruce y criterio', 'Crosswalk and rationale') + '</th>';
    document.querySelector('#presstable tbody').innerHTML = Object.keys(P.sectors).map(function (k) {
      var s = P.sectors[k];
      return '<tr><th scope="row">' + esc(S[k] ? sname(k) : k) + '</th>' + src.map(function (f) {
        var v = s.by_source[f]; return '<td>' + (v === null ? '<span class="nodata">—</span>' : v.toFixed(2) + '<br><span class="muted">' + esc((s.crosswalk[f] || []).join(' + ')) + '</span>') + '</td>';
      }).join('') + '<td><strong>' + (s.pressure === null ? '<span class="nodata">' + L2('sin dato', 'no data') + '</span>' : s.pressure.toFixed(2)) + '</strong></td><td>' + esc(en ? s.rationale_en || s.rationale : s.rationale) + '</td></tr>';
    }).join('');
    $('presssrc').innerHTML = src.map(function (k) { var s = P.sources[k]; return '<li><a href="' + esc(s.url) + '">' + esc(s.name) + '</a> · ' + esc(en ? s.data_period_en || s.data_period : s.data_period) + ' · ' + esc(en ? s.metric_en || s.metric : s.metric) + L2(' · alcance: ', ' · scope: ') + esc(en ? s.scope_en || s.scope : s.scope) + '</li>'; }).join('') +
      '<li>' + L2('Contexto no usado en el cálculo: ', 'Context not used in the calculation: ') + '<a href="' + esc(P.context_not_used.url) + '">' + esc(P.context_not_used.name) + '</a>. ' + esc(en ? P.context_not_used.why_en || P.context_not_used.why : P.context_not_used.why) + '</li>';
    var so = state.econ.source;
    $('econsrc').innerHTML = L2('Comercio y complejidad: ', 'Trade and complexity: ') + esc(so.name) + ' · ' + esc(L2(so.classification, 'HS 1992 (HS92), 4-digit, plus 5 service categories (unilateral)')) + L2(' · año ', ' · year ') + esc(so.year) + L2(' (publicado ', ' (published ') + esc(String(so.published).slice(0, 10)) + L2(', versión de datos ', ', data version ') + esc(so.data_version) + ') · ' + Object.keys(state.econ.countries).length + L2(' países · generado ', ' countries · generated ') + when(state.econ.generated) + '.';
  }
  /* ---------- UI ---------- */
  function badge(feed) {
    if (!feed || !feed.src) return '<span class="badge err">' + L2('sin datos', 'no data') + '</span>';
    return feed.src.live ? '<span class="badge live">' + L2('en línea · ', 'live · ') + esc(flabel(feed.src)) + '</span>' : '<span class="badge snap">' + esc(flabel(feed.src)) + '</span>';
  }
  function renderLegend() {
    var L = LAYERS[state.layer], stops = L.pal.map(function (c, i) { return c + ' ' + (i * 100 / (L.pal.length - 1)) + '%'; }).join(',');
    var ticks = [0, 0.25, 0.5, 0.75, 1].map(function (f) { var v = L.min + f * (L.max - L.min); return '<span>' + (v > 0 && L.min < 0 ? '+' : '') + (L.dec ? v.toFixed(1) : Math.round(v)) + '</span>'; }).join('');
    $('legend').innerHTML = '<div class="legend-title">' + esc(LN(L, 'name')) + '</div><div class="legend-bar" id="legend-bar"></div><div class="legend-scale">' + ticks + '</div>' +
      (L.lo ? '<div class="legend-scale small"><span>' + esc(LN(L, 'lo')) + '</span><span>' + esc(LN(L, 'hi')) + '</span></div>' : '') +
      (L.econ ? (state.layer === 'exposicion' ? '<div class="legend-row"><span class="sw sw-partial"></span> ' + L2('cobertura &lt; 75 % de lo exportado (translúcido)', 'coverage &lt; 75% of exports (translucent)') + '</div>' : '') +
        '<div class="legend-row small">Harvard Growth Lab ' + (state.econ ? esc(state.econ.source.year) : '') + (state.layer === 'eci' ? L2(' · solo países del ranking oficial', ' · official ranking countries only') : L2(' · presión global por rubro, exploratoria', ' · global sector pressure, exploratory')) + '</div>' :
      '<div class="legend-row"><span class="sw sw-partial"></span> ' + L2('parcial: falta NCSI o GCI (tono translúcido)', 'partial: NCSI or GCI missing (translucent)') + '</div>') +
      '<div class="legend-row"><span class="sw sw-none"></span> ' + L2('sin dato / no evaluado', 'no data / not assessed') + '</div>' +
      '<div class="legend-row"><span class="sw sw-dot"></span> ' + L2('Estado pequeño (punto)', 'Small state (dot)') + '</div>' +
      '<div class="legend-note">' + L2('Altura ∝ valor de la capa', 'Height ∝ layer value') + '</div>';
    $('legend-bar').style.background = 'linear-gradient(90deg,' + stops + ')';
  }
  function renderSignals() {
    var ks = state.ks, cs = state.cs, h = '<div class="sig-h">CISA KEV ' + badge(state.kev) + '</div>';
    if (ks) {
      h += '<div class="sig"><span class="k real">' + L2('Añadidas últimos 30 días (señal)', 'Added in the last 30 days (signal)') + '</span><span class="v real">' + ks.n30 + '</span>' +
        '<span class="k real">' + L2('…con uso conocido en ransomware (señal fuerte)', '…with known ransomware use (strong signal)') + '</span><span class="v real">' + ks.r30 + '</span>' +
        '<span class="k real">' + L2('Añadidas últimos 7 días', 'Added in the last 7 days') + '</span><span class="v real">' + ks.n7 + '</span>' +
        '<span class="k noise">' + L2('Total histórico del catálogo (ruido de fondo)', 'Historical catalogue total (background noise)') + '</span><span class="v noise">' + ks.total + '</span>' +
        '<span class="k">' + L2('P_amenazas (global; resta a KCRCI y Robustecimiento)', 'P_threats (global; subtracted from KCRCI and Robustening)') + '</span><span class="v">−' + ks.pen.toFixed(2) + '</span></div>';
      if (ks.topV.length) h += '<div class="small muted">' + L2('Proveedores más frecuentes (30 d): ', 'Most frequent vendors (30 d): ') + esc(ks.topV.join(', ')) + '</div>';
      h += '<ul class="recent">' + ks.recent.map(function (v) {
        return '<li><a class="cve" href="https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v.cveID) + '">' + esc(v.cveID) + '</a> · ' + esc(v.dateAdded) + (v.knownRansomwareCampaignUse === 'Known' ? ' · <strong>ransomware</strong>' : '') + '<br>' + esc(v.vendorProject + ' ' + v.product) + '</li>';
      }).join('') + '</ul><div class="small muted">' + L2('Catálogo publicado: ', 'Catalogue released: ') + when(ks.released) + L2('. Ventana calculada al ', '. Window computed at ') + when(ks.ref.toISOString()) + '.</div>';
    }
    h += '<div class="sig-h">' + L2('Cloudflare (plataforma crítica) ', 'Cloudflare (critical platform) ') + badge(state.cfs) + '</div>';
    if (cs) {
      h += '<div class="sig"><span class="k real">' + L2('Incidentes sin resolver (señal)', 'Unresolved incidents (signal)') + '</span><span class="v real">' + cs.open.length + '</span>' +
        '<span class="k real">' + L2('PoPs con caída mayor / parcial / degradación', 'PoPs with major / partial outage / degradation') + '</span><span class="v real">' + cs.counts.major_outage + ' / ' + cs.counts.partial_outage + ' / ' + cs.counts.degraded_performance + '</span>' +
        '<span class="k noise">' + L2('Incidentes resueltos últimos 7 días (contexto)', 'Incidents resolved in the last 7 days (context)') + '</span><span class="v noise">' + cs.resolved7.length + '</span>' +
        '<span class="k noise">' + L2('Mantenimientos / PoPs en mantenimiento (ruido)', 'Maintenances / PoPs under maintenance (noise)') + '</span><span class="v noise">' + cs.maint.length + ' / ' + cs.counts.under_maintenance + '</span>' +
        '<span class="k">' + L2('P_plataforma global (resta a KCRCI y Conservación)', 'Global P_platform (subtracted from KCRCI and Conservation)') + '</span><span class="v">−' + cs.global.toFixed(2) + '</span></div>';
      if (cs.open.length) h += '<ul class="recent">' + cs.open.slice(0, 5).map(function (i) { return '<li>' + esc(i.name) + ' · <em>' + esc(i.impact) + '</em> · ' + esc(i.status) + '</li>'; }).join('') + '</ul>';
      h += '<div class="small muted">' + L2('Estado: ', 'Status: ') + esc(cs.indicator ? cs.indicator.description : '—') + L2(' · actualizado ', ' · updated ') + when(cs.updated) + L2('. “partial outage” en un PoP suele indicar tráfico re-enrutado (peso 0,5).', '. A “partial outage” at a PoP usually means re-routed traffic (weight 0.5).') + '</div>';
    }
    $('signals').innerHTML = h;
  }
  function bar(label, v, partial, extra) {
    var w = isNum(v) ? Math.max(0, Math.min(100, v)) : 0;
    return '<div class="cap"><div class="cap-l"><span>' + esc(label) + (partial ? ' <span class="small muted">(' + L2('parcial', 'partial') + ')</span>' : '') + '</span><span>' + fmt(v) + '</span></div>' +
      '<div class="cap-b"><span data-w="' + w.toFixed(1) + '"' + (partial ? ' class="p"' : '') + '></span></div>' + (extra ? '<div class="small muted">' + extra + '</div>' : '') + '</div>';
  }
  function renderDetail(id) {
    var r = state.rows[id]; state.sel = id;
    if (!r) {
      var f = state.geo.features.filter(function (x) { return x.properties.id === id; })[0];
      $('detail').innerHTML = '<h2>' + esc(f ? gname(f) : id) + '</h2><p class="muted">' + L2('Territorio no evaluado por NCSI ni por ITU GCI 2024: sin dato.', 'Territory not assessed by NCSI or ITU GCI 2024: no data.') + '</p>' + (econOf(id) ? econHTML(id) : ''); paintEcon(); return;
    }
    var c = r.c, p = c.gci_pillars;
    var h = '<h2>' + esc(r.name) + (r.partial ? '<span class="badge snap">' + L2('parcial', 'partial') + '</span>' : '') + '</h2>' +
      '<div class="big">' + fmt(r.kcrci) + '</div><div class="small muted">KCRCI (0–100)</div><dl>' +
      '<dt>' + L2('Base (NCSI/GCI)', 'Base (NCSI/GCI)') + '</dt><dd>' + fmt(r.base) + '</dd>' +
      '<dt>NCSI</dt><dd>' + fmt(c.ncsi, 2) + (c.ncsi_rank ? ' · rank ' + c.ncsi_rank + '/' + state.ncsiN : '') + '</dd>' +
      '<dt>GCI 2024</dt><dd>' + fmt(c.gci, 2) + (c.gci_tier ? ' · ' + esc(c.gci_tier) : '') + '</dd>' +
      (p ? '<dt>' + L2('Pilares GCI (máx. 20)', 'GCI pillars (max. 20)') + '</dt><dd class="small">' + L2('Leg ', 'Leg ') + p.legal + L2(' · Téc ', ' · Tech ') + p.technical + ' · Org ' + p.organizational + ' · Cap ' + p.capacity + ' · Coop ' + p.cooperation + '</dd>' : '') +
      '<dt>' + L2('P_plataforma', 'P_platform') + '</dt><dd>' + (r.pcf === null ? '—' : '−' + r.pcf.toFixed(2)) + (r.pcfLocal ? ' <span class="small">(local −' + r.pcfLocal.toFixed(2) + ')</span>' : '') + '</dd>' +
      '<dt>' + L2('P_amenazas (global)', 'P_threats (global)') + '</dt><dd>' + (r.pkev === null ? '—' : '−' + r.pkev.toFixed(2)) + '</dd>' +
      '<dt>' + L2('PoPs Cloudflare', 'Cloudflare PoPs') + '</dt><dd class="small">' + (r.pops.length ? r.pops.length + ' (' + r.pops.filter(function (x) { return x.status !== 'operational'; }).length + L2(' no operativos)', ' not operational)') : '—') + '</dd></dl>';
    var bad = r.pops.filter(function (x) { return x.status !== 'operational'; });
    if (bad.length) h += '<ul class="recent">' + bad.map(function (x) { return '<li>' + esc(x.name) + ' · ' + esc(x.status) + '</li>'; }).join('') + '</ul>';
    h += '<h3 class="caps-h">' + L2('Perfil de capacidades Kolm3na', 'Kolm3na capacity profile') + '</h3>';
    state.cap.capabilities.forEach(function (d) {
      var s = r.caps[d.id], nd = L2('sin dato', 'no data');
      h += bar(dname(d), r[d.id], r.capPartial[d.id], 'GCI ' + (s.g === null ? nd : s.g.toFixed(0)) + ' · NCSI ' + (s.n === null ? nd : s.n.toFixed(0)) + (d.penalty === 'kev' ? L2(' · −P_amenazas', ' · −P_threats') : d.penalty === 'platform' ? L2(' · −P_plataforma', ' · −P_platform') : ''));
    });
    var lens = {}; state.cap.lenses.forEach(function (d) { lens[d.id] = d; });
    h += '<h3 class="caps-h">' + L2('Más Carbono, Menos Silicio', 'More Carbon, Less Silicon') + '</h3>' + bar(dname(lens.carbono), r.carbono, r.capPartial.carbono) + bar(dname(lens.silicio), r.silicio, r.capPartial.silicio) +
      '<p class="small">' + L2('Balance carbono − silicio: ', 'Carbon − silicon balance: ') + '<strong>' + (isNum(r.balance) ? (r.balance > 0 ? '+' : '') + r.balance.toFixed(1) : L2('sin dato', 'no data')) + '</strong>' + L2(' · Equilibrio adaptación − robustez: ', ' · Adaptation − robustness balance: ') + '<strong>' + (isNum(r.criticalidad) ? (r.criticalidad > 0 ? '+' : '') + r.criticalidad.toFixed(1) : L2('sin dato', 'no data')) + '</strong></p>';
    if (state.lang === 'es') (c.notes || []).forEach(function (n) { h += '<p class="small muted">' + esc(n) + '</p>'; });
    else if ((c.notes || []).length) h += '<p class="small muted">' + L2('', 'Data verification notes are available in Spanish (switch to ES).') + '</p>';
    h += playbookHTML(id, false);
    h += econHTML(id);
    h += '<p class="small muted">' + L2('Fuentes: ', 'Sources: ') + '<a href="https://ncsi.ega.ee/ncsi-index/">NCSI</a>' + (c.ncsi_version ? L2(' (versión ', ' (version ') + esc(c.ncsi_version) + ')' : '') + ' · <a href="' + esc(state.rank.sources.gci.url) + '">ITU GCI 2024 (Data360)</a></p>';
    $('detail').innerHTML = h;
    $('detail').querySelectorAll('.cap-b span').forEach(function (s) { s.style.width = s.getAttribute('data-w') + '%'; });
    paintEcon();
    $('country').value = id;
  }
  function renderTop() {
    var L = LAYERS[state.layer];
    var ids = Object.keys(state.rows).filter(function (id) { return isNum(val(state.rows[id])) && (state.scope === 'world' ? !isPartial(state.rows[id]) : SA.indexOf(id) >= 0); });
    ids.sort(function (a, b) { var A = state.rows[a], B = state.rows[b]; if (isPartial(A) !== isPartial(B)) return isPartial(A) ? 1 : -1; return val(B) - val(A); });
    $('toplabel').textContent = L2('Ordenado por: ', 'Sorted by: ') + LN(L, 'name') + (state.scope === 'world' ? L2(' (sin parciales)', ' (no partials)') : '');
    $('top').innerHTML = ids.slice(0, state.scope === 'sa' ? 12 : 15).map(function (id) {
      var r = state.rows[id], v = val(r);
      return '<li><button type="button" class="linkbtn" data-id="' + id + '">' + esc(r.name) + (isPartial(r) ? ' <span class="small muted">(' + L2('parcial', 'partial') + ')</span>' : '') + '<span class="val">' + (L.min < 0 && v > 0 ? '+' : '') + v.toFixed(L.dec || 1) + '</span></button></li>';
    }).join('');
  }
  function renderTable() {
    var k = state.sortK, d = state.sortDir;
    var ids = Object.keys(state.rows).sort(function (a, b) {
      var x = state.rows[a][k], y = state.rows[b][k];
      if (x === null || x === undefined) return (y === null || y === undefined) ? 0 : 1; if (y === null || y === undefined) return -1;
      if (k === 'kcrci' && state.rows[a].partial !== state.rows[b].partial) return state.rows[a].partial ? 1 : -1;
      return (typeof x === 'string' ? x.localeCompare(y, 'es') : x - y) * d;
    });
    document.querySelectorAll('#table th').forEach(function (th) { th.setAttribute('aria-sort', th.getAttribute('data-k') === k ? (d > 0 ? 'ascending' : 'descending') : 'none'); });
    document.querySelector('#table tbody').innerHTML = ids.map(function (id) {
      var r = state.rows[id], cell = function (key) { return '<td>' + fmt(r[key]) + '</td>'; };
      return '<tr tabindex="0" data-id="' + id + '"><th scope="row">' + esc(r.name) + (r.partial ? ' <span class="small muted">(' + L2('parcial', 'partial') + ')</span>' : '') + '</th>' + cell('kcrci') + '<td>' + fmt(r.ncsi, 2) + '</td><td>' + (r.ncsi_rank || fmt(null)) + '</td><td>' + fmt(r.gci, 2) + '</td><td>' + (r.gci_tier || fmt(null)) + '</td>' +
        cell('rob') + cell('ada') + cell('con') + cell('ant') + cell('carbono') + cell('silicio') + '<td>' + (r.pcf === null ? '—' : r.pcf.toFixed(2)) + '</td><td>' + fmt(r.eci, 2) + '</td><td>' + fmt(r.exposicion) + (r.capPartial.exposicion ? '*' : '') + '</td></tr>';
    }).join('');
  }
  function renderSelect() {
    var ids = Object.keys(state.rows).sort(function (a, b) { return state.rows[a].name.localeCompare(state.rows[b].name, state.lang); });
    var opt = function (id) { return '<option value="' + id + '">' + esc(state.rows[id].name) + '</option>'; };
    $('country').innerHTML = '<optgroup label="' + L2('América del Sur', 'South America') + '">' + ids.filter(function (id) { return SA.indexOf(id) >= 0; }).map(opt).join('') + '</optgroup><optgroup label="' + L2('Todos los países', 'All countries') + ' (' + ids.length + ')">' + ids.map(opt).join('') + '</optgroup>';
    if (state.sel) $('country').value = state.sel;
    var keep = $('cmp-add').value; $('cmp-add').innerHTML = $('country').innerHTML; if (keep) $('cmp-add').value = keep;
  }
  function renderMapTable() {
    var cap = state.cap, en = state.lang === 'en', gl = en ? cap.gci_labels_en : cap.gci_labels, nl = en ? cap.ncsi_labels_en : cap.ncsi_labels;
    var row = function (d) {
      return '<tr><th scope="row">' + esc(dname(d)) + '<br><span class="small muted">' + esc(en ? d.book_ref_en : d.book_ref) + '</span></th><td class="small"><q>' + esc(en ? d.book_quote_en : d.book_quote) + '</q><br><span class="muted">' + esc(en ? d.rationale_en : d.rationale) + '</span></td><td class="small">' +
        d.gci.map(function (k) { return esc(k + ' ' + gl[k]); }).join('<br>') + '</td><td class="small">' + d.ncsi.map(function (k) { return esc(nl[k]); }).join('<br>') + '</td><td class="small">' +
        (d.penalty === 'kev' ? L2('P_amenazas', 'P_threats') : d.penalty === 'platform' ? L2('P_plataforma', 'P_platform') : '—') + '</td></tr>';
    };
    document.querySelector('#maptable tbody').innerHTML = cap.capabilities.map(row).join('') + cap.lenses.map(row).join('');
    $('unmapped').textContent = L2('Sin asignar a ninguna capacidad: NCSI ', 'Not assigned to any capacity: NCSI ') + cap.unmapped.ncsi.map(function (k) { return nl[k]; }).join(', ') + L2(' (se mantiene dentro del puntaje NCSI total del KCRCI).', ' (it remains within the total NCSI score of the KCRCI).');
  }
  function stamps() {
    var s = state.rank.sources, errs = [].concat(state.kev.errors, state.cfs.errors, state.cfi.errors), nd = L2('sin datos', 'no data');
    $('stamps').innerHTML = L2('NCSI recuperado: ', 'NCSI retrieved: ') + when(s.ncsi.retrieved) + L2(' · fichas NCSI: ', ' · NCSI profiles: ') + when(s.ncsi.detail_retrieved) + ' · GCI (Data360): ' + when(s.gci.retrieved) + ' · rankings.json: ' + when(state.rank.generated) +
      L2(' · comercio Harvard: ', ' · Harvard trade: ') + (state.econ ? esc(state.econ.source.year) + L2(' (generado ', ' (generated ') + when(state.econ.generated) + ')' : L2('no cargado', 'not loaded')) + L2(' · presión por rubro: ', ' · sector pressure: ') + (state.press ? when(state.press.generated) : L2('no cargada', 'not loaded')) +
      ' · KEV: ' + (state.kev.src ? esc(flabel(state.kev.src)) : nd) + ' · Cloudflare: ' + (state.cfs.src ? esc(flabel(state.cfs.src)) : nd) +
      (errs.length ? '<br>' + L2('Intentos fallidos: ', 'Failed attempts: ') + esc(errs.join(' · ')) : '');
  }
  /* ---------- globo / mapa ---------- */
  function webglOK() { try { var c = document.createElement('canvas'); return !!(window.WebGLRenderingContext && (c.getContext('webgl2') || c.getContext('webgl'))); } catch (e) { return false; } }
  function capColor(f) { var r = state.rows[f.properties.id]; return r ? color(val(r), isPartial(r) ? 0.55 : 0.95) : color(null); }
  function alt(r) { var L = LAYERS[state.layer], v = val(r); return isNum(v) ? 0.006 + (v - L.min) / (L.max - L.min) * 0.07 : 0.004; }
  function tip(id, fallback) {
    var r = state.rows[id], v = val(r), L = LAYERS[state.layer];
    return '<div class="gtip"><b>' + esc(r ? r.name : fallback) + '</b><br>' + esc(LN(L, 'name')) + ': ' + (isNum(v) ? (L.min < 0 && v > 0 ? '+' : '') + v.toFixed(L.dec || 1) : L2('sin dato', 'no data')) + (isPartial(r) ? L2(' (parcial)', ' (partial)') : '') + '</div>';
  }
  function smallPoints() { return Object.keys(state.rows).filter(function (id) { return state.rows[id].c.point; }).map(function (id) { return { id: id, lat: state.rows[id].c.point.lat, lng: state.rows[id].c.point.lng }; }); }
  function initGlobe() {
    var el = $('globe');
    var g = new window.Globe(el, { animateIn: true })
      .backgroundColor('#10120f').showAtmosphere(true).atmosphereColor('#e2b15a').atmosphereAltitude(0.12).showGraticules(true)
      .polygonsData(state.geo.features)
      .polygonAltitude(function (f) { return alt(state.rows[f.properties.id]); })
      .polygonCapColor(capColor).polygonSideColor(function () { return 'rgba(226,177,90,0.15)'; }).polygonStrokeColor(function () { return '#10120f'; })
      .polygonLabel(function (f) { return tip(f.properties.id, gname(f)); })
      .onPolygonClick(function (f) { select(f.properties.id, false); })
      .polygonsTransitionDuration(300)
      .pointsData(smallPoints()).pointLat('lat').pointLng('lng').pointRadius(0.45)
      .pointAltitude(function (p) { return alt(state.rows[p.id]) + (p.id === state.sel ? 0.04 : 0.01); })
      .pointColor(function (p) { var r = state.rows[p.id]; return color(val(r), isPartial(r) ? 0.6 : 1); })
      .pointLabel(function (p) { return tip(p.id, p.id); })
      .onPointClick(function (p) { select(p.id, false); });
    try { g.globeMaterial().color.set('#1a1e1a'); } catch (e) { /* opcional */ }
    var resize = function () { g.width(el.clientWidth).height(el.clientHeight); };
    window.addEventListener('resize', resize); resize();
    g.controls().autoRotate = !window.matchMedia('(prefers-reduced-motion: reduce)').matches; g.controls().autoRotateSpeed = 0.35;
    $('btn-rotate').setAttribute('aria-pressed', String(g.controls().autoRotate));
    g.pointOfView({ lat: -22, lng: -62, altitude: 1.9 }, 0);
    state.globe = g;
  }
  function centroid(f) {
    var pts = [], walk = function (c) { if (typeof c[0] === 'number') pts.push(c); else c.forEach(walk); };
    var geom = f.geometry; walk(geom.type === 'Polygon' ? geom.coordinates[0] : geom.coordinates.reduce(function (a, p) { return p[0].length > a.length ? p[0] : a; }, []));
    var s = pts.reduce(function (a, p) { return [a[0] + p[0], a[1] + p[1]]; }, [0, 0]);
    return { lng: s[0] / pts.length, lat: s[1] / pts.length };
  }
  var P2 = function (lng, lat) { return [((lng + 180) / 360 * 1000).toFixed(1), ((90 - lat) / 180 * 500).toFixed(1)]; };
  function init2D(reason) {
    $('globe').hidden = true; var m = $('map2d'); m.hidden = false;
    var ring = function (r) { return 'M' + r.map(function (c) { return P2(c[0], c[1]).join(','); }).join('L') + 'Z'; };
    var paths = state.geo.features.map(function (f) {
      var g = f.geometry, polys = g.type === 'Polygon' ? [g.coordinates] : g.coordinates;
      return '<path data-id="' + f.properties.id + '" d="' + polys.map(function (p) { return p.map(ring).join(''); }).join('') + '"><title>' + esc((state.rows[f.properties.id] || {}).name || gname(f)) + '</title></path>';
    }).join('');
    var dots = smallPoints().map(function (p) { var xy = P2(p.lng, p.lat); return '<circle data-id="' + p.id + '" cx="' + xy[0] + '" cy="' + xy[1] + '" r="2.6"><title>' + esc(state.rows[p.id].name) + '</title></circle>'; }).join('');
    m.innerHTML = '<svg viewBox="0 0 1000 500" preserveAspectRatio="xMidYMid meet" role="img" aria-label="' + L2('Mapa 2D', '2D map') + '">' + paths + dots + '</svg>';
    m.addEventListener('click', function (e) { var id = e.target.getAttribute && e.target.getAttribute('data-id'); if (id) select(id, false); });
    $('loading').textContent = L2('Vista 2D (', '2D view (') + reason + ').'; $('loading').hidden = false;
    $('btn-rotate').hidden = true;
    setTimeout(function () { $('loading').hidden = true; }, 4000);
  }
  function paint() {
    if (state.globe) {
      state.globe.polygonCapColor(capColor).polygonAltitude(function (f) { return alt(state.rows[f.properties.id]) + (f.properties.id === state.sel ? 0.03 : 0); })
        .polygonStrokeColor(function (f) { return f.properties.id === state.sel ? '#f3f1ea' : '#10120f'; })
        .pointsData(smallPoints()).polygonLabel(function (f) { return tip(f.properties.id, gname(f)); });
    } else {
      $('map2d').querySelectorAll('[data-id]').forEach(function (p) { var id = p.getAttribute('data-id'), r = state.rows[id]; p.setAttribute('fill', r ? color(val(r), isPartial(r) ? 0.55 : 0.95) : color(null)); p.classList.toggle('sel', id === state.sel); if (id === state.sel && p.tagName === 'path') p.parentNode.appendChild(p); });
    }
  }
  function countryCenter(id) {
    var f = state.geo.features.filter(function (x) { return x.properties.id === id; })[0], r = state.rows[id];
    return f ? centroid(f) : r && r.c.point;
  }
  function select(id, fly, auto) {
    if (!auto) state.userPicked = true;
    renderDetail(id); paint();
    if (state.globe && fly !== false) {
      var c = countryCenter(id);
      if (c) { state.globe.controls().autoRotate = false; $('btn-rotate').setAttribute('aria-pressed', 'false'); state.globe.pointOfView({ lat: c.lat, lng: c.lng, altitude: auto ? 1.9 : 1.6 }, auto ? 0 : 900); }
    }
    if (!auto && history.replaceState) history.replaceState(null, '', '#' + id);
  }
  /* País por defecto: el de mayor KCRCI completo (no parcial), salvo enlace #ISO3. */
  function topCountry() {
    var best = null;
    Object.keys(state.rows).forEach(function (id) { var r = state.rows[id]; if (!r.partial && isNum(r.kcrci) && (!best || r.kcrci > state.rows[best].kcrci)) best = id; });
    return best || 'CHL';
  }
  /* Región: un solo estado para la cámara (o el encuadre 2D) y el ranking. */
  var REGION_VIEW = { sa: { lat: -22, lng: -62, altitude: 1.9, box: '180 190 300 230' }, world: { lat: 15, lng: -20, altitude: 2.6, box: '0 0 1000 500' } };
  function setRegion(reg, moveCamera) {
    if (!REGION_VIEW[reg]) return;
    state.region = state.scope = reg;
    $('btn-sa').setAttribute('aria-pressed', String(reg === 'sa')); $('btn-world').setAttribute('aria-pressed', String(reg === 'world'));
    document.querySelectorAll('.tab').forEach(function (x) { var on = x.getAttribute('data-scope') === reg; x.classList.toggle('active', on); x.setAttribute('aria-selected', String(on)); if (on) $('toppanel').setAttribute('aria-labelledby', x.id); });
    if (moveCamera !== false) {
      var v = REGION_VIEW[reg];
      if (state.globe) { state.globe.controls().autoRotate = false; $('btn-rotate').setAttribute('aria-pressed', 'false'); state.globe.pointOfView({ lat: v.lat, lng: v.lng, altitude: v.altitude }, 900); }
      else { var svg = $('map2d').querySelector('svg'); if (svg) svg.setAttribute('viewBox', v.box); }
    }
    renderTop();
  }

  /* ---------- comparador (2–5 países) ---------- */
  var CMP_AXES = ['rob', 'ada', 'con', 'ant', 'carbono', 'silicio'];
  var CMP_COL = ['#e2b15a', '#6cc0e5', '#e5737a', '#8fd18b', '#b79cf0'];
  var CMP_DASH = ['', '7 4', '2 3', '9 3 2 3', '4 2'];
  state.cmp = [];
  function capDef(k) { return state.cap.capabilities.concat(state.cap.lenses).filter(function (d) { return d.id === k; })[0]; }
  function cmpMsg(t) { $('cmp-msg').textContent = t || ''; }
  function cmpHashIds() {
    var m = /^#(?:comparar|compare)=([A-Za-z,]+)$/.exec(location.hash);
    return m ? m[1].toUpperCase().split(',') : null;
  }
  function cmpDefault() {
    var t = topCountry(), sa = SA.filter(function (id) { var r = state.rows[id]; return r && !r.partial && isNum(r.kcrci); }).sort(function (a, b) { return state.rows[b].kcrci - state.rows[a].kcrci; })[0];
    return [t, sa && sa !== t ? sa : null].filter(Boolean);
  }
  function cmpSet(ids, fromUser) {
    ids = ids.filter(function (id, i) { return state.rows[id] && ids.indexOf(id) === i; }).slice(0, 5);
    state.cmp = ids; if (fromUser) state.cmpUser = true;
    renderCompare();
    if (fromUser && history.replaceState) history.replaceState(null, '', '#comparar=' + ids.join(','));
  }
  function cmpAdd(id) {
    var r = state.rows[id]; if (!r) return;
    if (state.cmp.indexOf(id) >= 0) { cmpMsg(L2(r.name + ' ya está en la comparación.', r.name + ' is already in the comparison.')); return; }
    if (state.cmp.length >= 5) { cmpMsg(L2('Máximo 5 países: quita uno para agregar otro.', 'Maximum 5 countries: remove one to add another.')); return; }
    cmpSet(state.cmp.concat([id]), true);
    cmpMsg(L2('Agregado: ', 'Added: ') + r.name + ' (' + state.cmp.length + '/5).');
  }
  function cmpRemove(id) {
    if (state.cmp.length <= 2) { cmpMsg(L2('Mínimo 2 países: agrega otro antes de quitar este.', 'Minimum 2 countries: add another one before removing this one.')); return; }
    var r = state.rows[id];
    cmpSet(state.cmp.filter(function (x) { return x !== id; }), true);
    cmpMsg(L2('Quitado: ', 'Removed: ') + (r ? r.name : id) + ' (' + state.cmp.length + '/5).');
  }
  /* Tabla y CSV salen de la misma matriz de textos: mismos valores que el Atlas, sin estimar faltantes. */
  function cmpMatrix() {
    var nd = L2('sin dato', 'no data'), pt = ' (' + L2('parcial', 'partial') + ')';
    var n = function (v, d) { return isNum(v) ? v.toFixed(d === undefined ? 1 : d) : nd; };
    var sg = function (v) { return isNum(v) ? (v > 0 ? '+' : '') + v.toFixed(1) : nd; };
    var R = state.cmp.map(function (id) { return state.rows[id]; });
    var row = function (label, f) { return [label].concat(R.map(f)); };
    var rows = [
      row('KCRCI', function (r) { return n(r.kcrci) + (r.partial && isNum(r.kcrci) ? pt : ''); }),
      row('NCSI', function (r) { return n(r.ncsi, 2); }),
      row(L2('Rank NCSI', 'NCSI rank'), function (r) { return r.ncsi_rank ? r.ncsi_rank + '/' + state.ncsiN : nd; }),
      row('GCI 2024', function (r) { return n(r.gci, 2); }),
      row(L2('Nivel GCI', 'GCI tier'), function (r) { return r.gci_tier || nd; })
    ];
    CMP_AXES.forEach(function (k) { rows.push(row(dname(capDef(k)), function (r) { return n(r[k]) + (r.capPartial[k] && isNum(r[k]) ? pt : ''); })); });
    rows.push(row(L2('Balance carbono − silicio', 'Carbon − silicon balance'), function (r) { return sg(r.balance); }));
    rows.push(row(L2('Equilibrio adaptación − robustez', 'Adaptation − robustness balance'), function (r) { return sg(r.criticalidad); }));
    rows.push(row(L2('Playbook (activado)', 'Playbook (triggered)'), function (r) { return pbShort(r.id); }));
    rows.push(row('ECI (Harvard)', function (r) { return n(r.eci, 2); }));
    rows.push(row(L2('Exposición sectorial (0–100)', 'Sector exposure (0–100)'), function (r) { return n(r.exposicion) + (r.capPartial.exposicion ? ' *' : ''); }));
    return { head: [L2('Indicador', 'Indicator')].concat(R.map(function (r) { return r.name; })), rows: rows };
  }
  function radarSVG() {
    var W = 520, H = 470, cx = 260, cy = 192, Rr = 140, N = CMP_AXES.length;
    var pt = function (i, v) { var a = -Math.PI / 2 + 2 * Math.PI * i / N, k = Rr * v / 100; return [cx + k * Math.cos(a), cy + k * Math.sin(a)]; };
    var P = function (xy) { return xy[0].toFixed(1) + ',' + xy[1].toFixed(1); };
    var names = state.cmp.map(function (id) { return state.rows[id].name; });
    var s = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" width="' + W + '" height="' + H + '" role="img" aria-labelledby="cmp-svg-t cmp-svg-d" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif">' +
      '<title id="cmp-svg-t">' + esc(L2('Radar de capacidades: ', 'Capacity radar: ') + names.join(', ')) + '</title>' +
      '<desc id="cmp-svg-d">' + esc(L2('Seis ejes de 0 a 100: ', 'Six axes from 0 to 100: ') + CMP_AXES.map(function (k) { return dname(capDef(k)); }).join(', ') + L2('. Los valores exactos están en la tabla comparativa.', '. Exact values are in the comparison table.')) + '</desc>' +
      '<rect width="' + W + '" height="' + H + '" fill="#10120f"/>';
    [20, 40, 60, 80, 100].forEach(function (g) {
      s += '<polygon points="' + CMP_AXES.map(function (k, i) { return P(pt(i, g)); }).join(' ') + '" fill="none" stroke="#2c322c" stroke-width="1"/>';
      s += '<text x="' + (cx + 3) + '" y="' + (cy - Rr * g / 100 + 11).toFixed(1) + '" font-size="9" fill="#8a877c">' + g + '</text>';
    });
    CMP_AXES.forEach(function (k, i) {
      var e = pt(i, 100), l = pt(i, 116), anchor = Math.abs(l[0] - cx) < 5 ? 'middle' : l[0] > cx ? 'start' : 'end';
      s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + e[0].toFixed(1) + '" y2="' + e[1].toFixed(1) + '" stroke="#2c322c"/>';
      s += '<text x="' + l[0].toFixed(1) + '" y="' + (l[1] + 4).toFixed(1) + '" font-size="12" fill="#f3f1ea" text-anchor="' + anchor + '">' + esc(dname(capDef(k)).replace(/ \(.*\)$/, '')) + '</text>';
    });
    state.cmp.forEach(function (id, j) {
      var r = state.rows[id], col = CMP_COL[j], dash = CMP_DASH[j] ? ' stroke-dasharray="' + CMP_DASH[j] + '"' : '';
      var has = CMP_AXES.map(function (k) { return isNum(r[k]); });
      if (has.every(Boolean)) s += '<polygon points="' + CMP_AXES.map(function (k, i) { return P(pt(i, Math.max(0, Math.min(100, r[k])))); }).join(' ') + '" fill="' + col + '" fill-opacity="0.10" stroke="' + col + '" stroke-width="2"' + dash + '/>';
      else CMP_AXES.forEach(function (k, i) { // sin dato: no se dibuja como 0; solo se unen ejes contiguos con valor
        var i2 = (i + 1) % N, k2 = CMP_AXES[i2]; if (!has[i] || !has[i2]) return;
        var a = pt(i, r[k]), b = pt(i2, r[k2]);
        s += '<line x1="' + a[0].toFixed(1) + '" y1="' + a[1].toFixed(1) + '" x2="' + b[0].toFixed(1) + '" y2="' + b[1].toFixed(1) + '" stroke="' + col + '" stroke-width="2"' + dash + '/>';
      });
      CMP_AXES.forEach(function (k, i) { if (has[i]) { var a = pt(i, Math.max(0, Math.min(100, r[k]))); s += '<circle cx="' + a[0].toFixed(1) + '" cy="' + a[1].toFixed(1) + '" r="3" fill="' + col + '"/>'; } });
    });
    state.cmp.forEach(function (id, j) {
      var r = state.rows[id], x = 24 + (j % 2) * 250, y = 398 + Math.floor(j / 2) * 22, col = CMP_COL[j];
      var miss = CMP_AXES.filter(function (k) { return !isNum(r[k]); }).map(function (k) { return dname(capDef(k)).replace(/ \(.*\)$/, ''); });
      s += '<line x1="' + x + '" y1="' + (y - 4) + '" x2="' + (x + 26) + '" y2="' + (y - 4) + '" stroke="' + col + '" stroke-width="3"' + (CMP_DASH[j] ? ' stroke-dasharray="' + CMP_DASH[j] + '"' : '') + '/>' +
        '<text x="' + (x + 34) + '" y="' + y + '" font-size="12" fill="#f3f1ea">' + esc(r.name + (isNum(r.kcrci) ? ' · KCRCI ' + r.kcrci.toFixed(1) : '')) + (miss.length ? '<tspan fill="#b3afa1"> · ' + esc(L2('sin dato: ', 'no data: ') + miss.join(', ')) + '</tspan>' : '') + '</text>';
    });
    s += '<text x="' + (W - 10) + '" y="' + (H - 8) + '" font-size="9" fill="#8a877c" text-anchor="end">' + esc(L2('Atlas K de Complejidad Cibernética · fgreyv.github.io/kolm3na-atlas', 'K Atlas of Cyber Complexity · fgreyv.github.io/kolm3na-atlas')) + '</text>';
    return s + '</svg>';
  }
  function renderCompare() {
    if (!$('cmp-radar') || !state.cap) return;
    var ok = state.cmp.length >= 2;
    $('cmp-chips').innerHTML = state.cmp.map(function (id, j) {
      return '<li><span class="chip-sw" data-bg="' + CMP_COL[j] + '"></span>' + esc(state.rows[id].name) + ' <button type="button" class="chip-x" data-id="' + id + '" aria-label="' + esc(L2('Quitar ', 'Remove ') + state.rows[id].name) + '"' + (state.cmp.length <= 2 ? ' aria-disabled="true"' : '') + '>×</button></li>';
    }).join('');
    $('cmp-chips').querySelectorAll('[data-bg]').forEach(function (e) { e.style.background = e.getAttribute('data-bg'); });
    $('cmp-png').disabled = $('cmp-csv').disabled = !ok;
    if (!ok) { $('cmp-radar').innerHTML = '<p class="small muted">' + L2('Elige al menos 2 países para comparar.', 'Choose at least 2 countries to compare.') + '</p>'; document.querySelector('#cmp-table thead').innerHTML = ''; document.querySelector('#cmp-table tbody').innerHTML = ''; return; }
    $('cmp-radar').innerHTML = radarSVG();
    var M = cmpMatrix();
    document.querySelector('#cmp-table thead').innerHTML = '<tr>' + M.head.map(function (h, i) { return '<th scope="col">' + (i ? '<span class="chip-sw" data-bg="' + CMP_COL[i - 1] + '"></span>' : '') + esc(h) + '</th>'; }).join('') + '</tr>';
    document.querySelector('#cmp-table tbody').innerHTML = M.rows.map(function (r) { return '<tr><th scope="row">' + esc(r[0]) + '</th>' + r.slice(1).map(function (v) { return '<td' + (/^(sin dato|no data)/.test(v) ? ' class="nodata"' : '') + '>' + esc(v) + '</td>'; }).join('') + '</tr>'; }).join('');
    document.querySelectorAll('#cmp-table [data-bg]').forEach(function (e) { e.style.background = e.getAttribute('data-bg'); });
    if (typeof renderComparePlaybook === 'function') renderComparePlaybook();
  }
  function download(blob, name) {
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
  }
  function cmpFile(ext) { return 'atlas-k-' + L2('comparacion', 'comparison') + '-' + state.cmp.join('-') + '.' + ext; }
  function cmpCSV() {
    var M = cmpMatrix(), q = function (v) { v = String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var csv = [M.head].concat(M.rows).map(function (r) { return r.map(q).join(','); }).join('\r\n') + '\r\n';
    download(new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' }), cmpFile('csv'));
  }
  function cmpPNG() {
    var svg = $('cmp-radar').querySelector('svg'); if (!svg) return;
    var img = new Image();
    img.onload = function () {
      var c = document.createElement('canvas'); c.width = 1040; c.height = 940;
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      c.toBlob(function (b) { if (b) download(b, cmpFile('png')); else cmpMsg(L2('No se pudo generar el PNG.', 'The PNG could not be generated.')); }, 'image/png');
    };
    img.onerror = function () { cmpMsg(L2('No se pudo generar el PNG.', 'The PNG could not be generated.')); };
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(svg));
  }
  function bindCompare() {
    $('cmp-add-btn').addEventListener('click', function () { cmpAdd($('cmp-add').value); });
    $('cmp-add-sel').addEventListener('click', function () { cmpAdd(state.sel); });
    $('cmp-chips').addEventListener('click', function (e) { var b = e.target.closest('.chip-x'); if (b) cmpRemove(b.getAttribute('data-id')); });
    $('cmp-png').addEventListener('click', cmpPNG);
    $('cmp-csv').addEventListener('click', cmpCSV);
    var go = function (e) { var b = e.target.closest('.pb-go'); if (b) { select(b.getAttribute('data-id'), true); $('panel').scrollIntoView({ behavior: 'smooth' }); } };
    $('detail').addEventListener('click', go); $('cmp-play').addEventListener('click', go);
  }
  function initCompare() {
    var h = cmpHashIds();
    if (h) { var ids = h.filter(function (id) { return state.rows[id]; }); state.cmpUser = true; cmpSet(ids, false); if (ids.length < 2) cmpMsg(L2('El enlace trae menos de 2 países válidos: agrega otro.', 'The link has fewer than 2 valid countries: add another one.')); else if (h.length > 5) cmpMsg(L2('El enlace trae más de 5 países: se muestran los 5 primeros.', 'The link has more than 5 countries: the first 5 are shown.')); setTimeout(function () { $('comparar').scrollIntoView(); }, 300); }
    else cmpSet(cmpDefault(), false);
  }

  /* ---------- playbook de capacidades (orientación general; ver data/playbook.json) ---------- */
  var CONT_ES = { 'Africa': 'África', 'Asia': 'Asia', 'Europe': 'Europa', 'North America': 'América del Norte', 'South America': 'América del Sur', 'Oceania': 'Oceanía', 'Antarctica': 'Antártida', 'Seven seas (open ocean)': 'Siete mares' };
  var contIdx = null;
  function continentOf(id) {
    if (!contIdx) { contIdx = {}; state.geo.features.forEach(function (f) { contIdx[f.properties.id] = f.properties.continent; }); }
    return contIdx[id] || null;
  }
  function tierMeans() {
    var m = {};
    Object.keys(state.rows).forEach(function (id) {
      var r = state.rows[id]; if (!r.gci_tier) return;
      CMP_AXES.forEach(function (k) { if (isNum(r[k])) { var t = (m[r.gci_tier] = m[r.gci_tier] || {}); (t[k] = t[k] || []).push(r[k]); } });
    });
    Object.keys(m).forEach(function (t) { Object.keys(m[t]).forEach(function (k) { var a = m[t][k]; m[t][k] = a.reduce(function (x, y) { return x + y; }, 0) / a.length; }); });
    return m;
  }
  /* Regla: capacidad < umbral (70) o < media de su nivel GCI 2024. Sin dato: no se activa. */
  function pbTriggers(id) {
    var r = state.rows[id], P = state.pb; if (!r || !P) return [];
    var th = P.rule.threshold, out = [], TM = state.tierMean || {};
    CMP_AXES.forEach(function (k) {
      var v = r[k]; if (!isNum(v)) return;
      var tm = r.gci_tier && TM[r.gci_tier] ? TM[r.gci_tier][k] : null, low = v < th, below = isNum(tm) && v < tm;
      if (low || below) out.push({ k: k, v: v, tm: tm, low: low, below: below });
    });
    return out;
  }
  /* Países de referencia calculados: mayor valor en la misma capacidad, sin dato parcial, mismo nivel GCI y mismo continente. */
  function pbRefs(id, k) {
    var r = state.rows[id], cont = continentOf(id);
    var cand = Object.keys(state.rows).filter(function (x) { var q = state.rows[x]; return x !== id && isNum(q[k]) && !q.capPartial[k] && q[k] > r[k]; });
    var by = function (a, b) { return state.rows[b][k] - state.rows[a][k]; };
    return { tier: r.gci_tier ? cand.filter(function (x) { return state.rows[x].gci_tier === r.gci_tier; }).sort(by).slice(0, 3) : [],
      reg: cont ? cand.filter(function (x) { return continentOf(x) === cont; }).sort(by).slice(0, 3) : [], cont: cont };
  }
  function keyIndicators(id, d) {
    var c = state.rows[id].c, en = state.lang === 'en', nd = L2('sin dato', 'no data');
    var gl = en ? state.cap.gci_labels_en : state.cap.gci_labels, nl = en ? state.cap.ncsi_labels_en : state.cap.ncsi_labels;
    var g = d.gci.map(function (k) { var v = c.gci_sub && c.gci_sub[k]; return esc(k + ' ' + gl[k]) + ' <span class="muted">' + (isNum(v) ? (100 * v).toFixed(0) : nd) + '</span>'; });
    var n = d.ncsi.map(function (k) { var v = c.ncsi_cats && c.ncsi_cats[k]; return esc(nl[k]) + ' <span class="muted">' + (isNum(v) ? v.toFixed(0) + ' %' : nd) + '</span>'; });
    return '<strong>GCI 2024:</strong> ' + g.join(' · ') + '<br><strong>NCSI:</strong> ' + n.join(' · ');
  }
  function refList(ids, k) {
    return ids.length ? ids.map(function (x) { return '<button type="button" class="linkbtn pb-go" data-id="' + x + '">' + esc(state.rows[x].name) + ' ' + state.rows[x][k].toFixed(1) + '</button>'; }).join(', ') : '<span class="muted">' + L2('ninguno con valor mayor', 'none with a higher value') + '</span>';
  }
  function playbookHTML(id, open) {
    var P = state.pb, r = state.rows[id]; if (!P || !r) return '';
    var tr = pbTriggers(id), en = state.lang === 'en';
    var h = '<details class="pb"' + (open ? ' open' : '') + '><summary><span class="pb-t">' + L2('Playbook de capacidades', 'Capacity playbook') + '</span> <span class="small muted">· ' +
      (tr.length ? tr.length + L2(tr.length === 1 ? ' activada' : ' activadas', ' triggered') : L2('ninguna activada', 'none triggered')) + '</span></summary>';
    if (!tr.length) h += '<p class="small muted">' + L2('Ninguna capacidad está bajo 70 ni bajo la media de su nivel GCI 2024.', 'No capacity is below 70 or below its GCI 2024 tier mean.') + '</p>';
    tr.forEach(function (t) {
      var d = capDef(t.k), pc = P.capabilities[t.k], refs = pbRefs(id, t.k);
      var why = [t.low ? L2('menor que ', 'below ') + P.rule.threshold : null, t.below ? L2('bajo la media del nivel ' + r.gci_tier + ' (' + t.tm.toFixed(1) + ')', 'below the ' + r.gci_tier + ' tier mean (' + t.tm.toFixed(1) + ')') : null].filter(Boolean).join(L2(' y ', ' and '));
      var cont = refs.cont ? (en ? refs.cont : CONT_ES[refs.cont] || refs.cont) : null;
      h += '<div class="pb-cap" data-k="' + t.k + '"><h4>' + esc(dname(d)) + ' · ' + t.v.toFixed(1) + '</h4>' +
        '<p class="small muted">' + L2('Activado: ', 'Triggered: ') + esc(why) + '.</p>' +
        '<p class="small">' + esc(pc.meaning[state.lang]) + '</p>' +
        '<p class="small pb-ind">' + keyIndicators(id, d) + '</p>' +
        '<ol class="small pb-rec">' + pc.recommendations.map(function (x) { return '<li>' + esc(x[state.lang]) + ' <span class="muted">(' + esc(x.refs.join(', ')) + ')</span></li>'; }).join('') + '</ol>' +
        '<p class="small"><strong>' + L2('Referencias calculadas', 'Computed references') + '</strong> — ' + (r.gci_tier ? L2('nivel ', 'tier ') + esc(r.gci_tier) + ': ' + refList(refs.tier, t.k) : L2('sin nivel GCI', 'no GCI tier')) +
        (cont ? ' · ' + esc(cont) + ': ' + refList(refs.reg, t.k) : '') + '</p></div>';
    });
    h += '<p class="small muted">' + L2('Orientación general derivada de las definiciones de indicadores NCSI y GCI 2024 (códigos entre paréntesis); no es asesoría ni una evaluación del país. Regla y fuentes en la metodología, § 4.', 'General guidance derived from the NCSI and GCI 2024 indicator definitions (codes in brackets); not advice or a country assessment. Rule and sources in the methodology, § 4.') + '</p></details>';
    return h;
  }
  function pbShort(id) {
    var t = pbTriggers(id);
    return state.pb ? (t.length ? t.map(function (x) { return dname(capDef(x.k)).replace(/ \(.*\)$/, ''); }).join(', ') : '—') : L2('cargando', 'loading');
  }
  function renderComparePlaybook() {
    var box = $('cmp-play'); if (!box) return;
    if (!state.pb || state.cmp.length < 2) { box.innerHTML = ''; return; }
    box.innerHTML = '<h3>' + L2('Playbook por país', 'Playbook by country') + '</h3>' + state.cmp.map(function (id, j) {
      return '<div class="cmp-pb"><h4><span class="chip-sw" data-bg="' + CMP_COL[j] + '"></span>' + esc(state.rows[id].name) + '</h4>' + playbookHTML(id, false) + '</div>';
    }).join('');
    box.querySelectorAll('[data-bg]').forEach(function (e) { e.style.background = e.getAttribute('data-bg'); });
  }

  /* ---------- idioma ---------- */
  function applyStatic() {
    var D = (window.K3_STR || {})[state.lang]; if (!D) return;
    document.documentElement.lang = state.lang;
    document.title = D['doc.title'];
    var md = document.querySelector('meta[name="description"]'); if (md) md.setAttribute('content', D['doc.desc']);
    document.querySelectorAll('[data-i18n]').forEach(function (el) { var k = el.getAttribute('data-i18n'); if (D[k] !== undefined) el.textContent = D[k]; });
    document.querySelectorAll('[data-i18n-html]').forEach(function (el) { var k = el.getAttribute('data-i18n-html'); if (D[k] !== undefined) el.innerHTML = D[k]; });
    document.querySelectorAll('[data-i18n-attr]').forEach(function (el) {
      el.getAttribute('data-i18n-attr').split(';').forEach(function (pair) { var kv = pair.split(':'); if (D[kv[1]] !== undefined) el.setAttribute(kv[0], D[kv[1]]); });
    });
    document.querySelectorAll('[data-l]').forEach(function (el) { el.hidden = el.getAttribute('data-l') !== state.lang; });
    var lm = $('lnk-model'); if (lm) lm.href = D['model.url'];
    var lo = $('lnk-org'); if (lo) lo.href = 'organizaciones.html' + (state.lang === 'es' ? '?lang=es' : '');
    if (!state.cap) $('loading').textContent = D['loading']; // solo mientras cargan los datos base
    $('lang-en').setAttribute('aria-pressed', String(state.lang === 'en')); $('lang-es').setAttribute('aria-pressed', String(state.lang === 'es'));
  }
  function setLang(l) {
    if ((l !== 'en' && l !== 'es') || l === state.lang) return;
    state.lang = l;
    try { localStorage.setItem(LANG_KEY, l); } catch (e) { /* sin persistencia */ }
    if (Q.get('lang') && history.replaceState) { Q.delete('lang'); history.replaceState(null, '', location.pathname + (Q.toString() ? '?' + Q : '') + location.hash); }
    applyStatic();
    if (!state.cap) return; // datos base aún cargando: se renderiza al llegar
    compute(); renderSelect(); renderMapTable(); renderLegend(); renderSignals(); renderTop(); renderTable(); stamps(); renderDetail(state.sel); renderCompare(); cmpMsg('');
    if (state.press) renderPressTable();
    var m = $('map2d'); if (!m.hidden) m.querySelectorAll('[data-id]').forEach(function (p) { var t = p.querySelector('title'), r = state.rows[p.getAttribute('data-id')]; if (t && r) t.textContent = r.name; });
    var svg = m.querySelector('svg'); if (svg) svg.setAttribute('aria-label', L2('Mapa 2D', '2D map'));
    paint();
  }
  applyStatic();
  $('lang-en').addEventListener('click', function () { setLang('en'); });
  $('lang-es').addEventListener('click', function () { setLang('es'); });

  /* ---------- arranque ---------- */
  function bind() {
    $('country').addEventListener('change', function (e) { select(e.target.value, true); });
    $('layer').addEventListener('change', function (e) { state.layer = e.target.value; renderLegend(); renderTop(); paint(); });
    $('top').addEventListener('click', function (e) { var b = e.target.closest('[data-id]'); if (b) select(b.getAttribute('data-id'), true); });
    var tb = document.querySelector('#table tbody');
    var go = function (tr) { select(tr.getAttribute('data-id'), true); $('panel').scrollIntoView({ behavior: 'smooth' }); };
    tb.addEventListener('click', function (e) { var tr = e.target.closest('tr'); if (tr) go(tr); });
    tb.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { var tr = e.target.closest('tr'); if (tr) { e.preventDefault(); go(tr); } } });
    document.querySelectorAll('#table th[data-k] button').forEach(function (b) {
      b.addEventListener('click', function () { var k = b.parentNode.getAttribute('data-k'); state.sortDir = state.sortK === k ? -state.sortDir : (k === 'name' || k === 'ncsi_rank' || k === 'gci_tier' ? 1 : -1); state.sortK = k; renderTable(); });
    });
    document.querySelectorAll('.tab').forEach(function (t) {
      t.addEventListener('click', function () { setRegion(t.getAttribute('data-scope'), true); });
    });
    $('btn-sa').addEventListener('click', function () { setRegion('sa', true); });
    $('btn-world').addEventListener('click', function () { setRegion('world', true); });
    $('btn-rotate').addEventListener('click', function () { if (!state.globe) return; var c = state.globe.controls(); c.autoRotate = !c.autoRotate; this.setAttribute('aria-pressed', String(c.autoRotate)); });
  }
  function renderAll() { compute(); renderSignals(); renderTop(); renderTable(); stamps(); renderDetail(state.sel); renderCompare(); }

  Promise.all(['data/rankings.json', 'data/countries.geojson', 'data/iso3166.json', 'data/ncsi.json', 'data/capabilities.json'].map(function (u) { return fetchJSON(u); }))
    .then(function (r) {
      state.rank = r[0]; state.geo = r[1]; state.iso = r[2]; state.ncsiN = r[3].count; state.cap = r[4];
      state.kev = { data: null, src: null, errors: [] }; state.cfs = { data: null, src: null, errors: [] }; state.cfi = { data: null, src: null, errors: [] };
      var h = location.hash.replace('#', '').toUpperCase(); state.deep = /^[A-Z]{3}$/.test(h) && state.rank.countries[h] ? h : null; state.sel = state.deep || 'CHL';
      var lq = Q.get('capa'); if (lq && LAYERS[lq]) { state.layer = lq; $('layer').value = lq; }
      state.econOpen = Q.get('econ') === '1';
      compute(); if (!state.deep) state.sel = topCountry(); renderSelect(); renderMapTable(); renderLegend(); bind(); bindCompare();
      try {
        if (Q.get('modo') === '2d') init2D(L2('forzada por parámetro', 'forced by parameter'));
        else if (typeof window.Globe !== 'function') init2D(L2('no se pudo cargar globe.gl', 'globe.gl could not be loaded'));
        else if (!webglOK()) init2D(L2('WebGL no disponible', 'WebGL not available'));
        else { initGlobe(); $('loading').hidden = true; }
      } catch (e) { init2D(L2('error del globo: ', 'globe error: ') + e.message); }
      renderAll(); setRegion(SA.indexOf(state.sel) >= 0 ? 'sa' : 'world', false); select(state.sel, true, true); initCompare();
      fetchJSON('data/playbook.json').then(function (pb) { state.pb = pb; renderDetail(state.sel); renderCompare(); }).catch(function (err) { state.pbErr = err.message; });
      Promise.all([fetchJSON('data/economic-complexity.json', 30000), fetchJSON('data/sector-threat-pressure.json')]).then(function (x) {
        state.econ = x[0]; state.press = x[1];
        state.econNRanked = x[0].source.n_ranked || Object.keys(x[0].countries).filter(function (k) { return x[0].countries[k].eci_rank; }).length;
        renderAll(); renderPressTable(); renderLegend(); paint(); document.body.setAttribute('data-econ', '1');
      }).catch(function (err) { state.econErr = err.message; renderDetail(state.sel); document.body.setAttribute('data-econ', 'error'); });
      return Promise.all([firstOk(FEEDS.kev), firstOk(FEEDS.cfSummary), firstOk(FEEDS.cfIncidents)]);
    })
    .then(function (f) {
      if (!f) return;
      state.kev = f[0]; state.cfs = f[1]; state.cfi = f[2];
      renderAll(); paint();
      // Con las penalizaciones ya cargadas, se confirma el país top una sola vez (si el usuario no eligió otro).
      if (!state.deep && !state.userPicked) { var t = topCountry(); if (t !== state.sel) { setRegion(SA.indexOf(t) >= 0 ? 'sa' : 'world', false); select(t, true, true); } }
      if (!state.cmpUser) cmpSet(cmpDefault(), false);
      state.userPicked = true;
      document.body.setAttribute('data-ready', '1');
    })
    .catch(function (e) { $('loading').hidden = false; $('loading').textContent = L2('Error al cargar datos base: ', 'Error loading base data: ') + e.message; if (window.console) console.error(e); });
  window.__atlas = state; // para pruebas automatizadas
})();
