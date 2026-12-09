/* Atlas Kolm3na de Complejidad Cibernética — KCRCI y capacidades. Sin dependencias en tiempo de ejecución salvo feeds públicos. */
(function () {
  'use strict';
  var Q = new URLSearchParams(location.search);
  var KEV_DIRECT = { url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', label: 'CISA (directo)', live: true };
  var FEEDS = {
    // cisa.gov no envía CORS (probado 2026-12-09): solo se intenta con ?kev=directo para no generar errores de consola.
    kev: (Q.get('kev') === 'directo' ? [KEV_DIRECT] : []).concat([
      { url: 'https://cdn.jsdelivr.net/gh/cisagov/kev-data@main/known_exploited_vulnerabilities.json', label: 'CISA kev-data vía jsDelivr (caché ≤12 h)', live: true },
      { url: 'data/kev.json', label: 'instantánea del repositorio', live: false }]),
    cfSummary: [
      { url: 'https://www.cloudflarestatus.com/api/v2/summary.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-summary.json', label: 'instantánea del repositorio', live: false }],
    cfIncidents: [
      { url: 'https://www.cloudflarestatus.com/api/v2/incidents.json', label: 'cloudflarestatus.com', live: true },
      { url: 'data/cloudflare-incidents.json', label: 'instantánea del repositorio', live: false }]
  };
  var SA = ['ARG', 'BOL', 'BRA', 'CHL', 'COL', 'ECU', 'GUY', 'PRY', 'PER', 'SUR', 'URY', 'VEN'];
  var W = { ncsi: 0.55, gci: 0.40 };
  var IMPACT = { none: 0.5, minor: 1, major: 2, critical: 3 };
  var POP = { major_outage: 1, partial_outage: 0.5, degraded_performance: 0.25, under_maintenance: 0, operational: 0 };
  var SEQ = ['#5a2a1c', '#8a4b23', '#b9822f', '#e2b15a', '#f3f1ea'];
  var DIV = ['#5f8fb0', '#3b5566', '#2a2f2a', '#8a6a33', '#e2b15a'];
  var LAYERS = {
    kcrci: { name: 'KCRCI', min: 0, max: 100, pal: SEQ, note: 'Índice compuesto NCSI + GCI − penalizaciones' },
    rob: { name: 'Robustecimiento', min: 0, max: 100, pal: SEQ }, ada: { name: 'Adaptabilidad', min: 0, max: 100, pal: SEQ },
    con: { name: 'Conservación', min: 0, max: 100, pal: SEQ }, ant: { name: 'Antifragilidad', min: 0, max: 100, pal: SEQ },
    carbono: { name: 'Carbono (lo humano)', min: 0, max: 100, pal: SEQ }, silicio: { name: 'Silicio (lo tecnológico)', min: 0, max: 100, pal: SEQ },
    balance: { name: 'Balance carbono − silicio', min: -50, max: 50, pal: DIV, lo: '← más silicio', hi: 'más carbono →' },
    criticalidad: { name: 'Equilibrio adaptación − robustez', min: -50, max: 50, pal: DIV, lo: '← más robustez', hi: 'más adaptación →' }
  };
  var state = { rows: {}, sel: null, globe: null, scope: 'sa', layer: 'kcrci', sortK: 'kcrci', sortDir: -1 };
  var $ = function (id) { return document.getElementById(id); };
  var isNum = function (v) { return typeof v === 'number' && !isNaN(v); };
  var fmt = function (v, d) { return isNum(v) ? v.toFixed(d === undefined ? 1 : d) : '<span class="nodata">sin dato</span>'; };
  var esc = function (s) { return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var when = function (iso) {
    if (!iso) return '—';
    var d = new Date(iso); if (isNaN(d)) return esc(iso);
    return d.toLocaleString('es-CL', { timeZone: 'America/Santiago', dateStyle: 'medium', timeStyle: 'short' }) + ' (hora de Chile)';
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
          .catch(function (e) { errors.push(src.label + ': ' + (e.name === 'TypeError' ? 'bloqueado (CORS/red)' : e.name === 'AbortError' ? 'tiempo agotado' : e.message)); throw e; });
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
      var r = { id: id, name: c.name, c: c, base: base, partial: partial, pops: pops, pcfLocal: local,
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
      state.rows[id] = r;
    });
  }
  function val(r) { return r ? r[state.layer] : null; }
  function isPartial(r) { return r && (state.layer === 'kcrci' ? r.partial : r.capPartial[state.layer]); }

  /* ---------- UI ---------- */
  function badge(feed) {
    if (!feed || !feed.src) return '<span class="badge err">sin datos</span>';
    return feed.src.live ? '<span class="badge live">en línea · ' + esc(feed.src.label) + '</span>' : '<span class="badge snap">' + esc(feed.src.label) + '</span>';
  }
  function renderLegend() {
    var L = LAYERS[state.layer], stops = L.pal.map(function (c, i) { return c + ' ' + (i * 100 / (L.pal.length - 1)) + '%'; }).join(',');
    var ticks = [0, 0.25, 0.5, 0.75, 1].map(function (f) { var v = L.min + f * (L.max - L.min); return '<span>' + (v > 0 && L.min < 0 ? '+' : '') + Math.round(v) + '</span>'; }).join('');
    $('legend').innerHTML = '<div class="legend-title">' + esc(L.name) + '</div><div class="legend-bar" id="legend-bar"></div><div class="legend-scale">' + ticks + '</div>' +
      (L.lo ? '<div class="legend-scale small"><span>' + esc(L.lo) + '</span><span>' + esc(L.hi) + '</span></div>' : '') +
      '<div class="legend-row"><span class="sw sw-partial"></span> parcial: falta NCSI o GCI (tono translúcido)</div>' +
      '<div class="legend-row"><span class="sw sw-none"></span> sin dato / no evaluado</div>' +
      '<div class="legend-row"><span class="sw sw-dot"></span> Estado pequeño (punto)</div>' +
      '<div class="legend-note">Altura ∝ valor de la capa</div>';
    $('legend-bar').style.background = 'linear-gradient(90deg,' + stops + ')';
  }
  function renderSignals() {
    var ks = state.ks, cs = state.cs, h = '<div class="sig-h">CISA KEV ' + badge(state.kev) + '</div>';
    if (ks) {
      h += '<div class="sig"><span class="k real">Añadidas últimos 30 días (señal)</span><span class="v real">' + ks.n30 + '</span>' +
        '<span class="k real">…con uso conocido en ransomware (señal fuerte)</span><span class="v real">' + ks.r30 + '</span>' +
        '<span class="k real">Añadidas últimos 7 días</span><span class="v real">' + ks.n7 + '</span>' +
        '<span class="k noise">Total histórico del catálogo (ruido de fondo)</span><span class="v noise">' + ks.total + '</span>' +
        '<span class="k">P_amenazas (global; resta a KCRCI y Robustecimiento)</span><span class="v">−' + ks.pen.toFixed(2) + '</span></div>';
      if (ks.topV.length) h += '<div class="small muted">Proveedores más frecuentes (30 d): ' + esc(ks.topV.join(', ')) + '</div>';
      h += '<ul class="recent">' + ks.recent.map(function (v) {
        return '<li><a class="cve" href="https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v.cveID) + '">' + esc(v.cveID) + '</a> · ' + esc(v.dateAdded) + (v.knownRansomwareCampaignUse === 'Known' ? ' · <strong>ransomware</strong>' : '') + '<br>' + esc(v.vendorProject + ' ' + v.product) + '</li>';
      }).join('') + '</ul><div class="small muted">Catálogo publicado: ' + when(ks.released) + '. Ventana calculada al ' + when(ks.ref.toISOString()) + '.</div>';
    }
    h += '<div class="sig-h">Cloudflare (plataforma crítica) ' + badge(state.cfs) + '</div>';
    if (cs) {
      h += '<div class="sig"><span class="k real">Incidentes sin resolver (señal)</span><span class="v real">' + cs.open.length + '</span>' +
        '<span class="k real">PoPs con caída mayor / parcial / degradación</span><span class="v real">' + cs.counts.major_outage + ' / ' + cs.counts.partial_outage + ' / ' + cs.counts.degraded_performance + '</span>' +
        '<span class="k noise">Incidentes resueltos últimos 7 días (contexto)</span><span class="v noise">' + cs.resolved7.length + '</span>' +
        '<span class="k noise">Mantenimientos / PoPs en mantenimiento (ruido)</span><span class="v noise">' + cs.maint.length + ' / ' + cs.counts.under_maintenance + '</span>' +
        '<span class="k">P_plataforma global (resta a KCRCI y Conservación)</span><span class="v">−' + cs.global.toFixed(2) + '</span></div>';
      if (cs.open.length) h += '<ul class="recent">' + cs.open.slice(0, 5).map(function (i) { return '<li>' + esc(i.name) + ' · <em>' + esc(i.impact) + '</em> · ' + esc(i.status) + '</li>'; }).join('') + '</ul>';
      h += '<div class="small muted">Estado: ' + esc(cs.indicator ? cs.indicator.description : '—') + ' · actualizado ' + when(cs.updated) + '. “partial outage” en un PoP suele indicar tráfico re-enrutado (peso 0,5).</div>';
    }
    $('signals').innerHTML = h;
  }
  function bar(label, v, partial, extra) {
    var w = isNum(v) ? Math.max(0, Math.min(100, v)) : 0;
    return '<div class="cap"><div class="cap-l"><span>' + esc(label) + (partial ? ' <span class="small muted">(parcial)</span>' : '') + '</span><span>' + fmt(v) + '</span></div>' +
      '<div class="cap-b"><span data-w="' + w.toFixed(1) + '"' + (partial ? ' class="p"' : '') + '></span></div>' + (extra ? '<div class="small muted">' + extra + '</div>' : '') + '</div>';
  }
  function renderDetail(id) {
    var r = state.rows[id]; state.sel = id;
    if (!r) {
      var f = state.geo.features.filter(function (x) { return x.properties.id === id; })[0];
      $('detail').innerHTML = '<h2>' + esc(f ? f.properties.name_es : id) + '</h2><p class="muted">Territorio no evaluado por NCSI ni por ITU GCI 2024: sin dato.</p>'; return;
    }
    var c = r.c, p = c.gci_pillars;
    var h = '<h2>' + esc(r.name) + (r.partial ? '<span class="badge snap">parcial</span>' : '') + '</h2>' +
      '<div class="big">' + fmt(r.kcrci) + '</div><div class="small muted">KCRCI (0–100)</div><dl>' +
      '<dt>Base (NCSI/GCI)</dt><dd>' + fmt(r.base) + '</dd>' +
      '<dt>NCSI</dt><dd>' + fmt(c.ncsi, 2) + (c.ncsi_rank ? ' · rank ' + c.ncsi_rank + '/' + state.ncsiN : '') + '</dd>' +
      '<dt>GCI 2024</dt><dd>' + fmt(c.gci, 2) + (c.gci_tier ? ' · ' + esc(c.gci_tier) : '') + '</dd>' +
      (p ? '<dt>Pilares GCI (máx. 20)</dt><dd class="small">Leg ' + p.legal + ' · Téc ' + p.technical + ' · Org ' + p.organizational + ' · Cap ' + p.capacity + ' · Coop ' + p.cooperation + '</dd>' : '') +
      '<dt>P_plataforma</dt><dd>' + (r.pcf === null ? '—' : '−' + r.pcf.toFixed(2)) + (r.pcfLocal ? ' <span class="small">(local −' + r.pcfLocal.toFixed(2) + ')</span>' : '') + '</dd>' +
      '<dt>P_amenazas (global)</dt><dd>' + (r.pkev === null ? '—' : '−' + r.pkev.toFixed(2)) + '</dd>' +
      '<dt>PoPs Cloudflare</dt><dd class="small">' + (r.pops.length ? r.pops.length + ' (' + r.pops.filter(function (x) { return x.status !== 'operational'; }).length + ' no operativos)' : '—') + '</dd></dl>';
    var bad = r.pops.filter(function (x) { return x.status !== 'operational'; });
    if (bad.length) h += '<ul class="recent">' + bad.map(function (x) { return '<li>' + esc(x.name) + ' · ' + esc(x.status) + '</li>'; }).join('') + '</ul>';
    h += '<h3 class="caps-h">Perfil de capacidades Kolm3na</h3>';
    state.cap.capabilities.forEach(function (d) {
      var s = r.caps[d.id];
      h += bar(d.name, r[d.id], r.capPartial[d.id], 'GCI ' + (s.g === null ? 'sin dato' : s.g.toFixed(0)) + ' · NCSI ' + (s.n === null ? 'sin dato' : s.n.toFixed(0)) + (d.penalty === 'kev' ? ' · −P_amenazas' : d.penalty === 'platform' ? ' · −P_plataforma' : ''));
    });
    h += '<h3 class="caps-h">Más Carbono, Menos Silicio</h3>' + bar('Carbono (lo humano)', r.carbono, r.capPartial.carbono) + bar('Silicio (lo tecnológico)', r.silicio, r.capPartial.silicio) +
      '<p class="small">Balance carbono − silicio: <strong>' + (isNum(r.balance) ? (r.balance > 0 ? '+' : '') + r.balance.toFixed(1) : 'sin dato') + '</strong> · Equilibrio adaptación − robustez: <strong>' + (isNum(r.criticalidad) ? (r.criticalidad > 0 ? '+' : '') + r.criticalidad.toFixed(1) : 'sin dato') + '</strong></p>';
    (c.notes || []).forEach(function (n) { h += '<p class="small muted">' + esc(n) + '</p>'; });
    h += '<p class="small muted">Fuentes: <a href="https://ncsi.ega.ee/ncsi-index/">NCSI</a>' + (c.ncsi_version ? ' (versión ' + esc(c.ncsi_version) + ')' : '') + ' · <a href="' + esc(state.rank.sources.gci.url) + '">ITU GCI 2024 (Data360)</a></p>';
    $('detail').innerHTML = h;
    $('detail').querySelectorAll('.cap-b span').forEach(function (s) { s.style.width = s.getAttribute('data-w') + '%'; });
    $('country').value = id;
  }
  function renderTop() {
    var L = LAYERS[state.layer];
    var ids = Object.keys(state.rows).filter(function (id) { return isNum(val(state.rows[id])) && (state.scope === 'world' ? !isPartial(state.rows[id]) : SA.indexOf(id) >= 0); });
    ids.sort(function (a, b) { var A = state.rows[a], B = state.rows[b]; if (isPartial(A) !== isPartial(B)) return isPartial(A) ? 1 : -1; return val(B) - val(A); });
    $('toplabel').textContent = 'Ordenado por: ' + L.name + (state.scope === 'world' ? ' (sin parciales)' : '');
    $('top').innerHTML = ids.slice(0, state.scope === 'sa' ? 12 : 15).map(function (id) {
      var r = state.rows[id], v = val(r);
      return '<li><button type="button" class="linkbtn" data-id="' + id + '">' + esc(r.name) + (isPartial(r) ? ' <span class="small muted">(parcial)</span>' : '') + '<span class="val">' + (L.min < 0 && v > 0 ? '+' : '') + v.toFixed(1) + '</span></button></li>';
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
      return '<tr tabindex="0" data-id="' + id + '"><th scope="row">' + esc(r.name) + (r.partial ? ' <span class="small muted">(parcial)</span>' : '') + '</th>' + cell('kcrci') + '<td>' + fmt(r.ncsi, 2) + '</td><td>' + (r.ncsi_rank || '<span class="nodata">sin dato</span>') + '</td><td>' + fmt(r.gci, 2) + '</td><td>' + (r.gci_tier || '<span class="nodata">sin dato</span>') + '</td>' +
        cell('rob') + cell('ada') + cell('con') + cell('ant') + cell('carbono') + cell('silicio') + '<td>' + (r.pcf === null ? '—' : r.pcf.toFixed(2)) + '</td></tr>';
    }).join('');
  }
  function renderSelect() {
    var ids = Object.keys(state.rows).sort(function (a, b) { return state.rows[a].name.localeCompare(state.rows[b].name, 'es'); });
    var opt = function (id) { return '<option value="' + id + '">' + esc(state.rows[id].name) + '</option>'; };
    $('country').innerHTML = '<optgroup label="América del Sur">' + ids.filter(function (id) { return SA.indexOf(id) >= 0; }).map(opt).join('') + '</optgroup><optgroup label="Todos los países (' + ids.length + ')">' + ids.map(opt).join('') + '</optgroup>';
  }
  function renderMapTable() {
    var cap = state.cap, gl = cap.gci_labels, nl = cap.ncsi_labels;
    var row = function (d) {
      return '<tr><th scope="row">' + esc(d.name) + '<br><span class="small muted">' + esc(d.book_ref) + '</span></th><td class="small"><q>' + esc(d.book_quote) + '</q><br><span class="muted">' + esc(d.rationale) + '</span></td><td class="small">' +
        d.gci.map(function (k) { return esc(k + ' ' + gl[k]); }).join('<br>') + '</td><td class="small">' + d.ncsi.map(function (k) { return esc(nl[k]); }).join('<br>') + '</td><td class="small">' +
        (d.penalty === 'kev' ? 'P_amenazas' : d.penalty === 'platform' ? 'P_plataforma' : '—') + '</td></tr>';
    };
    document.querySelector('#maptable tbody').innerHTML = cap.capabilities.map(row).join('') + cap.lenses.map(row).join('');
    $('unmapped').textContent = 'Sin asignar a ninguna capacidad: NCSI ' + cap.unmapped.ncsi.map(function (k) { return nl[k]; }).join(', ') + ' (se mantiene dentro del puntaje NCSI total del KCRCI).';
  }
  function stamps() {
    var s = state.rank.sources, errs = [].concat(state.kev.errors, state.cfs.errors, state.cfi.errors);
    $('stamps').innerHTML = 'NCSI recuperado: ' + when(s.ncsi.retrieved) + ' · fichas NCSI: ' + when(s.ncsi.detail_retrieved) + ' · GCI (Data360): ' + when(s.gci.retrieved) + ' · rankings.json: ' + when(state.rank.generated) +
      ' · KEV: ' + (state.kev.src ? esc(state.kev.src.label) : 'sin datos') + ' · Cloudflare: ' + (state.cfs.src ? esc(state.cfs.src.label) : 'sin datos') +
      (errs.length ? '<br>Intentos fallidos: ' + esc(errs.join(' · ')) : '');
  }

  /* ---------- globo / mapa ---------- */
  function webglOK() { try { var c = document.createElement('canvas'); return !!(window.WebGLRenderingContext && (c.getContext('webgl2') || c.getContext('webgl'))); } catch (e) { return false; } }
  function capColor(f) { var r = state.rows[f.properties.id]; return r ? color(val(r), isPartial(r) ? 0.55 : 0.95) : color(null); }
  function alt(r) { var L = LAYERS[state.layer], v = val(r); return isNum(v) ? 0.006 + (v - L.min) / (L.max - L.min) * 0.07 : 0.004; }
  function tip(id, fallback) {
    var r = state.rows[id], v = val(r), L = LAYERS[state.layer];
    return '<div class="gtip"><b>' + esc(r ? r.name : fallback) + '</b><br>' + esc(L.name) + ': ' + (isNum(v) ? (L.min < 0 && v > 0 ? '+' : '') + v.toFixed(1) : 'sin dato') + (isPartial(r) ? ' (parcial)' : '') + '</div>';
  }
  function smallPoints() { return Object.keys(state.rows).filter(function (id) { return state.rows[id].c.point; }).map(function (id) { return { id: id, lat: state.rows[id].c.point.lat, lng: state.rows[id].c.point.lng }; }); }
  function initGlobe() {
    var el = $('globe');
    var g = new window.Globe(el, { animateIn: true })
      .backgroundColor('#10120f').showAtmosphere(true).atmosphereColor('#e2b15a').atmosphereAltitude(0.12).showGraticules(true)
      .polygonsData(state.geo.features)
      .polygonAltitude(function (f) { return alt(state.rows[f.properties.id]); })
      .polygonCapColor(capColor).polygonSideColor(function () { return 'rgba(226,177,90,0.15)'; }).polygonStrokeColor(function () { return '#10120f'; })
      .polygonLabel(function (f) { return tip(f.properties.id, f.properties.name_es); })
      .onPolygonClick(function (f) { select(f.properties.id, false); })
      .polygonsTransitionDuration(300)
      .pointsData(smallPoints()).pointLat('lat').pointLng('lng').pointRadius(0.45)
      .pointAltitude(function (p) { return alt(state.rows[p.id]) + 0.01; })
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
      return '<path data-id="' + f.properties.id + '" d="' + polys.map(function (p) { return p.map(ring).join(''); }).join('') + '"><title>' + esc((state.rows[f.properties.id] || {}).name || f.properties.name_es) + '</title></path>';
    }).join('');
    var dots = smallPoints().map(function (p) { var xy = P2(p.lng, p.lat); return '<circle data-id="' + p.id + '" cx="' + xy[0] + '" cy="' + xy[1] + '" r="2.6"><title>' + esc(state.rows[p.id].name) + '</title></circle>'; }).join('');
    m.innerHTML = '<svg viewBox="0 0 1000 500" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Mapa 2D">' + paths + dots + '</svg>';
    m.addEventListener('click', function (e) { var id = e.target.getAttribute && e.target.getAttribute('data-id'); if (id) select(id, false); });
    $('loading').textContent = 'Vista 2D (' + reason + ').'; $('loading').hidden = false;
    ['btn-rotate', 'btn-sa', 'btn-world'].forEach(function (b) { $(b).hidden = true; });
    setTimeout(function () { $('loading').hidden = true; }, 4000);
  }
  function paint() {
    if (state.globe) {
      state.globe.polygonCapColor(capColor).polygonAltitude(function (f) { return alt(state.rows[f.properties.id]); })
        .pointsData(smallPoints()).polygonLabel(function (f) { return tip(f.properties.id, f.properties.name_es); });
    } else {
      $('map2d').querySelectorAll('[data-id]').forEach(function (p) { var r = state.rows[p.getAttribute('data-id')]; p.setAttribute('fill', r ? color(val(r), isPartial(r) ? 0.55 : 0.95) : color(null)); });
    }
  }
  function select(id, fly) {
    renderDetail(id);
    if (state.globe && fly !== false) {
      var f = state.geo.features.filter(function (x) { return x.properties.id === id; })[0], r = state.rows[id];
      var c = f ? centroid(f) : r && r.c.point;
      if (c) { state.globe.controls().autoRotate = false; $('btn-rotate').setAttribute('aria-pressed', 'false'); state.globe.pointOfView({ lat: c.lat, lng: c.lng, altitude: 1.6 }, 900); }
    }
    if (history.replaceState) history.replaceState(null, '', '#' + id);
  }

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
      t.addEventListener('click', function () {
        document.querySelectorAll('.tab').forEach(function (x) { x.classList.remove('active'); x.setAttribute('aria-selected', 'false'); });
        t.classList.add('active'); t.setAttribute('aria-selected', 'true'); state.scope = t.getAttribute('data-scope'); renderTop();
      });
    });
    $('btn-sa').addEventListener('click', function () { if (state.globe) state.globe.pointOfView({ lat: -22, lng: -62, altitude: 1.9 }, 900); });
    $('btn-world').addEventListener('click', function () { if (state.globe) state.globe.pointOfView({ lat: 10, lng: -30, altitude: 2.6 }, 900); });
    $('btn-rotate').addEventListener('click', function () { if (!state.globe) return; var c = state.globe.controls(); c.autoRotate = !c.autoRotate; this.setAttribute('aria-pressed', String(c.autoRotate)); });
  }
  function renderAll() { compute(); renderSignals(); renderTop(); renderTable(); stamps(); renderDetail(state.sel); }

  Promise.all(['data/rankings.json', 'data/countries.geojson', 'data/iso3166.json', 'data/ncsi.json', 'data/capabilities.json'].map(function (u) { return fetchJSON(u); }))
    .then(function (r) {
      state.rank = r[0]; state.geo = r[1]; state.iso = r[2]; state.ncsiN = r[3].count; state.cap = r[4];
      state.kev = { data: null, src: null, errors: [] }; state.cfs = { data: null, src: null, errors: [] }; state.cfi = { data: null, src: null, errors: [] };
      var h = location.hash.replace('#', '').toUpperCase(); state.sel = /^[A-Z]{3}$/.test(h) && state.rank.countries[h] ? h : 'CHL';
      var lq = Q.get('capa'); if (lq && LAYERS[lq]) { state.layer = lq; $('layer').value = lq; }
      compute(); renderSelect(); renderMapTable(); renderLegend(); bind();
      try {
        if (Q.get('modo') === '2d') init2D('forzada por parámetro');
        else if (typeof window.Globe !== 'function') init2D('no se pudo cargar globe.gl');
        else if (!webglOK()) init2D('WebGL no disponible');
        else { initGlobe(); $('loading').hidden = true; }
      } catch (e) { init2D('error del globo: ' + e.message); }
      renderAll(); paint();
      return Promise.all([firstOk(FEEDS.kev), firstOk(FEEDS.cfSummary), firstOk(FEEDS.cfIncidents)]);
    })
    .then(function (f) {
      if (!f) return;
      state.kev = f[0]; state.cfs = f[1]; state.cfi = f[2];
      renderAll(); paint();
      document.body.setAttribute('data-ready', '1');
    })
    .catch(function (e) { $('loading').hidden = false; $('loading').textContent = 'Error al cargar datos base: ' + e.message; if (window.console) console.error(e); });
  window.__atlas = state; // para pruebas automatizadas
})();
