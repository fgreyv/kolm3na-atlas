/* Guía «Para organizaciones»: idioma (mismo criterio que el Atlas: ?lang > localStorage 'k3-lang' > en) e impresión. */
(function () {
  'use strict';
  var KEY = 'k3-lang', Q = new URLSearchParams(location.search);
  var TITLE = { en: 'For organizations: from the K Atlas to the Kolm3na model · K Atlas', es: 'Para organizaciones: del Atlas K al modelo Kolm3na · Atlas K' };
  var lang = (function () {
    var q = (Q.get('lang') || '').toLowerCase(); if (q === 'en' || q === 'es') return q;
    try { var v = localStorage.getItem(KEY); if (v === 'en' || v === 'es') return v; } catch (e) { /* sin almacenamiento */ }
    return 'en';
  })();
  function apply() {
    document.documentElement.lang = lang; document.title = TITLE[lang];
    document.querySelectorAll('[data-l]').forEach(function (el) { el.hidden = el.getAttribute('data-l') !== lang; });
    document.querySelectorAll('[data-en]').forEach(function (el) { el.textContent = el.getAttribute('data-' + lang); });
    document.getElementById('back').href = './' + (lang === 'es' ? '?lang=es' : '');
    document.getElementById('lang-en').setAttribute('aria-pressed', String(lang === 'en'));
    document.getElementById('lang-es').setAttribute('aria-pressed', String(lang === 'es'));
  }
  function set(l) { lang = l; try { localStorage.setItem(KEY, l); } catch (e) { /* sin persistencia */ } apply(); }
  document.getElementById('lang-en').addEventListener('click', function () { set('en'); });
  document.getElementById('lang-es').addEventListener('click', function () { set('es'); });
  document.getElementById('btn-print').addEventListener('click', function () { window.print(); });
  apply();
})();
