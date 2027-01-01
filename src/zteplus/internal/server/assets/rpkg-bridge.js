(function () {
  'use strict';
  var d = document, r = d.documentElement, w = window, p = w.parent;
  var emb = !!(p && p !== w), mq = w.matchMedia && w.matchMedia('(prefers-color-scheme: dark)');
  if (emb) r.dataset.embedded = '1';
  function theme() {
    var t = '';
    if (emb) try {
      var h = p.document.documentElement;
      t = h.dataset.theme || '';
      r.dataset.zpSkin = h.dataset.skin || 'default';
      var css = p.getComputedStyle(h);
      ['primary', 'primary-text', 'primary-soft', 'on-primary', 'radius-card'].forEach(function (k) {
        var v = css.getPropertyValue('--' + k).trim();
        if (v) r.style.setProperty('--zp-' + k, v);
        else r.style.removeProperty('--zp-' + k);
      });
    } catch (_) {}
    if (!t && mq) t = mq.matches ? 'dark' : 'light';
    if (t) r.dataset.theme = t;
  }
  theme();
  if (emb) try { new MutationObserver(theme).observe(p.document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-skin', 'data-radius', 'data-accent'] }); } catch (_) {}
  if (mq) (mq.addEventListener ? mq.addEventListener('change', theme) : mq.addListener && mq.addListener(theme));
  var raf = 0, last = 0;
  function send() {
    raf = 0;
    var h = d.body ? Math.ceil(d.body.getBoundingClientRect().height + 4) : Math.ceil(r.scrollHeight);
    if (emb && h > 0 && h !== last && location.origin && location.origin !== 'null') { last = h; p.postMessage({ type: 'zteplus-rpkg-height', height: h }, location.origin); }
  }
  function syncHeight() { if (emb && !raf) raf = w.requestAnimationFrame(send); }
  function watch() { if (emb && w.ResizeObserver && d.body) new ResizeObserver(syncHeight).observe(d.body); syncHeight(); }
  d.readyState === 'loading' ? d.addEventListener('DOMContentLoaded', watch) : watch();
  w.addEventListener('load', syncHeight);
  w.addEventListener('resize', syncHeight);
  function apiBase() { var m = /^(\/api\/v1\/rpkg-ui\/[^/]+)/.exec(location.pathname); return m ? m[1] : ''; }
  function api(path, opts) {
    var b = apiBase(), s = String(path || '');
    var u = /^\/api\//.test(s) ? s : (b ? b + '/' + s.replace(/^\/+/, '') : s);
    return fetch(u, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      var j = (res.headers.get('content-type') || '').indexOf('json') >= 0;
      return (j ? res.json() : res.text()).then(function (x) {
        if (!res.ok) throw new Error((x && (x.message || x.error)) || 'HTTP ' + res.status);
        return x;
      });
    });
  }
  var ctxCache = null;
  function context(force) {
    if (!force && ctxCache) return ctxCache;
    ctxCache = api('/api/v1/rpkg-sdk/context');
    return ctxCache;
  }
  function toast(message, tone) {
    var msg = String(message || '').trim();
    if (!msg) return;
    if (emb && location.origin && location.origin !== 'null') {
      p.postMessage({ type: 'zteplus-rpkg-toast', message: msg, tone: tone || 'ok' }, location.origin);
    }
  }
  w.ZTEPlusSDK = { apiBase: apiBase, api: api, syncHeight: syncHeight, context: context, toast: toast };
})();
