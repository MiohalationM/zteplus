(function () {
  'use strict';
  var sdk = window.ZTEPlusSDK;
  var badge = document.getElementById('status-badge');
  var countEl = document.getElementById('plugin-count');
  var modeEl = document.getElementById('run-mode');
  var hostEl = document.getElementById('host-ctx');
  var netEl = document.getElementById('net-ctx');
  var baseEl = document.getElementById('api-base');
  var hint = document.getElementById('hint');
  var base = (sdk && sdk.apiBase()) || '';
  baseEl.textContent = base || 'standalone';
  modeEl.textContent = document.documentElement.dataset.embedded === '1' ? '嵌入' : '独立';
  function notify(msg, tone) {
    if (sdk && typeof sdk.toast === 'function') {
      sdk.toast(msg, tone);
    }
  }
  function refresh(force) {
    if (!sdk) return;
    badge.className = 'badge blue';
    badge.textContent = '读取中';
    var ctxPromise = typeof sdk.context === 'function' ? sdk.context(!!force) : Promise.resolve(null);
    Promise.all([ctxPromise, sdk.api('/api/v1/rpkg')]).then(function (results) {
      var ctx = results[0];
      var data = results[1];
      if (ctx) {
        hostEl.textContent = [ctx.vendor || 'zte', ctx.hw_tier || '-', ctx.version || ''].filter(Boolean).join(' · ');
        netEl.textContent = (ctx.lan_bridge || '-') + ' / ' + (ctx.usb_bound ? 'USB 已绑定' : (ctx.usb_connected ? 'USB 已接入' : '仅内置'));
      }
      var list = Array.isArray(data) ? data : (data && data.items) || [];
      countEl.textContent = String(list.length);
      badge.className = 'badge green';
      badge.textContent = '正常';
      hint.className = 'hint';
      hint.textContent = '已通过 ZTEPlusSDK.context() 与 ZTEPlusSDK.api() 读取宿主上下文与插件清单。';
      if (force) notify('状态已刷新', 'ok');
      sdk.syncHeight();
    }).catch(function (err) {
      var msg = '读取失败：' + (err && err.message ? err.message : String(err));
      badge.className = 'badge red';
      badge.textContent = '未连接';
      hint.className = 'hint amber';
      hint.textContent = msg;
      notify(msg, 'err');
      sdk.syncHeight();
    });
  }
  document.getElementById('toast-btn').addEventListener('click', function () {
    notify('来自插件界面的提示消息（仅在嵌入面板内展示）', 'ok');
    if (document.documentElement.dataset.embedded !== '1') {
      hint.className = 'hint blue';
      hint.textContent = '已调用 ZTEPlusSDK.toast()；独立打开时请嵌入 ZTEPlus 面板或 rpkg dev 预览。';
    }
  });
  document.getElementById('refresh-btn').addEventListener('click', function () {
    refresh(true);
  });
  refresh(false);
})();
