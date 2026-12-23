(function () {
  'use strict';
  var sdk = window.ZTEPlusSDK;
  var badge = document.getElementById('status-badge');
  var countEl = document.getElementById('plugin-count');
  var modeEl = document.getElementById('run-mode');
  var baseEl = document.getElementById('api-base');
  var hint = document.getElementById('hint');
  var base = (sdk && sdk.apiBase()) || '';
  baseEl.textContent = base || 'standalone';
  modeEl.textContent = document.documentElement.dataset.embedded === '1' ? '嵌入' : '独立';
  function refresh() {
    if (!sdk) return;
    badge.className = 'badge blue';
    badge.textContent = '读取中';
    sdk.api('/api/v1/rpkg').then(function (data) {
      var list = Array.isArray(data) ? data : (data && data.items) || [];
      countEl.textContent = String(list.length);
      badge.className = 'badge green';
      badge.textContent = '正常';
      hint.className = 'hint';
      hint.textContent = '已通过 ZTEPlusSDK.api() 读取宿主插件清单。';
      sdk.syncHeight();
    }).catch(function (err) {
      badge.className = 'badge red';
      badge.textContent = '未连接';
      hint.className = 'hint amber';
      hint.textContent = '读取失败：' + (err && err.message ? err.message : String(err));
      sdk.syncHeight();
    });
  }
  document.getElementById('refresh-btn').addEventListener('click', refresh);
  refresh();
})();
