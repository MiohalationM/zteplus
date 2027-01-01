// ZTEPlus 一键工具 — local UI controller.
//
// Zero dependencies: no framework, no CDN, no inline eval. The server sets
// port-scoped HttpOnly; SameSite=Strict session cookies, and the page also
// retains the per-origin bootstrap token in closure memory / sessionStorage to
// send X-ZTEPlus-Token so multi-window 127.0.0.1 launches or browsers blocking
// loopback cookies never spuriously fail with HTTP 401.
(function () {
  "use strict";

  var MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
  function scrollBehavior() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  }

  var autoConnectSeq = 0;
  var initialGateLoaded = false;
  var toastTimer = null;
  var mobDockDismissTimer = null;
  var SESSION_TOKEN_KEY = "zteplus_session_token";
  var sessionToken = "";

  function readQueryToken(search) {
    var s = String(search || "");
    if (!s) { return ""; }
    if (typeof URLSearchParams === "function") {
      try {
        return new URLSearchParams(s).get("token") || "";
      } catch (e) { /* fall through */ }
    }
    var m = s.match(/(?:^\?|&)token=([^&]+)/);
    if (!m) { return ""; }
    try { return decodeURIComponent(m[1].replace(/\+/g, " ")); } catch (e) { return m[1]; }
  }

  function loadStoredSessionToken() {
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        return window.sessionStorage.getItem(SESSION_TOKEN_KEY) || "";
      }
    } catch (e) { /* storage blocked */ }
    return "";
  }

  function saveStoredSessionToken(tok) {
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        if (tok) { window.sessionStorage.setItem(SESSION_TOKEN_KEY, tok); }
        else { window.sessionStorage.removeItem(SESSION_TOKEN_KEY); }
      }
    } catch (e) { /* storage blocked */ }
  }

  function apiFetch(path, opts) {
    var reqOpts = opts ? Object.assign({}, opts) : {};
    reqOpts.credentials = "same-origin";
    var headers = Object.assign({}, reqOpts.headers || {});
    if (sessionToken) {
      headers["X-ZTEPlus-Token"] = sessionToken;
    }
    if (typeof isUnregisteredPinned === "function" && typeof forceTrySessionKey === "function" && typeof state !== "undefined" &&
      isUnregisteredPinned(state.lastInspect) && state.forceTryAckKey && state.forceTryAckKey === forceTrySessionKey(state.lastInspect)) {
      headers["X-ZTEPlus-Force-Try"] = "1";
    }
    if (Object.keys(headers).length) {
      reqOpts.headers = headers;
    }
    return fetch(path, reqOpts);
  }

  function parseFilenameFromDisposition(headerValue, fallbackName) {
    var cd = String(headerValue || "");
    var m = cd.match(/filename\*=UTF-8''([^;\s]+)/i);
    if (m && m[1]) {
      try { return decodeURIComponent(m[1]); } catch (e) { return m[1]; }
    }
    m = cd.match(/filename="([^"]+)"/i) || cd.match(/filename=([^;\s]+)/i);
    if (m && m[1]) { return m[1].trim(); }
    return fallbackName || "zteplus-download.bin";
  }

  function downloadAuthenticatedLink(href, fallbackName) {
    return apiFetch(href)
      .then(function (resp) {
        if (!resp.ok) {
          return parseResponseJSON(resp).then(function (res) {
            throw new Error((res && res.error) || ("HTTP " + resp.status));
          });
        }
        var disp = resp.headers && typeof resp.headers.get === "function" ? resp.headers.get("Content-Disposition") : "";
        var name = parseFilenameFromDisposition(disp, fallbackName);
        return resp.blob().then(function (blob) { return { blob: blob, name: name }; });
      })
      .then(function (item) {
        if (typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
          throw new Error("浏览器不支持本地 Blob 下载");
        }
        var objURL = URL.createObjectURL(item.blob);
        var a = document.createElement("a");
        a.href = objURL;
        a.download = item.name;
        a.style.display = "none";
        document.body.appendChild(a);
        a.click();
        if (a.parentNode) { a.parentNode.removeChild(a); }
        setTimeout(function () { URL.revokeObjectURL(objURL); }, 60000);
      })
      .catch(function (err) {
        var msg = (err && err.message) || "下载失败";
        appendLog("错误: " + msg);
        showToast("下载失败：" + msg, "warn");
      });
  }

  var state = {
    busy: false,
    recoveredBusy: false,
    relaunchLock: false,
    toolUpdateRunning: false,
    connected: false,
    mode: "wizard", // "wizard" | "advanced"
    mobTab: "home", // "home" | "progress" | "files"
    mobMenuOpen: false,
    lastRunText: "就绪",
    lastRunTone: "neutral",
    lastRunStage: "",
    lastRunActive: false,
    dockDismissed: false,
    es: null,
    lastPercent: 0,
    timeline: Object.create(null),
    discovered: null,
    lastInspect: null,
    stockUUConflict: false,
    reconnect: null,
    lastPackageProduct: "",
    lastKeyCount: 0,
    profile: null,
    profiles: [],
    backups: [],
    gateway: null,
    gateHostUserEdited: false,
    lastGateHost: "",
    gatewayProbeSeq: 0,
    gatewayAutoFillSeq: 0,
    connecting: false,
    lanScanning: false,
    gatewayCustomHint: "",
    about: null,
    updateInfo: null,
    updateStatus: "unchecked", // "unchecked" | "source_unreachable" | "up_to_date" | "update_available"
    lastUpdateCheckAt: "",
    lastUpdateAttemptAt: 0,
    checkingUpdates: false,
    updateCheckSeq: 0,
    diagMarkdown: "",
    capabilities: {
      platform: "",
      storage_mode: "user_dir",
      native_picker: true,
      native_dir_picker: true,
      can_open_dir: true,
      can_install_apk: false,
      upload_supported: true,
      download_supported: true,
    },
    pendingUpload: null,
    cookieAuthOK: true,
    forceTryAckKey: "",
    extBackup: null,
  };

  function getMobileBridge() {
    if (typeof window === "undefined") { return null; }
    var b = window.ZTEPlusMobile || window.ZTEPlusAndroid;
    return (b && typeof b === "object") ? b : null;
  }

  function computeMigrationExportInfo() {
    var hasCleanStock = (state.backups || []).some(function (b) {
      return b && (b.clean_stock !== false || b.stock_uu_pending === true);
    });
    var d = state.discovered || {};
    var workDirNorm = String(d.work_dir || "").replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    var keysDirNorm = String(d.keys_dir || "").replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    var uploadsPrefix = workDirNorm ? (workDirNorm + "/uploads/") : "";
    var activeKeyRaw = ($("sshKey") && $("sshKey").value || "").trim();
    var activeKeyNorm = activeKeyRaw.replace(/\\/g, "/");
    var activeUploadedName = "";
    if (uploadsPrefix && activeKeyNorm.toLowerCase().indexOf(uploadsPrefix) === 0) {
      var rest = activeKeyNorm.slice(uploadsPrefix.length);
      if (rest && rest.indexOf("/") === -1) {
        activeUploadedName = rest;
      }
    }
    var managedKeyCount = 0;
    var uploadedKeyCount = 0;
    (Array.isArray(d.ssh_keys) ? d.ssh_keys : []).forEach(function (k) {
      var p = String(k && k.path || "").replace(/\\/g, "/").toLowerCase();
      if (keysDirNorm && p.indexOf(keysDirNorm + "/") === 0) {
        managedKeyCount++;
      } else if (uploadsPrefix && p.indexOf(uploadsPrefix) === 0) {
        uploadedKeyCount++;
      }
    });
    var hasExportableKeys = managedKeyCount > 0 || !!activeUploadedName;
    return {
      hasCleanStock: hasCleanStock,
      hasExportableKeys: hasExportableKeys,
      canExport: hasCleanStock || hasExportableKeys,
      managedKeyCount: managedKeyCount,
      uploadedKeyCount: uploadedKeyCount,
      activeKeyRaw: activeKeyRaw,
      activeKeyNorm: activeKeyNorm,
      activeUploadedName: activeUploadedName,
      keysDirNorm: keysDirNorm,
      href: "/api/migration/export?active_key_file=" + encodeURIComponent(activeUploadedName || ""),
    };
  }

  function handleMigrationExportClick(e, btn) {
    var info = computeMigrationExportInfo();
    if (btn) { btn.setAttribute("href", info.href); }
    if (!info.canExport) {
      if (e && typeof e.preventDefault === "function") { e.preventDefault(); }
      if (info.uploadedKeyCount > 0) {
        showToast("请先在连接设置中选中已上传的 SSH 私钥，再导出迁移包", "warn");
      } else {
        showToast("暂无可导出的纯净原厂备份或私钥，请先备份配置", "warn");
      }
      return;
    }
    if (info.activeKeyRaw && !info.activeUploadedName && info.managedKeyCount === 0 && !(info.keysDirNorm && info.activeKeyNorm.toLowerCase().indexOf(info.keysDirNorm + "/") === 0)) {
      appendLog("提示：当前选用的外部 SSH 私钥不在工具箱数据目录中，迁移包不会自动打包外部目录私钥，换机请单独携带该私钥。");
    } else if (!info.activeUploadedName && info.managedKeyCount === 0 && info.uploadedKeyCount > 0) {
      appendLog("提示：本次迁移包仅包含配置备份；如需一并导出手动上传的 SSH 私钥，请先在连接设置中选用该私钥后再导出。");
    }
  }

  function formatShortLocalTime(iso) {
    if (!iso) { return ""; }
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return ""; }
    var pad = function (n) { return n < 10 ? "0" + n : String(n); };
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " +
      pad(d.getHours()) + ":" + pad(d.getMinutes());
  }

  function refreshAndroidExternalBackup(eventPayload) {
    var block = $("android-ext-backup-block");
    if (!block) { return; }
    var bridge = getMobileBridge();
    if (!bridge || typeof bridge.getExternalBackupState !== "function") {
      block.hidden = true;
      state.extBackup = null;
      return;
    }
    var st = null;
    try {
      var raw = bridge.getExternalBackupState();
      st = typeof raw === "string" ? JSON.parse(raw) : raw;
    } catch (err) {
      st = null;
    }
    if (!st || !st.supported) {
      block.hidden = true;
      state.extBackup = null;
      return;
    }
    state.extBackup = st;
    block.hidden = false;

    var badge = $("ext-backup-badge");
    if (badge) {
      if (st.bound) {
        badge.textContent = "已绑定";
        badge.className = "tag ok";
      } else if (st.permissionLost) {
        badge.textContent = "权限已失效";
        badge.className = "tag warn";
      } else {
        badge.textContent = "未绑定";
        badge.className = "tag neutral";
      }
    }
    var isIOSOS = String(state.capabilities.platform || "").toLowerCase() === "ios";
    var pathEl = $("ext-backup-path");
    if (pathEl) {
      if (st.bound && st.label) {
        pathEl.textContent = st.label;
        pathEl.classList.remove("muted");
      } else if (st.permissionLost) {
        pathEl.textContent = "上次绑定的外置目录读写权限已失效，请重新选择可见目录。";
        pathEl.classList.add("muted");
      } else {
        pathEl.textContent = isIOSOS
          ? "尚未绑定；可选择「文件」App 中的「我的 iPhone」或 iCloud 云盘目录，卸载或重签工具箱后备份仍保留。"
          : "尚未绑定；可选择 Download 下的自建子目录（如 ZTEPlus），卸载工具箱后备份仍保留。";
        pathEl.classList.add("muted");
      }
    }
    var metaEl = $("ext-backup-meta");
    if (metaEl) {
      if (st.bound && st.lastSyncName) {
        var when = formatShortLocalTime(st.lastSyncAt);
        metaEl.textContent = "最近已核验同步：" + st.lastSyncName + (when ? " · " + when : "");
        metaEl.hidden = false;
      } else {
        metaEl.hidden = true;
      }
    }
    if ($("btn-ext-pick-dir")) {
      $("btn-ext-pick-dir").textContent = st.bound ? "更换目录" : "选择保存目录";
    }
    if ($("btn-ext-sync-now")) {
      $("btn-ext-sync-now").hidden = !st.bound;
    }
    if ($("btn-ext-clear-dir")) {
      $("btn-ext-clear-dir").hidden = !st.bound && !st.permissionLost;
    }
    if ($("ext-backup-auto-wrap")) {
      $("ext-backup-auto-wrap").hidden = !st.bound;
    }
    if ($("chk-ext-auto-sync")) {
      $("chk-ext-auto-sync").checked = !!st.autoSync;
    }

    if (eventPayload && typeof eventPayload === "object") {
      if (eventPayload.event === "bound" && st.label) {
        appendLog("已绑定外置备份目录：" + st.label);
        showToast("已绑定外置备份目录：" + st.label, "ok");
      } else if (eventPayload.event === "cleared") {
        appendLog("已解除外置备份目录绑定");
        showToast("已解除外置备份目录绑定", "ok");
      } else if (eventPayload.event === "synced") {
        var fname = eventPayload.fileName || st.lastSyncName || "zteplus-migration.zip";
        appendLog((eventPayload.auto ? "已自动同步" : "已同步") + "迁移包到外置目录并通过回读核验：" + fname);
      } else if (eventPayload.event === "sync_failed") {
        var ferr = eventPayload.error || "写入或回读核验未通过";
        appendLog("外置目录同步失败：" + ferr);
        showToast("外置目录同步失败：" + ferr, "warn");
      } else if (eventPayload.event === "permission_lost") {
        appendLog("提示：外置备份目录权限已失效，请重新选择目录。");
        showToast("外置备份目录权限已失效，请重新选择目录", "warn");
      }
    }
  }

  function triggerExternalBackupSync(isAuto) {
    var bridge = getMobileBridge();
    if (!bridge || typeof bridge.syncExternalBackup !== "function") { return; }
    if (!state.extBackup || !state.extBackup.bound) {
      if (!isAuto) { showToast("请先选择并绑定外置备份目录", "warn"); }
      return;
    }
    var info = computeMigrationExportInfo();
    if (!info.canExport) {
      if (!isAuto) { showToast("暂无可同步的纯净原厂备份或私钥，请先备份配置", "warn"); }
      return;
    }
    appendLog(isAuto ? "正在自动同步迁移包到外置备份目录…" : "正在同步迁移包到外置备份目录…");
    try {
      bridge.syncExternalBackup(info.href, !!isAuto);
    } catch (err) {
      appendLog("调用外置目录同步失败：" + ((err && err.message) || "未知错误"));
    }
  }

  if (typeof window !== "undefined") {
    window.__zteplusExternalBackupEvent = function (raw) {
      var payload = null;
      try {
        payload = typeof raw === "string" ? JSON.parse(raw) : raw;
      } catch (err) {
        payload = null;
      }
      refreshAndroidExternalBackup(payload);
    };
  }

  function $(id) { return document.getElementById(id); }

  function clearMobDockTimer() {
    if (mobDockDismissTimer && typeof clearTimeout === "function") {
      clearTimeout(mobDockDismissTimer);
      mobDockDismissTimer = null;
    }
  }

  function showToast(msg, tone) {
    var bar = $("toast-bar");
    if (!bar || !msg) { return; }
    if (toastTimer && typeof clearTimeout === "function") {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    var nextTone = tone || "neutral";
    bar.textContent = String(msg);
    bar.className = "toast-bar " + nextTone;
    bar.hidden = false;
    if (typeof setTimeout === "function") {
      toastTimer = setTimeout(function () {
        toastTimer = null;
        var el = $("toast-bar");
        if (el) { el.hidden = true; }
      }, 3200);
    }
  }

  function hideCloudFallback() {
    var banner = $("cloud-fallback-banner");
    if (banner) { banner.hidden = true; }
  }

  function isChainStockUUEnabled() {
    var quick = $("quickChainStockUU");
    var adv = $("chainStockUU");
    return !!((quick && quick.checked) || (adv && adv.checked));
  }

  function setChainStockUUChecked(checked) {
    var val = !!checked;
    var quick = $("quickChainStockUU");
    var adv = $("chainStockUU");
    if (quick) { quick.checked = val; }
    if (adv) { adv.checked = val; }
  }

  function isSR7011Profile(data) {
    var id = (data && data.profile_id) || "";
    if (!id) {
      id = selectedDropdownProfileID() || ((state.profile && state.profile.active_profile_id) || "");
    }
    if (String(id).toLowerCase() === "sr7011") { return true; }
    var meta = findProfileMeta(id);
    return !!(meta && meta.autostart_mode === "qduu");
  }

  function syncChainStockUUVisibility(data) {
    var d = data !== undefined ? data : state.lastInspect;
    var detected = !!(d && d.stock_uu_detected);
    var chained = !!(d && d.stock_uu_chained);
    var conflict = !!state.stockUUConflict;
    var banner = $("qduu-chain-banner");
    if (banner) {
      banner.hidden = !(detected || conflict);
    }
    var advWrap = $("qduu-chain-adv-wrap");
    if (advWrap) {
      advWrap.hidden = !(isSR7011Profile(d) || detected || chained || conflict);
    }
  }

  function chainStockUUConfirmNote() {
    return "\n已启用原厂网易 UU 加速器链式共存（Beta）：将原厂 /Plugin/uuplugin（及 uu.conf）无损备份为 .zteplus-stock 并在启动后链式拉起，彻底还原时自动原样恢复。";
  }

  function syncForgetTopButton() {
    var btn = $("btn-forget-top");
    if (!btn) { return; }
    btn.hidden = !(state.profile && state.profile.has_saved_password);
  }

  function setRunBadge(text, tone) {
    var b = $("run-badge");
    var nextTone = tone || "neutral";
    state.lastRunText = text || "";
    state.lastRunTone = nextTone;
    if (nextTone === "neutral") {
      clearMobDockTimer();
      state.lastRunActive = false;
      state.dockDismissed = false;
    } else if (nextTone === "info" || nextTone === "warn") {
      clearMobDockTimer();
      state.lastRunActive = true;
      state.dockDismissed = false;
    } else if (nextTone === "ok") {
      clearMobDockTimer();
      if (state.lastRunActive && !tempTelnetPassword && typeof setTimeout === "function") {
        mobDockDismissTimer = setTimeout(function () {
          mobDockDismissTimer = null;
          if (!state.busy && !state.recoveredBusy && state.lastRunTone === "ok" && !tempTelnetPassword) {
            state.lastRunActive = false;
            state.dockDismissed = true;
            syncMobileProgress();
          }
        }, 6000);
      }
    }
    if (b) {
      b.textContent = text;
      b.className = "tag " + nextTone;
    }
    syncMobileProgress();
  }

  function setBusy(busy) {
    state.busy = busy;
    var buttons = document.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      var id = buttons[i].id;
      var keep = id === "btn-clear-log" || id === "btn-copy-log" || id === "btn-help" ||
        id === "btn-about" || id === "btn-diag" || id === "btn-copy-ssh-cmd" ||
        id === "btn-gate-copy-diag" || id === "btn-run-copy-diag" ||
        id === "btn-install-success-close" ||
        id === "btn-telnet-pw-toggle" || id === "btn-telnet-pw-copy" || id === "btn-telnet-pw-close" ||
        id === "tab-wizard" || id === "tab-advanced" ||
        id === "btn-mob-menu" || id === "mob-tab-home" || id === "mob-tab-progress" ||
        id === "mob-tab-files" || id === "btn-mob-progress-open" || id === "btn-mob-progress-close" ||
        id === "btn-dismiss-net-change" || id === "btn-cancel-auto-connect" || id === "btn-cloud-fallback-close" ||
        (buttons[i].closest && buttons[i].closest("dialog"));
      if (id === "btn-scan-lan" && state.lanScanning) {
        buttons[i].disabled = true;
        continue;
      }
      buttons[i].disabled = busy && !keep;
    }
    if (busy) {
      state.dockDismissed = false;
      setRunBadge("执行中…", "info");
    } else {
      applyTier1ControlState();
      syncMobileProgress();
    }
  }

  function appendLog(line) {
    var log = $("log");
    if (!log) { return; }
    var stamp = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    log.textContent += "[" + stamp + "] " + line + "\n";
    log.scrollTop = log.scrollHeight;
  }

  function clearLog() { $("log").textContent = ""; }

  function setPercent(p) {
    if (typeof p !== "number" || isNaN(p)) { return; }
    p = Math.max(0, Math.min(100, Math.round(p)));
    state.lastPercent = p;
    if ($("bar") && $("bar").style) { $("bar").style.width = p + "%"; }
    if ($("percent")) { $("percent").textContent = p + "%"; }
    syncMobileProgress();
  }

  function formatHeaderVersion(raw) {
    var s = String(raw || "").replace(/^v/i, "");
    if (!s) { return ""; }
    var shortened = s.replace(/([+-]|[a-z]-)([0-9a-f]{12,40})$/i, function (_, sep, sha) {
      return sep + sha.slice(0, 7);
    });
    return "v" + shortened;
  }

  function syncTopbarHeight() {
    try {
      if (typeof document === "undefined" || typeof document.querySelector !== "function") { return; }
      var header = document.querySelector(".topbar");
      if (!header || typeof header.getBoundingClientRect !== "function") { return; }
      var h = Math.ceil(header.getBoundingClientRect().height);
      if (h > 0 && document.documentElement && document.documentElement.style && typeof document.documentElement.style.setProperty === "function") {
        document.documentElement.style.setProperty("--topbar-h", h + "px");
      }
    } catch (_) { /* ignore in non-browser harnesses */ }
  }

  function timelineEntry(step) {
    var key = String(step);
    if (state.timeline[key]) { return state.timeline[key]; }
    var li = document.createElement("li");
    var numStep = Number(step);
    if (li.dataset) { li.dataset.step = key; }
    var badge = document.createElement("span");
    badge.className = "step";
    badge.textContent = "步骤 " + key;
    var text = document.createElement("span");
    li.appendChild(badge);
    li.appendChild(text);
    var tl = $("timeline");
    if (tl) {
      var inserted = false;
      if (!isNaN(numStep) && typeof tl.insertBefore === "function" && tl.children && tl.children.length) {
        for (var i = 0; i < tl.children.length; i++) {
          var child = tl.children[i];
          var childStep = Number(child && child.dataset ? child.dataset.step : NaN);
          if (!isNaN(childStep) && numStep < childStep) {
            tl.insertBefore(li, child);
            inserted = true;
            break;
          }
        }
      }
      if (!inserted) { tl.appendChild(li); }
    }
    state.timeline[key] = { li: li, text: text };
    return state.timeline[key];
  }

  function onEvent(evt) {
    var entry = timelineEntry(evt.step);
    entry.text.textContent = evt.title + (evt.detail ? " — " + evt.detail : "");
    entry.li.className = evt.level === "done" ? "done" : (evt.level === "warn" ? "warn" : (evt.level === "error" ? "error" : ""));
    state.lastRunActive = true;
    state.lastRunStage = (evt.title || "") + (evt.detail ? " · " + evt.detail : "");
    setPercent(evt.percent);
    var stage = $("stage-caption");
    if (stage) {
      stage.hidden = false;
      var isWait = evt.step === 5 ||
        (evt.title && (evt.title.indexOf("重启") !== -1 || evt.title.indexOf("等待") !== -1)) ||
        (evt.detail && evt.detail.indexOf("请勿断电") !== -1);
      stage.className = isWait ? "stage-banner reassure" : "stage-banner";
      stage.textContent = "当前阶段（" + evt.step + "/" + (evt.total || 10) + "）：" + evt.title + (evt.detail ? " · " + evt.detail : "");
    }
    var prefix = evt.level === "error" ? "错误: " : (evt.level === "warn" ? "提示: " : "");
    appendLog(prefix + evt.title + (evt.detail ? " — " + evt.detail : ""));
    if (state.toolUpdateRunning) {
      setAboutUpdateProgressVisible(true);
      syncAboutUpdateProgress(evt.title || "正在下载更新…", evt.detail || "", evt.percent);
    }
  }

  function isAndroidPlatform() {
    return !!(state.capabilities && state.capabilities.platform === "android");
  }

  function isIOSPlatform() {
    return !!(state.capabilities && state.capabilities.platform === "ios");
  }

  function isMobilePlatform() {
    return !!(state.capabilities && (
      state.capabilities.platform === "android" ||
      state.capabilities.platform === "ios" ||
      state.capabilities.storage_mode === "app_internal"
    ));
  }

  function connectionAbortHint(errMsg) {
    var s = String(errMsg || "");
    if (/target_match=no|不在路由器 LAN\(br0\) 监听列表/i.test(s)) {
      return "当前连接地址不在路由器 LAN(br0) 监听列表中（常见于中兴接在软路由/主路由下级并从上级网段访问）：SSH 仅监听 LAN 口，请直连中兴路由器自身 Wi-Fi/LAN 并使用其内网管理地址重试。";
    }
    if (/(:22\b.*i\/o timeout|i\/o timeout.*:22\b|路由器端 :22 已监听)/i.test(s)) {
      if (isIOSPlatform()) {
        return "连接路由器 :22 超时：请先确认已允许「本地网络」权限、关闭 VPN 与「无线局域网助理」，确认未连接访客 Wi-Fi 后重试；若仍超时可导出迁移包在电脑端一键完成。";
      }
      if (isMobilePlatform()) {
        return "连接路由器 :22 超时：请先关闭手机移动数据（5G 双网加速/WLAN+）与 VPN、确认未连接访客 Wi-Fi 后重试；若仍超时可导出迁移包在电脑端一键完成。";
      }
      return "连接路由器 :22 超时：请先关闭 VPN、网络加速工具或本机防火墙对局域网 22 端口的拦截，确认未连接访客 Wi-Fi 后重试。";
    }
    if (!/software caused connection abort|connection reset|broken pipe|unexpected eof|\beof\b/i.test(s)) {
      return "";
    }
    if (isIOSPlatform()) {
      return "连接被 iOS 系统或 VPN 中断：请先关闭 VPN、确认已授予「本地网络」权限，操作与等待路由器重启期间请保持本应用在前台亮屏，再直接重试。";
    }
    if (isMobilePlatform()) {
      return "连接被手机系统或 VPN 中断：请先关闭手机 VPN / 双网加速，保持屏幕常亮且不要切到后台，再直接重试。";
    }
    return "连接在执行过程中中断：请先关闭 VPN 或网络加速工具，确认局域网连接稳定后重试。";
  }

  function readBootMeta() {
    var b = (typeof document !== "undefined" && document.body) ? document.body : null;
    var ver = (b && b.getAttribute && b.getAttribute("data-tool-version")) || "";
    var plat = (b && b.getAttribute && b.getAttribute("data-tool-platform")) || "";
    if (ver.indexOf("{{") !== -1) { ver = ""; }
    if (plat.indexOf("{{") !== -1) { plat = ""; }
    if (!ver && state.about && state.about.version) { ver = String(state.about.version); }
    if (!plat && state.about && state.about.platform) {
      plat = String(state.about.platform) + (state.about.arch ? "/" + state.about.arch : "");
    }
    return { version: ver, platform: plat };
  }

  function isPluginDaemonLiteInspect(ins) {
    if (!ins) { return false; }
    if (String(ins.profile_id || "").toLowerCase() === "e2633") { return true; }
    if (typeof resolveEffectiveCapabilities === "function") {
      var caps = resolveEffectiveCapabilities(ins);
      if (caps && String(caps.ssh_authorized_keys_path || "").indexOf("/tmpapp/") === 0) {
        return true;
      }
    }
    return false;
  }

  function flashMountForInspect(ins) {
    if (!ins || ins.support_tier !== "lite_beta") { return "/Plugin"; }
    return isPluginDaemonLiteInspect(ins) ? "/tmpapp" : "/status";
  }

  function buildEnvStampText() {
    var meta = readBootMeta();
    var parts = [];
    var verLabel = meta.version ? ("v" + String(meta.version).replace(/^v/i, "")) : "";
    parts.push("工具箱" + (verLabel ? " " + verLabel : "") + (meta.platform ? " (" + meta.platform + ")" : ""));
    var ins = state.lastInspect;
    if (ins) {
      var modelLabel = ins.model || ins.profile_id || "";
      if (modelLabel) { parts.push(modelLabel); }
      if (ins.firmware) { parts.push(ins.firmware); }
      if (typeof ins.plugin_free_bytes === "number" && ins.plugin_free_bytes > 0) {
        var mount = flashMountForInspect(ins);
        parts.push(mount + " 余 " + (ins.plugin_free_bytes / (1024 * 1024)).toFixed(2) + " MiB");
      }
    }
    return parts.join(" · ");
  }

  function syncEnvStamps() {
    var txt = buildEnvStampText();
    var g = $("gate-env-stamp");
    if (g && txt) { g.textContent = txt; }
    var r = $("run-env-stamp");
    if (r) {
      if (txt) {
        r.textContent = txt;
        r.hidden = false;
      } else {
        r.hidden = true;
      }
    }
  }

  function sanitizeClientModel(raw) {
    var s = String(raw || "").replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ").trim();
    if (!s || s.length > 48) { return ""; }
    if (!/^(?:(?:ZXSLC|ZXHN|ZTE) )?(?:SR|E|BE|AX|F|G|H)[0-9]{3,4}[A-Z0-9+]{0,5}(?:_[A-Z0-9]{1,4})?(?: (?:Pro\+?|Max|Lite|Plus|PoE|Youth|SE|V[0-9]{1,2}[A-Z]?)){0,2}$/i.test(s)) {
      return "";
    }
    return s;
  }

  function sanitizeClientFirmware(raw) {
    var s = String(raw || "").trim();
    return /^V[0-9]{1,3}(?:\.[0-9]{1,6}){2,5}(?:B[0-9]{1,5})?(?:\.[0-9]{1,6})?$/.test(s) ? s : "";
  }

  function redactClientText(raw) {
    var ipMap = Object.create(null);
    var ipSeq = 0;
    return String(raw || "")
      .replace(/(https?:\/\/)[^/\s@]+@/gi, "$1<redacted>@")
      .replace(/\b(authorization)\s*:\s*(?:(?:Bearer|Basic|Token)\s+[^\s,;)\]|]+|Digest\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]|]+)/gi, "$1: <redacted>")
      .replace(/\b(Digest)\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+/gi, "$1 <redacted>")
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 <redacted>")
      .replace(/\b(cookie|set-cookie)\s*:\s*(?:[a-zA-Z0-9_.-]+=(?:"(?:\\.|[^"\\])*"|[^;\s,]*)(?:\s*;\s*)?)+/gi, "$1: <redacted>")
      .replace(/(["']?(?:password|passwd|pwd|pass|token|access_token|refresh_token|secret|api[_-]?key|cookie|authorization|session[_-]?id|serial|sn)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]]+)/gi, "$1<redacted>")
      .replace(/SHA256:[A-Za-z0-9+/=_-]{12,}/g, "<fingerprint>")
      .replace(/\b(?:sha1!!|md5)\s+[0-9a-f:]{16,}/gi, "<fingerprint>")
      .replace(/\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]{16,}(?:…|\.\.\.)?/g, "<ssh-pubkey>")
      .replace(/(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/g, "<mac>")
      .replace(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, function (ip) {
        if (ip === "127.0.0.1") { return "<loopback>"; }
        if (ip === "0.0.0.0") { return "<any>"; }
        if (!ipMap[ip]) {
          ipSeq++;
          ipMap[ip] = "<ip-" + ipSeq + ">";
        }
        return ipMap[ip];
      })
      .replace(/\[?(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]?(?:\/\d{1,3})?/g, function (m) {
        return (m.indexOf("::") !== -1 || m.split(":").length >= 4) ? "<ipv6>" : m;
      })
      .replace(/\b(?:ZTE|ZX)[A-Z0-9]{8,}\b/g, "<serial>")
      .replace(/["'`][A-Za-z]:\\[^"'`]+["'`]/g, "<path>")
      .replace(/["'`]\/(?:Users|home|var\/folders|var\/mobile|private\/var|data\/user|data\/data|storage\/emulated|sdcard)[^"'`]*["'`]/g, "<path>")
      .replace(/[A-Za-z]:\\(?:[^\s"'`,;)\]]| (?=[A-Za-z0-9_.-]+(?:\\|\/)))+/g, "<path>")
      .replace(/\/(?:Users|home|var\/folders|var\/mobile|private\/var|data\/user|data\/data|storage\/emulated|sdcard)(?:\/[^\s"'`,;)\]]+| [A-Za-z0-9_.-]+(?=\/|\\|\.[A-Za-z0-9]{1,6}\b))*/g, "<path>");
  }

  function collapseCopyLogLines(raw) {
    var lines = String(raw || "").split(/\r?\n/);
    var out = [];
    var groupKey = "";
    var groupLast = "";
    var groupCount = 0;

    function flushGroup() {
      if (!groupLast) { return; }
      if (groupCount > 1) {
        out.push(groupLast + "（已折叠 " + (groupCount - 1) + " 条进度）");
      } else {
        out.push(groupLast);
      }
      groupKey = "";
      groupLast = "";
      groupCount = 0;
    }

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (!line) { continue; }
      var m = line.match(/^\[[^\]]+\]\s+([^—]+?)\s+—\s+(.*)$/);
      var isProgress = !!(m && (/正在下载|正在上传|下载进度|上传进度/.test(m[1]) || /\b(?:B|KiB|MiB|GiB)\s*\/\s*[0-9.]+\s*(?:B|KiB|MiB|GiB)\b/.test(m[2])));
      if (isProgress) {
        var key = m[1].trim();
        if (key === groupKey) {
          groupLast = line;
          groupCount++;
        } else {
          flushGroup();
          groupKey = key;
          groupLast = line;
          groupCount = 1;
        }
        continue;
      }
      flushGroup();
      if (out.length > 0 && out[out.length - 1] === line) { continue; }
      out.push(line);
    }
    flushGroup();
    return out.join("\n") + (out.length ? "\n" : "");
  }

  function buildSafeEnvHeader() {
    var meta = readBootMeta();
    var parts = [];
    var verLabel = meta.version ? ("v" + String(meta.version).replace(/^v/i, "")) : "";
    parts.push("工具箱" + (verLabel ? " " + verLabel : "") + (meta.platform ? " (" + meta.platform + ")" : ""));
    var ins = state.lastInspect;
    if (ins) {
      var safeModel = sanitizeClientModel(ins.model) || ins.profile_id || "";
      if (safeModel) { parts.push(safeModel); }
      var safeFw = sanitizeClientFirmware(ins.firmware);
      if (safeFw) { parts.push(safeFw); }
      if (typeof ins.plugin_free_bytes === "number" && ins.plugin_free_bytes > 0) {
        var mount = flashMountForInspect(ins);
        parts.push(mount + " 余 " + (ins.plugin_free_bytes / (1024 * 1024)).toFixed(2) + " MiB");
      }
    }
    return parts.join(" · ");
  }

  function buildLocalFallbackDiagnostics(extraErr, extraCode) {
    var meta = readBootMeta();
    var lines = ["### ZTEPlus 工具箱脱敏排障摘要（客户端兜底）", ""];
    lines.push("- **工具版本**：`zteplus-tool " + redactClientText(meta.version || "unknown") + "` (" + redactClientText(meta.platform || "unknown") + ")");
    if (state.hadURLToken !== undefined) {
      lines.push("- **打开链接含令牌**：`" + String(!!state.hadURLToken) + "`");
    }
    var ins = state.lastInspect;
    if (ins) {
      var safeModel = sanitizeClientModel(ins.model) || "未识别";
      var safeFw = sanitizeClientFirmware(ins.firmware) || "未知";
      lines.push("- **检测机型 / 固件**：`" + redactClientText(ins.profile_id || "auto") + "` · " + safeModel + " / `" + safeFw + "`");
    }
    if (extraCode || state.lastErrorCode) {
      lines.push("- **错误分类**：`" + redactClientText(extraCode || state.lastErrorCode) + "`");
    }
    var errText = extraErr || state.lastGateError || state.lastRunStage || "";
    if (errText) {
      lines.push("- **错误摘要**：`" + redactClientText(errText).slice(0, 480) + "`");
    }
    lines.push("", "> 已自动替换常见敏感字段（保留 `<ip-1>`/`<ip-2>`/`<loopback>` 关系代号，抹除真实 IP/MAC/指纹/路径/令牌）；公开发送前仍建议人工复核。");
    return lines.join("\n");
  }

  function copyDiagnosticsQuick(extraErr, extraCode) {
    var fetcher = typeof apiFetch === "function" ? apiFetch : fetch;
    return fetcher("/api/diagnostics", { credentials: "same-origin" })
      .then(function (resp) { return parseResponseJSON(resp); })
      .then(function (res) {
        if (res && res.ok && res.data && res.data.markdown) {
          state.diagMarkdown = res.data.markdown;
          copyTextToClipboard(res.data.markdown, "脱敏排障报告已复制到剪贴板，可直接粘贴反馈");
          return;
        }
        copyTextToClipboard(buildLocalFallbackDiagnostics(extraErr, extraCode), "脱敏排障摘要已复制到剪贴板，可直接粘贴反馈");
      })
      .catch(function () {
        copyTextToClipboard(buildLocalFallbackDiagnostics(extraErr, extraCode), "脱敏排障摘要已复制到剪贴板，可直接粘贴反馈");
      });
  }

  function parseResponseJSON(resp) {
    return resp.json().catch(function () {
      var status = resp && typeof resp.status === "number" ? resp.status : 0;
      if (status === 401) {
        return {
          ok: false,
          code: "session_unauthorized",
          error: "本机工具箱会话已失效或浏览器拦截了本地 Cookie：请关闭当前页面和残留的工具箱进程后重新双击打开；若仍提示此错误，请检查浏览器是否禁用了 127.0.0.1 的 Cookie。",
        };
      }
      if (status === 413) {
        return { ok: false, code: "payload_too_large", error: "上传文件过大，超出工具箱体积限制。" };
      }
      if (status === 403) {
        return { ok: false, code: "forbidden", error: "请求被本机安全策略拒绝（HTTP 403），请确认从工具箱自动打开的本机页面访问。" };
      }
      return { ok: false, code: "http_" + status, error: "服务端返回异常（HTTP " + status + "）" };
    });
  }

  function showFailureStage(title, errMsg, hint, errorCode) {
    var msg = String(errMsg || "操作失败");
    var codeTag = (errorCode && errorCode !== "unknown") ? (" [" + errorCode + "]") : "";
    var summary = (title || "执行失败") + "：" + msg + (hint ? "（" + hint + "）" : "") + codeTag;
    state.lastRunActive = true;
    state.lastRunStage = summary;
    state.lastErrorCode = errorCode || "";
    syncEnvStamps();
    var stage = $("stage-caption");
    if (stage) {
      stage.hidden = false;
      stage.className = "stage-banner error";
      stage.textContent = summary;
    }
    var actions = $("run-error-actions");
    if (actions) { actions.hidden = false; }
    syncMobileProgress({ tone: "warn", title: title || "执行失败" });
  }

  function setInstallSuccessCard(spec) {
    var card = $("install-success-card");
    if (!card) { return; }
    if (!spec) {
      card.hidden = true;
      return;
    }
    if ($("install-success-title")) { $("install-success-title").textContent = spec.title || "安装完成"; }
    if ($("install-success-text")) { $("install-success-text").textContent = spec.text || ""; }
    var openEl = $("btn-install-success-console");
    if (openEl) {
      openEl.hidden = !spec.consoleURL;
      if (spec.consoleURL) { openEl.href = spec.consoleURL; }
    }
    var starEl = $("btn-install-success-star");
    if (starEl) {
      var ghUrl = (state.about && state.about.github_url) || "";
      starEl.hidden = !ghUrl;
      if (ghUrl) { starEl.href = ghUrl; }
    }
    card.hidden = false;
  }

  function resetRun() {
    clearMobDockTimer();
    setInstallSuccessCard(null);
    clearTempTelnetPassword();
    state.timeline = Object.create(null);
    state.lastRunActive = false;
    state.dockDismissed = false;
    state.lastRunStage = "";
    if ($("timeline")) { $("timeline").textContent = ""; }
    if ($("stage-caption")) {
      $("stage-caption").textContent = "";
      $("stage-caption").hidden = true;
    }
    if ($("run-error-actions")) {
      $("run-error-actions").hidden = true;
    }
    state.lastErrorCode = "";
    setPercent(0);
  }

  var tempTelnetPassword = "";
  var tempTelnetPasswordVisible = false;

  function maskTempTelnetPassword(pw) {
    var s = String(pw || "");
    if (!s) { return ""; }
    var n = Math.min(s.length, 24);
    var out = "";
    for (var i = 0; i < n; i++) { out += "•"; }
    return out;
  }

  function renderTempTelnetPassword() {
    var card = $("telnet-pw-card");
    var valEl = $("telnet-pw-value");
    var toggleBtn = $("btn-telnet-pw-toggle");
    var userEl = $("telnet-pw-user");
    if (!tempTelnetPassword) {
      if (valEl) { valEl.textContent = ""; }
      if (toggleBtn) { toggleBtn.textContent = "显示明文"; }
      if (card) { card.hidden = true; }
      return;
    }
    if (userEl) { userEl.textContent = "root"; }
    if (valEl) {
      valEl.textContent = tempTelnetPasswordVisible
        ? tempTelnetPassword
        : maskTempTelnetPassword(tempTelnetPassword);
    }
    if (toggleBtn) {
      toggleBtn.textContent = tempTelnetPasswordVisible ? "隐藏明文" : "显示明文";
    }
    if (card) { card.hidden = false; }
  }

  function setTempTelnetPassword(pw) {
    tempTelnetPassword = pw ? String(pw) : "";
    tempTelnetPasswordVisible = false;
    renderTempTelnetPassword();
    if (tempTelnetPassword) {
      clearMobDockTimer();
      state.lastRunActive = true;
      state.dockDismissed = false;
      syncMobileProgress();
      if (typeof isMobileViewport === "function" && isMobileViewport() && typeof setMobileTab === "function") {
        setMobileTab("progress", true);
      }
    }
  }

  function clearTempTelnetPassword() {
    tempTelnetPassword = "";
    tempTelnetPasswordVisible = false;
    renderTempTelnetPassword();
  }

  function toggleTempTelnetPassword() {
    if (!tempTelnetPassword) { return; }
    tempTelnetPasswordVisible = !tempTelnetPasswordVisible;
    renderTempTelnetPassword();
  }

  function copyTempTelnetPassword() {
    if (!tempTelnetPassword) { return; }
    var secret = tempTelnetPassword;
    var onCopied = function () {
      showToast("临时 Telnet 密码已复制到剪贴板", "ok");
    };
    var fallbackExec = function () {
      var ta = null;
      try {
        if (typeof document !== "undefined" && typeof document.createElement === "function" && typeof document.execCommand === "function") {
          ta = document.createElement("textarea");
          ta.value = secret;
          ta.setAttribute("readonly", "true");
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          if (document.execCommand("copy")) { onCopied(); return; }
        }
      } catch (_e) { /* fall through */ }
      finally {
        if (ta) {
          ta.value = "";
          if (ta.parentNode) { ta.parentNode.removeChild(ta); }
          else if (typeof document !== "undefined" && document.body && typeof document.body.removeChild === "function") {
            document.body.removeChild(ta);
          }
        }
      }
      tempTelnetPasswordVisible = true;
      renderTempTelnetPassword();
      showToast("剪贴板写入失败，已显示明文请手动复制", "warn");
    };
    if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(secret).then(onCopied).catch(fallbackExec);
    } else {
      fallbackExec();
    }
  }

  function connectEvents() {
    if (state.es) { state.es.close(); }
    var url = "/api/events";
    if (!state.cookieAuthOK && sessionToken) {
      url += "?token=" + encodeURIComponent(sessionToken);
    }
    var es = new EventSource(url);
    es.onmessage = function (msg) {
      try { onEvent(JSON.parse(msg.data)); } catch (e) { /* ignore malformed frame */ }
    };
    es.onerror = function () { /* EventSource retries automatically */ };
    state.es = es;
  }

  function post(path, body) {
    var reqHeaders = { "Content-Type": "application/json" };
    if (typeof sessionToken === "string" && sessionToken) {
      reqHeaders["X-ZTEPlus-Token"] = sessionToken;
    }
    if (typeof isUnregisteredPinned === "function" && typeof forceTrySessionKey === "function" && typeof state !== "undefined" &&
      isUnregisteredPinned(state.lastInspect) && state.forceTryAckKey && state.forceTryAckKey === forceTrySessionKey(state.lastInspect)) {
      reqHeaders["X-ZTEPlus-Force-Try"] = "1";
    }
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: reqHeaders,
      body: JSON.stringify(body || {}),
    }).then(function (resp) {
      return resp.json().catch(function () {
        var status = resp && typeof resp.status === "number" ? resp.status : 0;
        if (status === 401) {
          return {
            ok: false,
            code: "session_unauthorized",
            error: "本机工具箱会话已失效或浏览器拦截了本地 Cookie：请关闭当前页面和残留的工具箱进程后重新双击打开；若仍提示此错误，请检查浏览器是否禁用了 127.0.0.1 的 Cookie。",
          };
        }
        if (status === 413) {
          return { ok: false, code: "payload_too_large", error: "上传文件过大，超出工具箱体积限制。" };
        }
        if (status === 403) {
          return { ok: false, code: "forbidden", error: "请求被本机安全策略拒绝（HTTP 403），请确认从工具箱自动打开的本机页面访问。" };
        }
        return { ok: false, code: "http_" + status, error: "服务端返回异常（HTTP " + status + "）" };
      }).then(function (data) {
        if (data && typeof data === "object" && !data.ok && resp && typeof resp.status === "number") {
          data.httpStatus = resp.status;
        }
        return data;
      });
    }).then(function (result) {
      // Only a delivered, complete result can close this particular marker.
      // A dropped request or response must never replay a router operation.
      if (path === "/api/reconnect/close" || !result || !result.ok || !result.reconnect_receipt || (result.data && result.data.partial)) {
        return result;
      }
      return post("/api/reconnect/close", { receipt: result.reconnect_receipt }).then(function (ack) {
        if (!ack || !ack.ok) { throw new Error("回执未确认"); }
        return result;
      }).catch(function () {
        return { ok: false, unknownOutcome: true, error: "操作已返回成功，本机回执未确认。请重新检测，切勿重复执行。" };
      });
    });
  }

  function isSandboxStorage() {
    var caps = state.capabilities || {};
    return caps.platform === "android" || caps.platform === "ios" || caps.storage_mode === "app_internal" || caps.storage_mode === "sandbox";
  }

  function findProfileMeta(id) {
    if (!id || !Array.isArray(state.profiles)) { return null; }
    var want = String(id).toLowerCase();
    for (var i = 0; i < state.profiles.length; i++) {
      if (state.profiles[i] && String(state.profiles[i].id || "").toLowerCase() === want) {
        return state.profiles[i];
      }
    }
    return null;
  }

  function shortModelLabel(p) {
    if (!p) { return ""; }
    if (p.model) {
      return String(p.model).split("/")[0].trim();
    }
    var name = String(p.display_name || "").trim();
    if (name) {
      name = name.replace(/[（(].*$/, "").trim();
      if (/^中兴[^\s]+\s+(?:BE|AX|AC|E\d|SR\d)/i.test(name)) {
        name = name.replace(/^中兴[^\s]+\s+/, "").trim();
      } else {
        name = name.replace(/^中兴/, "").trim();
      }
      if (name) { return name; }
    }
    return String(p.board_type || p.id || "").trim();
  }

  function populateProfileSelect(sel, profiles, desired) {
    if (!sel) { return; }
    var current = desired || sel.value || "auto";
    sel.textContent = "";
    var autoOpt = document.createElement("option");
    autoOpt.value = "auto";
    var autoModels = [];
    (Array.isArray(profiles) ? profiles : []).forEach(function (p) {
      var shortName = shortModelLabel(p);
      if (shortName && autoModels.indexOf(shortName) === -1) {
        autoModels.push(shortName);
      }
    });
    autoOpt.textContent = autoModels.length
      ? "自动识别（推荐 · 支持 " + autoModels.join(" / ") + "）"
      : "自动识别（推荐 · 支持 BE3600 Pro / BE5100 / BE5100 Pro+ / 晴天 BE5100 Pro+ / BE6800 Pro+ / BE7200 Pro+ / BE7200 Max / 星云 MAX / AX3000 / 晴天 AX3000 / AX3000 Pro+ / AX5400 Pro+ / 巡天青春版 AX1500 / 巡天 AX3000T）";
    sel.appendChild(autoOpt);
    (Array.isArray(profiles) ? profiles : []).forEach(function (p) {
      if (!p || !p.id) { return; }
      var opt = document.createElement("option");
      opt.value = p.id;
      var label = p.display_name || p.model || p.id;
      if (p.firmware_min) {
        label += " · " + p.firmware_min + "+";
      }
      var tier = (p.capabilities && p.capabilities.tier) || p.support_tier || "";
      if (tier === "lite_beta") {
        label += " · Beta 轻量增强";
      } else if (tier === "tier1_config") {
        label += " · 仅基础工具箱";
      }
      opt.textContent = label;
      sel.appendChild(opt);
    });
    sel.value = current;
    if (sel.value !== current) {
      sel.value = "auto";
    }
  }

  function renderProfileOptions(profiles) {
    var desired = (state.profile && state.profile.profile_id) ||
      ($("gateProfile") && $("gateProfile").value) ||
      "auto";
    populateProfileSelect($("gateProfile"), profiles, desired);
  }

  function applyCapabilities() {
    var caps = state.capabilities;
    var openDirBtns = document.querySelectorAll("[data-open-dir]");
    for (var i = 0; i < openDirBtns.length; i++) {
      openDirBtns[i].hidden = !caps.can_open_dir;
    }
    var dirPickBtns = document.querySelectorAll('[data-pick="dir"]');
    for (var j = 0; j < dirPickBtns.length; j++) {
      dirPickBtns[j].hidden = !caps.native_dir_picker;
    }
    if (!caps.native_picker) {
      var filePickBtns = document.querySelectorAll('[data-pick="file"]');
      for (var k = 0; k < filePickBtns.length; k++) {
        if (filePickBtns[k].textContent === "浏览") {
          filePickBtns[k].textContent = "选择文件";
        }
      }
    }
    var isAndroid = isSandboxStorage();
    var isAndroidOS = String(caps.platform || "").toLowerCase() === "android";
    var isIOSOS = String(caps.platform || "").toLowerCase() === "ios";
    var writeSshCfgBtn = $("btn-write-ssh-cfg");
    if (writeSshCfgBtn) {
      var effCaps = resolveEffectiveCapabilities(state.lastInspect);
      writeSshCfgBtn.hidden = isAndroid || !effCaps.can_manage_ssh_keys;
    }
    var exportMigBtn = $("btn-export-migration");
    if (exportMigBtn) {
      exportMigBtn.hidden = !caps.download_supported;
    }
    var filesExportMigBtn = $("btn-files-export-migration");
    if (filesExportMigBtn) {
      filesExportMigBtn.hidden = !caps.download_supported;
    }
    var mobileStorage = isAndroidOS
      ? "备份与私钥保存在应用内部沙盒目录（Android 11+ 系统文件管理器无法直接查看，卸载或清除应用数据会删除）。请点下方按钮导出 .zip 另存，或绑定外置目录自动留底。"
      : isIOSOS
        ? "备份与私钥保存在应用内部沙盒目录（系统「文件」App 无法直接查看，卸载或重签重装会清除）。请点下方按钮导出 .zip 另存，或绑定「文件」目录自动留底。"
        : "配置备份保存在软件内部存储中，无需额外权限；卸载或清除应用数据会删除备份和密钥，请提前导出另存。";
    var vaultNotice = $("vault-storage-notice");
    if (vaultNotice) {
      vaultNotice.textContent = isAndroid
        ? mobileStorage
        : "备份保存在独立数据目录（软件升级/重装不丢失），可随时点「导出」另存。";
    }
    if ($("storage-note")) {
      $("storage-note").textContent = isAndroid
        ? mobileStorage
        : "备份与私钥均保存在本机目录，重装工具箱不会删除。";
    }
    refreshAndroidExternalBackup();
  }

  function loadCapabilities() {
    return apiFetch("/api/capabilities")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res || !res.ok) { return; }
        state.capabilities = {
          platform: res.platform || "",
          storage_mode: res.storage_mode || ((res.platform === "android" || res.platform === "ios") ? "app_internal" : "user_dir"),
          native_picker: !!res.native_picker,
          native_dir_picker: !!res.native_dir_picker,
          can_open_dir: !!res.can_open_dir,
          can_install_apk: !!res.can_install_apk,
          upload_supported: res.upload_supported !== false,
          download_supported: res.download_supported !== false,
        };
        applyCapabilities();
      })
      .catch(function () { /* keep defaults */ });
  }

  function switchMode(mode) {
    state.mode = mode === "advanced" ? "advanced" : "wizard";
    var isAdv = state.mode === "advanced";
    $("panel-wizard").hidden = isAdv;
    $("panel-advanced").hidden = !isAdv;
    $("tab-wizard").classList.toggle("active", !isAdv);
    $("tab-wizard").setAttribute("aria-selected", !isAdv ? "true" : "false");
    $("tab-advanced").classList.toggle("active", isAdv);
    $("tab-advanced").setAttribute("aria-selected", isAdv ? "true" : "false");
    $("mode-summary").textContent = isAdv
      ? "按模块单独控制，写入前均会自动备份"
      : "按目标一键完成，写入前自动备份原厂配置";
  }

  function setMobileMenuOpen(open) {
    var next = !!open;
    state.mobMenuOpen = next;
    var menu = $("topbar-menu");
    var btn = $("btn-mob-menu");
    if (menu && menu.classList && typeof menu.classList.toggle === "function") {
      menu.classList.toggle("open", next);
    }
    if (btn && typeof btn.setAttribute === "function") {
      btn.setAttribute("aria-expanded", next ? "true" : "false");
    }
  }

  function closeMobileMenu() {
    if (!state.mobMenuOpen) { return; }
    setMobileMenuOpen(false);
  }

  function syncMobileProgress(opts) {
    var o = opts || {};
    var bar = $("mobile-progress-bar");
    var closeBtn = $("btn-mob-progress-close");
    var titleEl = $("mob-prog-title");
    var pctEl = $("mob-prog-pct");
    var fillEl = $("mob-prog-bar-fill");
    var dotEl = $("mob-prog-dot");
    var navDot = $("mob-nav-prog-dot");

    var rechecking = typeof autoRecheckTimer !== "undefined" && !!autoRecheckTimer;
    var recheckNum = typeof autoRecheckAttempts !== "undefined" ? autoRecheckAttempts : 0;
    var recheckMax = typeof AUTO_RECHECK_MAX !== "undefined" ? AUTO_RECHECK_MAX : 28;
    var tone = o.tone || (rechecking ? "warn" : (state.lastRunTone || "neutral"));
    var pct = typeof o.percent === "number" ? Math.max(0, Math.min(100, Math.round(o.percent))) : (state.lastPercent || 0);
    var recheckTitle = rechecking
      ? (recheckNum > 0
        ? ("等待设备重新上线并自动检测 (" + recheckNum + "/" + recheckMax + ")…")
        : "等待设备重新上线，即将自动检测…")
      : "";
    var title = o.title || recheckTitle || state.lastRunStage || state.lastRunText || "空闲";
    if (!state.busy && !rechecking && (tone === "warn" || tone === "ok") && state.lastRunText) {
      title = o.title || state.lastRunText;
    }

    if (titleEl) { titleEl.textContent = title; }
    if (pctEl) { pctEl.textContent = pct + "%"; }
    if (fillEl && fillEl.style) { fillEl.style.width = pct + "%"; }
    if (dotEl) { dotEl.className = "mob-prog-dot " + tone; }
    if (closeBtn) {
      closeBtn.hidden = !!(state.busy || state.recoveredBusy || rechecking);
    }

    var active = !!(state.busy || state.recoveredBusy || rechecking || tone === "warn" || tone === "info" || state.lastRunActive);
    var showDot = !!(active || (pct > 0 && tone !== "neutral") || (tone !== "neutral" && state.lastRunText && state.lastRunText !== "空闲"));
    if (navDot) {
      navDot.hidden = !showDot;
      navDot.className = "mob-nav-dot " + tone;
    }
    if (bar) {
      var showBar = !!(state.connected && state.mobTab !== "progress" && !state.dockDismissed && (state.busy || state.recoveredBusy || rechecking || state.lastRunTone === "warn" || state.lastRunActive || tone === "warn"));
      bar.hidden = !showBar;
    }
  }

  function setMobileTab(tab, scrollTop) {
    var next = (tab === "progress" || tab === "files") ? tab : "home";
    var changed = state.mobTab !== next;
    state.mobTab = next;
    var wb = $("workbench");
    if (wb && typeof wb.setAttribute === "function") {
      wb.setAttribute("data-mob-tab", next);
    }
    var tabs = ["home", "progress", "files"];
    for (var i = 0; i < tabs.length; i++) {
      var btn = $("mob-tab-" + tabs[i]);
      if (!btn) { continue; }
      var active = tabs[i] === next;
      if (btn.classList && typeof btn.classList.toggle === "function") {
        btn.classList.toggle("active", active);
      }
      if (active) {
        if (typeof btn.setAttribute === "function") { btn.setAttribute("aria-current", "page"); }
      } else if (typeof btn.removeAttribute === "function") {
        btn.removeAttribute("aria-current");
      }
    }
    syncMobileProgress();
    if (next === "files") {
      syncVaultPlacement();
    }
    if (scrollTop !== false && changed && typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "auto" });
    }
  }

  function isMobileViewport() {
    return !!(typeof window !== "undefined" && window.matchMedia && window.matchMedia("(max-width: 1023px)").matches);
  }

  function syncVaultPlacement() {
    var card = $("card-backup-vault");
    var slot = isMobileViewport() ? $("vault-slot-mobile") : $("vault-slot-desktop");
    if (!card || !slot || card.parentNode === slot || typeof slot.appendChild !== "function") {
      return;
    }
    slot.appendChild(card);
  }

  function showGateError(msg, hints, code) {
    var box = $("gate-error");
    var fullMsg = msg ? (msg + (code && code !== "unknown" && String(msg).indexOf("[" + code + "]") === -1 ? " [" + code + "]" : "")) : "";
    state.lastGateError = fullMsg;
    state.lastErrorCode = (msg && code) ? code : "";
    if (box) {
      if (!fullMsg) {
        box.hidden = true;
        box.textContent = "";
      } else {
        box.textContent = fullMsg;
        box.hidden = false;
      }
    }
    var actions = $("gate-error-actions");
    if (actions) {
      actions.hidden = !fullMsg;
    }
    var hintBox = $("gate-hints");
    if (!hintBox) { return; }
    var list = Array.isArray(hints) ? hints.slice() : [];
    var isMobile = isMobilePlatform();
    if (msg && isMobile && list.length === 0) {
      if (isIOSPlatform()) {
        list.push("iPhone / iPad 请确认已连接路由器 Wi-Fi、允许「本地网络」权限，并暂时关闭 VPN 后重试。");
      } else {
        list.push("手机端请确认已连接路由器 Wi-Fi，并暂时关闭移动数据加速或 VPN 或网络加速工具后重试。");
      }
    }
    var pwHint = "请确认输入的是路由器原厂后台密码（不是 Wi-Fi 密码，也不是 ZTEPlus 面板密码）。";
    if (msg && (String(msg).indexOf("密码错误") !== -1 || String(msg).indexOf("密码验证失败") !== -1) && list.indexOf(pwHint) === -1) {
      list.push(pwHint);
    }
    if (msg && state.reconnect && state.reconnect.pending) {
      list.push("操作中断时，请先查看顶部「离线恢复与说明」，无需重复操作。");
    }
    if (!msg || !list.length) {
      hintBox.hidden = true;
      hintBox.textContent = "";
      return;
    }
    hintBox.textContent = "";
    var title = document.createElement("strong");
    title.textContent = "排查建议：";
    hintBox.appendChild(title);
    var ul = document.createElement("ul");
    list.forEach(function (h) {
      var li = document.createElement("li");
      li.textContent = h;
      ul.appendChild(li);
    });
    hintBox.appendChild(ul);
    hintBox.hidden = false;
  }

  function setGatewayHint(msg) {
    var el = $("gateway-hint");
    if (!el) { return; }
    var text = msg ? String(msg).trim() : "";
    el.textContent = text;
    el.hidden = !text;
  }

  function renderGatewayChips() {
    var box = $("gateway-chips");
    if (!box) { return; }
    var gw = state.gateway;
    var cands = (gw && Array.isArray(gw.candidates)) ? gw.candidates : [];
    var zteList = (gw && Array.isArray(gw.zte_routers)) ? gw.zte_routers : [];
    var zteMap = {};
    zteList.forEach(function (ip) { zteMap[ip] = true; });
    if (!cands.length || (!(gw && gw.probed) && cands.length === 1 && cands[0] === "192.168.5.1" && (!gw || !gw.detected))) {
      box.hidden = true;
      box.textContent = "";
    } else {
      box.textContent = "";
      box.hidden = false;
      var cur = $("gateHost").value.trim();
      cands.forEach(function (ip) {
        var btn = document.createElement("button");
        btn.type = "button";
        var isZTE = !!zteMap[ip];
        btn.className = "chip" + (isZTE ? " zte" : "") + (cur === ip ? " active" : "");
        if (isZTE) {
          btn.textContent = "已识别中兴 " + ip;
        } else if (gw && gw.detected === ip) {
          btn.textContent = (gw.gateway_is_zte === false)
            ? ("当前网关 " + ip + "（非中兴）")
            : ("当前网关 " + ip);
        } else if (ip === "192.168.5.1") {
          btn.textContent = "默认 192.168.5.1";
        } else {
          btn.textContent = ip;
        }
        btn.addEventListener("click", function () {
          state.gateHostUserEdited = true;
          state.gatewayAutoFillSeq++;
          state.gatewayCustomHint = "";
          setGateHostValue(ip);
          renderGatewayChips();
        });
        box.appendChild(btn);
      });
    }

    if (state.lanScanning) {
      setGatewayHint("正在扫描当前局域网内的中兴路由器（约 1–3 秒）…");
      return;
    }
    if (state.gatewayCustomHint) {
      setGatewayHint(state.gatewayCustomHint);
      return;
    }
    if (!gw || !gw.probed) {
      setGatewayHint("");
      return;
    }
    var scanned = !!(gw.scanned || (Array.isArray(gw.scanned_subnets) && gw.scanned_subnets.length > 0));
    if (scanned) {
      var subnetText = (Array.isArray(gw.scanned_subnets) && gw.scanned_subnets.length > 0)
        ? gw.scanned_subnets.join("、")
        : "";
      if (zteList.length === 1) {
        setGatewayHint("扫描完成：已发现中兴路由器 " + zteList[0] + (subnetText ? ("（已查 " + subnetText + "）") : "") + "。");
      } else if (zteList.length > 1) {
        setGatewayHint("扫描完成：发现 " + zteList.length + " 台中兴路由器（" + zteList.join("、") + "），请点击上方地址选择。");
      } else if (subnetText) {
        setGatewayHint("扫描完成（已查 " + subnetText + "），未发现中兴路由器。若中兴接在软路由下且处于路由模式，请先将本机连到中兴自身 Wi-Fi 再连接 192.168.5.1。");
      } else {
        setGatewayHint("扫描完成，未检测到可用的局域网网段或中兴路由器。请确认本机已连上路由器 Wi-Fi 或网线，并检查系统「本地网络」权限。");
      }
      return;
    }
    if (zteList.length > 0 && gw.gateway_is_zte === false && gw.detected) {
      setGatewayHint("已自动识别中兴路由器 " + (gw.recommended || zteList[0]) + "（已跳过非中兴网关 " + gw.detected + "）。");
      return;
    }
    if (zteList.length === 0 && gw.gateway_is_zte === false && gw.detected) {
      setGatewayHint("当前网关 " + gw.detected + " 不是中兴路由器（可能是软路由/主路由/光猫），已默认回退 192.168.5.1。若中兴为有线 AP 模式，可点击「扫描局域网」查找其地址，或直连中兴 Wi-Fi 后重试。");
      return;
    }
    setGatewayHint("");
  }

  function setGateHostValue(nextHost) {
    var hostEl = $("gateHost");
    if (!hostEl) { return false; }
    var target = String(nextHost || "").trim();
    var prev = hostEl.value.trim();
    hostEl.value = target;
    state.lastGateHost = target;
    if (prev !== target) {
      var pwEl = $("gatePassword");
      if (pwEl) { pwEl.value = ""; }
    }
    syncGatePasswordPlaceholder();
    return prev !== target;
  }

  function syncGateHostFromInput(clearCustomHint) {
    state.gateHostUserEdited = true;
    state.gatewayAutoFillSeq++;
    if (clearCustomHint) { state.gatewayCustomHint = ""; }
    var hostEl = $("gateHost");
    var cur = hostEl ? hostEl.value.trim() : "";
    if (cur !== state.lastGateHost) {
      state.lastGateHost = cur;
      var pwEl = $("gatePassword");
      if (pwEl) { pwEl.value = ""; }
    }
    syncGatePasswordPlaceholder();
    renderGatewayChips();
  }

  function canAutoFillGateHost(autoFillSeq, initialHost) {
    if (autoFillSeq !== state.gatewayAutoFillSeq) { return false; }
    if (state.connected || state.connecting) { return false; }
    if (state.gateHostUserEdited) { return false; }
    var pwEl = $("gatePassword");
    if (pwEl && String(pwEl.value || "").trim().length > 0) { return false; }
    var hostEl = $("gateHost");
    if (!hostEl) { return false; }
    if (typeof initialHost === "string") {
      var cur = hostEl.value.trim();
      if (cur !== initialHost && cur !== "") { return false; }
    }
    return true;
  }

  function probeGatewayQuiet() {
    var seq = ++state.gatewayProbeSeq;
    var autoFillSeq = state.gatewayAutoFillSeq;
    var initialHost = $("gateHost") ? $("gateHost").value.trim() : "";
    return apiFetch("/api/gateway/probe")
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (seq !== state.gatewayProbeSeq) { return; }
        if (!res || !res.ok || !res.data || !res.data.probed) { return; }
        if (state.connected) { return; }
        state.gateway = res.data;
        var hasSaved = !!(state.profile && state.profile.has_saved_profile);
        if (!hasSaved && res.data.recommended && canAutoFillGateHost(autoFillSeq, initialHost)) {
          setGateHostValue(res.data.recommended);
        }
        renderGatewayChips();
      })
      .catch(function () { /* ignore offline/probe errors */ });
  }

  function switchToLANIP() {
    var ins = state.lastInspect;
    var target = ins && ins.lan_ip ? String(ins.lan_ip).trim() : "";
    if (!target || state.busy) { return Promise.resolve(); }
    state.gatewayCustomHint = (ins && ins.lan_ip_reachable)
      ? ("已检测到本机可直接访问路由器 LAN 地址 " + target + "；为防跨设备误用密码，请重新输入原厂密码后点击「连接路由器」。")
      : ("已预填路由器 LAN 地址 " + target + "。请先将本机切到中兴自身 Wi-Fi，再输入原厂密码点击「连接路由器」。");
    showGate("");
    state.gateHostUserEdited = true;
    state.gatewayAutoFillSeq++;
    setGateHostValue(target);
    if ($("gatePassword")) { $("gatePassword").value = ""; }
    syncGatePasswordPlaceholder();
    renderGatewayChips();
    if ($("gatePassword") && !$("gatePassword").disabled) { $("gatePassword").focus(); }
    return Promise.resolve();
  }

  function scanLANRouters() {
    if (state.lanScanning || state.busy) { return Promise.resolve(); }
    var seq = ++state.gatewayProbeSeq;
    var autoFillSeq = state.gatewayAutoFillSeq;
    var initialHost = $("gateHost") ? $("gateHost").value.trim() : "";
    var btn = $("btn-scan-lan");
    state.lanScanning = true;
    state.gatewayCustomHint = "";
    if (btn) {
      btn.disabled = true;
      btn.textContent = "扫描中…";
    }
    renderGatewayChips();
    return apiFetch("/api/gateway/scan")
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (seq !== state.gatewayProbeSeq) { return; }
        if (!res || !res.ok || !res.data) {
          throw new Error((res && res.error) || "局域网扫描失败");
        }
        if (state.connected) {
          state.lanScanning = false;
          return;
        }
        state.gateway = res.data;
        var zteList = Array.isArray(res.data.zte_routers) ? res.data.zte_routers : [];
        var hostEl = $("gateHost");
        if (hostEl && zteList.length > 0 && canAutoFillGateHost(autoFillSeq, initialHost)) {
          var cur = hostEl.value.trim();
          if (zteList.indexOf(cur) < 0) {
            setGateHostValue(res.data.recommended || zteList[0]);
          }
        }
        state.lanScanning = false;
        renderGatewayChips();
      })
      .catch(function (err) {
        if (seq !== state.gatewayProbeSeq || state.connected) {
          state.lanScanning = false;
          return;
        }
        state.lanScanning = false;
        state.gatewayCustomHint = "局域网扫描未完成：" + (err && err.message ? err.message : "请重试");
        renderGatewayChips();
      })
      .then(function () {
        state.lanScanning = false;
        if (btn) {
          btn.disabled = !!state.busy;
          btn.textContent = "扫描局域网";
        }
      });
  }

  function syncGatePasswordPlaceholder() {
    var pw = $("gatePassword");
    if (!pw) { return; }
    var hostEl = $("gateHost");
    var curHost = hostEl ? hostEl.value.trim() : "";
    var savedHost = (state.profile && state.profile.host) ? String(state.profile.host).trim() : "";
    var hasSaved = !!(state.profile && state.profile.has_saved_password && (!savedHost || !curHost || curHost === savedHost));
    if (hasSaved) {
      pw.placeholder = "已保存加密密码（留空直接连接，或输入新密码）";
      pw.required = false;
    } else {
      pw.placeholder = "打开 192.168.5.1 登录后台的密码（改过填新密码，非 Wi-Fi 密码）";
      pw.required = true;
    }
    var pwLabel = $("gate-pw-label");
    if (pwLabel && pwLabel.classList && typeof pwLabel.classList.toggle === "function") {
      pwLabel.classList.toggle("req-label", !hasSaved);
    }
    var savedPill = $("gate-pw-saved-pill");
    if (savedPill) {
      savedPill.hidden = !hasSaved;
    }
  }

  function showGate(errorMsg, hints, code) {
    stopAutoRecheck();
    closeMobileMenu();
    clearTempTelnetPassword();
    moveRescue("rescue-gate");
    if (!errorMsg) {
      state.stockUUConflict = false;
      setChainStockUUChecked(false);
      syncChainStockUUVisibility(null);
      state.gateHostUserEdited = false;
      state.gatewayAutoFillSeq++;
      state.connecting = false;
    }
    state.connected = false;
    $("workbench").hidden = true;
    $("connect-gate").hidden = false;
    $("conn-pill").hidden = true;
    $("btn-switch-conn").hidden = true;
    if ($("mobile-nav")) { $("mobile-nav").hidden = true; }
    if ($("mobile-progress-bar")) { $("mobile-progress-bar").hidden = true; }
    $("gate-auto").hidden = true;
    $("connect-form").hidden = false;
    if (state.profile) {
      var shouldPopulate = !errorMsg || !initialGateLoaded;
      if (shouldPopulate) {
        var defaultHost = state.profile.host || "192.168.5.1";
        if (!state.profile.has_saved_profile) {
          if (state.gateway && state.gateway.probed && state.gateway.recommended) {
            defaultHost = state.gateway.recommended;
          } else {
            defaultHost = "192.168.5.1";
          }
        }
        setGateHostValue(defaultHost);
        if ($("gateProfile") && state.profile.profile_id) {
          $("gateProfile").value = state.profile.profile_id;
        }
        syncGateProfileHint();
        $("rememberPassword").checked = state.profile.remember_password !== false;
        $("autoBackup").checked = state.profile.auto_backup !== false;
      }
      initialGateLoaded = true;
      $("btn-forget-saved").hidden = !state.profile.has_saved_password;
      syncGatePasswordPlaceholder();
      if (state.profile.effective_work_dir) {
        if ($("gateWorkDir")) { $("gateWorkDir").placeholder = "默认 " + state.profile.effective_work_dir; }
      }
    }
    if ($("gateHost")) {
      state.lastGateHost = $("gateHost").value.trim();
    }
    renderGatewayChips();
    if (!errorMsg && !state.lanScanning) {
      probeGatewayQuiet();
    }
    showGateError(errorMsg || "", hints, code);
    setTimeout(function () {
      var pw = $("gatePassword");
      if (pw && !pw.disabled) { pw.focus(); }
    }, 30);
  }

  function showWorkbench(host) {
    moveRescue("rescue-workbench");
    state.connected = true;
    state.connecting = false;
    $("connect-gate").hidden = true;
    $("workbench").hidden = false;
    $("conn-pill").hidden = false;
    $("btn-switch-conn").hidden = false;
    $("conn-host").textContent = host || $("gateHost").value.trim() || "192.168.5.1";
    syncForgetTopButton();
    if ($("mobile-nav")) { $("mobile-nav").hidden = false; }
    setMobileTab(state.mobTab || "home", false);
  }

  function syncSharedInputs(fromGate) {
    if (fromGate) {
      if ($("sshKey") && $("gateSshKey")) { $("sshKey").value = $("gateSshKey").value.trim(); }
    } else {
      if ($("gateSshKey") && $("sshKey")) { $("gateSshKey").value = $("sshKey").value.trim(); }
    }
  }

  function configPayload() {
    return {
      host: $("gateHost").value.trim() || "192.168.5.1",
      profile_id: ($("gateProfile") && $("gateProfile").value) || "auto",
      ssh_key_path: $("sshKey").value.trim(),
      work_dir: $("gateWorkDir") ? $("gateWorkDir").value.trim() : "",
      remember_password: $("rememberPassword").checked,
      auto_backup: $("autoBackup").checked,
      auto_check_update: $("aboutAutoCheckUpdate") ? $("aboutAutoCheckUpdate").checked : true,
    };
  }

  function saveConfig(silent) {
    syncSharedInputs(false);
    return post("/api/config", configPayload()).then(function (res) {
      if (!res.ok) { throw new Error(res.error || "保存失败"); }
      if (res.profile) {
        state.profile = res.profile;
        syncForgetTopButton();
      }
      if (!silent) { appendLog("连接设置已保存"); }
    });
  }

  function consoleURL(host) {
    return location.protocol + "//" + (host || "192.168.5.1") + ":9099/";
  }

  function backupDownloadURL(relPath) {
    return "/api/backups/download?path=" + encodeURIComponent(relPath);
  }

  function updatePresetHints(capsOverride) {
    var d = state.discovered;
    var caps = capsOverride || resolveEffectiveCapabilities(state.lastInspect);
    var isLite = isLiteProduct(caps);
    var pkgNote = $("preset-pkg-note");
    if (pkgNote) {
      if (!caps.can_install) {
        pkgNote.textContent = capabilityBlockedReason(caps);
      } else if (isLite) {
        var liteName = liteArtifactNameForCaps(caps);
        var hasLite = !!(($("zteplusXz") && $("zteplusXz").value.trim()) || defaultLitePackageForCaps(d, caps));
        pkgNote.textContent = hasLite
          ? ("已检测到本地轻量安装包 " + liteName + "（离线快速安装）")
          : ("未发现本地 " + liteName + "，将在线获取并验签（超时自动切国内加速源）");
      } else {
        var hasZte = !!(($("zteplusXz") && $("zteplusXz").value.trim()) || (d && d.default_zteplus_xz));
        pkgNote.textContent = hasZte
          ? "已检测到本地 zteplus.xz 安装包（离线快速安装）"
          : "未发现本地安装包，将在线获取并验签（超时自动切国内加速源）";
      }
    }
    var keyNote = $("preset-key-note");
    if (keyNote) {
      if (!caps.can_ssh) {
        keyNote.textContent = capabilityBlockedReason(caps);
        keyNote.title = "";
      } else {
        var activeKey = $("sshKey").value.trim() || (d && d.default_key) || "";
        if (activeKey) {
          var base = activeKey.replace(/^.*[\\/]/, "");
          keyNote.textContent = "将沿用本机已有私钥（" + base + "）";
          keyNote.title = activeKey;
        } else {
          keyNote.textContent = "首次开启将自动生成本机专属私钥";
          keyNote.title = "";
        }
      }
    }
  }

  var TIER1_BLOCKED_REASON = "该机型不支持扩展空间与自启平台，仅支持基础模式（配置备份校验、开关 Telnet 与导入备份还原）";
  var LITE_BETA_BLOCKED_REASON = "轻量版暂不支持工具箱免配置重置面板密码；已知密码请在 :9099 内修改，忘记密码可在工具箱勾选「重置为默认配置」修复重装";
  var UNREGISTERED_BLOCKED_REASON = "当前设备型号暂未登记适配，自动识别模式已停用写入操作；可导出脱敏排障报告提交适配，或由熟悉硬件的玩家在登录页高级选项手动固定同平台档案后自担风险尝试";

  function isUnregisteredAuto(data) {
    return !!(data && data.unregistered && !data.profile_id);
  }

  function isUnregisteredPinned(data) {
    return !!(data && data.unregistered && data.profile_id);
  }

  function syncGateProfileHint() {
    var hint = $("gateProfileHint");
    var sel = $("gateProfile");
    if (!hint || !sel) { return; }
    var val = sel.value || "auto";
    if (val === "auto") {
      hint.hidden = true;
      hint.textContent = "";
      return;
    }
    hint.textContent = "已手动固定机型档案；如对未登记设备强行套用，存在配置/分区不兼容风险，操作需自行承担后果。";
    hint.hidden = false;
  }

  function forceTrySessionKey(data) {
    if (!data) { return ""; }
    return String(data.host || "") + "|" + String(data.model || "") + "|" + String(data.profile_id || "");
  }

  function confirmForceTryIfNeeded(actionKind) {
    var data = state.lastInspect;
    if (!isUnregisteredPinned(data)) {
      return Promise.resolve(true);
    }
    var key = forceTrySessionKey(data);
    if (key && state.forceTryAckKey === key) {
      return Promise.resolve(true);
    }
    var profMeta = findProfileMeta(data.profile_id);
    var profName = (profMeta && profMeta.display_name) ? profMeta.display_name : data.profile_id;
    var reported = data.model ? String(data.model) : "未识别型号";
    return confirmDialog(
      "未登记机型强行套用风险提示与免责声明",
      "检测到路由器上报型号「" + reported + "」不在「" + profName + "」的已登记适配范围内。\n继续执行属于实验性强行套用，请确认你已了解该设备的芯片、分区布局与风险。",
      true,
      {
        kind: "list",
        tone: "warn",
        heading: "风险与免责须知",
        items: [
          "设备上报型号：" + reported + "（未登记适配）",
          "当前强行套用档案：" + profName + "（" + data.profile_id + "）",
          "底层安全兜底：写入前仍会强制校验原厂 config.bin 解码与往返冷备，密钥不符会自动中止",
          "免责声明：不同机型在内存、闪存分区或自启机制上可能不兼容，强行写入可能导致配置异常、功能失效或需要重置路由器，继续操作即表示你愿自行承担全部风险与后果",
        ],
      },
      false,
      "已知晓风险，继续操作",
      "我已知晓该机型未登记适配，强行套用存在风险，愿意自行承担全部后果"
    ).then(function (ok) {
      if (ok && key) {
        state.forceTryAckKey = key;
      }
      return ok;
    });
  }

  var ACTION_CAPABILITY = {
    "quick-full": "can_install",
    "install": "can_install",
    "upgrade-router": "can_install",
    "quick-ssh": "can_ssh",
    "ssh": "can_ssh",
    "lock-upgrade": "can_lock_upgrade",
    "stock-tuning-rollback": "can_stock_tuning",
    "plugins-status": "can_plugin_rescue",
    "plugins-restart": "can_plugin_rescue",
    "plugins-direct": "can_plugin_rescue",
    "plugins-stop": "can_plugin_rescue",
    "plugins-revoke": "can_plugin_rescue",
    "plugins-rollback": "can_plugin_rescue",
    "plugins-remove": "can_plugin_rescue",
    "plugins-disable-all": "can_plugin_rescue",
    "plugins-recover": "can_plugin_rescue",
    "restore-standard": "can_restore_standard",
  };

  var CAPABILITY_CONTROLS = [
    { sel: "#btn-quick-full", cap: "can_install" },
    { sel: "#btn-install", cap: "can_install" },
    { sel: "#btn-upgrade-router", cap: "can_install" },
    { sel: "#btn-about-upgrade-router", cap: "can_install" },
    { sel: "#autoSsh", cap: "can_install" },
    { sel: "#resetConfig", cap: "can_install" },
    { sel: "#quickResetConfig", cap: "can_install" },
    { sel: "#zteplusXz", cap: "can_install" },
    { sel: "#btn-wizard-pick-pkg", cap: "can_install" },
    { sel: "#btn-quick-ssh", cap: "can_ssh" },
    { sel: "#btn-ssh", cap: "can_ssh" },
    { sel: '[data-action="ssh"]', cap: "can_ssh" },
    { sel: "#keepTelnet", cap: "can_ssh" },
    { sel: "#forceKey", cap: "can_ssh" },
    { sel: "#quickChainStockUU", cap: "can_ssh" },
    { sel: "#chainStockUU", cap: "can_ssh" },
    { sel: "#btn-append-key-banner", cap: "can_ssh" },
    { sel: "#btn-panel-pw-fix-ssh", cap: "can_ssh" },
    { sel: "#btn-refresh-authkeys", cap: "can_manage_ssh_keys" },
    { sel: "#btn-pick-key-banner", cap: "can_manage_ssh_keys" },
    { sel: "#btn-import-mig-banner", cap: "can_manage_ssh_keys" },
    { sel: "#btn-write-ssh-cfg", cap: "can_manage_ssh_keys" },
    { sel: "#btn-lock-upgrade", cap: "can_lock_upgrade" },
    { sel: "#lockUpgrade", cap: "can_lock_upgrade", alsoCap: "can_ssh" },
    { sel: "#card-plugin-rescue button", cap: "can_plugin_rescue" },
    { sel: "#btn-stock-tuning-rollback", cap: "can_stock_tuning" },
    { sel: "#btn-rescue-rollback-stock", cap: "can_stock_tuning" },
    { sel: '[data-action="restore-standard"]', cap: "can_restore_standard" },
  ];

  function isLiteProduct(caps) {
    return !!(caps && (caps.install_product === "zteplus-lite" || caps.install_product === "zteplus-lite-arm64"));
  }

  function isLiteARM64Product(caps) {
    return !!(caps && caps.install_product === "zteplus-lite-arm64");
  }

  function liteArtifactNameForCaps(caps) {
    if (caps && caps.lite_artifact_name) {
      return String(caps.lite_artifact_name);
    }
    return isLiteARM64Product(caps) ? "zteplus-lite-arm64.xz" : "zteplus-lite-arm5.xz";
  }

  function litePickPurposeForCaps(caps) {
    if (isLiteARM64Product(caps)) { return "zteplus_lite_arm64_xz"; }
    if (isLiteProduct(caps)) { return "zteplus_lite_xz"; }
    return "zteplus_xz";
  }

  function defaultLitePackageForCaps(d, caps) {
    if (!d) { return ""; }
    return isLiteARM64Product(caps)
      ? (d.default_zteplus_lite_arm64_xz || "")
      : (d.default_zteplus_lite_xz || "");
  }

  function defaultCapabilitiesForTier(tier, profileId) {
    if (tier === "lite_beta") {
      var lowPid = String(profileId || "").toLowerCase();
      var isArm64Lite = lowPid === "sr6110" || lowPid === "sr6211";
      var isPluginDaemonLite = lowPid === "e2633";
      return {
        tier: "lite_beta",
        can_plugin_rescue: true,
        can_ssh: true,
        can_manage_ssh_keys: true,
        ssh_authorized_keys_path: isPluginDaemonLite ? "/tmpapp/permanent/zteplus-lite/ssh/authorized_keys" : "/status/zteplus-lite/ssh/authorized_keys",
        can_install: true,
        install_product: isArm64Lite ? "zteplus-lite-arm64" : "zteplus-lite",
        lite_artifact_name: isArm64Lite ? "zteplus-lite-arm64.xz" : "zteplus-lite-arm5.xz",
        can_reset_panel_password: false,
        can_stock_tuning: false,
        can_lock_upgrade: true,
        can_restore_standard: true,
      };
    }
    if (tier === "full") {
      return {
        tier: "full",
        can_plugin_rescue: true,
        can_ssh: true,
        can_manage_ssh_keys: true,
        ssh_authorized_keys_path: "/Plugin/ssh32/dbd/authorized_keys",
        can_install: true,
        install_product: "zteplus",
        lite_artifact_name: "",
        can_reset_panel_password: true,
        can_stock_tuning: true,
        can_lock_upgrade: true,
        can_restore_standard: true,
      };
    }
    // Fail closed for tier1_config and any unrecognized tier string.
    return {
      tier: "tier1_config",
      can_ssh: false,
      can_manage_ssh_keys: false,
      ssh_authorized_keys_path: "",
      can_install: false,
      install_product: "",
      lite_artifact_name: "",
      can_reset_panel_password: false,
      can_stock_tuning: false,
      can_lock_upgrade: false,
      can_restore_standard: false,
    };
  }

  function normalizeCapabilities(raw) {
    if (!raw || typeof raw !== "object") {
      return defaultCapabilitiesForTier("tier1_config");
    }
    var tier = String(raw.tier || "tier1_config");
    var installProduct = String(raw.install_product || "");
    var liteName = String(raw.lite_artifact_name || "");
    if (!liteName && (installProduct === "zteplus-lite" || installProduct === "zteplus-lite-arm64")) {
      liteName = installProduct === "zteplus-lite-arm64" ? "zteplus-lite-arm64.xz" : "zteplus-lite-arm5.xz";
    }
    return {
      tier: tier,
      can_plugin_rescue: (tier === "full" || tier === "lite_beta") && !!raw.can_ssh,
      can_ssh: !!raw.can_ssh,
      can_manage_ssh_keys: !!raw.can_manage_ssh_keys,
      ssh_authorized_keys_path: String(raw.ssh_authorized_keys_path || ""),
      can_install: !!raw.can_install,
      install_product: installProduct,
      lite_artifact_name: liteName,
      can_reset_panel_password: !!raw.can_reset_panel_password,
      can_stock_tuning: !!raw.can_stock_tuning,
      can_lock_upgrade: !!raw.can_lock_upgrade,
      can_restore_standard: !!raw.can_restore_standard,
    };
  }

  function capabilityBlockedReason(caps) {
    if (caps && caps.tier === "unregistered") { return UNREGISTERED_BLOCKED_REASON; }
    return (caps && caps.tier === "lite_beta") ? LITE_BETA_BLOCKED_REASON : TIER1_BLOCKED_REASON;
  }

  function isLitePackagePath(p) {
    if (!p) { return false; }
    var base = String(p).replace(/^.*[\\/]/, "").toLowerCase();
    return base.indexOf("zteplus-lite") !== -1 || base.indexOf("zteplus_lite") !== -1;
  }

  function isLitePackageCompatibleWithCaps(p, caps) {
    if (!isLitePackagePath(p)) { return false; }
    var base = String(p).replace(/^.*[\\/]/, "").toLowerCase();
    if (isLiteARM64Product(caps)) {
      return base.indexOf("arm5") === -1;
    }
    return base.indexOf("arm64") === -1;
  }

  function selectedDropdownProfileID() {
    if ($("gateProfile") && $("gateProfile").value && $("gateProfile").value !== "auto") {
      return $("gateProfile").value;
    }
    return "";
  }

  function resolveEffectiveProfileMeta(data) {
    if (data && typeof data === "object" && data.profile_id) {
      var meta = findProfileMeta(data.profile_id);
      if (meta) { return meta; }
    }
    var selectedID = selectedDropdownProfileID();
    if (!selectedID && state.profile && state.profile.active_profile_id) {
      selectedID = state.profile.active_profile_id;
    }
    return selectedID ? findProfileMeta(selectedID) : null;
  }

  function resolveEffectiveCapabilities(data) {
    if (isUnregisteredAuto(data)) {
      return {
        tier: "unregistered",
        can_plugin_rescue: false,
        can_ssh: false,
        can_manage_ssh_keys: false,
        ssh_authorized_keys_path: "",
        can_install: false,
        install_product: "",
        lite_artifact_name: "",
        can_reset_panel_password: false,
        can_stock_tuning: false,
        can_lock_upgrade: false,
        can_restore_standard: false,
      };
    }
    if (data && typeof data === "object") {
      if (data.capabilities && typeof data.capabilities === "object") {
        return normalizeCapabilities(data.capabilities);
      }
      if (data.profile_id) {
        var dataMeta = findProfileMeta(data.profile_id);
        if (dataMeta && dataMeta.capabilities) {
          if (!data.support_tier || dataMeta.capabilities.tier === data.support_tier) {
            return normalizeCapabilities(dataMeta.capabilities);
          }
        }
      }
      if (data.support_tier) {
        return defaultCapabilitiesForTier(String(data.support_tier), data.profile_id);
      }
    }
    var selMeta = resolveEffectiveProfileMeta(null);
    if (selMeta && selMeta.capabilities) {
      return normalizeCapabilities(selMeta.capabilities);
    }
    if (selMeta && selMeta.support_tier) {
      return defaultCapabilitiesForTier(selMeta.support_tier, selMeta.id);
    }
    var rawSel = selectedDropdownProfileID();
    if (!rawSel && state.profile && state.profile.active_profile_id) {
      rawSel = state.profile.active_profile_id;
    }
    if (rawSel) {
      if (rawSel === "sr6001t" || rawSel === "e2631t") {
        return defaultCapabilitiesForTier("tier1_config", rawSel);
      }
      if (rawSel === "e2631" || rawSel === "e2633" || rawSel === "sr6105" || rawSel === "sr6110" || rawSel === "sr6211") {
        return defaultCapabilitiesForTier("lite_beta", rawSel);
      }
      if (rawSel === "be5100" || rawSel === "sr7011" || rawSel === "sr7110" || rawSel === "sr7115" || rawSel === "sr7310" || rawSel === "sr7410" || rawSel === "sr7420" || rawSel === "sr1010") {
        return defaultCapabilitiesForTier("full", rawSel);
      }
      // Unknown explicit profile ID fails closed conservatively.
      return defaultCapabilitiesForTier("tier1_config");
    }
    // Pure initial "auto" state before any inspect keeps full defaults intact.
    return defaultCapabilitiesForTier("full");
  }

  function isLiteBeta(data) {
    return resolveEffectiveCapabilities(data).tier === "lite_beta";
  }

  function isTier1ConfigOnly(data) {
    return resolveEffectiveCapabilities(data).tier === "tier1_config";
  }

  function syncWizardPkgUI() {
    var input = $("zteplusXz");
    var val = input ? input.value.trim() : "";
    var nameEl = $("wizard-pkg-name");
    var clearBtn = $("btn-wizard-clear-pkg");
    var pickBtn = $("btn-wizard-pick-pkg");
    var caps = resolveEffectiveCapabilities(state.lastInspect);
    if (nameEl) {
      if (val) {
        var base = val.replace(/^.*[\\/]/, "");
        nameEl.textContent = "本地包：" + base;
        nameEl.title = val;
      } else {
        nameEl.textContent = "来源：在线官方签名源";
        nameEl.title = "";
      }
    }
    if (clearBtn) {
      clearBtn.hidden = !val;
    }
    if (pickBtn) {
      pickBtn.setAttribute("data-purpose", litePickPurposeForCaps(caps));
    }
  }

  function syncPackageInputsForCapabilities(caps, forceAutoFill) {
    var product = (caps && caps.can_install && caps.install_product) ? caps.install_product : "";
    var isLite = isLiteProduct(caps);
    var switchedProduct = state.lastPackageProduct !== product;
    state.lastPackageProduct = product;

    var descEl = $("install-card-desc");
    if (descEl) {
      var liteDir = (caps && String(caps.ssh_authorized_keys_path || "").indexOf("/tmpapp/") === 0)
        ? "/tmpapp/permanent/zteplus-lite"
        : "/status/zteplus-lite";
      descEl.textContent = isLite
        ? "在 " + liteDir + " 隔离目录安装轻量增强控制台，不修改原厂系统分区。"
        : (caps && !caps.can_install
          ? capabilityBlockedReason(caps)
          : "在路由器扩展空间安装增强控制台，不修改原厂系统分区。");
    }
    var zteInput = $("zteplusXz");
    if (zteInput) {
      zteInput.placeholder = isLite
        ? (isLiteARM64Product(caps)
          ? "留空则在线获取 zteplus-lite-arm64.xz（勿选完整版 zteplus.xz 或 ARMv5 版）"
          : "留空则在线获取 zteplus-lite-arm5.xz（勿选 ARM64 的 zteplus.xz）")
        : "留空则在线获取";
    }

    var d = state.discovered;

    if (!caps || !caps.can_install) {
      if (zteInput && zteInput.value.trim()) { zteInput.value = ""; }
      syncWizardPkgUI();
      return;
    }

    var clearedMismatch = false;
    if (isLite) {
      if (zteInput && zteInput.value.trim() && !isLitePackageCompatibleWithCaps(zteInput.value.trim(), caps)) {
        zteInput.value = "";
        clearedMismatch = true;
      }
      var defaultLite = defaultLitePackageForCaps(d, caps);
      if (zteInput && !zteInput.value.trim() && defaultLite && (forceAutoFill || switchedProduct || clearedMismatch)) {
        zteInput.value = defaultLite;
      }
    } else {
      if (zteInput && zteInput.value.trim() && isLitePackagePath(zteInput.value.trim())) {
        zteInput.value = "";
        clearedMismatch = true;
      }
      if (zteInput && !zteInput.value.trim() && d && d.default_zteplus_xz && (forceAutoFill || switchedProduct || clearedMismatch)) {
        zteInput.value = d.default_zteplus_xz;
      }
    }
    syncWizardPkgUI();
  }

  function applyTier1ControlState(data) {
    var effectiveData = data !== undefined ? data : state.lastInspect;
    var caps = resolveEffectiveCapabilities(effectiveData);
    var tier1ConfigOnly = caps.tier === "tier1_config";
    var reason = capabilityBlockedReason(caps);

    CAPABILITY_CONTROLS.forEach(function (entry) {
      var allowed = !!caps[entry.cap] && (!entry.alsoCap || !!caps[entry.alsoCap]);
      var els = document.querySelectorAll(entry.sel);
      for (var i = 0; i < els.length; i++) {
        var el = els[i];
        if (!allowed) {
          el.disabled = true;
          el.title = reason;
        } else {
          if (!state.busy) {
            el.disabled = false;
          }
          el.title = "";
        }
      }
    });

    var authDetails = $("ssh-authkeys-details");
    if (authDetails) {
      authDetails.hidden = !caps.can_manage_ssh_keys;
      if (!caps.can_manage_ssh_keys) {
        authDetails.open = false;
        authDetails.setAttribute("aria-disabled", "true");
        var authList = $("authkeys-list");
        if (authList) {
          authList.textContent = "";
          var disabledLi = document.createElement("li");
          disabledLi.className = "muted";
          disabledLi.textContent = reason;
          authList.appendChild(disabledLi);
        }
      } else {
        authDetails.removeAttribute("aria-disabled");
      }
    }
    var writeSshCfgBtn = $("btn-write-ssh-cfg");
    if (writeSshCfgBtn) {
      writeSshCfgBtn.hidden = isSandboxStorage() || !caps.can_manage_ssh_keys;
    }

    var ztePresent = !!(effectiveData && effectiveData.zteplus && (effectiveData.zteplus.installed || effectiveData.zteplus.console_open));
    var quickPwBtn = $("btn-quick-panel-pw");
    if (quickPwBtn) {
      quickPwBtn.hidden = !ztePresent || !caps.can_reset_panel_password;
    }
    var quickStockBtn = $("btn-quick-stock-tuning");
    if (quickStockBtn) {
      quickStockBtn.hidden = true;
    }
    var rescueBanner = $("stock-tuning-rescue-banner");
    if (rescueBanner && !caps.can_stock_tuning) {
      rescueBanner.hidden = true;
    }
    var cardStockTuning = $("card-stock-tuning");
    if (cardStockTuning && !caps.can_stock_tuning) {
      cardStockTuning.hidden = true;
    }

    syncPackageInputsForCapabilities(caps, false);
    updatePresetHints(caps);

    syncSmartDisabledStates(effectiveData, caps);

    var hostKeyChanged = !!(effectiveData && effectiveData.ssh && effectiveData.ssh.host_key_changed);
    if (hostKeyChanged) {
      ["btn-quick-full", "btn-quick-ssh", "btn-install", "btn-ssh"].forEach(function (bid) {
        var btn = $(bid);
        if (btn) {
          btn.disabled = true;
          btn.title = "请先点击上方「信任新主机指纹」";
        }
      });
    }

    var restoreDetails = $("restore-config-details");
    if (restoreDetails && tier1ConfigOnly) {
      restoreDetails.open = true;
    }
    var delPreSSH = $("deletePreExistingSSH");
    if (delPreSSH) {
      var delWrap = delPreSSH.closest("label");
      if (delWrap) {
        delWrap.hidden = tier1ConfigOnly;
      }
      if (tier1ConfigOnly) {
        delPreSSH.checked = false;
      }
    }
    var restoreCfg = $("restoreConfig");
    if (restoreCfg) {
      if (restoreCfg.dataset.defaultPlaceholder === undefined) {
        restoreCfg.dataset.defaultPlaceholder = restoreCfg.placeholder || "";
      }
      restoreCfg.placeholder = tier1ConfigOnly
        ? "请选择纯净原厂 config.bin 备份（该机型必填）"
        : restoreCfg.dataset.defaultPlaceholder;
    }
  }

  function syncSmartDisabledStates(data, capsOverride) {
    var d = data !== undefined ? data : state.lastInspect;
    var caps = capsOverride || resolveEffectiveCapabilities(d);
    var loggedIn = !!(d && (d.web_ok || (d.ssh && d.ssh.authenticated)));
    var sshOpen = !!(d && d.ssh && d.ssh.open);
    var sshAuthed = !!(d && d.ssh && d.ssh.authenticated);
    var zteInstalled = !!(d && d.zteplus && d.zteplus.installed);
    var zteRunning = !!(d && d.zteplus && d.zteplus.console_open);
    var telnetKnown = loggedIn && !!(
      (d && d.telnet && typeof d.telnet.enabled === "boolean") ||
      (d && Array.isArray(d.ports) && d.ports.some(function (p) { return p.port === 23; }))
    );
    var telnetOpen = !!(d && d.telnet && d.telnet.enabled);
    var restoreCfgVal = $("restoreConfig") ? $("restoreConfig").value.trim() : "";
    var switches = (d && Array.isArray(d.upgrade_switches)) ? d.upgrade_switches : [];
    var upgradeAllLocked = upgradeSwitchesComplete(switches, d) && switches.every(function (sw) { return sw.value === "0"; });

    var stdBtns = document.querySelectorAll('button[data-action="restore-standard"]');
    var liteBeta = isLiteBeta(d);
    var liteMount = flashMountForInspect(d);
    var liteDir = isPluginDaemonLiteInspect(d) ? "/tmpapp/permanent/zteplus-lite" : "/status/zteplus-lite";
    var panelDefAbsent = loggedIn && !zteInstalled && !zteRunning && (liteBeta ? sshAuthed : (sshAuthed || !sshOpen));
    for (var s = 0; s < stdBtns.length; s++) {
      var sb = stdBtns[s];
      if (!caps.can_restore_standard) {
        sb.disabled = true;
      } else if (panelDefAbsent) {
        sb.disabled = true;
        sb.textContent = "仅卸载面板（未安装）";
        sb.title = "当前未检测到已安装的 ZTEPlus 面板";
      } else if (liteBeta && !sshAuthed && !zteInstalled && !zteRunning) {
        sb.textContent = "仅卸载面板（清理残留）";
        sb.disabled = !!state.busy;
        sb.title = "未通过 SSH 读取 " + liteMount + "，若面板崩溃或重装提示空间不足可点此清理 " + liteDir;
      } else {
        sb.textContent = "仅卸载面板（免重启）";
        sb.disabled = !!state.busy;
        sb.title = "";
      }
    }

    var backupBtn = $("btn-backup");
    if (backupBtn) {
      if (caps.tier === "unregistered") {
        backupBtn.disabled = true;
        backupBtn.title = UNREGISTERED_BLOCKED_REASON;
      } else if (!state.busy) {
        backupBtn.disabled = false;
        backupBtn.title = "";
      }
    }

    var fullBtns = document.querySelectorAll('button[data-action="restore-full"]');
    var cleanStock = loggedIn && !zteInstalled && !zteRunning && !sshOpen && !sshAuthed && !telnetOpen;
    for (var f = 0; f < fullBtns.length; f++) {
      var fb = fullBtns[f];
      if (caps.tier === "unregistered") {
        fb.disabled = true;
        fb.textContent = "彻底恢复原厂（会重启）";
        fb.title = UNREGISTERED_BLOCKED_REASON;
      } else if (cleanStock && !restoreCfgVal) {
        fb.disabled = true;
        fb.textContent = "彻底恢复原厂（当前已是原厂）";
        fb.title = "当前已是原厂状态；如需导入旧备份，请展开上方选择文件";
      } else {
        fb.textContent = "彻底恢复原厂（会重启）";
        fb.disabled = !!state.busy;
        fb.title = "";
      }
    }

    var telnetOnBtn = $("btn-telnet-on");
    var telnetOffBtn = $("btn-telnet-off");
    if (telnetOnBtn) {
      if (caps.tier === "unregistered") {
        telnetOnBtn.disabled = true;
        telnetOnBtn.title = UNREGISTERED_BLOCKED_REASON;
      } else if (telnetKnown && telnetOpen) {
        telnetOnBtn.disabled = true;
        telnetOnBtn.title = "Telnet 当前已开启";
      } else {
        telnetOnBtn.disabled = !!state.busy;
        telnetOnBtn.title = "";
      }
    }
    if (telnetOffBtn) {
      if (caps.tier === "unregistered") {
        telnetOffBtn.disabled = true;
        telnetOffBtn.title = UNREGISTERED_BLOCKED_REASON;
      } else if (telnetKnown && !telnetOpen) {
        telnetOffBtn.disabled = true;
        telnetOffBtn.title = "Telnet 当前已关闭";
      } else {
        telnetOffBtn.disabled = !!state.busy;
        telnetOffBtn.title = "";
      }
    }

    var upgBtn = $("btn-lock-upgrade");
    if (upgBtn && caps.can_lock_upgrade) {
      if (upgradeAllLocked) {
        upgBtn.disabled = true;
        upgBtn.textContent = "已全部关闭";
        upgBtn.title = "原厂自动升级开关已全部关闭";
      } else if (!state.busy) {
        upgBtn.disabled = false;
        upgBtn.textContent = "关闭原厂自动升级";
        upgBtn.title = "";
      }
    }
  }

  function upgradeSwitchesComplete(switches, data) {
    var required = isPluginDaemonLiteInspect(data)
      ? ["CloudServer.AutoUpgrade", "CloudServer.ScheduledUpgrade", "CloudServer.RandomUpgrade", "Upgrade.UpgradeUserCfgEn"]
      : ["CloudServer.AutoUpgrade", "CloudServer.ScheduledUpgrade", "TimeUpgrade.TimerSwitch", "Upgrade.UpgradeUserCfgEn"];
    return required.every(function (key) {
      return switches.some(function (sw) { return sw.table + "." + sw.field === key && typeof sw.value === "string" && sw.value !== ""; });
    });
  }

  function updateGuide(data) {
    var box = $("guide");
    var pill = $("guide-pill");
    var title = $("guide-title");
    var text = $("guide-text");
    $("preset-full").classList.remove("recommended");
    $("preset-ssh").classList.remove("recommended");

    if (!data) { return; }

    var sshOpen = !!(data.ssh && data.ssh.open);
    var sshAuthed = !!(data.ssh && data.ssh.authenticated);
    var zteRunning = !!(data.zteplus && data.zteplus.console_open);
    var zteInstalled = !!(data.zteplus && data.zteplus.installed);
    var ztePresent = !!(zteRunning || zteInstalled);
    var host = data.host || $("gateHost").value.trim() || "192.168.5.1";
    var tier1ConfigOnly = isTier1ConfigOnly(data);
    var liteBeta = isLiteBeta(data);
    applyTier1ControlState(data);

    if (liteBeta) {
      $("btn-quick-full").textContent = ztePresent ? "保留配置修复轻量版" : "安装轻量增强版（Beta）";
      if ($("btn-install")) {
        $("btn-install").textContent = ztePresent ? "保留配置修复轻量版" : "安装 ZTEPlus-Lite（Beta）";
      }
      $("btn-quick-ssh").textContent = sshAuthed ? "重新固化 SSH" : "仅开启 SSH（Beta）";
    } else {
      $("btn-quick-full").textContent = ztePresent ? "保留配置修复 ZTEPlus" : "开始一键安装";
      if ($("btn-install")) {
        $("btn-install").textContent = ztePresent ? "保留配置修复 ZTEPlus" : "安装 ZTEPlus";
      }
      $("btn-quick-ssh").textContent = sshAuthed ? "重新固化 SSH" : "仅开启 SSH";
    }
    if ($("quick-reset-config-wrap")) {
      $("quick-reset-config-wrap").hidden = !ztePresent;
      if (!ztePresent && $("quickResetConfig")) { $("quickResetConfig").checked = false; }
    }
    if ($("install-reset-config-wrap")) {
      $("install-reset-config-wrap").hidden = !ztePresent;
      if (!ztePresent && $("resetConfig")) { $("resetConfig").checked = false; }
    }

    var presetConsole = $("btn-preset-console");
    if (presetConsole) {
      presetConsole.hidden = !zteRunning;
      if (zteRunning) { presetConsole.href = consoleURL(host); }
    }
    var guideStar = $("guide-star-link");
    if (guideStar) {
      var guideGhUrl = (state.about && state.about.github_url) || "";
      guideStar.hidden = !(guideGhUrl && zteRunning && sshAuthed && !tier1ConfigOnly && data.web_ok !== false);
      if (guideGhUrl) { guideStar.href = guideGhUrl; }
    }

    if (data.web_ok === false && !sshAuthed) {
      box.hidden = false;
      box.className = "guide warn";
      pill.textContent = "待核对";
      title.textContent = "尚未登录原厂管理页或 SSH";
      text.textContent = "请核对设备、管理地址和登录信息后再检测。端口状态不能证明设备已恢复原厂。";
      return;
    }

    if (isUnregisteredAuto(data)) {
      box.hidden = false;
      box.className = "guide warn";
      pill.textContent = "未登记机型";
      title.textContent = data.model ? ("当前设备「" + data.model + "」暂未登记适配") : "当前设备暂未登记适配";
      text.textContent = "自动识别已停止套用默认机型，避免误写配置。可点击顶部「排障报告」导出脱敏信息提交适配；熟悉硬件且确认同平台的玩家，可在连接页「高级选项 → 路由器机型档案」手动指定固定机型后自担风险尝试。";
      return;
    }

    if (isUnregisteredPinned(data)) {
      var pinnedMeta = findProfileMeta(data.profile_id);
      var pinnedLabel = (pinnedMeta && pinnedMeta.display_name) ? pinnedMeta.display_name : data.profile_id;
      box.hidden = false;
      box.className = "guide warn";
      pill.textContent = "强行套用（风险自负）";
      title.textContent = "正在强行套用 " + pinnedLabel;
      text.textContent = "设备上报型号「" + (data.model || "未知") + "」未登记在该档案范围内。工具箱写入前仍会强制校验原厂 config.bin 解码与往返冷备，但不同机型的分区、内存与自启机制可能不兼容，继续操作需自行承担风险。";
      return;
    }

    if (tier1ConfigOnly) {
      box.hidden = false;
      box.className = "guide warn";
      pill.textContent = "基础模式";
      title.textContent = "该机型仅支持基础模式";
      text.textContent = "检测到本机型暂不支持扩展空间与自启平台，可使用原厂配置备份校验、开关局域网 Telnet 及导入备份还原；不支持固化持久 SSH 或安装 ZTEPlus 控制台。";
      return;
    }

    if (liteBeta) {
      var liteCaps = resolveEffectiveCapabilities(data);
      box.hidden = false;
      box.className = "guide info";
      pill.textContent = "Beta · 轻量增强";
      title.textContent = zteRunning
        ? "ZTEPlus-Lite（Beta）运行中，SSH 已就绪"
        : (sshAuthed ? "Lite SSH 已就绪（可选安装轻量面板）" : "支持 ZTEPlus-Lite（Beta）轻量增强");
      text.textContent = isLiteARM64Product(liteCaps)
        ? "已适配 ARM64 轻量版（ZTEPlus-Lite ARM64 Beta）：包含持久公钥 SSH、加密 DoT DNS、通用域名过滤、IPv6 防逃逸、自定义 Hosts、WOL、单槽扩展插件/在线脚本与可选停用原厂 UU 插件。受内存与 /status 空间限制，不含 AI 原厂调优。"
        : (isPluginDaemonLiteInspect(data)
          ? "已适配 E2633 轻量增强（ZTEPlus-Lite Beta）：包含持久公钥 SSH、加密 DoT/DoH DNS、通用域名过滤、IPv6 防逃逸、自定义 Hosts、WOL 与单槽扩展插件，存储于 /tmpapp/permanent/zteplus-lite 并经 /tmpapp/net/pluginDaemon 自启。受 32 位软浮点与内存限制，不含 AI MCP 与原厂调优。"
          : "已适配 E2631 轻量版：包含持久公钥 SSH、加密 DoT DNS、通用域名过滤、IPv6 防逃逸、自定义 Hosts、WOL、单槽扩展插件/在线脚本与可选停用原厂 UU 插件。受内存限制，不含 AI 原厂调优。");
      if (!zteRunning) {
        $("preset-full").classList.add("recommended");
      }
      return;
    }

    if (sshOpen && !sshAuthed) {
      // The contextual #ssh-key-banner above already shows the amber prompt and key picker;
      // hide #guide here to avoid duplicating the same warning twice.
      box.hidden = true;
      return;
    }
    box.hidden = false;

    if (zteRunning && sshAuthed) {
      box.className = "guide ok";
      pill.textContent = "运行中";
      title.textContent = "ZTEPlus 控制台正在运行，SSH 已就绪";
      text.textContent = "现在可以直接打开控制台管理网络；需要重置 ZTEPlus 面板密码、备份或恢复原厂时可随时操作。";
      return;
    }

    if (sshAuthed && !zteRunning) {
      box.className = "guide info";
      pill.textContent = "SSH 已就绪";
      title.textContent = "SSH 已就绪（未安装面板）";
      text.textContent = "如果你只需要 SSH，当前已可直接使用；如需图形化管理面板，点击左侧「开始一键安装」即可。";
      $("preset-full").classList.add("recommended");
      return;
    }

    box.className = "guide info";
    pill.textContent = "原厂状态";
    title.textContent = "当前为原厂状态";
    text.textContent = "推荐点击左侧「开始一键安装」一步配好；如果只需要 SSH 命令行管理，点击右侧「仅开启 SSH」。";
    $("preset-full").classList.add("recommended");
  }

  function needsReview(kind) {
    return kind !== "backup" && kind.indexOf("plugins-") !== 0;
  }

  var autoRecheckTimer = null;
  var autoRecheckAttempts = 0;
  var autoRecheckInFlight = false;
  var autoRecheckBaseAdvice = "";
  var AUTO_RECHECK_MAX = 28;
  var AUTO_RECHECK_INTERVAL_MS = 4500;

  function stopAutoRecheck() {
    if (autoRecheckTimer) {
      if (typeof clearTimeout === "function") { clearTimeout(autoRecheckTimer); }
      autoRecheckTimer = null;
    }
    autoRecheckAttempts = 0;
    autoRecheckBaseAdvice = "";
    if (typeof syncMobileProgress === "function") { syncMobileProgress(); }
  }

  function lastInspectLoggedIn() {
    var d = state.lastInspect;
    return !!(d && (d.web_ok || (d.ssh && d.ssh.authenticated)));
  }

  function updateAutoRecheckAdvice(suffix, dockTitle) {
    var el = $("reconnect-advice");
    if (el && state.reconnect && state.reconnect.pending) {
      var base = autoRecheckBaseAdvice || state.reconnect.advice || "";
      el.textContent = suffix ? (base + " " + suffix) : base;
    }
    if (typeof syncMobileProgress === "function" && dockTitle) {
      syncMobileProgress({ tone: "warn", title: dockTitle });
    }
  }

  function scheduleAutoRecheck(delayMs, ignoreStaleInspect) {
    if (autoRecheckTimer || !state.connected || !state.reconnect || !state.reconnect.pending) { return; }
    if (!ignoreStaleInspect && lastInspectLoggedIn()) { stopAutoRecheck(); return; }
    if (autoRecheckAttempts >= AUTO_RECHECK_MAX) {
      updateAutoRecheckAdvice(
        "自动重试已结束，请确认已连回路由器 Wi-Fi 并关闭 VPN/TUN 后点击「重新检测」。",
        "自动重试已结束，请点击重新检测"
      );
      return;
    }
    if (typeof document === "undefined" || document.hidden || typeof setTimeout !== "function") { return; }
    var wait = typeof delayMs === "number" ? delayMs : AUTO_RECHECK_INTERVAL_MS;
    autoRecheckTimer = setTimeout(function () {
      autoRecheckTimer = null;
      if (!state.connected || !state.reconnect || !state.reconnect.pending || (!ignoreStaleInspect && lastInspectLoggedIn())) {
        stopAutoRecheck();
        return;
      }
      if (typeof document === "undefined" || document.hidden || typeof setTimeout !== "function") { return; }
      if (state.busy || autoRecheckInFlight) {
        scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, ignoreStaleInspect);
        return;
      }
      var prevAttempts = autoRecheckAttempts;
      autoRecheckAttempts++;
      autoRecheckInFlight = true;
      var dockLabel = "等待设备重新上线并自动检测 (" + autoRecheckAttempts + "/" + AUTO_RECHECK_MAX + ")…";
      updateAutoRecheckAdvice("（" + dockLabel + "）", dockLabel);
      post("/api/inspect", { quiet: true }).then(function (res) {
        autoRecheckInFlight = false;
        if (!state.connected || !state.reconnect || !state.reconnect.pending) {
          stopAutoRecheck();
          return;
        }
        if (res && !res.ok) {
          var errTxt = String(res.error || "");
          var isBusyResp = res.httpStatus === 409 || /busy/i.test(errTxt) || errTxt.indexOf("已有任务") !== -1;
          if (isBusyResp) {
            autoRecheckAttempts = prevAttempts;
            scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, ignoreStaleInspect);
            return;
          }
        }
        if (res && res.ok && res.data) {
          var okLogin = !!(res.data.web_ok || (res.data.ssh && res.data.ssh.authenticated));
          if (okLogin) {
            stopAutoRecheck();
            renderStatus(res.data, res.reconnect);
            checkForUpdatesQuiet("inspect");
            setPercent(100);
            if (state.reconnect) {
              setRunBadge("请核对检测结果", "warn");
              appendLog("设备已恢复在线，已自动重新检测，请核对当前状态。");
            } else {
              state.lastRunActive = false;
              setRunBadge("检测完成", "ok");
              appendLog("设备已恢复在线，已自动重新检测完成。");
            }
            return;
          }
          renderStatus(res.data, res.reconnect);
        }
        scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, false);
      }).catch(function () {
        autoRecheckInFlight = false;
        scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, ignoreStaleInspect);
      });
    }, wait);
    if (typeof syncMobileProgress === "function") { syncMobileProgress(); }
  }

  function handleAppForegroundResume() {
    if (!state.connected) { return; }
    if (state.reconnect && state.reconnect.pending && (state.reconnect.autoRecheck || !lastInspectLoggedIn())) {
      scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, !!state.reconnect.autoRecheck);
      return;
    }
    // Both WKWebView and the native shell can report the same resume.
    // Refresh the public version only, without replaying a device login.
    if (state.busy || state.connecting || Date.now() - state.lastUpdateAttemptAt < 15000) { return; }
    checkForUpdatesQuiet();
  }

  if (typeof window !== "undefined") {
    window.__zteplusOnAppActive = handleAppForegroundResume;
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        handleAppForegroundResume();
      }
    });
  }

  function renderReconnect(review) {
    state.reconnect = review || null;
    var box = $("reconnect");
    box.hidden = !review;
    if (!review) {
      stopAutoRecheck();
      return;
    }
    $("reconnect-title").textContent = review.title;
    $("reconnect-identity").textContent = review.identity || "";
    $("reconnect-advice").textContent = review.advice;
    var stepList = review.steps || [];
    var steps = $("reconnect-steps");
    steps.textContent = "";
    stepList.forEach(function (text) {
      var item = document.createElement("li");
      item.textContent = text;
      steps.appendChild(item);
    });
    var details = $("reconnect-details");
    if (details) {
      details.hidden = stepList.length === 0;
      details.open = stepList.length > 0 && String(review.identity || "").indexOf("不一致") !== -1;
    }
    $("btn-reconnect-close").hidden = !review.pending || !review.receipt;
    $("btn-reconnect-next").hidden = review.next !== "backup" && (review.next !== "install" || review.pending);
    $("btn-reconnect-next").textContent = review.next === "install" ? "前往面板安装设置" : "前往备份配置";
    if (review.pending) { $("guide").hidden = true; }
    if (review.pending && state.connected && (review.autoRecheck || !lastInspectLoggedIn())) {
      autoRecheckBaseAdvice = review.advice || "";
      if (!autoRecheckTimer && !autoRecheckInFlight && autoRecheckAttempts < AUTO_RECHECK_MAX) {
        scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, !!review.autoRecheck);
      } else if (autoRecheckAttempts > 0 && autoRecheckAttempts < AUTO_RECHECK_MAX) {
        var dockLabel = "等待设备重新上线并自动检测 (" + autoRecheckAttempts + "/" + AUTO_RECHECK_MAX + ")…";
        updateAutoRecheckAdvice("（" + dockLabel + "）", dockLabel);
      }
    } else {
      stopAutoRecheck();
    }
  }

  function closeReconnect() {
    var review = state.reconnect;
    if (!review || !review.receipt || state.busy) { return; }
    setBusy(true);
    return post("/api/reconnect/close", { receipt: review.receipt }).then(function (res) {
      if (!res.ok) { throw new Error(res.error || "回执已失效，请重新检测"); }
      if (review.next) {
        review.pending = false;
        review.receipt = "";
        review.title = "已确认，可继续下一步";
        renderReconnect(review);
      } else {
        renderReconnect(null);
      }
      updateGuide(state.lastInspect);
      setRunBadge("就绪", "neutral");
      appendLog("已确认当前状态，可继续操作。");
    }).catch(function (err) {
      setRunBadge("请重新检测", "warn");
      appendLog(err.message);
    }).then(function () { setBusy(false); });
  }

  function openRemainingStep() {
    var review = state.reconnect;
    if (state.busy || !review) { return; }
    var target;
    if (review.next === "backup") {
      target = $("btn-backup-current");
    } else if (review.next === "install" && !review.pending) {
      // Navigation only. Do not repair SSH, replace keys or reset the panel
      // as a side effect of resuming the remaining hand-picked step.
      $("autoSsh").checked = false;
      $("forceKey").checked = false;
      $("resetConfig").checked = false;
      target = $("btn-install");
    }
    if (target) {
      if (typeof setMobileTab === "function") { setMobileTab("home", false); }
      switchMode("advanced");
      target.focus();
      target.scrollIntoView({ block: "center" });
    }
  }

  function renderStatus(data, review) {
    // A completed probe is not a successful login. Stored config facts are
    // not live observations, particularly after the phone changes networks.
    var loggedIn = data.web_ok || (data.ssh && data.ssh.authenticated);
    var unreachable = !loggedIn && !(data.ports || []).some(function (p) { return p.open; });
    if (loggedIn) { $("network-change").hidden = true; }
    if (!loggedIn && !review && state.reconnect && state.reconnect.pending) {
      review = { pending: true, title: "设备身份待核对", advice: "尚未登录，请确认管理地址和设备身份后再检测。" };
    }
    if (unreachable) {
      // Keep the selected package family, not the probe's default profile.
      data = { web_ok: false, support_tier: state.lastInspect && state.lastInspect.support_tier,
        network_hints: data.network_hints, warnings: data.warnings };
      review = {
        pending: true,
        title: "设备暂未连通，当前状态未知",
        steps: review && review.advice ? [review.advice] : [],
        advice: "请连回原路由器的 Wi-Fi，确认管理地址后再点「重新检测」。顶部「离线恢复与说明」在断网时也能打开。"
      };
    }
    state.lastInspect = data;
    syncEnvStamps();
    var box = $("status");
    box.textContent = "";
    box.hidden = false;

    var telnetOpen = !!(data.telnet && data.telnet.enabled);
    var sshOpen = !!(data.ssh && data.ssh.open);
    var sshAuthed = !!(data.ssh && data.ssh.authenticated);
    var hostKeyChanged = !!(data.ssh && data.ssh.host_key_changed);
    var zteRunning = !!(data.zteplus && data.zteplus.console_open);
    var zteInstalled = !!(data.zteplus && data.zteplus.installed);

    var profilePill = $("profile-pill");
    var profMeta = findProfileMeta(data.profile_id);
    if (profilePill) {
      if (isUnregisteredAuto(data)) {
        profilePill.className = "tag warn";
        profilePill.textContent = data.model ? ("未登记机型 · " + data.model) : "未登记机型";
        profilePill.title = "当前设备型号尚未登记适配，自动识别未套用其他机型档案";
        profilePill.hidden = false;
      } else if (isUnregisteredPinned(data)) {
        var forcedLabel = (profMeta && profMeta.display_name) ? profMeta.display_name : data.profile_id;
        profilePill.className = "tag warn";
        profilePill.textContent = "未登记机型 · 强行套用 " + forcedLabel;
        profilePill.title = "已手动固定档案 " + data.profile_id + " 强行尝试（风险自负）";
        profilePill.hidden = false;
      } else if (data.profile_id) {
        var pinned = !!(state.profile && state.profile.profile_pinned);
        var profLabel = (profMeta && profMeta.display_name) ? profMeta.display_name : data.profile_id;
        profilePill.className = "tag info";
        profilePill.textContent = profLabel + " · " + (pinned ? "手动" : "自动识别");
        profilePill.title = "当前机型档案：" + data.profile_id + (profMeta && profMeta.firmware_min ? ("（最低支持固件 " + profMeta.firmware_min + "）") : "");
        profilePill.hidden = false;
      } else {
        profilePill.hidden = true;
      }
    }

    var st = data.stock_tuning || null;
    var baselineCount = (st && typeof st.baseline_count === "number") ? st.baseline_count : 0;
    var effCaps = resolveEffectiveCapabilities(data);

    // Home-screen Trouble-Only Rescue Banner:
    // NEVER show when :9099 is online; ONLY show when :9099 is down, SSH is authenticated,
    // and recorded AI stock modifications exist.
    var rescueBanner = $("stock-tuning-rescue-banner");
    var rescueItems = $("stock-tuning-rescue-items");
    var rescueDesc = $("stock-tuning-rescue-desc");
    if (rescueBanner) {
      var showRescueBanner = effCaps.can_stock_tuning && !zteRunning && sshAuthed && !!st && baselineCount > 0;
      rescueBanner.hidden = !showRescueBanner;
      if (showRescueBanner) {
        if (rescueDesc) {
          rescueDesc.textContent = st.journal_source === "local_mirror"
            ? "检测到 ZTEPlus 控制台（:9099）当前无法访问，但 SSH 应急恢复通道仍在线。已从本机备份记录读取到 AI 曾修改过以下原厂设置，可一键撤销恢复："
            : "检测到 ZTEPlus 控制台（:9099）当前无法访问，但 SSH 应急恢复通道仍在线。记录显示 AI 曾修改过以下原厂设置，可一键撤销恢复：";
        }
        if (rescueItems) {
          rescueItems.textContent = "";
          var areaList = (Array.isArray(st.changed_items) && st.changed_items.length)
            ? st.changed_items
            : ["已记录 " + baselineCount + " 项原厂修改"];
          areaList.forEach(function (label) {
            var tag = document.createElement("span");
            tag.className = "tag warn";
            tag.textContent = label;
            rescueItems.appendChild(tag);
          });
        }
      }
    }

    var cardStockTuning = $("card-stock-tuning");
    if (cardStockTuning) {
      cardStockTuning.hidden = !(effCaps.can_stock_tuning && sshAuthed && !!st && baselineCount > 0);
    }

    var stockTuningTag = $("stock-tuning-tag");
    if (stockTuningTag) {
      if (sshAuthed && baselineCount > 0) {
        stockTuningTag.textContent = "可撤销 " + baselineCount + " 项";
        stockTuningTag.className = "tag warn";
      } else if (sshAuthed) {
        stockTuningTag.textContent = "SSH 就绪";
        stockTuningTag.className = "tag info";
      } else if (unreachable) {
        stockTuningTag.textContent = "待重连";
        stockTuningTag.className = "tag neutral";
      } else {
        stockTuningTag.textContent = "需先开启 SSH";
        stockTuningTag.className = "tag neutral";
      }
    }

    var stockStatusNote = $("stock-tuning-status-note");
    if (stockStatusNote) {
      if (sshAuthed && baselineCount > 0) {
        var srcText = st.journal_source === "local_mirror" ? "记录来源：本机备份记录" : "记录来源：路由器";
        stockStatusNote.textContent = "检测到 " + baselineCount + " 项可撤销的 AI 原厂修改（" + srcText + "）。";
        stockStatusNote.className = "stock-tuning-status-note warn";
        stockStatusNote.hidden = false;
      } else {
        stockStatusNote.hidden = true;
        stockStatusNote.textContent = "";
      }
    }

    var telnetPill = $("telnet-pill");
    if (telnetPill) {
      telnetPill.hidden = unreachable;
      telnetPill.textContent = telnetOpen ? "Telnet 已开启 (:23)" : "Telnet 已关闭";
      telnetPill.className = "tag " + (telnetOpen ? "warn" : "ok");
    }
    var telnetCardTag = $("telnet-card-tag");
    if (telnetCardTag) {
      telnetCardTag.textContent = unreachable ? "待重连" : (telnetOpen ? "已开启 (:23)" : "已关闭");
      telnetCardTag.className = "tag " + (unreachable ? "neutral" : (telnetOpen ? "warn" : "ok"));
    }
    var telnetCardDesc = $("telnet-card-desc");
    if (telnetCardDesc) {
      if (unreachable) {
        telnetCardDesc.textContent = "设备暂未连通，无法核对 Telnet 状态。";
      } else if (telnetOpen) {
        telnetCardDesc.textContent = "当前局域网 Telnet（23 端口）已开启；可随时免重启直接点击「关闭 Telnet」收口，不会断网。";
      } else if (sshAuthed) {
        telnetCardDesc.textContent = "当前局域网 Telnet（23 端口）已关闭；因 SSH 已连接，开关 Telnet 均可免重启即时生效。";
      } else {
        telnetCardDesc.textContent = "当前局域网 Telnet（23 端口）已关闭；无 SSH 时首次开启需写入配置并重启路由器（断网约 1–2 分钟）。";
      }
    }

    var needsUnlockReboot = !sshAuthed && !telnetOpen;
    var impactText = needsUnlockReboot
      ? "⚠ 首次解锁将自动重启路由器一次（断网/断 Wi-Fi 约 1–2 分钟，期间请勿断电）"
      : "✓ 管理通道已就绪，本次操作无需重启路由器（不会断网）";
    var impactCls = "impact-note " + (needsUnlockReboot ? "warn" : "ok");
    if (unreachable) { impactText = "请先连回原设备并重新检测。"; }
    if ($("preset-full-impact")) {
      $("preset-full-impact").textContent = impactText;
      $("preset-full-impact").className = impactCls;
    }
    if ($("preset-ssh-impact")) {
      $("preset-ssh-impact").textContent = impactText;
      $("preset-ssh-impact").className = impactCls;
    }

    var sshLabel = sshAuthed
      ? ("已连接 (" + (data.ssh.user || "root") + ")")
      : (hostKeyChanged ? "主机指纹已变更" : (sshOpen ? "已开启 · 需选私钥" : "未开启"));
    var sshCls = sshAuthed ? "ok" : ((sshOpen || hostKeyChanged) ? "warn" : "muted-v");

    var openSwitches = 0;
    var totalSwitches = Array.isArray(data.upgrade_switches) ? data.upgrade_switches.length : 0;
    if (totalSwitches > 0) {
      for (var i = 0; i < totalSwitches; i++) {
        if (data.upgrade_switches[i].value !== "0") { openSwitches++; }
      }
    }
    var incomplete = totalSwitches > 0 && !upgradeSwitchesComplete(data.upgrade_switches, data);
    var upgLabel = incomplete ? "读取不完整" : totalSwitches === 0
      ? (sshAuthed ? "未读取" : "需 SSH 检测")
      : (openSwitches === 0 ? ("已全部关闭 (" + totalSwitches + "/" + totalSwitches + ")") : ("开启 (" + openSwitches + "/" + totalSwitches + " 项)"));
    var upgCls = incomplete ? "warn" : totalSwitches === 0 ? "muted-v" : (openSwitches === 0 ? "ok" : "warn");

    var upgTag = $("upgrade-status-tag");
    if (upgTag) {
      upgTag.textContent = upgLabel;
      upgTag.className = "tag " + (upgCls === "ok" ? "ok" : (upgCls === "warn" ? "warn" : "neutral"));
    }
    var sshUpgPill = $("ssh-upgrade-pill");
    if (sshUpgPill) {
      sshUpgPill.textContent = incomplete ? "读取不完整" : totalSwitches === 0
        ? (sshAuthed ? "未读取" : "需 SSH 检测")
        : (openSwitches === 0 ? "当前已关闭" : ("开启 " + openSwitches + " 项"));
      sshUpgPill.className = "tag " + (upgCls === "ok" ? "ok" : (upgCls === "warn" ? "warn" : "neutral"));
    }
    var upgDesc = $("upgrade-card-desc");
    var upgBtn = $("btn-lock-upgrade");
    if (upgDesc && upgBtn) {
      if (incomplete) {
        upgDesc.textContent = "未读全 4 项必需开关，无法确认原厂自动升级状态。";
        upgBtn.textContent = "关闭原厂自动升级";
      } else if (totalSwitches > 0 && openSwitches === 0) {
        upgDesc.textContent = "已检测到当前路由器 " + totalSwitches + " 项原厂后台静默升级开关均已关闭。";
        upgBtn.textContent = "已全部关闭";
        upgBtn.disabled = true;
      } else if (totalSwitches > 0) {
        upgDesc.textContent = "当前仍有 " + openSwitches + " 项原厂自动升级开关处于开启状态，建议立即关闭，避免固件静默更新覆盖 SSH 或插件。";
        upgBtn.textContent = "立即关闭原厂自动升级";
      } else if (!sshAuthed) {
        upgDesc.textContent = "关闭原厂 4 项后台静默升级开关，避免固件自动更新覆盖 SSH 或插件（需先登录 SSH 才能检测当前状态）。";
        upgBtn.textContent = "关闭原厂自动升级";
      } else {
        upgDesc.textContent = "关闭原厂 4 项后台静默升级开关，避免固件自动更新覆盖 SSH 或插件。";
        upgBtn.textContent = "关闭原厂自动升级";
      }
    }

    var freeLabel = sshAuthed ? formatBytes(data.plugin_free_bytes) : "需 SSH 读取";
    var freeCls = !sshAuthed ? "muted-v" : (data.plugin_free_bytes >= 2621440 ? "ok" : "warn");

    var modelFw = [data.model || "未知", data.firmware || ""].filter(Boolean).join(" · ");
    var items = [
      { k: "型号与固件", v: modelFw || "未知", cls: (data.model || data.firmware) ? "ok" : "muted-v" },
      { k: "SSH (22)", v: sshLabel, cls: sshCls },
      { k: "Telnet (23)", v: telnetOpen ? "已开启 (:23)" : "已关闭", cls: telnetOpen ? "warn" : "ok" },
      { k: "ZTEPlus", v: zteRunning ? "运行中 (:9099)" : (zteInstalled ? "已安装" : "未安装"), cls: zteRunning ? "ok" : (zteInstalled ? "warn" : "muted-v") },
      { k: "原厂自动升级", v: upgLabel, cls: upgCls },
      { k: "扩展空间可用", v: freeLabel, cls: freeCls },
    ];

    if (unreachable) { items = [{ k: "设备状态", v: "待重连", cls: "warn" }]; }
    items.forEach(function (item) {
      var el = document.createElement("div");
      el.className = "badge " + item.cls;
      var k = document.createElement("span");
      k.className = "k";
      k.textContent = item.k;
      var v = document.createElement("span");
      v.className = "v";
      v.textContent = item.v;
      el.appendChild(k);
      el.appendChild(v);
      box.appendChild(el);
    });

    var keyBanner = $("ssh-key-banner");
    if (keyBanner) {
      keyBanner.hidden = !(sshOpen && !sshAuthed && !hostKeyChanged);
    }
    var appendKeyBtn = $("btn-append-key-banner");
    if (appendKeyBtn) {
      appendKeyBtn.textContent = (!sshAuthed && !telnetOpen) ? "一键追加本机公钥（会重启）" : "一键追加本机公钥";
    }

    var hostKeyBanner = $("ssh-hostkey-banner");
    if (hostKeyBanner) {
      hostKeyBanner.hidden = !hostKeyChanged;
      if (hostKeyChanged && $("ssh-hostkey-detail") && data.ssh && data.ssh.detail) {
        $("ssh-hostkey-detail").textContent = "当前路由器提供的 SSH 主机指纹与本机已固定记录不一致（" + data.ssh.detail + "）。如路由器刚重刷或恢复原厂，可点击右侧重新信任当前主机指纹。";
      }
    }

    var openBtn = $("btn-open-console");
    if (openBtn) {
      openBtn.hidden = !zteRunning;
      if (zteRunning) { openBtn.href = consoleURL(data.host || $("gateHost").value.trim()); }
    }

    var quickPwBtn = $("btn-quick-panel-pw");
    if (quickPwBtn) {
      quickPwBtn.hidden = !(zteInstalled || zteRunning) || !effCaps.can_reset_panel_password;
    }

    var quickStockBtn = $("btn-quick-stock-tuning");
    if (quickStockBtn) {
      quickStockBtn.hidden = true;
    }

    var lanMismatchBanner = $("lan-mismatch-banner");
    var lanMismatchDetail = $("lan-mismatch-detail");
    var lanSwitchBtn = $("btn-switch-lan-ip");
    if (lanMismatchBanner && lanMismatchDetail) {
      var hasLanMismatch = !!(data && data.lan_ip_mismatch && data.lan_ip);
      lanMismatchBanner.hidden = !hasLanMismatch;
      if (hasLanMismatch) {
        var curAddr = data.host || $("gateHost").value.trim() || "";
        var realLan = data.lan_ip;
        if (data.lan_ip_reachable) {
          lanMismatchDetail.textContent = "当前填的是 " + curAddr + "，但路由器处于路由模式、自身 LAN 地址为 " + realLan + "（SSH 仅监听 LAN，用当前地址安装会失败）。已检测到本机可直接访问 " + realLan + "，点击右侧切换地址后重新输入原厂密码登录即可正常安装。";
          if (lanSwitchBtn) { lanSwitchBtn.textContent = "切换到 " + realLan + " 登录"; }
        } else {
          lanMismatchDetail.textContent = "当前填的是 " + curAddr + "，但路由器处于路由模式、自身 LAN 地址为 " + realLan + "。为防止公网暴露，SSH 不会监听 WAN 口（直接安装会在 SSH 验通失败）。请先把本机连到中兴路由器自身的 Wi-Fi，再点击右侧切换为 " + realLan + " 并重新输入原厂密码登录（或先在原厂后台切为有线 AP 模式）。";
          if (lanSwitchBtn) { lanSwitchBtn.textContent = "切换地址为 " + realLan; }
        }
      }
    }

    var netHintsBanner = $("net-hints-banner");
    var netHintsList = $("net-hints-list");
    if (netHintsBanner && netHintsList) {
      var hints = Array.isArray(data.network_hints) ? data.network_hints : [];
      netHintsList.textContent = "";
      if (hints.length) {
        hints.forEach(function (h) {
          var li = document.createElement("li");
          li.textContent = h;
          netHintsList.appendChild(li);
        });
        netHintsBanner.hidden = false;
      } else {
        netHintsBanner.hidden = true;
      }
    }

    var tpBanner = $("third-party-plugins-banner");
    var tpNames = $("third-party-plugins-names");
    if (tpBanner && tpNames) {
      var tp = Array.isArray(data.third_party_plugins) ? data.third_party_plugins : [];
      if (tp.length) {
        tpNames.textContent = tp.join("、");
        tpBanner.hidden = false;
      } else {
        tpBanner.hidden = true;
      }
    }

    var sshCmdBar = $("ssh-cmd-bar");
    var sshCmdText = $("ssh-cmd-text");
    if (sshCmdBar && sshCmdText) {
      if (sshAuthed && effCaps.can_ssh) {
        var hostStr = data.host || $("gateHost").value.trim() || "192.168.5.1";
        var userStr = (data.ssh && data.ssh.user) || "Z500_w9bZ";
        var keyStr = $("sshKey").value.trim() || (state.discovered && state.discovered.default_key) || "";
        var cmd = keyStr
          ? ('ssh -i "' + keyStr.replace(/"/g, '\\"') + '" -o IdentitiesOnly=yes ' + userStr + "@" + hostStr)
          : ("ssh " + userStr + "@" + hostStr);
        sshCmdText.textContent = cmd;
        sshCmdBar.hidden = false;
      } else {
        sshCmdBar.hidden = true;
      }
    }

    if (data.warnings && data.warnings.length) {
      data.warnings.forEach(function (w) { appendLog("提示: " + w); });
    }
    if (loggedIn && !data.stock_uu_detected) {
      state.stockUUConflict = false;
    }
    syncChainStockUUVisibility(data);
    updateGuide(data);
    updatePresetHints();
    renderReconnect(review);
  }

  function formatBytes(n) {
    if (typeof n !== "number" || n <= 0) { return "未知"; }
    if (n < 1024) { return n + " B"; }
    if (n < 1048576) { return (n / 1024).toFixed(1) + " KiB"; }
    return (n / 1048576).toFixed(2) + " MiB";
  }

  function renderChips(containerId, inputId, items) {
    var box = $(containerId);
    if (!box) { return; }
    box.textContent = "";
    if (!items || !items.length) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    var cur = $(inputId).value.trim();
    items.forEach(function (it) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip" + (cur === it.path ? " active" : "");
      btn.textContent = it.label;
      btn.title = it.path;
      btn.addEventListener("click", function () {
        $(inputId).value = it.path;
        if (inputId === "gateSshKey") { $("sshKey").value = it.path; }
        if (inputId === "sshKey") { $("gateSshKey").value = it.path; }
        var allKeys = state.discovered ? state.discovered.ssh_keys : items;
        if (inputId === "gateSshKey" || inputId === "sshKey") {
          renderChips("chips-gateSshKey", "gateSshKey", allKeys);
          renderChips("chips-sshKey", "sshKey", allKeys);
          renderChips("chips-sshKeyBanner", "sshKey", allKeys);
        } else {
          renderChips(containerId, inputId, items);
        }
        updatePresetHints();
        appendLog("已选择：" + it.path);
        if (inputId === "sshKey" && state.connected && !state.busy) {
          runInspect();
        }
      });
      box.appendChild(btn);
    });
  }

  function discoverLocal(autoFill) {
    var wd = (($("gateWorkDir") && $("gateWorkDir").value) || "").trim();
    var q = wd ? ("?work_dir=" + encodeURIComponent(wd)) : "";
    return apiFetch("/api/discover" + q)
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res.ok || !res.data) { return; }
        var d = res.data;
        state.discovered = d;
        if (d.work_dir) {
          if ($("gateWorkDir")) { $("gateWorkDir").placeholder = "默认 " + d.work_dir; }
        }
        if (autoFill) {
          if (!$("sshKey").value.trim() && d.default_key) {
            $("sshKey").value = d.default_key;
            $("gateSshKey").value = d.default_key;
          }
        }
        renderChips("chips-gateSshKey", "gateSshKey", d.ssh_keys);
        renderChips("chips-sshKey", "sshKey", d.ssh_keys);
        renderChips("chips-sshKeyBanner", "sshKey", d.ssh_keys);
        renderChips("chips-restoreConfig", "restoreConfig", d.config_bins);

        var effCaps = resolveEffectiveCapabilities(state.lastInspect);
        syncPackageInputsForCapabilities(effCaps, !!autoFill);
        syncWizardPkgUI();

        var hint = $("discover-hint");
        if (hint) {
          var found = [];
          if (d.default_key) { found.push("已有私钥"); }
          if (isLiteProduct(effCaps)) {
            if (defaultLitePackageForCaps(d, effCaps)) { found.push("本地轻量安装包就绪"); }
          } else if (effCaps.can_install && d.default_zteplus_xz) {
            found.push("本地安装包就绪");
          }
          hint.textContent = found.length ? found.join(" · ") : "";
        }
        updatePresetHints();
      })
      .catch(function () { /* ignore */ });
  }

  function applyPickedPath(targetId, pickedPath, inspectAfter) {
    var input = $(targetId);
    if (input) { input.value = pickedPath; }
    if (targetId === "gateSshKey") { $("sshKey").value = pickedPath; }
    if (targetId === "sshKey") { $("gateSshKey").value = pickedPath; }
    updatePresetHints();
    appendLog("已选择路径：" + pickedPath);
    if (targetId === "gateWorkDir") {
      return saveConfig(true).then(function () { return Promise.all([discoverLocal(false), refreshFiles(), refreshBackups()]); });
    }
    if (targetId === "zteplusXz") {
      hideCloudFallback();
      syncWizardPkgUI();
      if (state.connected) { saveConfig(true).catch(function () { /* ignore */ }); }
      showToast("已选本地包，点击「开始一键安装」即可离线安装", "ok");
    }
    if (targetId === "restoreConfig") {
      syncSmartDisabledStates();
    }
    if (inspectAfter && state.connected) {
      return runInspect();
    }
    return Promise.resolve();
  }

  function uploadAcceptForPurpose() {
    // Omit narrow MIME/extension filters on all platforms: macOS/iOS NSOpenPanel UTI
    // mapping and Android SAF frequently grey out .xz / .bin / .rpkg / extensionless keys.
    return "";
  }

  function triggerBrowserUpload(purpose, targetId, inspectAfter) {
    var input = $("file-upload-input");
    if (!input) {
      appendLog("提示: 浏览器文件选择器不可用");
      return;
    }
    state.pendingUpload = {
      purpose: purpose || "",
      targetId: targetId,
      inspectAfter: !!inspectAfter,
    };
    input.value = "";
    input.accept = uploadAcceptForPurpose(purpose);
    input.click();
  }

  function handleFileUploadSelection() {
    var input = $("file-upload-input");
    var pending = state.pendingUpload;
    state.pendingUpload = null;
    if (!input || !pending || !input.files || !input.files.length) {
      return;
    }
    var file = input.files[0];
    if (file.size > MAX_UPLOAD_BYTES) {
      appendLog("错误: 所选文件超过 10 MiB 上限");
      showToast("所选文件超过 10 MiB 上限", "warn");
      return;
    }
    var fd = new FormData();
    fd.append("file", file, file.name);
    if (pending.purpose) {
      fd.append("purpose", pending.purpose);
    }
    appendLog("正在导入文件：" + file.name + "…");
    showToast("正在导入文件：" + file.name + "…", "info");
    apiFetch("/api/upload", {
      method: "POST",
      body: fd,
    })
      .then(parseResponseJSON)
      .then(function (res) {
        if (!res.ok || !res.path) {
          throw new Error(res.error || "导入文件失败");
        }
        appendLog("已导入文件：" + res.name + " (" + formatBytes(res.size) + ")");
        showToast("已导入文件：" + res.name, "ok");
        return applyPickedPath(pending.targetId, res.path, pending.inspectAfter)
          .then(function () { return discoverLocal(false); });
      })
      .catch(function (err) {
        appendLog("错误: " + err.message);
        showToast("导入文件失败：" + err.message, "warn");
      });
  }

  function triggerPick(kind, purpose, targetId, inspectAfter) {
    if (state.busy) { return; }
    if (kind === "file" && !state.capabilities.native_picker) {
      triggerBrowserUpload(purpose, targetId, inspectAfter);
      return;
    }
    if (kind === "dir" && !state.capabilities.native_dir_picker) {
      appendLog("提示: 当前平台不支持目录选择弹窗，请手动输入路径");
      return;
    }
    appendLog("正在打开系统选择窗口…");
    post("/api/pick", { kind: kind, purpose: purpose })
      .then(function (res) {
        if (!res.ok) {
          if (kind === "file" && state.capabilities.upload_supported) {
            appendLog("提示: 系统原生文件选择器不可用，已切换为文件导入");
            triggerBrowserUpload(purpose, targetId, inspectAfter);
            return;
          }
          throw new Error(res.error || "无法打开文件选择器");
        }
        if (res.cancelled || !res.path) { return; }
        return applyPickedPath(targetId, res.path, inspectAfter);
      })
      .catch(function (err) { appendLog("提示: " + err.message); });
  }

  function connectRouter(useSaved) {
    if (state.busy) { return Promise.resolve(); }
    var mySeq = ++autoConnectSeq;
    state.gateHostUserEdited = true;
    state.gatewayAutoFillSeq++;
    var host = $("gateHost").value.trim() || "192.168.5.1";
    var pw = $("gatePassword").value;
    if (!pw && !useSaved) {
      showGateError("请输入路由器原厂管理员密码");
      $("gatePassword").focus();
      return Promise.resolve();
    }
    state.connecting = true;
    syncSharedInputs(true);
    showGateError("");
    resetRun();
    setBusy(true);
    if (useSaved && !pw) {
      $("gate-auto").hidden = false;
      $("connect-form").hidden = true;
    }
    appendLog("正在验证路由器原厂密码并检测状态…");
    state.forceTryAckKey = "";

    return post("/api/connect", {
      host: host,
      profile_id: ($("gateProfile") && $("gateProfile").value) || "auto",
      web_password: pw,
      use_saved_password: !!useSaved,
      remember_password: $("rememberPassword").checked,
      auto_backup: $("autoBackup").checked,
      work_dir: $("gateWorkDir").value.trim(),
      ssh_key_path: $("gateSshKey").value.trim(),
    })
      .then(function (res) {
        if (mySeq !== autoConnectSeq) { return null; }
        if (!res.ok) {
          var err = new Error(res.error || "连接路由器失败");
          err.networkHints = res.network_hints || [];
          err.errorCode = res.code || "";
          throw err;
        }
        if (res.profile) { state.profile = res.profile; }
        $("gatePassword").value = "";
        showWorkbench(res.data && res.data.host ? res.data.host : host);
        renderStatus(res.data, res.reconnect);
        setPercent(100);
        if ($("stage-caption")) {
          $("stage-caption").hidden = true;
          $("stage-caption").textContent = "";
        }
        if (res.reconnect) { setRunBadge("设备提醒", "warn"); }
        else {
          state.lastRunActive = false;
          setRunBadge("就绪", "ok");
        }
        var createdStockBackup = !!(
          res.backup &&
          res.backup.dir &&
          (res.backup.clean_stock !== false ||
            (Array.isArray(res.backup.config_flags) &&
              res.backup.config_flags.length === 1 &&
              res.backup.config_flags[0] === "qduu_ssh"))
        );
        if (res.backup && res.backup.dir) {
          if (res.backup.clean_stock === false) {
            appendLog("已自动保存当前配置快照：" + res.backup.dir);
          } else {
            appendLog("已自动备份原厂配置：" + res.backup.dir);
          }
        } else if (res.existing_backup) {
          appendLog("本机已有已校验配置备份：" + res.existing_backup);
        }
        checkForUpdatesQuiet("inspect");
        return Promise.all([refreshFiles(), refreshBackups(), discoverLocal(false)]).then(function () {
          if (createdStockBackup && state.extBackup && state.extBackup.bound && state.extBackup.autoSync) {
            triggerExternalBackupSync(true);
          }
        });
      })
      .catch(function (err) {
        if (mySeq !== autoConnectSeq) { return; }
        setRunBadge("连接失败", "warn");
        appendLog("错误: " + err.message);
        showGate(err.message, err.networkHints, err.errorCode);
      })
      .then(function () {
        if (mySeq !== autoConnectSeq) { return; }
        state.connecting = false;
        setBusy(false);
      });
  }

  function forgetSavedPassword(stayConnected) {
    if (state.busy) { return; }
    setBusy(true);
    post("/api/profile/forget", {})
      .then(function (res) {
        if (res && res.ok && res.data) {
          state.profile = res.data;
        } else if (state.profile) {
          state.profile.has_saved_password = false;
        }
        $("gatePassword").value = "";
        if ($("btn-forget-saved")) { $("btn-forget-saved").hidden = true; }
        syncForgetTopButton();
        syncGatePasswordPlaceholder();
        appendLog("已清除本机保存的路由器原厂密码");
        showToast("已清除本机保存的原厂密码", "ok");
        if (!stayConnected) {
          showGate("");
        }
      })
      .catch(function (err) {
        appendLog("错误: " + err.message);
        showToast("清除密码失败：" + err.message, "warn");
      })
      .then(function () { setBusy(false); });
  }

  function runInspect() {
    if (state.busy) { return Promise.resolve(); }
    stopAutoRecheck();
    resetRun();
    setBusy(true);
    appendLog("开始检测路由器状态…");
    return saveConfig(true)
      .then(function () { return post("/api/inspect", {}); })
      .then(function (res) {
        if (!res.ok) { throw new Error(res.error || "检测失败"); }
        renderStatus(res.data, res.reconnect);
        checkForUpdatesQuiet("inspect");
        setPercent(100);
        if (state.reconnect) {
          setRunBadge("设备提醒", "warn");
          appendLog(state.reconnect.title);
        } else if (!res.data.web_ok && !(res.data.ssh && res.data.ssh.authenticated)) {
          setRunBadge("暂未登录", "warn");
        } else {
          state.lastRunActive = false;
          setRunBadge("检测完成", "ok");
          appendLog("检测完成");
        }
      })
      .catch(function (err) {
        setRunBadge("检测失败", "warn");
        appendLog("错误: " + err.message);
        if (state.reconnect && state.reconnect.pending) {
          renderReconnect({ pending: true, title: "检测失败，结果待核对", advice: "请连回原路由器 Wi-Fi 后再点击「重新检测」。" });
        }
      })
      .then(function () { setBusy(false); });
  }

  function quietInspect(delayMs, opts) {
    var o = opts || {};
    return new Promise(function (resolve) {
      setTimeout(resolve, delayMs || 500);
    }).then(function () {
      return post("/api/inspect", { quiet: true });
    }).then(function (res) {
      if (res && res.ok && res.data) {
        renderStatus(res.data, res.reconnect);
        if (!o.preserveFailure) { checkForUpdatesQuiet(o.upgrade ? "upgrade" : "inspect"); }
        if (o.preserveFailure) {
          var d = res.data;
          var telOpen = !!(d.telnet && d.telnet.enabled);
          var sshOpen = !!(d.ssh && d.ssh.open);
          var consoleOk = !!(d.zteplus && d.zteplus.console_open);
          appendLog(
            "后台核对当前状态：Web=" + (!!d.web_ok) +
            " Telnet=" + telOpen +
            " SSH=" + sshOpen +
            " 控制台=" + consoleOk
          );
          if (state.reconnect) {
            setRunBadge("执行失败 · 结果待核对", "warn");
          } else {
            setRunBadge("执行失败", "warn");
          }
        } else if (state.reconnect) {
          setRunBadge("设备提醒", "warn");
        }
        return true;
      }
      return false;
    }).catch(function () { return false; });
  }

  function renderStockTuningResult(tone, text) {
    var box = $("stock-tuning-result");
    if (!box) { return; }
    box.textContent = "";
    if (!text) {
      box.hidden = true;
      box.className = "stock-tuning-result";
      return;
    }
    box.className = "stock-tuning-result " + (tone || "");
    var msg = document.createElement("div");
    msg.textContent = text;
    box.appendChild(msg);
    box.hidden = false;
  }

  function moveRescue(target) {
    $("rescue-items").textContent = "";
    $("plugin-rescue-result").hidden = true;
    $(target).appendChild($("card-plugin-rescue"));
  }

  function rescueLabel(item) {
    return (item.package || item.id) + " · " + item.version + (item.package && item.package !== item.id ? " · " + item.id.slice(0, 8) : "");
  }

  function renderRescue(host, data) {
    var area = $("rescue-items");
    area.textContent = "";
    var text = host + " · " + data.summary;
    if (data.quarantined) { text += " 有 " + data.quarantined + " 条隔离记录，请保留原件。"; }
    if (data.disabled) { text += " 已全局禁启，恢复管理会清除原有授权。"; }
    $("plugin-rescue-result").textContent = text;
    $("plugin-rescue-result").hidden = false;
    (data.items || []).forEach(function (item) {
      var card = document.createElement("article");
      card.className = "action";
      var title = document.createElement("strong");
      title.textContent = rescueLabel(item);
      card.appendChild(title);
      var detail = document.createElement("p");
      detail.className = "muted";
      detail.textContent = (item.trial ? "试用中" : item.running ? "进程运行中" : "未运行") +
        (data.disabled ? " · 全局禁启" : item.autostart ? " · 会自启" : " · 不自启") +
        (item.failures ? " · 宿主记录近期失败 " + item.failures + " 次" : "") +
        (item.business === "degraded" ? " · 服务状态异常，原因待确认" :
          item.business === "ok" ? " · 服务运行正常" : item.running ? " · 服务状态未知" : "");
      if (item.trial) {
        detail.textContent += "。如需救援，先结束试用，再核对当前版本。";
      } else if (item.failures || item.business === "degraded") {
        detail.textContent += (item.running || item.autostart) && !data.disabled ?
          "。先停用这一项，对比网络是否恢复。" : "。先保持停用，检查原厂网络是否正常。";
        if (item.previous && data.ready && !data.disabled) {
          detail.textContent += "若更新后才出现异常，可回退至 " + item.previous + "。";
        }
      } else if (item.running && item.business !== "ok") {
        detail.textContent += "。可稍后重新查询，进程运行不能证明服务可用。";
      }
      card.appendChild(detail);
      var actions = document.createElement("div");
      actions.className = "row";
      function button(op, label) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = op === "remove" ? "danger small" : "ghost small";
        btn.textContent = label;
        btn.addEventListener("click", function () { runRescue(op, item, host); });
        actions.appendChild(btn);
      }
      if (item.running || item.autostart || item.trial) { button("stop", item.trial ? "结束试用" : "停用"); }
      if (data.ready && !data.disabled && !item.trial) {
        if (item.previous) { button("rollback", "回退至 " + (item.previous_id && item.previous_id !== item.id ? item.previous_id + " " : "") + item.previous); }
        button("remove", "删除");
      }
      card.appendChild(actions);
      area.appendChild(card);
    });
  }

  function runRescue(action, item, originalHost) {
    if (state.busy) { return; }
    if (action !== "status" && isUnregisteredAuto(state.lastInspect)) {
      setRunBadge("未登记机型", "warn");
      appendLog("提示: " + UNREGISTERED_BLOCKED_REASON);
      return Promise.resolve();
    }
    var host = $("gateHost").value.trim();
    var profile = state.connected ? ((state.lastInspect || {}).profile_id || ($("gateProfile") && $("gateProfile").value)) : ($("gateProfile") && $("gateProfile").value);
    if (!profile || profile === "auto") { profile = (state.profile || {}).active_profile_id || ""; }
    var output = $("plugin-rescue-result");
    output.hidden = false;
    if (!host || (originalHost && host !== originalHost)) {
      output.textContent = "目标已改变，请先重新查询。";
      $("rescue-items").textContent = "";
      return;
    }
    var messages = {
      "disable-all": ["停用全部插件", "将停止全部插件并禁止自启（完整版同时暂停自动化）。\n操作免重启，不会断开原厂宽带和 Wi-Fi。"],
      recover: ["恢复插件管理", "将清除原有插件授权并解除禁启，插件保持停用。\n操作免重启，完整版自动化会恢复调度。"],
      direct: ["恢复原厂直连", "将停止 ZTEPlus、插件及自动化，保留 SSH 和设置数据。\n操作免重启，过滤和设备暂停会暂时失效。"],
      restart: ["重新启动主程序", "将重新启动 ZTEPlus 主程序并加载原有网络设置。\n操作免重启，插件仍保持禁启状态。"],
      stop: ["停用选中插件", item && item.trial ? "将结束该插件试用，原版本可能恢复运行。\n操作免重启，完成后请核对状态。" : "将停止该插件运行并禁止自启，数据保留。\n操作免重启，不会影响原厂上网。"],
      revoke: ["撤销授权", "将停止该插件运行，并清除授权与自启设置。\n操作免重启，不会影响原厂上网。"],
      rollback: ["回退选中插件", "将把该插件回退至 " + (item ? (item.previous_id || item.package || item.id) + " " + item.previous : "上一版") + " 及对应配置，并保持停用。\n操作免重启，不会影响原厂上网。"],
      remove: ["删除选中插件", "将删除该插件的安装包、历史版本、授权和配置，无法撤销。\n操作免重启，不会影响原厂上网。"]
    };
    var message = messages[action];
    setBusy(true);
    var forceGate = action === "status" ? Promise.resolve(true) : confirmForceTryIfNeeded("plugins-" + action);
    var proceed = forceGate.then(function (ackOK) {
      if (!ackOK) { return false; }
      return action === "status" ? true : confirmDialog(message[0], message[1], action === "remove" || action === "disable-all");
    });
    return proceed.then(function (ok) {
      if (!ok) { return null; }
      $("rescue-items").textContent = "";
      output.textContent = "正在通过 SSH 核对，请稍候…";
      return post("/api/plugins/rescue", {action: action, host: host, profile_id: profile,
        id: item && item.id, etag: item && item.etag, confirm: action !== "status"});
    }).then(function (res) {
      if (!res) { setRunBadge("已取消", "neutral"); return; }
      if (!res.ok || !res.data) { throw new Error(res.error || "结果未知"); }
      renderRescue(host, res.data);
      setRunBadge(res.data.partial ? "当前状态待复核" : "已核实", res.data.partial ? "warn" : "ok");
    }).catch(function (err) {
      output.textContent = err.message + "。请先查询状态确认当前结果。";
      setRunBadge("操作未确认", "warn");
    }).then(function () { setBusy(false); });
  }

  function runAction(kind) {
    if (kind.indexOf("plugins-") === 0) { return runRescue(kind.slice(8)); }
    if (state.busy) { return Promise.resolve(); }
    if (isUnregisteredAuto(state.lastInspect)) {
      setRunBadge("未登记机型", "warn");
      appendLog("提示: " + UNREGISTERED_BLOCKED_REASON);
      return Promise.resolve();
    }
    if (state.lastInspect && state.lastInspect.ssh && state.lastInspect.ssh.host_key_changed &&
      (kind === "quick-full" || kind === "quick-ssh" || kind === "install" || kind === "ssh" || kind === "upgrade-router")) {
      showToast("路由器 SSH 主机指纹已变更，请先点击「信任新主机指纹」", "warn");
      return Promise.resolve();
    }
    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    var reqCap = ACTION_CAPABILITY[kind];
    if (reqCap && !effCaps[reqCap]) {
      setRunBadge(effCaps.tier === "lite_beta" ? "轻量版不含此功能" : "当前机型不支持", "warn");
      appendLog("提示: " + capabilityBlockedReason(effCaps));
      return Promise.resolve();
    }
    if (kind === "restore-full" && effCaps.tier === "tier1_config" && !$("restoreConfig").value.trim()) {
      var rd = $("restore-config-details");
      if (rd) { rd.open = true; }
      setRunBadge("需选择原厂备份", "warn");
      appendLog("提示: 该机型暂不支持扩展空间，彻底恢复原厂前请先选择纯净原厂配置备份。");
      if ($("restoreConfig")) { $("restoreConfig").focus(); }
      return Promise.resolve();
    }
    if (isUnregisteredPinned(state.lastInspect) && kind !== "backup") {
      return confirmForceTryIfNeeded(kind).then(function (ackOK) {
        if (!ackOK) {
          appendLog("强行套用未登记机型：已取消");
          return null;
        }
        return runActionAfterForceTry(kind, effCaps);
      });
    }
    return runActionAfterForceTry(kind, effCaps);
  }

  function runActionAfterForceTry(kind, effCaps) {
    resetRun();
    setBusy(true);
    var start = saveConfig(true);
    var shouldRefreshInspect = kind !== "backup" || !!state.reconnect;
    var refreshDelay = (kind === "restore-full" || kind === "telnet-off") ? 2200 : 500;
    var installNeedsNewPanelPassword = false;

    function isZTEPresent() {
      var d = state.lastInspect;
      return !!(d && d.zteplus && (d.zteplus.installed || d.zteplus.console_open));
    }

    function needsRebootConfirm(actionKind) {
      var ins = state.lastInspect;
      var sshAuthed = !!(ins && ins.ssh && ins.ssh.authenticated);
      var telnetOpen = !!(ins && ins.telnet && ins.telnet.enabled);
      if (sshAuthed || telnetOpen) {
        return false;
      }
      if (actionKind === "install" && $("autoSsh") && !$("autoSsh").checked) {
        return false;
      }
      return actionKind === "quick-full" || actionKind === "install" ||
        actionKind === "upgrade-router" || actionKind === "quick-ssh" ||
        actionKind === "ssh" || actionKind === "telnet-on" || actionKind === "telnet-off";
    }

    function rebootConfirmSpec(actionKind) {
      var titleMap = {
        "quick-full": "一键安装 ZTEPlus",
        "install": "安装 ZTEPlus",
        "upgrade-router": "更新路由器端",
        "quick-ssh": "仅开启 SSH",
        "ssh": "固化 / 修复 SSH",
        "telnet-on": "开启 Telnet",
        "telnet-off": "关闭 Telnet",
      };
      var title = titleMap[actionKind];
      if (!title) { return null; }
      var summaryMap = {
        "quick-full": "将自动备份原厂配置、开启公钥 SSH 并安装 ZTEPlus 控制台。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
        "install": "将自动备份原厂配置并安装 ZTEPlus 控制台。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
        "upgrade-router": "将自动备份并更新路由器端 ZTEPlus，保留原有密码和规则。\n期间路由器会重启一次，断网约 1–2 分钟。",
        "quick-ssh": "将自动备份原厂配置并开启局域网公钥 SSH，完成后关闭临时 Telnet。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
        "ssh": "将自动备份原厂配置并开启局域网公钥 SSH，完成后关闭临时 Telnet。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
        "telnet-on": "将自动备份原厂配置并开启临时 Telnet（23 端口）。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
        "telnet-off": "将写入关闭 Telnet 配置并重启路由器。\n期间断网约 1–2 分钟，宽带和 Wi-Fi 会保留。",
      };
      var summary = summaryMap[actionKind];
      if (isChainStockUUEnabled() &&
        (actionKind === "quick-full" || actionKind === "install" || actionKind === "upgrade-router" ||
          actionKind === "quick-ssh" || actionKind === "ssh")) {
        summary += chainStockUUConfirmNote();
      }
      return {
        title: title,
        summary: summary,
        plan: null,
      };
    }

    function confirmRebootIfNeeded(actionKind) {
      if (!needsRebootConfirm(actionKind)) {
        if (isChainStockUUEnabled() &&
          (actionKind === "quick-ssh" || actionKind === "ssh")) {
          var noRebootTitle = actionKind === "quick-ssh" ? "仅开启 SSH（Beta UU 共存）" : "固化 / 修复 SSH（Beta UU 共存）";
          return confirmDialog(noRebootTitle, "将固化局域网公钥 SSH。" + chainStockUUConfirmNote(), false, null, false, "确认执行");
        }
        return Promise.resolve(true);
      }
      var spec = rebootConfirmSpec(actionKind);
      if (!spec) {
        return Promise.resolve(true);
      }
      return confirmDialog(spec.title, spec.summary, false, null, false, "确认开始（会重启）");
    }

    function installWithConfirm(actionKind, payload, cancelLabel, startLabel) {
      var rebootSpec = needsRebootConfirm(actionKind) ? rebootConfirmSpec(actionKind) : null;
      var chainNote = isChainStockUUEnabled() ? chainStockUUConfirmNote() : "";
      if (!payload.zteplus_xz) {
        var gate = rebootSpec
          ? confirmDialog(rebootSpec.title, rebootSpec.summary, false, null, false, "确认开始（会重启）")
          : (chainNote
            ? confirmDialog("安装 ZTEPlus（Beta UU 共存）", "确认后将立即安装，无需重启路由器。" + chainNote, false, null, false, "确认安装")
            : Promise.resolve(true));
        return gate.then(function (ok) {
          if (!ok) { appendLog(cancelLabel); return null; }
          appendLog(startLabel);
          return post("/api/install", payload);
        });
      }
      // Preview local package first so reboot + package verification share ONE modal.
      return post("/api/install/preview", { path: payload.zteplus_xz, lite: isLiteProduct(effCaps), product: effCaps.install_product }).then(function (r) {
        if (!r || !r.ok || !r.data) {
          var pfRes = (r && typeof r === "object") ? r : { ok: false, error: "无法校验本地安装包" };
          pfRes._preflight = true;
          return pfRes;
        }
        var info = r.data;
        var baseName = payload.zteplus_xz.replace(/^.*[\\/]/, "");
        var title, message, plan = null, okLabel;
        if (info.official) {
          title = rebootSpec ? rebootSpec.title : "确认安装本地安装包";
          message = (rebootSpec
            ? ("已通过官方数字签名校验（" + info.version + "）。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。")
            : ("已通过官方数字签名校验（" + info.version + "）。\n确认后将立即安装，无需重启路由器。")) + chainNote;
          plan = {
            kind: "list",
            tone: "ok",
            heading: "本地安装包摘要",
            items: [
              "签名状态：已通过官方数字签名校验（" + info.version + "）",
              "文件：" + baseName + " · " + formatBytes(info.size),
            ],
          };
          okLabel = rebootSpec ? "确认开始（会重启）" : "确认安装";
        } else {
          title = rebootSpec ? (rebootSpec.title + "（未签名包）") : "安装未签名的本地包";
          message = (rebootSpec
            ? "未检测到官方数字签名，仍允许安装；请仅在确认来源可信时继续。\n期间路由器会重启一次，断网约 1–2 分钟，宽带和 Wi-Fi 会保留。"
            : "未检测到官方数字签名，仍允许安装；请仅在确认来源可信时继续。\n确认后将立即安装，无需重启路由器。") + chainNote;
          plan = {
            kind: "list",
            tone: "warn",
            heading: "本地安装包摘要",
            items: [
              "签名状态：未签名（仍允许安装，请确认来源可信）",
              "文件：" + baseName + " · " + formatBytes(info.size),
            ],
          };
          okLabel = rebootSpec ? "信任并开始（会重启）" : "信任并安装";
        }
        return confirmDialog(title, message, !info.official, plan, false, okLabel).then(function (ok) {
          if (!ok) { appendLog(cancelLabel); return null; }
          payload.reviewed_sha256 = info.sha256;
          payload.accept_custom_package = !info.official;
          appendLog(startLabel);
          return post("/api/install", payload);
        });
      }, function (err) {
        return { ok: false, _preflight: true, error: (err && err.message) || "无法校验本地安装包" };
      });
    }

    function buildInstallPayload(cfgMode, forceOnline) {
      var isLiteInst = isLiteProduct(effCaps);
      var ztePath = forceOnline ? "" : ($("zteplusXz") ? $("zteplusXz").value.trim() : "");
      if (!forceOnline && ztePath) {
        if (isLiteInst && !isLitePackageCompatibleWithCaps(ztePath, effCaps)) {
          if (isLiteARM64Product(effCaps)) {
            return { error: "当前机型为 ZTEPlus-Lite（ARM64），不能使用非 zteplus-lite-arm64 安装包，请清空路径或选择 zteplus-lite-arm64.xz。" };
          }
          return { error: "当前机型为 ZTEPlus-Lite（ARMv5），不能使用非 zteplus-lite 安装包，请清空路径或选择 zteplus-lite-arm5.xz。" };
        }
        if (!isLiteInst && isLitePackagePath(ztePath)) {
          return { error: "当前机型为完整套件（ARM64），不能使用 ZTEPlus-Lite 安装包，请清空路径或选择 zteplus.xz。" };
        }
      }
      return {
        payload: {
          zteplus_xz: ztePath,
          config_mode: cfgMode,
          auto_ssh: true,
          lock_upgrade: true,
          keep_telnet: false,
          force_key: false,
          chain_stock_uu: isChainStockUUEnabled(),
        },
      };
    }

    function execute() {
      switch (kind) {
        case "quick-full": {
          var ztePresent = isZTEPresent();
          var resetCfg = ztePresent && $("quickResetConfig") && $("quickResetConfig").checked;
          var cfgMode = resetCfg ? "reset" : (ztePresent ? "preserve" : "auto");
          installNeedsNewPanelPassword = !ztePresent || !!resetCfg;
          var builtQuick = buildInstallPayload(cfgMode, false);
          if (builtQuick.error) { return Promise.resolve({ ok: false, _preflight: true, error: builtQuick.error }); }
          return installWithConfirm(
            kind,
            builtQuick.payload,
            "一键安装 ZTEPlus：已取消",
            ztePresent
              ? (resetCfg ? "开始重置配置并修复 ZTEPlus…" : "开始保留配置修复 ZTEPlus…")
              : "开始一键安装 ZTEPlus 全套…"
          );
        }
        case "upgrade-router": {
          installNeedsNewPanelPassword = false;
          var builtUpgrade = buildInstallPayload("preserve", true);
          return installWithConfirm(
            kind,
            builtUpgrade.payload,
            "更新路由器端：已取消",
            "开始从已验签的在线清单更新路由器端…"
          );
        }
        case "quick-ssh":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("仅开启 SSH：已取消"); return null; }
            appendLog("开始一键开启并固化 SSH…");
            return post("/api/ssh", {
              lock_upgrade: true,
              keep_telnet: false,
              force_key: false,
              chain_stock_uu: isChainStockUUEnabled(),
            });
          });
        case "telnet-on":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("开启 LAN Telnet：已取消"); return null; }
            appendLog("开启 LAN Telnet…");
            return post("/api/telnet", { enable: true });
          });
        case "telnet-off":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("关闭 Telnet：已取消"); return null; }
            appendLog("关闭 Telnet…");
            return post("/api/telnet", { enable: false });
          });
        case "lock-upgrade":
          appendLog("正在关闭原厂自动升级开关…");
          return post("/api/lock-upgrade", {});
        case "ssh":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("固化 / 修复 SSH：已取消"); return null; }
            appendLog("开始固化 / 修复 SSH…");
            return post("/api/ssh", {
              lock_upgrade: $("lockUpgrade").checked,
              keep_telnet: $("keepTelnet").checked,
              force_key: $("forceKey").checked,
              chain_stock_uu: isChainStockUUEnabled(),
            });
          });
        case "install": {
          var advPresent = isZTEPresent();
          var advReset = advPresent && $("resetConfig") && $("resetConfig").checked;
          var advMode = advReset ? "reset" : (advPresent ? "preserve" : "auto");
          installNeedsNewPanelPassword = !advPresent || !!advReset;
          var builtAdv = buildInstallPayload(advMode, false);
          if (builtAdv.error) { return Promise.resolve({ ok: false, _preflight: true, error: builtAdv.error }); }
          builtAdv.payload.auto_ssh = $("autoSsh").checked;
          builtAdv.payload.lock_upgrade = $("lockUpgrade").checked;
          builtAdv.payload.keep_telnet = $("keepTelnet").checked;
          builtAdv.payload.force_key = $("forceKey").checked;
          return installWithConfirm(
            kind,
            builtAdv.payload,
            "安装 ZTEPlus：已取消",
            advPresent
              ? (advReset ? "开始重置配置并修复 ZTEPlus…" : "开始保留配置修复 ZTEPlus…")
              : "开始安装 ZTEPlus…"
          );
        }
        case "backup":
          appendLog("开始备份原厂配置…");
          return post("/api/backup", {});
        case "stock-tuning-rollback":
          appendLog("正在检查需要撤销的 AI 原厂修改…");
          return post("/api/stock-tuning/rollback", { dry_run: true }).then(function (dryRes) {
            if (!dryRes || !dryRes.ok) {
              return dryRes;
            }
            var dry = dryRes.data || {};
            var count = typeof dry.restored_count === "number" ? dry.restored_count : 0;
            if (count <= 0) {
              renderStockTuningResult("ok", "当前没有需要撤销的 AI 原厂修改");
              appendLog("当前没有需要撤销的 AI 原厂修改");
              showToast("当前没有需要撤销的 AI 原厂修改", "ok");
              return { ok: true, _noop: true, data: dry };
            }
            var readableItems = (Array.isArray(dry.human_items) && dry.human_items.length)
              ? dry.human_items
              : ((Array.isArray(dry.changed_items) && dry.changed_items.length)
                ? dry.changed_items
                : ["共 " + count + " 项由 AI 修改过的原厂设置"]);
            return confirmDialog(
              "撤销 AI 原厂修改",
              "将通过 SSH 恢复 " + count + " 项 AI 修改前的原厂设置并保存。\n无需重启路由器；如涉及无线参数，Wi-Fi 可能短暂闪断几秒。",
              true,
              {
                kind: "list",
                tone: "info",
                heading: "将恢复的设置",
                items: readableItems,
              },
              false,
              "确认撤销"
            ).then(function (confirmed) {
              if (!confirmed) {
                appendLog("撤销 AI 原厂修改：已取消");
                return null;
              }
              appendLog("正在通过 SSH 撤销 AI 原厂修改…");
              return post("/api/stock-tuning/rollback", { dry_run: false });
            });
          });
        case "restore-standard":
          return planAndConfirmRestore(
            "仅卸载面板",
            "将卸载 ZTEPlus 控制台并清理相关规则，保留 SSH 登录通道。\n无需重启、不断网，宽带和 Wi-Fi 设置会保留。",
            { tier: "standard" },
            false
          );
        case "restore-full":
          var restoreDetails = $("restore-config-details");
          var cfgBinRaw = $("restoreConfig") ? $("restoreConfig").value.trim() : "";
          var cfgBin = (restoreDetails && restoreDetails.open && cfgBinRaw) ? cfgBinRaw : "";
          var tier1Only = isTier1ConfigOnly(state.lastInspect);
          var delPreSSH = !tier1Only && !!($("deletePreExistingSSH") && $("deletePreExistingSSH").checked);
          var desc = cfgBin
            ? "将用所选配置备份覆盖当前网络设置并重启路由器，期间断网约 1–2 分钟。\n操作后 Wi-Fi 名称、密码或管理地址可能变回备份时的设置。"
            : (delPreSSH
              ? "将移除 ZTEPlus 和全部 SSH（含已有归属）并重启路由器，期间断网约 1–2 分钟。\n宽带拨号和 Wi-Fi 设置会保留。"
              : "将移除 ZTEPlus、SSH 并重启路由器，期间断网约 1–2 分钟。\n宽带拨号和 Wi-Fi 设置会保留。");
          return planAndConfirmRestore(
            "彻底恢复原厂",
            desc,
            {
              tier: "full",
              confirm_full: true,
              restore_config: !!cfgBin,
              config_bin_path: cfgBin,
              delete_pre_existing_ssh: delPreSSH,
            },
            true
          );
        default:
          return Promise.resolve({ ok: false, error: "未知操作" });
      }
    }

    return start
      .then(execute)
      .then(function (res) {
        if (!res) {
          setRunBadge("已取消", "neutral");
          return;
        }
        if (res.unknownOutcome) {
          setRunBadge("结果未知，请重新检测", "warn");
          renderReconnect({ pending: true, autoRecheck: true, title: "上次操作结果待核对", advice: "请等待设备重新上线，工具箱会自动重新检测。" });
          if (res.error) { appendLog("错误: " + res.error); }
          var inspectBtn = $("btn-inspect");
          if (inspectBtn && typeof inspectBtn.focus === "function") {
            inspectBtn.focus();
          }
          return;
        }
        if (!res.ok) {
          var actErr = new Error(res.error || "操作失败");
          if (res.error_code) { actErr.errorCode = res.error_code; }
          if (res.telnet_left_open) { actErr.telnetLeftOpen = true; }
          if (res._preflight) { actErr.preflight = true; }
          throw actErr;
        }
        if (res._noop) {
          setRunBadge("无需操作", "neutral");
          appendLog("无需操作");
          return;
        }
        if (kind === "quick-full" || kind === "install" || kind === "upgrade-router") {
          hideCloudFallback();
        }
        if (kind === "quick-full" || kind === "install" || kind === "upgrade-router" || kind === "quick-ssh" || kind === "ssh") {
          state.stockUUConflict = false;
        }
        if (res.data && res.data.key_path) {
          $("sshKey").value = res.data.key_path;
          $("gateSshKey").value = res.data.key_path;
        }
        if (res.data && res.data.fast_path_used) {
          appendLog("已走多设备快速通道追加本机公钥（跳过重复上传 SSH 组件）");
        }
        if (res.ssh_command) {
          if ($("ssh-cmd-text")) { $("ssh-cmd-text").textContent = res.ssh_command; }
          if ($("ssh-cmd-bar")) { $("ssh-cmd-bar").hidden = false; }
          appendLog("可直接运行登录：" + res.ssh_command);
        }
        if (res.data && res.data.console_url && $("btn-open-console")) {
          $("btn-open-console").href = res.data.console_url;
          $("btn-open-console").hidden = false;
        }
        if (kind === "ssh" && $("forceKey")) {
          $("forceKey").checked = false;
        }
        if (kind === "quick-full" || kind === "install") {
          if ($("quickResetConfig")) { $("quickResetConfig").checked = false; }
          if ($("resetConfig")) { $("resetConfig").checked = false; }
        }
        if (kind === "restore-full") {
          if ($("deletePreExistingSSH")) { $("deletePreExistingSSH").checked = false; }
          if ($("restoreConfig")) { $("restoreConfig").value = ""; }
          if ($("restore-config-details")) { $("restore-config-details").open = false; }
        }
        if (kind === "telnet-on") {
          var telPw = (res.data && typeof res.data.telnet_password === "string") ? res.data.telnet_password : "";
          if (telPw) {
            setTempTelnetPassword(telPw);
            appendLog("Telnet 已开启，已生成一次性临时密码（仅在上方提示条展示，不会写入日志）。");
          } else {
            clearTempTelnetPassword();
            appendLog("Telnet 已通过 SSH 即时开启（沿用路由器原有 Telnet 密码，未生成新密码）。");
          }
        }
        if (kind === "telnet-off") {
          clearTempTelnetPassword();
        }
        if (kind === "stock-tuning-rollback" && res.data && !res._noop) {
          var rb = res.data;
          var rbParts = [rb.summary || ("已撤销 " + (rb.restored_count || 0) + " 项 AI 做过的原厂修改")];
          if (Array.isArray(rb.changed_items) && rb.changed_items.length) {
            rbParts.push("已恢复范围：" + rb.changed_items.join("、"));
          }
          if (rb.journal_source && rb.journal_source !== "none") {
            rbParts.push("记录来源：" + (rb.journal_source === "router" ? "路由器" : "本机备份记录"));
          }
          var hasRbWarn = Array.isArray(rb.warnings) && rb.warnings.length > 0;
          if (hasRbWarn) {
            rbParts.push("提示：" + rb.warnings.join("；"));
          }
          renderStockTuningResult(hasRbWarn ? "warn" : "ok", rbParts.join(" · "));
          appendLog(rbParts.join(" · "));
        }
        setPercent(100);
        if (res.data && res.data.partial) {
          if (kind === "restore-full" && res.data.ssh_kept) {
            appendLog("已保留原有 SSH");
          }
          var hasResidue = Array.isArray(res.data.residue) && res.data.residue.length > 0;
          setRunBadge(hasResidue ? "部分完成（存在残留）" : "部分完成（存在告警）", "warn");
          appendLog(hasResidue ? "提示: 操作部分完成，检测到以下残留项：" : "提示: 操作部分完成，请检查以下告警项：");
          if (hasResidue) {
            appendLog("残留项: " + res.data.residue.join(", "));
          }
          if (Array.isArray(res.data.warnings) && res.data.warnings.length) {
            res.data.warnings.forEach(function (w) { appendLog("提示: " + w); });
          }
        } else if (kind === "restore-full" && res.data && res.data.ssh_kept) {
          setRunBadge("恢复完成（已保留原有 SSH）", "warn");
          if (Array.isArray(res.data.warnings) && res.data.warnings.length) {
            res.data.warnings.forEach(function (w) { appendLog("提示: " + w); });
          }
          appendLog("恢复完成（已保留原有 SSH）");
        } else {
          setRunBadge("已完成", "ok");
          if (res.data && Array.isArray(res.data.warnings) && res.data.warnings.length) {
            res.data.warnings.forEach(function (w) { appendLog("提示: " + w); });
          }
          appendLog("操作完成");
          if (kind === "quick-full" || kind === "install" || kind === "upgrade-router") {
            var doneConsole = (res.data && res.data.console_url) || consoleURL($("gateHost") ? $("gateHost").value.trim() : "");
            var needsNewPanelPw = (res.data && res.data.config_preserved === true) ? false : installNeedsNewPanelPassword;
            var doneText = needsNewPanelPw
              ? "首次打开 :9099 时，请新建一个 ZTEPlus 面板密码（独立于路由器原厂密码，不会修改原厂后台与 Wi-Fi 密码）。项目完全开源免费，用得顺手欢迎给仓库点个 Star。"
              : "现在可以打开控制台，继续使用原有 ZTEPlus 面板密码登录。项目完全开源免费，用得顺手欢迎给仓库点个 Star。";
            setInstallSuccessCard({
              title: kind === "upgrade-router" ? "路由器端升级完成" : "ZTEPlus 安装完成",
              text: doneText,
              consoleURL: doneConsole,
            });
          } else if (kind === "quick-ssh" || kind === "ssh") {
            setInstallSuccessCard({
              title: "永久 SSH 已就绪",
              text: "局域网公钥 SSH 已固化并验证通过。项目完全开源免费，用得顺手欢迎点个 Star。",
              consoleURL: "",
            });
          }
        }
        var after = [refreshFiles(), refreshBackups(), discoverLocal(false)];
        if (!res._noop && (kind === "backup" || kind === "ssh" || kind === "quick-ssh" || kind === "quick-full" || kind === "install")) {
          var syncAfter = Promise.all([after[0], after[1], after[2]]).then(function () {
            if (state.extBackup && state.extBackup.bound && state.extBackup.autoSync) {
              triggerExternalBackupSync(true);
            }
          });
          after.push(syncAfter);
        }
        if (shouldRefreshInspect && !res._noop) {
          var inspectPromise = quietInspect(refreshDelay, { upgrade: kind === "upgrade-router" }).then(function (checked) {
            if (!lastInspectLoggedIn()) {
              var waitAdvice = checked
                ? "设备正在重启或尚未恢复连接，工具箱会自动等待上线并重新检测…"
                : "暂时无法连上设备，工具箱会自动等待上线并重新检测…";
              setRunBadge("等待设备恢复上线…", "warn");
              if (state.reconnect && state.reconnect.pending) {
                scheduleAutoRecheck(AUTO_RECHECK_INTERVAL_MS, true);
              } else {
                renderReconnect({
                  pending: true,
                  autoRecheck: true,
                  title: "等待设备恢复上线",
                  advice: waitAdvice,
                });
              }
            }
          });
          after.push(inspectPromise);
        }
        return Promise.all(after);
      })
      .catch(function (err) {
        var errMsg = (err && err.message) ? String(err.message) : "操作失败";
        var hasLocalPkg = !!($("zteplusXz") && $("zteplusXz").value.trim());
        var cloudFail = !!(err && err.errorCode === "cloud_download_failed") || (
          (kind === "quick-full" || kind === "install") && !hasLocalPkg && (
            errMsg.indexOf("下载发布清单失败") !== -1 ||
            (errMsg.indexOf("下载") !== -1 && (
              errMsg.indexOf("404") !== -1 ||
              errMsg.indexOf("超时") !== -1 ||
              errMsg.indexOf("EOF") !== -1 ||
              errMsg.indexOf("连接") !== -1 ||
              /network/i.test(errMsg)
            ))
          )
        );
        if (cloudFail) {
          setRunBadge("云端拉取失败，可改用本地包", "warn");
          showFailureStage("云端拉取失败", errMsg, "可改选本地安装包离线安装", (err && err.errorCode) || "cloud_download_failed");
          appendLog("错误: " + errMsg);
          var fbBanner = $("cloud-fallback-banner");
          var fbMsg = $("cloud-fallback-msg");
          if (fbMsg) {
            var isLiteFb = isLiteProduct(effCaps);
            fbMsg.textContent = "未能从在线发布源拉取安装包（" + errMsg + "）。可点击下方选择已下载的 " +
              (isLiteFb ? liteArtifactNameForCaps(effCaps) : "zteplus.xz") + " 进行离线安装。";
          }
          if (fbBanner) { fbBanner.hidden = false; }
          showToast("云端拉取失败，可点此选择本地安装包离线安装", "warn");
          return;
        }
        if (err && err.errorCode === "stock_uu_conflict") {
          state.stockUUConflict = true;
          syncChainStockUUVisibility(state.lastInspect);
          setRunBadge("检测到原厂 UU 冲突", "warn");
          showFailureStage("检测到原厂 UU 冲突", errMsg, "可在原厂后台关闭/卸载 UU，或勾选链式共存（Beta）后重试", "stock_uu_conflict");
          appendLog("错误: " + errMsg);
          showToast("检测到原厂 UU 加速器冲突，可关闭/卸载或勾选 Beta 链式共存后重试", "warn");
          var uuScrollTarget = $("qduu-chain-banner");
          if ($("panel-advanced") && !$("panel-advanced").hidden && $("qduu-chain-adv-wrap")) {
            uuScrollTarget = $("qduu-chain-adv-wrap");
          }
          if (uuScrollTarget && typeof uuScrollTarget.scrollIntoView === "function") {
            uuScrollTarget.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
          }
          if (err.telnetLeftOpen && needsReview(kind)) {
            setRunBadge("UU 冲突 · 核对 Telnet 状态中", "warn");
            appendLog("临时 Telnet 关闭未确认，正在后台核对设备状态。");
            return quietInspect(500, { preserveFailure: true }).then(function (checked) {
              if (!checked) {
                renderReconnect({ pending: true, autoRecheck: true, title: "上次操作结果待核对", advice: "检测到原厂 UU 冲突且未确认临时 Telnet 已关闭，工具箱会自动重新检测设备状态。" });
              }
            });
          }
          return;
        }
        if (err && (err.preflight || err.errorCode === "host_key_changed")) {
          var pfTitle = err.errorCode === "host_key_changed" ? "主机指纹已变更" : "校验未通过";
          setRunBadge(pfTitle, "warn");
          showFailureStage(pfTitle, errMsg, "", err && err.errorCode);
          appendLog("错误: " + errMsg);
          showToast(
            err.errorCode === "host_key_changed"
              ? "路由器 SSH 主机指纹已变更，请先点击「信任新主机指纹」"
              : errMsg,
            "warn"
          );
          return;
        }
        var abortHint = connectionAbortHint(errMsg);
        setRunBadge("执行失败", "warn");
        showFailureStage("执行失败", errMsg, abortHint, err && err.errorCode);
        appendLog("错误: " + errMsg);
        if (abortHint) {
          appendLog("排查建议: " + abortHint);
          showToast(abortHint, "warn");
        } else {
          showToast("执行失败，请查看进度与日志中的报错信息", "warn");
        }
        if (needsReview(kind)) {
          setRunBadge("执行失败 · 核对状态中", "warn");
          appendLog("正在后台核对设备状态，请根据上方报错处理后再重试。");
          return quietInspect(500, { preserveFailure: true }).then(function (checked) {
            if (!checked) {
              renderReconnect({ pending: true, autoRecheck: true, title: "上次操作结果待核对", advice: "检测暂未完成，工具箱会自动等待设备上线并重新检测。" });
            }
          });
        }
      })
      .then(function () { setBusy(false); });
  }

  function openPanelPasswordDialog() {
    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    if (!effCaps.can_reset_panel_password) {
      appendLog("提示: " + capabilityBlockedReason(effCaps));
      return;
    }
    var dlg = $("panel-pw-dialog");
    $("panelNewPw").value = "";
    $("panelConfirmPw").value = "";
    $("panel-pw-error").hidden = true;
    $("panel-pw-error").textContent = "";
    var radios = document.querySelectorAll('input[name="pwMode"]');
    if (radios.length) { radios[0].checked = true; }
    $("panel-pw-fields").hidden = false;
    var sshAuthed = !!(state.lastInspect && state.lastInspect.ssh && state.lastInspect.ssh.authenticated);
    var sshWarn = $("panel-pw-ssh-warn");
    if (sshWarn) { sshWarn.hidden = sshAuthed; }
    var submitBtn = $("btn-submit-panel-pw");
    if (submitBtn) { submitBtn.disabled = !sshAuthed; }
    dlg.showModal();
    if (sshAuthed) {
      setTimeout(function () { $("panelNewPw").focus(); }, 30);
    }
  }

  function submitPanelPassword(e) {
    e.preventDefault();
    if (state.busy) { return; }
    var modeInput = document.querySelector('input[name="pwMode"]:checked');
    var clearMode = !!(modeInput && modeInput.value === "clear");
    var newPw = $("panelNewPw").value;
    var confirmPw = $("panelConfirmPw").value;
    var errBox = $("panel-pw-error");
    errBox.hidden = true;

    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    if (!effCaps.can_reset_panel_password) {
      errBox.textContent = capabilityBlockedReason(effCaps);
      errBox.hidden = false;
      return;
    }

    if (!clearMode) {
      if (newPw.length < 8) {
        errBox.textContent = "面板新密码至少需要 8 个字符。";
        errBox.hidden = false;
        return;
      }
      if (newPw !== confirmPw) {
        errBox.textContent = "两次输入的密码不一致，请核对。";
        errBox.hidden = false;
        return;
      }
    }

    if (isUnregisteredAuto(state.lastInspect)) {
      errBox.textContent = UNREGISTERED_BLOCKED_REASON;
      errBox.hidden = false;
      return;
    }

    $("panel-pw-dialog").close("ok");
    function runPanelPasswordReset() {
      resetRun();
      setBusy(true);
      appendLog(clearMode ? "正在清空 ZTEPlus 面板密码…" : "正在重置 ZTEPlus 面板密码…");
      saveConfig(true)
        .then(function () {
          return post("/api/panel-password", clearMode ? { clear: true } : { new_password: newPw });
        })
        .then(function (res) {
          $("panelNewPw").value = "";
          $("panelConfirmPw").value = "";
          if (!res.ok) { throw new Error(res.error || "重置失败"); }
          setRunBadge("密码已重置", "ok");
          appendLog(clearMode
            ? "面板密码已清空，下次打开 ZTEPlus 控制台时将提示设置新密码。"
            : "面板密码已重置生效，旧登录状态已清除。");
        })
        .catch(function (err) {
          setRunBadge("重置失败", "warn");
          appendLog("错误: " + err.message);
        })
        .then(function () { setBusy(false); });
    }
    if (isUnregisteredPinned(state.lastInspect)) {
      confirmForceTryIfNeeded("panel-password").then(function (ackOK) {
        if (!ackOK) {
          appendLog("强行套用未登记机型：已取消重置面板密码");
          return;
        }
        runPanelPasswordReset();
      });
      return;
    }
    runPanelPasswordReset();
  }

  function renderPlanBox(plan) {
    var box = $("dialog-plan");
    if (!box) { return; }
    box.textContent = "";
    if (!plan) {
      box.hidden = true;
      return;
    }
    if (plan.kind === "list") {
      var listWrap = document.createElement("div");
      listWrap.className = "dialog-list-box " + (plan.tone || "info");
      if (plan.heading) {
        var hd = document.createElement("strong");
        hd.className = "dialog-list-head";
        hd.textContent = plan.heading;
        listWrap.appendChild(hd);
      }
      var listUl = document.createElement("ul");
      listUl.className = "dialog-plain-list";
      (Array.isArray(plan.items) ? plan.items : []).forEach(function (itemText) {
        var li = document.createElement("li");
        li.textContent = itemText;
        listUl.appendChild(li);
      });
      listWrap.appendChild(listUl);
      box.appendChild(listWrap);
      box.hidden = false;
      return;
    }
    var meta = document.createElement("div");
    meta.className = "plan-meta";

    var chLabel = "通道未就绪";
    var chTone = "warn";
    if (plan.already_clean) {
      chLabel = "已是目标状态";
      chTone = "ok";
    } else if (plan.channel === "ssh") {
      chLabel = "通道：现有 SSH（直连）";
      chTone = "ok";
    } else if (plan.channel === "telnet_existing") {
      chLabel = "通道：现有 LAN Telnet（免重启）";
      chTone = "info";
    } else if (plan.channel === "telnet_reboot") {
      chLabel = "通道：自动开启临时 Telnet（需重启一次）";
      chTone = "warn";
    } else if (plan.channel === "web") {
      chLabel = "通道：原厂 Web 配置导入";
      chTone = "info";
    }
    var chTag = document.createElement("span");
    chTag.className = "tag " + chTone;
    chTag.textContent = chLabel;
    meta.appendChild(chTag);

    var rbTag = document.createElement("span");
    rbTag.className = "tag " + (plan.will_reboot ? "warn" : "ok");
    rbTag.textContent = plan.will_reboot ? "期间会重启路由器" : "无需重启";
    meta.appendChild(rbTag);

    if (plan.estimated_duration) {
      var durTag = document.createElement("span");
      durTag.className = "tag neutral";
      durTag.textContent = "预计：" + plan.estimated_duration;
      meta.appendChild(durTag);
    }
    box.appendChild(meta);

    if (!plan.already_clean && plan.channel !== "none") {
      var impact = document.createElement("div");
      impact.className = "plan-impact " + (plan.will_reboot ? "warn" : "ok");
      impact.textContent = plan.will_reboot
        ? "⚠ 会重启路由器并短暂断网（约 1–2 分钟）：确认后期间 Wi-Fi 与宽带会中断，请勿给路由器断电；如使用纯 Wi-Fi 操作，重启后请确保设备已连回该路由器 Wi-Fi，工具箱会全程显示安抚进度并自动复检上线。"
        : "✓ 无需重启路由器，不会断网：操作期间 Wi-Fi 与宽带保持在线，通常 5–15 秒内完成。";
      box.appendChild(impact);
    }

    var steps = Array.isArray(plan.steps) ? plan.steps : [];
    if (steps.length) {
      var ul = document.createElement("ul");
      ul.className = "plan-steps";
      steps.forEach(function (st) {
        var li = document.createElement("li");
        li.className = "plan-step";
        var tag = document.createElement("span");
        if (st.status === "skip") {
          tag.className = "tag neutral";
          tag.textContent = "跳过";
        } else if (st.status === "prereq") {
          tag.className = "tag warn";
          tag.textContent = "前置";
        } else {
          tag.className = "tag info";
          tag.textContent = "执行";
        }
        var body = document.createElement("div");
        body.className = "plan-step-body";
        var strong = document.createElement("strong");
        strong.textContent = st.label || st.key || "";
        var detail = document.createElement("span");
        detail.textContent = st.detail || "";
        body.appendChild(strong);
        if (st.detail) { body.appendChild(detail); }
        li.appendChild(tag);
        li.appendChild(body);
        ul.appendChild(li);
      });
      box.appendChild(ul);
    }
    box.hidden = false;
  }

  function confirmDialog(title, text, danger, plan, infoOnly, okLabel, ackText) {
    var dialog = $("confirm-dialog");
    if (dialog.open) { return Promise.resolve(false); }
    // Android Back / Esc may close the dialog without changing returnValue.
    dialog.returnValue = "cancel";
    $("dialog-title").textContent = title;
    $("dialog-text").textContent = text;
    renderPlanBox(plan || null);
    var cancelBtn = $("dialog-cancel");
    var okBtn = $("dialog-ok");
    var ackWrap = $("dialog-ack-wrap");
    var ackBox = $("dialog-ack");
    var ackSpan = $("dialog-ack-text");
    var requireAck = !infoOnly && !!ackText && !!ackWrap && !!ackBox;
    if (cancelBtn) { cancelBtn.hidden = !!infoOnly; }
    if (okBtn) {
      var defaultLabel = infoOnly ? "知道了" : ((plan && plan.will_reboot) ? "确认执行（会重启）" : "确认执行");
      okBtn.textContent = okLabel || defaultLabel;
      okBtn.className = infoOnly ? "primary small" : (danger ? "danger small" : "primary small");
      okBtn.disabled = requireAck;
    }
    function syncAck() {
      if (okBtn && requireAck) {
        okBtn.disabled = !ackBox.checked;
      }
    }
    if (ackWrap && ackBox) {
      ackWrap.hidden = !requireAck;
      ackBox.checked = false;
      if (ackSpan) { ackSpan.textContent = requireAck ? String(ackText) : ""; }
      if (requireAck) {
        ackBox.addEventListener("change", syncAck);
      }
    }
    return new Promise(function (resolve) {
      function done() {
        dialog.removeEventListener("close", done);
        if (ackBox && requireAck) {
          ackBox.removeEventListener("change", syncAck);
          ackBox.checked = false;
        }
        if (ackWrap) { ackWrap.hidden = true; }
        if (okBtn) { okBtn.disabled = false; }
        renderPlanBox(null);
        resolve(dialog.returnValue === "ok");
      }
      dialog.addEventListener("close", done);
      dialog.showModal();
    });
  }

  function confirmThen(title, text, body, danger, plan) {
    if (body.restore_config && body.config_bin_path) {
      var selected = (state.backups || []).find(function (entry) {
        return entry.config_bin_path === body.config_bin_path;
      });
      var note = backupFirmwareNote(selected, state.lastInspect);
      if (note) { text += "\n\n" + note; }
    }
    return confirmDialog(title, text, danger, plan, false).then(function (confirmed) {
      if (!confirmed) {
        appendLog(title + "：已取消");
        return null;
      }
      appendLog(title + "：已确认执行" + ((plan && plan.will_reboot) ? "（期间将自动重启路由器并等待上线）" : ""));
      return post("/api/restore", body).catch(function (err) {
        var detail = (err && err.message) ? err.message : "连接中断";
        var msg = "恢复请求已发送，但响应中断，结果未知（" + detail + "）。请先重新检测路由器当前状态。";
        appendLog("提示: " + msg);
        return {
          ok: false,
          unknownOutcome: true,
          needsInspect: true,
          error: msg,
        };
      });
    });
  }

  // Integrity of the stored bytes and compatibility with the last observed
  // device are separate checks. A legacy device.json hint is not a receipt.
  function backupFirmwareNote(item, live) {
    if (!item || !item.verified) {
      return "尚未核实配置文件与备份清单是否一致。请先核对来源、设备和固件。";
    }
    if (!item.firmware_recorded || !item.firmware) {
      return "备份清单未记录固件版本，无法确认与当前固件一致。请保留原文件，另存当前配置。";
    }
    if (!live || !(live.web_ok || (live.ssh && live.ssh.authenticated)) || !live.firmware) {
      return "尚未核实当前设备的固件。请连接后重新检测。";
    }
    if (live.profile_id && item.profile_id && live.profile_id !== item.profile_id) {
      return "备份机型与上次检测的机型不同。请核对目标设备。";
    }
    if (item.firmware.trim().toLowerCase() !== live.firmware.trim().toLowerCase()) {
      return "备份固件与上次检测的固件不同。请保留旧备份，另存当前配置。";
    }
    if (item.host && live.host && item.host !== live.host && !item.same_device) {
      return "备份地址与上次检测的地址不同。请核对是否为同一台设备。";
    }
    if (!item.same_device) { return "无法确认备份来自同一台设备。请保留旧文件，在当前设备重新冷备。"; }
    return "";
  }

  function planAndConfirmRestore(title, fallbackText, body, danger) {
    if (body.tier === "full" && !body.restore_config && !isTier1ConfigOnly(state.lastInspect)) {
      body.reboot_after = true;
    }
    return post("/api/restore/plan", {
      tier: body.tier,
      restore_config: !!body.restore_config,
      config_bin_path: body.config_bin_path || "",
      delete_pre_existing_ssh: !!body.delete_pre_existing_ssh,
      reboot_after: !!body.reboot_after,
    }).then(function (planRes) {
      return (planRes && planRes.ok && planRes.data) ? planRes.data : null;
    }, function () {
      return null;
    }).then(function (plan) {
      if (!plan) {
        return confirmThen(title, fallbackText, body, danger, null);
      }
      if (plan.already_clean) {
        var msg = plan.nothing_to_do_reason || plan.summary || "当前已是目标状态，无需执行。";
        appendLog("提示: " + msg);
        if (typeof showToast === "function") {
          showToast(msg, "ok");
        }
        return { ok: true, _noop: true, data: plan };
      }
      if (plan.channel === "none") {
        var blockMsg = plan.summary || "当前暂不满足恢复前置条件，请先处理提示项后再试。";
        appendLog("预检提示：" + blockMsg);
        return confirmDialog(title, blockMsg, false, null, true).then(function () {
          return null;
        });
      }
      var concisePlan = null;
      if (body.restore_config && body.config_bin_path) {
        var pickedName = String(body.config_bin_path).replace(/^.*[\\/]/, "");
        concisePlan = {
          kind: "list",
          tone: "warn",
          heading: "将导入的配置备份",
          items: [pickedName],
        };
      }
      return confirmThen(title, fallbackText, body, danger, concisePlan);
    });
  }

  function formatTimestamp(iso) {
    if (!iso) { return "未知时间"; }
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return iso; }
    var pad = function (n) { return n < 10 ? "0" + n : String(n); };
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " +
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function selectBackupForRestore(item) {
    if (!item || !item.config_bin_path) { return; }
    setMobileTab("home", false);
    switchMode("advanced");
    var input = $("restoreConfig");
    if (input) {
      input.value = item.config_bin_path;
      syncSmartDisabledStates();
    }
    var details = $("restore-config-details");
    if (details) { details.open = true; }
    if (state.discovered && state.discovered.config_bins) {
      renderChips("chips-restoreConfig", "restoreConfig", state.discovered.config_bins);
    }
    appendLog("已选择配置文件 " + (item.dir_name || item.rel_path));
    var review = backupFirmwareNote(item, state.lastInspect);
    if (review) { appendLog(review); }
    var card = $("card-restore");
    if (card && card.scrollIntoView) {
      card.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
    }
  }

  function deleteBackup(item) {
    if (!item || !item.rel_path || state.busy) { return; }
    var label = item.dir_name || item.rel_path;
    confirmDialog(
      "删除已保存的配置备份",
      "确认删除备份「" + label + "」？删除后无法找回。\n如尚未另存，请先点击「导出」保存一份。",
      true
    ).then(function (confirmed) {
      if (!confirmed) { return; }
      return apiFetch("/api/backups?path=" + encodeURIComponent(item.rel_path), {
        method: "DELETE",
      })
        .then(parseResponseJSON)
        .then(function (res) {
          if (!res || !res.ok) {
            throw new Error((res && res.error) || "删除备份失败");
          }
          var input = $("restoreConfig");
          if (input && item.config_bin_path && input.value.trim() === item.config_bin_path) {
            input.value = "";
            syncSmartDisabledStates();
          }
          appendLog("已删除配置备份：" + label);
          showToast("已删除配置备份：" + label, "ok");
          return Promise.all([refreshBackups(), refreshFiles(), discoverLocal(false)]);
        })
        .catch(function (err) {
          appendLog("错误: " + err.message);
          showToast("删除备份失败：" + err.message, "warn");
        });
    });
  }

  function renderBackupVault(items) {
    state.backups = Array.isArray(items) ? items : [];
    var count = state.backups.length;
    var countEl = $("vault-count");
    if (countEl) {
      countEl.textContent = count + " 份";
      countEl.className = "tag " + (count > 0 ? "ok" : "neutral");
    }
    var statusCount = $("status-vault-count");
    if (statusCount) {
      statusCount.textContent = String(count);
    }
    var list = $("vault-list");
    if (!list) { return; }
    list.textContent = "";
    if (!count) {
      var empty = document.createElement("li");
      empty.className = "muted vault-empty";
      empty.textContent = "暂无已保存的配置备份；首次连接路由器或点击「立即备份配置」后会自动保存至此。";
      list.appendChild(empty);
      return;
    }

    state.backups.forEach(function (it) {
      var li = document.createElement("li");
      li.className = "vault-item";

      var main = document.createElement("div");
      main.className = "vault-item-main";

      var head = document.createElement("div");
      head.className = "vault-item-head";

      var ts = document.createElement("strong");
      ts.className = "vault-item-time";
      ts.textContent = formatTimestamp(it.created_at);
      head.appendChild(ts);

      var badge = document.createElement("span");
      badge.className = "tag " + (it.verified ? "ok" : "warn");
      badge.textContent = it.verified ? (it.same_device ? "文件已校验 · 同机已核对" : "文件已校验") : "文件未校验";
      head.appendChild(badge);

      if (it.clean_stock === true && it.verified) {
        var cleanTag = document.createElement("span");
        cleanTag.className = "tag ok";
        cleanTag.textContent = "纯净原厂";
        head.appendChild(cleanTag);
      } else if (it.stock_uu_pending === true) {
        var uuTag = document.createElement("span");
        uuTag.className = "tag warn";
        uuTag.textContent = "原厂 UU 待核实";
        uuTag.title = "检测到 QdUUplugindEnable=1（与原厂网易 UU 共用字段），允许选择恢复与迁移；实际还原时将核验原厂 UU 备份状态";
        head.appendChild(uuTag);
      } else if (it.clean_stock === false) {
        var snapTag = document.createElement("span");
        snapTag.className = "tag warn";
        snapTag.textContent = "当前快照";
        snapTag.title = "路由器已含插件或已开 Telnet，仅作当前配置留底；恢复原厂时可不选文件直接保留当前上网设置";
        head.appendChild(snapTag);
      }

      var sz = document.createElement("span");
      sz.className = "muted vault-item-size";
      sz.textContent = formatBytes(it.size_bytes);
      head.appendChild(sz);

      main.appendChild(head);

      var metaParts = [];
      if (it.model) { metaParts.push(it.model); }
      if (it.firmware) { metaParts.push((it.firmware_recorded ? "" : "设备记录提示 ") + it.firmware); }
      if (it.host) { metaParts.push(it.host); }
      if (it.stock_uu_pending === true) {
        metaParts.push("原厂 UU 开关开启（还原时按设备实测状态核验）");
      } else if (it.clean_stock === false) {
        metaParts.push("含已装插件/非出厂态（仅作留底，不用于导入覆盖原厂）");
      }
      if (metaParts.length) {
        var meta = document.createElement("div");
        meta.className = "muted vault-item-meta";
        meta.textContent = metaParts.join(" · ");
        main.appendChild(meta);
      }

      var firmwareNote = backupFirmwareNote(it, state.lastInspect);
      if (firmwareNote) {
        var warning = document.createElement("div");
        warning.className = "vault-item-review";
        warning.textContent = firmwareNote;
        main.appendChild(warning);
      }
      var dirEl = document.createElement("div");
      dirEl.className = "vault-item-dir";
      dirEl.textContent = it.dir_name || it.rel_path;
      dirEl.title = it.config_bin_path || "";
      main.appendChild(dirEl);

      li.appendChild(main);

      var actions = document.createElement("div");
      actions.className = "row tight vault-item-actions";

      if (state.capabilities.download_supported) {
        if (it.bundle_download_url) {
          var expZip = document.createElement("a");
          expZip.className = "btn-link ghost tiny";
          expZip.href = it.bundle_download_url;
          expZip.setAttribute("download", "");
          expZip.title = "导出完整备份包（含 config.bin 与同机身份清单），卸载重装或换机后可通过「导入迁移包」完整恢复同机校验";
          expZip.textContent = "导出 (.zip)";
          actions.appendChild(expZip);

          if (it.download_url) {
            var expBin = document.createElement("a");
            expBin.className = "btn-link ghost tiny";
            expBin.href = it.download_url;
            expBin.setAttribute("download", "");
            expBin.title = "仅下载裸 config.bin（供中兴原厂管理页面直接导入；不含同机清单）";
            expBin.textContent = "原厂 .bin";
            actions.appendChild(expBin);
          }
        } else if (it.download_url) {
          var exp = document.createElement("a");
          exp.className = "btn-link ghost tiny";
          exp.href = it.download_url;
          exp.setAttribute("download", "");
          exp.textContent = "导出 .bin";
          actions.appendChild(exp);
        }
      }

      if (it.config_bin_path && (it.clean_stock !== false || it.stock_uu_pending === true)) {
        var useBtn = document.createElement("button");
        useBtn.type = "button";
        useBtn.className = "ghost tiny";
        useBtn.textContent = "用于恢复配置";
        useBtn.addEventListener("click", function () { selectBackupForRestore(it); });
        actions.appendChild(useBtn);
      }

      var delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "danger tiny";
      delBtn.textContent = "删除";
      delBtn.addEventListener("click", function () { deleteBackup(it); });
      actions.appendChild(delBtn);

      li.appendChild(actions);
      list.appendChild(li);
    });
  }

  function refreshBackups() {
    return apiFetch("/api/backups")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res || !res.ok) { return; }
        if (res.platform && !state.capabilities.platform) {
          state.capabilities.platform = res.platform;
        }
        if (res.storage_mode) {
          state.capabilities.storage_mode = res.storage_mode;
          applyCapabilities();
        }
        renderBackupVault(res.data || []);
      })
      .catch(function () { /* ignore */ });
  }

  function refreshFiles() {
    return apiFetch("/api/artifacts")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res.ok) { return; }
        if ($("storage-path") && res.work_dir) {
          $("storage-path").textContent = res.work_dir;
        }
        if ($("profile-path") && res.profile_dir) {
          $("profile-path").textContent = res.profile_dir;
        }
        if ($("legacy-storage-block")) {
          var hasLegacy = !!res.legacy_work_dir;
          $("legacy-storage-block").hidden = !hasLegacy;
          if (hasLegacy) { $("legacy-path").textContent = res.legacy_work_dir; }
        }
        var keys = $("keys");
        if (keys) { keys.textContent = ""; }
        var items = res.data || [];
        var kCount = 0;
        var seenKeys = Object.create(null);
        var latestDownloadPath = "";

        function addKeyItem(label, path, isLegacy, downloadURL) {
          if (!keys) { return; }
          var norm = path.toLowerCase();
          if (seenKeys[norm]) { return; }
          seenKeys[norm] = true;
          var li = document.createElement("li");
          li.className = "key-item";
          var main = document.createElement("div");
          main.className = "key-item-main";
          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "pick-item";
          btn.textContent = label;
          btn.title = "点击选用：" + path;
          btn.addEventListener("click", function () {
            $("sshKey").value = path;
            $("gateSshKey").value = path;
            updatePresetHints();
            appendLog("已选用密钥：" + path);
            if (state.connected && !state.busy) { runInspect(); }
          });
          main.appendChild(btn);
          if (isLegacy) {
            var tag = document.createElement("span");
            tag.className = "legacy-tag";
            tag.textContent = "旧目录";
            main.appendChild(tag);
          }
          li.appendChild(main);
          if (downloadURL && state.capabilities.download_supported) {
            var exp = document.createElement("a");
            exp.className = "btn-link ghost tiny key-export-btn";
            exp.href = downloadURL;
            exp.setAttribute("download", label || "zteplus_ed25519");
            exp.title = "导出此 SSH 私钥文件（未加密，请妥善保管）";
            exp.textContent = "导出";
            li.appendChild(exp);
          }
          keys.appendChild(li);
          kCount++;
        }

        items.forEach(function (it) {
          if (it.kind === "backup") {
            if (!latestDownloadPath && it.download_path && state.capabilities.download_supported) {
              latestDownloadPath = it.download_path;
            }
          } else {
            addKeyItem(it.name, it.path, !!it.legacy, it.download_url || "");
          }
        });

        var latestBtn = $("btn-download-latest-backup");
        if (latestBtn) {
          if (latestDownloadPath && state.capabilities.download_supported) {
            latestBtn.href = backupDownloadURL(latestDownloadPath);
            latestBtn.hidden = false;
          } else {
            latestBtn.hidden = true;
          }
        }

        if (keys && !kCount) {
          var lk = document.createElement("li");
          lk.className = "muted";
          lk.textContent = "暂无密钥";
          keys.appendChild(lk);
        }
        state.lastKeyCount = kCount;
      })
      .catch(function () { /* ignore */ });
  }

  function loadInitialProfile() {
    return apiFetch("/api/profile")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res.ok || !res.data) { return null; }
        var p = res.data;
        state.profile = p;
        if (!state.gateHostUserEdited) {
          setGateHostValue(p.host || "192.168.5.1");
        } else if ($("gateHost")) {
          state.lastGateHost = $("gateHost").value.trim();
          syncGatePasswordPlaceholder();
        }
        if ($("gateProfile")) { $("gateProfile").value = p.profile_id || "auto"; }
        syncGateProfileHint();
        if (p.effective_work_dir) {
          if ($("gateWorkDir")) { $("gateWorkDir").placeholder = "默认 " + p.effective_work_dir; }
        }
        if (p.work_dir) {
          if ($("gateWorkDir")) { $("gateWorkDir").value = p.work_dir; }
        }
        if (p.ssh_key_path) {
          $("gateSshKey").value = p.ssh_key_path;
          $("sshKey").value = p.ssh_key_path;
        }
        $("rememberPassword").checked = p.remember_password !== false;
        $("autoBackup").checked = p.auto_backup !== false;
        if ($("aboutAutoCheckUpdate")) {
          $("aboutAutoCheckUpdate").checked = p.auto_check_update !== false;
        }
        renderGatewayChips();
        return p;
      })
      .catch(function () { return null; });
  }

  function showManualCopyFallback(text) {
    var dlg = $("diag-dialog");
    var pre = $("diag-preview");
    if (dlg && pre && typeof dlg.showModal === "function") {
      pre.textContent = text;
      if (!dlg.open) { dlg.showModal(); }
    }
  }

  function copyTextToClipboard(text, okMsg) {
    if (!text) { return; }
    var onCopied = function () {
      var msg = okMsg || "已复制到剪贴板";
      appendLog(msg);
      showToast(msg, "ok");
    };
    var fallbackExec = function () {
      try {
        if (typeof document !== "undefined" && typeof document.createElement === "function" && typeof document.execCommand === "function") {
          var ta = document.createElement("textarea");
          ta.value = text;
          ta.setAttribute("readonly", "true");
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          var ok = document.execCommand("copy");
          document.body.removeChild(ta);
          if (ok) { onCopied(); return; }
        }
      } catch (_e) { /* fall through to manual preview */ }
      showManualCopyFallback(text);
      appendLog("提示: 剪贴板写入失败，已打开预览框供手动复制");
      showToast("剪贴板写入失败，请手动选中复制", "warn");
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(onCopied).catch(fallbackExec);
    } else {
      fallbackExec();
    }
  }

  function renderAboutMeta(about) {
    if (!about) { return; }
    state.about = about;
    if ($("about-app-name") && about.app_name) {
      $("about-app-name").textContent = about.app_name;
    }
    if ($("about-version") && about.version) {
      $("about-version").textContent = "v" + String(about.version).replace(/^v/i, "");
    }
    if ($("about-license") && about.license) {
      $("about-license").textContent = about.license;
    }
    if ($("about-platform")) {
      var plat = (about.platform || about.os || "") + (about.arch ? (" / " + about.arch) : "");
      $("about-platform").textContent = (about.package_name || "ZTEPlus-Tool") + (plat ? (" · " + plat) : "");
    }
    if ($("about-verify-note") && about.verification) {
      $("about-verify-note").textContent = "安全校验：" + about.verification;
    }
    if ($("about-author-tag") && about.author) {
      $("about-author-tag").textContent = about.author;
    }
    if ($("about-author-desc") && about.author) {
      $("about-author-desc").textContent = "访问 " + about.author + " 的 GitHub 主页";
    }
    var links = [
      ["link-about-github", about.github_url],
      ["link-about-author", about.author_url],
      ["link-about-project", about.project_url],
      ["link-about-releases", about.releases_url],
      ["link-about-issues", about.issues_url],
    ];
    if (about.github_url) {
      if ($("btn-install-success-star")) {
        $("btn-install-success-star").href = about.github_url;
        $("btn-install-success-star").hidden = false;
      }
      if ($("guide-star-link")) {
        $("guide-star-link").href = about.github_url;
        if (state.lastInspect) { renderGuide(state.lastInspect); }
      }
    }
    links.forEach(function (pair) {
      var el = $(pair[0]);
      if (!el) { return; }
      if (pair[1]) {
        el.href = pair[1];
        el.hidden = false;
      } else {
        el.hidden = true;
      }
    });
  }

  function stripInlineMarkdown(s) {
    return String(s || "")
      .replace(/\[([^\[\]]+)\]\([^()\s]+\)/g, "$1")
      .replace(/`([^`]*)`/g, "$1");
  }

  function appendInlineLine(parent, text) {
    var clean = stripInlineMarkdown(text);
    var re = /\*\*([^*]+)\*\*/g;
    var lastIndex = 0;
    var match;
    while ((match = re.exec(clean)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(clean.slice(lastIndex, match.index)));
      }
      var strong = document.createElement("strong");
      strong.textContent = match[1];
      parent.appendChild(strong);
      lastIndex = re.lastIndex;
    }
    if (lastIndex < clean.length) {
      parent.appendChild(document.createTextNode(clean.slice(lastIndex)));
    }
  }

  function renderUpdateNotes(el, rawNotes) {
    if (!el) { return; }
    el.textContent = "";
    var normalized = String(rawNotes || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
    if (!normalized) {
      el.hidden = true;
      return;
    }
    var lines = normalized.split("\n");
    var start = 0;
    while (start < lines.length && !lines[start].trim()) { start++; }
    if (start < lines.length && /^#{1,3}\s+ZTEPlus\s+v?[\w.-]+/i.test(lines[start].trim())) {
      start++;
      while (start < lines.length && !lines[start].trim()) { start++; }
    }
    var ul = null;
    for (var i = start; i < lines.length; i++) {
      var line = lines[i].trim();
      if (!line) {
        ul = null;
        continue;
      }
      var headingMatch = line.match(/^#{1,6}\s+(.*)$/);
      if (headingMatch) {
        ul = null;
        var h4 = document.createElement("h4");
        h4.textContent = stripInlineMarkdown(headingMatch[1]).replace(/\*\*([^*]+)\*\*/g, "$1");
        el.appendChild(h4);
        continue;
      }
      var bulletMatch = line.match(/^[-*+•]\s+(.*)$/);
      if (bulletMatch) {
        if (!ul) {
          ul = document.createElement("ul");
          el.appendChild(ul);
        }
        var li = document.createElement("li");
        appendInlineLine(li, bulletMatch[1]);
        ul.appendChild(li);
        continue;
      }
      ul = null;
      var p = document.createElement("p");
      appendInlineLine(p, line);
      el.appendChild(p);
    }
    el.hidden = !(el.childNodes && el.childNodes.length > 0);
  }

  function setAboutUpdateProgressVisible(visible) {
    var box = $("about-update-progress");
    if (box) { box.hidden = !visible; }
  }

  function syncAboutUpdateProgress(title, detail, percent) {
    var label = $("about-update-progress-label");
    var det = $("about-update-progress-detail");
    var bar = $("about-update-progress-bar");
    var pctEl = $("about-update-progress-pct");
    if (label && typeof title === "string" && title) {
      label.textContent = title;
    }
    if (det && typeof detail === "string") {
      det.textContent = detail;
    }
    if (typeof percent === "number" && !isNaN(percent)) {
      var clamped = Math.max(0, Math.min(100, Math.round(percent)));
      if (bar && bar.style) { bar.style.width = clamped + "%"; }
      if (pctEl) { pctEl.textContent = clamped + "%"; }
    }
  }

  function renderAboutUpdateStatus(info, checkErr) {
    var badge = $("about-update-badge");
    var text = $("about-update-text");
    var notesEl = $("about-update-notes");
    var selfBtn = $("btn-about-self-update");
    var upgBtn = $("btn-about-upgrade-router");
    if (!badge || !text) { return; }

    var isAndroid = isAndroidPlatform();
    var isIOS = isIOSPlatform();
    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    var routerName = isLiteProduct(effCaps) ? "ZTEPlus-Lite" : "ZTEPlus";
    if (selfBtn) { selfBtn.textContent = isAndroid ? "更新工具箱 APK" : "更新工具箱"; }

    var lastTimeNote = state.lastUpdateCheckAt
      ? (" 上次成功检查：" + formatTimestamp(state.lastUpdateCheckAt) + "。")
      : "";
    if (checkErr || state.updateStatus === "source_unreachable") {
      badge.textContent = "更新源不可用";
      badge.className = "tag warn";
      text.textContent = "更新源不可用（无法确认是否有新版本）：" + (checkErr || "当前网络或发布源不可达") + "。" + lastTimeNote;
      renderUpdateNotes(notesEl, "");
      if (selfBtn) { selfBtn.hidden = true; }
      if (upgBtn) { upgBtn.hidden = true; }
      return;
    }
    if (!info) {
      badge.textContent = "未检查";
      badge.className = "tag neutral";
      text.textContent = "尚未检查更新（未访问云端）。点击「立即检查更新」可获取经官方数字签名校验的最新版本信息。";
      renderUpdateNotes(notesEl, "");
      if (selfBtn) { selfBtn.hidden = true; }
      if (upgBtn) { upgBtn.hidden = true; }
      return;
    }

    renderUpdateNotes(notesEl, info && info.notes ? info.notes : "");

    var latest = info.latest_version ? ("v" + info.latest_version.replace(/^v/i, "")) : "未知";
    var rawLatestRouter = info.latest_router_version || info.latest_version;
    var latestRouter = rawLatestRouter ? ("v" + rawLatestRouter.replace(/^v/i, "")) : latest;
    var badgeVer = info.tool_update_available ? latest : latestRouter;
    var curTool = info.current_tool_version ? ("v" + info.current_tool_version.replace(/^v/i, "")) : ($("version") ? $("version").textContent : "");
    var canSelfUpdate = !!(info.tool_update_available && info.self_update_supported && !isIOS && (!isAndroid || state.capabilities.can_install_apk));

    if (info.tool_update_available || info.router_update_available) {
      badge.textContent = "发现 " + badgeVer;
      badge.className = "tag info";
      var lines = [];
      if (info.tool_update_available) {
        lines.push("工具箱当前 " + curTool + "，可升级至 " + latest + (canSelfUpdate
          ? (isAndroid ? "（支持 App 内验签下载并唤起系统覆盖安装）" : "（支持原地验签替换并重启，免重复系统授权）")
          : (isIOS ? "（可前往发行版页面下载新版 IPA 更新）" : "（可前往发行版页面下载）")));
      } else {
        lines.push("工具箱当前 " + curTool + " 已是最新");
      }
      if (info.router_update_available) {
        lines.push("路由器端 " + routerName + " 可更新至 " + latestRouter + "（保留全部配置）");
      } else if (info.current_router_version) {
        lines.push("路由器端 " + routerName + " v" + info.current_router_version.replace(/^v/i, "") + " 已是最新");
      }
      text.textContent = lines.join("；") + "。";
    } else {
      badge.textContent = "已是最新";
      badge.className = "tag ok";
      var routerNote = info.current_router_version ? ("，路由器端 v" + info.current_router_version.replace(/^v/i, "")) : "";
      var cloudNote = (info.latest_router_version && info.latest_router_version !== info.latest_version)
        ? ("云端工具箱 " + latest + " / " + routerName + " " + latestRouter)
        : ("云端最新 " + latest);
      text.textContent = "当前工具箱 " + curTool + routerNote + " 已是最新版本（" + cloudNote + "，已通过签名校验）。" + lastTimeNote;
    }

    var canUpgradeRouterAbout = !!(info.router_update_available && state.connected && effCaps.can_install);
    if (selfBtn) {
      selfBtn.textContent = canUpgradeRouterAbout
        ? (isAndroid ? "先更新工具箱 APK" : "先更新工具箱")
        : (isAndroid ? "更新工具箱 APK" : "更新工具箱");
      selfBtn.className = "primary small";
      selfBtn.hidden = !canSelfUpdate;
    }
    if (upgBtn) {
      upgBtn.textContent = "更新路由器端";
      upgBtn.className = canSelfUpdate ? "ghost small" : "primary small";
      upgBtn.hidden = !canUpgradeRouterAbout;
    }
  }

  function renderUpdateInfo(info, checkErr) {
    if (!checkErr) {
      state.updateInfo = info || null;
    }
    renderAboutUpdateStatus(info || null, checkErr || "");
    var pill = $("update-pill");
    var banner = $("update-banner");
    if (!info || (!info.tool_update_available && !info.router_update_available)) {
      if (pill) { pill.hidden = true; }
      if (banner) { banner.hidden = true; }
      return;
    }
    var latest = info.latest_version ? ("v" + info.latest_version.replace(/^v/i, "")) : "新版本";
    var rawLatestRouter = info.latest_router_version || info.latest_version;
    var latestRouter = rawLatestRouter ? ("v" + rawLatestRouter.replace(/^v/i, "")) : latest;
    var bannerVer = info.tool_update_available ? latest : latestRouter;
    var isAndroid = isAndroidPlatform();
    var isIOS = isIOSPlatform();
    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    var routerName = isLiteProduct(effCaps) ? "ZTEPlus-Lite" : "ZTEPlus";
    var canSelfUpdate = !!(info.tool_update_available && info.self_update_supported && !isIOS && (!isAndroid || state.capabilities.can_install_apk));
    var canUpgradeRouter = !!(info.router_update_available && effCaps.can_install);

    if (pill) {
      pill.textContent = "发现 " + bannerVer;
      pill.hidden = false;
    }
    if (banner) {
      var routerLatestPrefix = (!info.router_update_available && info.current_router_version)
        ? ("路由器端 " + routerName + " v" + info.current_router_version.replace(/^v/i, "") + " 已是最新；")
        : "";
      var detailText = "";
      if (canSelfUpdate && canUpgradeRouter) {
        detailText = isAndroid
          ? ("建议先更新工具箱 APK（保留冷备与密钥），再更新路由器端 " + routerName + " " + latestRouter + "（保留全部配置）；已通过签名校验。")
          : ("建议先更新工具箱（自动重启），再更新路由器端 " + routerName + " " + latestRouter + "（保留全部配置）；已通过签名校验。");
      } else if (canUpgradeRouter) {
        if (info.tool_update_available) {
          detailText = isIOS
            ? ("工具箱已有新版 " + latest + "（请前往发行版下载新版 IPA 覆盖安装）；路由器端 " + routerName + " 可更新至 " + latestRouter + "（保留全部配置）。")
            : ("工具箱已有新版 " + latest + "；路由器端 " + routerName + " 可更新至 " + latestRouter + "（保留全部配置）。");
        } else {
          detailText = "路由器端 " + routerName + " 可更新至 " + latestRouter + "（保留密码、规则与配置，已通过签名校验）。";
        }
      } else if (canSelfUpdate) {
        detailText = routerLatestPrefix + (isAndroid
          ? ("工具箱可更新至 " + latest + "（App 内验签下载并覆盖安装，保留全部冷备与密钥）。")
          : ("工具箱可更新至 " + latest + "（原地更新并自动重启，保留全部备份与密钥）。"));
      } else if (info.tool_update_available) {
        detailText = routerLatestPrefix + (isIOS
          ? ("工具箱已有新版 " + latest + "，请前往发行版页面下载新版 IPA 覆盖安装。")
          : ("工具箱已有新版 " + latest + "，请前往发行版页面下载更新。"));
      } else {
        detailText = "路由器端 " + routerName + " 已有新版 " + latestRouter + "。";
      }
      $("update-banner-title").textContent = "发现新版本 " + bannerVer;
      $("update-banner-detail").textContent = detailText;
      var selfBtn = $("btn-self-update-tool");
      if (selfBtn) {
        selfBtn.textContent = canUpgradeRouter
          ? (isAndroid ? "先更新工具箱 APK" : "先更新工具箱")
          : (isAndroid ? "更新工具箱 APK" : "更新工具箱");
        selfBtn.className = "primary small";
        selfBtn.hidden = !canSelfUpdate;
      }
      var upgBtn = $("btn-upgrade-router");
      if (upgBtn) {
        upgBtn.textContent = "更新路由器端";
        upgBtn.className = canSelfUpdate ? "ghost small" : "primary small";
        upgBtn.hidden = !canUpgradeRouter;
      }
      var relLink = $("btn-release-page");
      if (relLink) {
        if (info.release_page_url) {
          relLink.href = info.release_page_url;
          relLink.hidden = false;
        } else {
          relLink.hidden = true;
        }
      }
      banner.hidden = false;
    }
  }

  function runToolSelfUpdate() {
    if (state.busy || state.relaunchLock) { return; }
    var isAndroid = isAndroidPlatform();
    var latest = (state.updateInfo && state.updateInfo.latest_version)
      ? ("v" + state.updateInfo.latest_version.replace(/^v/i, ""))
      : "最新版本";
    var bodyText = isAndroid
      ? ("将下载 " + latest + " 并通过官方数字签名校验后唤起系统安装器更新。\n无需重启路由器，本机备份和密钥会完整保留。更新内容可在「关于」面板查看。")
      : ("将下载 " + latest + " 并通过官方数字签名校验后自动替换并重启工具箱。\n无需重启路由器，本机备份和密钥会完整保留。更新内容可在「关于」面板查看。");
    confirmDialog(
      "一键更新 ZTEPlus 工具箱至 " + latest,
      bodyText,
      false,
      null,
      false
    ).then(function (confirmed) {
      if (!confirmed) { return; }
      resetRun();
      state.toolUpdateRunning = true;
      setAboutUpdateProgressVisible(true);
      syncAboutUpdateProgress("正在准备更新 " + latest + "…", "获取签名清单与校验信息", 5);
      setBusy(true);
      appendLog("开始下载并验签工具箱更新 " + latest + "…");
      return post("/api/updates/self-update", {})
        .then(function (res) {
          if (!res || !res.ok || !res.data) {
            throw new Error((res && res.error) || "工具箱更新失败");
          }
          var d = res.data;
          setPercent(100);
          var verLabel = d.version ? ("v" + d.version.replace(/^v/i, "")) : latest;
          if (d.relaunching) {
            state.relaunchLock = true;
            syncAboutUpdateProgress("已升级至 " + verLabel + "，正在重启…", "新版本窗口即将自动打开", 100);
            setRunBadge("正在重启新版…", "ok");
            appendLog("已升级至 " + verLabel + "，新版本工具箱窗口即将自动打开；此旧页面可安全关闭。");
            if ($("update-banner-title")) {
              $("update-banner-title").textContent = "工具箱已升级至 " + verLabel + "，正在重启…";
            }
            if ($("update-banner-detail")) {
              $("update-banner-detail").textContent = "新版界面将在几秒内自动打开，此旧标签页可以安全关闭。";
            }
            if ($("btn-self-update-tool")) { $("btn-self-update-tool").hidden = true; }
          } else {
            syncAboutUpdateProgress(isAndroid ? "已唤起系统安装器" : ("已升级至 " + verLabel), d.manual_hint || "", 100);
            setRunBadge(isAndroid ? "已唤起安装器" : "已更新", "ok");
            appendLog(d.manual_hint || ("已替换程序至 " + verLabel + "，请重新打开 ZTEPlus 工具箱。"));
            setBusy(false);
          }
        })
        .catch(function (err) {
          syncAboutUpdateProgress("更新失败", (err && err.message) || "下载或校验失败", state.lastPercent || 0);
          setRunBadge("更新失败", "warn");
          appendLog("错误: " + err.message);
          setBusy(false);
        })
        .then(function () {
          state.toolUpdateRunning = false;
          if (!state.relaunchLock) {
            setAboutUpdateProgressVisible(false);
          }
        });
    });
  }

  function checkForUpdatesQuiet(source) {
    var manual = source === "manual";
    var inspected = source === "inspect" || source === "upgrade";
    var refreshBanner = inspected && state.updateInfo && state.updateInfo.router_update_available;
    if (!manual && source !== "upgrade" && !refreshBanner && $("aboutAutoCheckUpdate") && !$("aboutAutoCheckUpdate").checked) { return Promise.resolve(); }
    if (state.checkingUpdates && !inspected) { return Promise.resolve(); }
    var seq = ++state.updateCheckSeq;
    state.checkingUpdates = true;
    state.lastUpdateAttemptAt = Date.now();
    var chkBtn = $("btn-about-check-update");
    if (chkBtn) {
      chkBtn.disabled = true;
      chkBtn.textContent = "检查中…";
    }
    return apiFetch("/api/updates/check" + (manual ? "?manual=1" : inspected ? "?after_inspect=1" : ""))
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (seq !== state.updateCheckSeq) { return; }
        if (res && res.ok && res.data) {
          state.updateStatus = res.data.status || ((res.data.tool_update_available || res.data.router_update_available) ? "update_available" : "up_to_date");
          state.lastUpdateCheckAt = new Date().toISOString();
          renderUpdateInfo(res.data, "");
          if (manual) {
            var latest = res.data.latest_version ? ("v" + res.data.latest_version.replace(/^v/i, "")) : "";
            var rawRouter = res.data.latest_router_version || res.data.latest_version;
            var latestRouter = rawRouter ? ("v" + rawRouter.replace(/^v/i, "")) : latest;
            var foundVer = res.data.tool_update_available ? latest : latestRouter;
            appendLog((res.data.tool_update_available || res.data.router_update_available)
              ? ("检查更新完成：发现新版本 " + foundVer)
              : ("检查更新完成：当前已是最新版本" + (latest ? ("（" + latest + "）") : "")));
          }
        } else {
          state.updateStatus = (res && res.status) || "source_unreachable";
          if (manual) {
            var errMsg = (res && res.error) || "无法连接发布源";
            renderAboutUpdateStatus(state.updateInfo, errMsg);
            appendLog("提示: 更新源不可用：" + errMsg);
          }
        }
      })
      .catch(function (err) {
        if (seq !== state.updateCheckSeq) { return; }
        state.updateStatus = "source_unreachable";
        if (manual) {
          var msg = (err && err.message) || "网络不可达";
          renderAboutUpdateStatus(state.updateInfo, msg);
          appendLog("提示: 更新源不可用：" + msg);
        }
      })
      .then(function () {
        if (seq !== state.updateCheckSeq) { return; }
        state.checkingUpdates = false;
        if (chkBtn) {
          chkBtn.disabled = false;
          chkBtn.textContent = "立即检查更新";
        }
      });
  }

  function loadAuthorizedKeys() {
    var list = $("authkeys-list");
    if (!list) { return; }
    var effCaps = resolveEffectiveCapabilities(state.lastInspect);
    if (!effCaps.can_manage_ssh_keys) {
      list.textContent = "";
      var disabledLi = document.createElement("li");
      disabledLi.className = "muted";
      disabledLi.textContent = capabilityBlockedReason(effCaps);
      list.appendChild(disabledLi);
      return;
    }
    list.textContent = "";
    var loading = document.createElement("li");
    loading.className = "muted";
    loading.textContent = "正在通过 SSH 读取路由器已授权公钥…";
    list.appendChild(loading);
    apiFetch("/api/ssh/keys")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        list.textContent = "";
        if (res && res.ssh_command && $("ssh-cmd-text")) {
          $("ssh-cmd-text").textContent = res.ssh_command;
        }
        if (!res || !res.ok) {
          var errLi = document.createElement("li");
          errLi.className = "muted";
          errLi.textContent = (res && res.error) ? ("无法读取：" + res.error) : "需要 SSH 已连接后才能读取公钥列表";
          list.appendChild(errLi);
          return;
        }
        var items = Array.isArray(res.data) ? res.data : [];
        if (!items.length) {
          var empty = document.createElement("li");
          empty.className = "muted";
          empty.textContent = "路由器上未找到已授权公钥";
          list.appendChild(empty);
          return;
        }
        items.forEach(function (k) {
          var li = document.createElement("li");
          li.className = "authkey-item";
          var meta = document.createElement("div");
          meta.className = "authkey-meta";
          var top = document.createElement("div");
          top.className = "row tight";
          var typeTag = document.createElement("strong");
          typeTag.textContent = k.comment || k.key_type || "SSH 公钥";
          top.appendChild(typeTag);
          if (k.is_current_device) {
            var curTag = document.createElement("span");
            curTag.className = "tag ok";
            curTag.textContent = "当前设备";
            top.appendChild(curTag);
          }
          meta.appendChild(top);
          var fp = document.createElement("span");
          fp.className = "muted authkey-fp";
          fp.textContent = k.fingerprint;
          meta.appendChild(fp);
          li.appendChild(meta);

          if (!k.is_current_device && items.length > 1) {
            var rmBtn = document.createElement("button");
            rmBtn.type = "button";
            rmBtn.className = "danger tiny";
            rmBtn.textContent = "移除";
            rmBtn.addEventListener("click", function () { removeAuthorizedKey(k); });
            li.appendChild(rmBtn);
          }
          list.appendChild(li);
        });
      })
      .catch(function (err) {
        list.textContent = "";
        var li = document.createElement("li");
        li.className = "muted";
        li.textContent = "读取失败：" + err.message;
        list.appendChild(li);
      });
  }

  function removeAuthorizedKey(item) {
    if (!item || !item.fingerprint || state.busy) { return; }
    if (isUnregisteredAuto(state.lastInspect)) {
      showToast(UNREGISTERED_BLOCKED_REASON, "warn");
      return;
    }
    var preGate = isUnregisteredPinned(state.lastInspect)
      ? confirmForceTryIfNeeded("ssh-key-remove")
      : Promise.resolve(true);
    preGate.then(function (ackOK) {
      if (!ackOK) {
        appendLog("强行套用未登记机型：已取消移除公钥");
        return false;
      }
      return confirmDialog(
        "移除已授权 SSH 公钥",
        "确认移除公钥「" + (item.comment || item.fingerprint) + "」？\n移除后对应设备将无法登录，当前设备和网络不受影响。",
        true
      );
    }).then(function (confirmed) {
      if (!confirmed) { return; }
      return post("/api/ssh/keys/remove", { fingerprint: item.fingerprint })
        .then(function (res) {
          if (!res || !res.ok) { throw new Error((res && res.error) || "移除公钥失败"); }
          appendLog("已从路由器移除 SSH 公钥：" + item.fingerprint);
          showToast("已移除 SSH 公钥", "ok");
          loadAuthorizedKeys();
        })
        .catch(function (err) {
          appendLog("错误: " + err.message);
          showToast("移除公钥失败：" + err.message, "warn");
        });
    });
  }

  function openDiagnosticsDialog() {
    var dlg = $("diag-dialog");
    var pre = $("diag-preview");
    if (!dlg || !pre) { return; }
    state.diagMarkdown = "";
    pre.textContent = "正在生成脱敏排障报告…";
    dlg.showModal();
    apiFetch("/api/diagnostics")
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res || !res.ok || !res.data) {
          throw new Error((res && res.error) || "生成排障报告失败");
        }
        state.diagMarkdown = res.data.markdown || "";
        pre.textContent = state.diagMarkdown || "无可用内容";
      })
      .catch(function (err) {
        pre.textContent = "生成失败：" + err.message;
      });
  }

  function handleMigrationImportSelection() {
    var input = $("migration-upload-input");
    if (!input || !input.files || !input.files.length) { return; }
    var file = input.files[0];
    input.value = "";
    if (file.size > 16 * 1024 * 1024) {
      appendLog("错误: 迁移包超过 16 MiB 上限");
      return;
    }
    var fd = new FormData();
    fd.append("file", file, file.name);
    appendLog("正在导入迁移包：" + file.name + "…");
    apiFetch("/api/migration/import", {
      method: "POST",
      body: fd,
    })
      .then(parseResponseJSON)
      .then(function (res) {
        if (!res || !res.ok || !res.data) {
          throw new Error((res && res.error) || "导入迁移包失败");
        }
        var d = res.data;
        var summary = "迁移包导入完成：新增备份 " + (d.imported_backups ? d.imported_backups.length : 0) +
          " 份、新增密钥 " + (d.imported_keys ? d.imported_keys.length : 0) + " 个";
        if ((d.skipped_backups && d.skipped_backups.length) || (d.skipped_keys && d.skipped_keys.length)) {
          summary += "（已自动跳过相同文件）";
        }
        appendLog(summary);
        showToast("迁移包导入成功，正在重新检测 SSH…", "ok");
        return Promise.all([refreshBackups(), refreshFiles(), discoverLocal(true)])
          .then(function () {
            if (state.connected && !state.busy) {
              return saveConfig(true).then(function () { return runInspect(); });
            }
            return undefined;
          });
      })
      .catch(function (err) {
        appendLog("错误: " + err.message);
        showToast("导入迁移包失败：" + err.message, "warn");
      });
  }

  function pollRecoveredRunning() {
    if (!state.recoveredBusy) { return; }
    apiFetch("/api/status")
      .then(function (resp) {
        if (!resp.ok) { throw new Error("状态请求失败"); }
        return resp.json();
      })
      .then(function (res) {
        if (!state.recoveredBusy) { return; }
        if (!res || !res.ok || typeof res.running !== "boolean") { throw new Error("任务状态未知"); }
        if (res.running) {
          setRunBadge("后台任务执行中…", "info");
          setTimeout(pollRecoveredRunning, 2000);
          return;
        }
        state.recoveredBusy = false;
        if (!state.relaunchLock) {
          setRunBadge("后台任务结束，正在检测", "info");
          appendLog("后台任务已结束，正在重新检测当前状态…");
          quietInspect(400).then(function (checked) {
            if (!checked) {
              renderReconnect({ pending: true, autoRecheck: true, title: "后台任务结果待核对", advice: "工具箱会自动等待设备上线并重新检测。" });
            }
            if (state.reconnect) { setRunBadge("设备提醒", "warn"); }
            else { setRunBadge("检测完成", "neutral"); }
            setBusy(false);
            Promise.all([refreshFiles(), refreshBackups(), discoverLocal(false)]);
          });
        }
      })
      .catch(function () {
        if (state.recoveredBusy) {
          setRunBadge("正在等待后台任务…", "warn");
          setTimeout(pollRecoveredRunning, 2500);
        }
      });
  }

  function init() {
    // onLine reflects internet access on some phones. Show advice only.
    window.addEventListener("offline", function () { $("network-change").hidden = false; });
    syncVaultPlacement();
    syncTopbarHeight();
    window.addEventListener("resize", syncTopbarHeight);
    if (typeof ResizeObserver === "function" && typeof document !== "undefined" && typeof document.querySelector === "function") {
      var topbarEl = document.querySelector(".topbar");
      if (topbarEl) {
        new ResizeObserver(syncTopbarHeight).observe(topbarEl);
      }
    }
    if (window.matchMedia) {
      var mq = window.matchMedia("(max-width: 1023px)");
      if (mq && typeof mq.addEventListener === "function") {
        mq.addEventListener("change", syncVaultPlacement);
      }
    }
    var urlToken = readQueryToken(window.location.search);
    var hadURLToken = !!urlToken;
    var tokenFromStorage = false;
    if (urlToken) {
      sessionToken = urlToken;
      saveStoredSessionToken(urlToken);
    } else {
      sessionToken = loadStoredSessionToken();
      tokenFromStorage = !!sessionToken;
    }
    state.hadURLToken = hadURLToken;
    syncEnvStamps();
    if (hadURLToken && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    var serverRunning = false;
    var sessionAuthError = "";
    var statusReq = apiFetch("/api/status")
      .then(function (resp) {
        if (resp.status === 401 && tokenFromStorage) {
          // Stale sessionStorage token from an earlier process on the same
          // fixed --listen port: discard it and retry once with the cookie.
          sessionToken = "";
          tokenFromStorage = false;
          saveStoredSessionToken("");
          return apiFetch("/api/status");
        }
        return resp;
      })
      .then(function (resp) {
        if (resp.status === 401) {
          sessionAuthError = hadURLToken
            ? "本机工具箱会话令牌校验未通过：请关闭所有工具箱窗口与残留进程后，重新双击打开 ZTEPlus 工具箱。"
            : "当前工具箱页面会话已失效（常见于浏览器恢复了旧标签页或直接打开了不含令牌的地址）：请关闭所有工具箱标签页与残留进程后，重新双击打开 ZTEPlus 工具箱。";
          return { ok: false, code: "session_unauthorized", error: sessionAuthError };
        }
        return resp.json();
      })
      .then(function (res) {
        if (res.ok && typeof res.cookie_auth === "boolean") {
          state.cookieAuthOK = res.cookie_auth;
        }
        if (res.ok && res.version && $("version")) {
          $("version").textContent = formatHeaderVersion(res.version);
          $("version").title = "v" + String(res.version).replace(/^v/i, "");
          syncTopbarHeight();
        }
        if (res.ok && res.gateway) { state.gateway = res.gateway; }
        if (res.ok && Array.isArray(res.profiles)) {
          state.profiles = res.profiles;
          renderProfileOptions(state.profiles);
        }
        if (res.ok && res.running) { serverRunning = true; }
        if (res.ok && res.about) { renderAboutMeta(res.about); }
        syncEnvStamps();
        if (!sessionAuthError) {
          connectEvents();
        }
      })
      .catch(function () {
        if (!sessionAuthError) {
          connectEvents();
        }
      });

    var uploadInput = $("file-upload-input");
    if (uploadInput) {
      uploadInput.addEventListener("change", handleFileUploadSelection);
    }
    var migrationInput = $("migration-upload-input");
    if (migrationInput) {
      migrationInput.addEventListener("change", handleMigrationImportSelection);
    }

    document.addEventListener("click", function (ev) {
      if (ev.defaultPrevented) { return; }
      var target = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
      if (!target) { return; }
      var href = target.getAttribute("href") || "";
      if (href.indexOf("/api/backups/download") !== 0 &&
          href.indexOf("/api/migration/export") !== 0 &&
          href.indexOf("/api/keys/download") !== 0 &&
          href.indexOf("/api/diagnostics") !== 0) {
        return;
      }
      var bridge = getMobileBridge();
      if (bridge && typeof bridge.saveExport === "function") {
        ev.preventDefault();
        bridge.saveExport(href);
        return;
      }
      if (isSandboxStorage()) {
        // Mobile sandbox WebViews (Android WebView & iOS WKWebView) block blob: downloads;
        // keep the loopback href so the native download handler serves it directly.
        return;
      }
      if (state.cookieAuthOK || !sessionToken) { return; }
      ev.preventDefault();
      downloadAuthenticatedLink(href, target.getAttribute("download") || "");
    });

    statusReq
      .then(function () {
        if (sessionAuthError) {
          showGate(sessionAuthError, null, "session_unauthorized");
          return null;
        }
        return loadCapabilities().then(function () { return loadInitialProfile(); });
      })
      .then(function (p) {
        if (sessionAuthError) { return null; }
        return discoverLocal(true).then(function () { return p; });
      })
      .then(function (p) {
        if (sessionAuthError) { return; }
        refreshFiles();
        refreshBackups();
        if (serverRunning) {
          showWorkbench((p && p.host) || "192.168.5.1");
          state.recoveredBusy = true;
          setBusy(true);
          setRunBadge("后台任务执行中…", "info");
          appendLog("检测到后台任务仍在执行，已自动恢复实时进度显示…");
          setTimeout(pollRecoveredRunning, 1500);
          return;
        }
        if (p && p.has_saved_password) {
          return connectRouter(true);
        }
        showGate("");
        if (!p || p.auto_check_update !== false) {
          checkForUpdatesQuiet();
        }
      });

    $("connect-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var savedHost = (state.profile && state.profile.host) ? String(state.profile.host).trim() : "";
      var curHost = $("gateHost").value.trim();
      var hasSaved = !!(state.profile && state.profile.has_saved_password && (!savedHost || !curHost || curHost === savedHost));
      connectRouter(hasSaved && !$("gatePassword").value);
    });
    if ($("gateHost")) {
      state.lastGateHost = $("gateHost").value.trim();
      $("gateHost").addEventListener("input", function () {
        syncGateHostFromInput(true);
      });
      $("gateHost").addEventListener("change", function () {
        syncGateHostFromInput(false);
      });
    }
    if ($("gatePassword")) {
      $("gatePassword").addEventListener("input", function () {
        state.gatewayAutoFillSeq++;
      });
      $("gatePassword").addEventListener("change", function () {
        state.gatewayAutoFillSeq++;
      });
    }
    if ($("btn-scan-lan")) {
      $("btn-scan-lan").addEventListener("click", function () {
        scanLANRouters();
      });
    }
    if ($("btn-switch-lan-ip")) {
      $("btn-switch-lan-ip").addEventListener("click", function () {
        switchToLANIP();
      });
    }
    if ($("btn-cancel-auto-connect")) {
      $("btn-cancel-auto-connect").addEventListener("click", function () {
        autoConnectSeq++;
        state.connecting = false;
        if ($("gate-auto")) { $("gate-auto").hidden = true; }
        if ($("connect-form")) { $("connect-form").hidden = false; }
        setBusy(false);
        setRunBadge("已取消自动连接", "neutral");
        appendLog("已取消自动连接，可手动输入密码或更换地址。");
        var pw = $("gatePassword");
        if (pw && typeof pw.focus === "function") { pw.focus(); }
      });
    }
    if ($("btn-dismiss-net-change")) {
      $("btn-dismiss-net-change").addEventListener("click", function () {
        if ($("network-change")) { $("network-change").hidden = true; }
      });
    }
    $("btn-switch-conn").addEventListener("click", function () {
      state.gatewayCustomHint = "";
      showGate("");
    });
    $("btn-forget-saved").addEventListener("click", function () { forgetSavedPassword(false); });
    $("btn-forget-top").addEventListener("click", function () { forgetSavedPassword(true); });

    $("tab-wizard").addEventListener("click", function () { switchMode("wizard"); });
    $("tab-advanced").addEventListener("click", function () { switchMode("advanced"); });
    var mobTabs = ["home", "progress", "files"];
    for (var mt = 0; mt < mobTabs.length; mt++) {
      (function (tabName) {
        var tabBtn = $("mob-tab-" + tabName);
        if (tabBtn) {
          tabBtn.addEventListener("click", function () { setMobileTab(tabName, true); });
        }
      })(mobTabs[mt]);
    }
    if ($("btn-mob-progress-open")) {
      $("btn-mob-progress-open").addEventListener("click", function () { setMobileTab("progress", true); });
    }
    if ($("btn-mob-progress-close")) {
      $("btn-mob-progress-close").addEventListener("click", function (e) {
        if (e && typeof e.stopPropagation === "function") { e.stopPropagation(); }
        clearMobDockTimer();
        state.lastRunActive = false;
        state.dockDismissed = true;
        if ($("mobile-progress-bar")) { $("mobile-progress-bar").hidden = true; }
        syncMobileProgress();
      });
    }
    if ($("btn-mob-menu")) {
      $("btn-mob-menu").addEventListener("click", function (e) {
        if (e && typeof e.stopPropagation === "function") { e.stopPropagation(); }
        setMobileMenuOpen(!state.mobMenuOpen);
      });
    }
    if ($("topbar-menu")) {
      $("topbar-menu").addEventListener("click", function (e) {
        var t = e && e.target;
        if (t && (t.tagName === "BUTTON" || t.tag === "button" || (typeof t.closest === "function" && t.closest("button")))) {
          closeMobileMenu();
        }
      });
    }
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("click", function (e) {
        if (!state.mobMenuOpen) { return; }
        var t = e && e.target;
        var menu = $("topbar-menu");
        var btn = $("btn-mob-menu");
        if (t && ((menu && (t === menu || (typeof menu.contains === "function" && menu.contains(t)))) ||
          (btn && (t === btn || (typeof btn.contains === "function" && btn.contains(t)))))) {
          return;
        }
        closeMobileMenu();
      });
      document.addEventListener("keydown", function (e) {
        if (state.mobMenuOpen && e && (e.key === "Escape" || e.key === "Esc")) {
          closeMobileMenu();
          var btn = $("btn-mob-menu");
          if (btn && typeof btn.focus === "function") { btn.focus(); }
        }
      });
    }
    $("btn-goto-advanced").addEventListener("click", function () {
      setMobileTab("home", false);
      switchMode("advanced");
    });
    $("btn-goto-restore").addEventListener("click", function () {
      setMobileTab("home", false);
      switchMode("advanced");
      var card = $("card-restore");
      if (card && card.scrollIntoView) { card.scrollIntoView({ behavior: scrollBehavior(), block: "center" }); }
    });
    function jumpToBackupVault() {
      syncVaultPlacement();
      if (isMobileViewport()) {
        setMobileTab("files", true);
      } else {
        setMobileTab("home", false);
        switchMode("advanced");
      }
      refreshBackups();
      var card = $("card-backup-vault");
      if (card && card.scrollIntoView) { card.scrollIntoView({ behavior: scrollBehavior(), block: "center" }); }
    }
    if ($("btn-goto-vault")) {
      $("btn-goto-vault").addEventListener("click", jumpToBackupVault);
    }
    if ($("btn-manage-backups-from-files")) {
      $("btn-manage-backups-from-files").addEventListener("click", jumpToBackupVault);
    }
    if ($("btn-status-vault")) {
      $("btn-status-vault").addEventListener("click", jumpToBackupVault);
    }
    if ($("btn-quick-stock-tuning")) {
      $("btn-quick-stock-tuning").addEventListener("click", function () {
        setMobileTab("home", false);
        switchMode("advanced");
        var card = $("card-stock-tuning");
        if (card) {
          if (card.scrollIntoView) { card.scrollIntoView({ behavior: scrollBehavior(), block: "center" }); }
          card.classList.remove("card-highlight");
          void card.offsetWidth;
          card.classList.add("card-highlight");
        }
      });
    }
    if ($("gateProfile")) {
      $("gateProfile").addEventListener("change", function () {
        state.forceTryAckKey = "";
        syncGateProfileHint();
        var sel = $("gateProfile").value || "auto";
        var targetData = sel === "auto" ? state.lastInspect : null;
        applyTier1ControlState(targetData);
        syncChainStockUUVisibility(targetData);
      });
    }
    if ($("quickChainStockUU")) {
      $("quickChainStockUU").addEventListener("change", function () {
        setChainStockUUChecked($("quickChainStockUU").checked);
      });
    }
    if ($("chainStockUU")) {
      $("chainStockUU").addEventListener("change", function () {
        setChainStockUUChecked($("chainStockUU").checked);
      });
    }
    if ($("btn-refresh-vault")) {
      $("btn-refresh-vault").addEventListener("click", function () {
        refreshBackups();
        refreshFiles();
        discoverLocal(false);
      });
    }
    $("btn-pick-key-banner").addEventListener("click", function () {
      triggerPick("file", "ssh_key", "sshKey", true);
    });
    if ($("btn-append-key-banner")) {
      $("btn-append-key-banner").addEventListener("click", function () {
        if (state.busy) { return; }
        runAction("quick-ssh");
      });
    }
    if ($("btn-import-mig-banner")) {
      $("btn-import-mig-banner").addEventListener("click", function () {
        if ($("migration-upload-input")) { $("migration-upload-input").click(); }
      });
    }
    if ($("btn-panel-pw-fix-ssh")) {
      $("btn-panel-pw-fix-ssh").addEventListener("click", function () {
        $("panel-pw-dialog").close("cancel");
        if (!state.busy) { runAction("quick-ssh"); }
      });
    }
    if ($("btn-panel-pw-pick-key")) {
      $("btn-panel-pw-pick-key").addEventListener("click", function () {
        $("panel-pw-dialog").close("cancel");
        triggerPick("file", "ssh_key", "sshKey", true);
      });
    }
    if ($("btn-reset-hostkey")) {
      $("btn-reset-hostkey").addEventListener("click", function () {
        if (state.busy) { return; }
        var host = $("gateHost").value.trim() || "192.168.5.1";
        confirmDialog(
          "重新信任 SSH 主机指纹",
          "将清除本机记录的 " + host + " 指纹并重新配对检测。\n请确认这是你的路由器（如刚恢复原厂或重装 SSH），操作免重启。",
          false
        ).then(function (confirmed) {
          if (!confirmed) { return; }
          post("/api/ssh/reset-host-key", { host: host })
            .then(function (res) {
              if (!res.ok) { throw new Error(res.error || "重置主机指纹失败"); }
              if (res.profile) { state.profile = res.profile; }
              appendLog("已清除 " + host + " 的旧 SSH 主机指纹，正在重新连接配对…");
              return runInspect();
            })
            .catch(function (err) { appendLog("错误: " + err.message); });
        });
      });
    }

    $("btn-inspect").addEventListener("click", runInspect);
    $("btn-reconnect-inspect").addEventListener("click", runInspect);
    $("btn-reconnect-close").addEventListener("click", closeReconnect);
    $("btn-reconnect-next").addEventListener("click", openRemainingStep);
    $("btn-clear-log").addEventListener("click", clearLog);
    $("btn-copy-log").addEventListener("click", function () {
      var text = $("log") ? $("log").textContent : "";
      if (!text) { return; }
      var header = "# " + buildSafeEnvHeader() + (state.lastErrorCode ? " [" + state.lastErrorCode + "]" : "") + "\n";
      var body = collapseCopyLogLines(text);
      copyTextToClipboard(redactClientText(header + body), "脱敏日志已复制到剪贴板");
    });
    if ($("btn-gate-copy-diag")) {
      $("btn-gate-copy-diag").addEventListener("click", function () {
        copyDiagnosticsQuick(state.lastGateError, state.lastErrorCode);
      });
    }
    if ($("btn-run-copy-diag")) {
      $("btn-run-copy-diag").addEventListener("click", function () {
        copyDiagnosticsQuick(state.lastRunStage, state.lastErrorCode);
      });
    }
    $("btn-refresh-files").addEventListener("click", function () {
      refreshFiles();
      refreshBackups();
      discoverLocal(false);
    });
    $("btn-help").addEventListener("click", function () { $("help-dialog").showModal(); });
    if ($("btn-about")) {
      $("btn-about").addEventListener("click", function () {
        renderAboutMeta(state.about);
        renderAboutUpdateStatus(state.updateInfo, "");
        $("about-dialog").showModal();
      });
    }
    if ($("btn-about-check-update")) {
      $("btn-about-check-update").addEventListener("click", function () {
        checkForUpdatesQuiet("manual");
      });
    }
    if ($("btn-about-self-update")) {
      $("btn-about-self-update").addEventListener("click", function () {
        if ($("about-dialog") && $("about-dialog").open) { $("about-dialog").close("ok"); }
        runToolSelfUpdate();
      });
    }
    if ($("btn-about-upgrade-router")) {
      $("btn-about-upgrade-router").addEventListener("click", function () {
        if ($("about-dialog") && $("about-dialog").open) { $("about-dialog").close("ok"); }
        if (!state.busy) { runAction("upgrade-router"); }
      });
    }
    if ($("aboutAutoCheckUpdate")) {
      $("aboutAutoCheckUpdate").addEventListener("change", function () {
        var enabled = $("aboutAutoCheckUpdate").checked;
        post("/api/config", { auto_check_update: enabled })
          .then(function (res) {
            if (res && res.ok && res.profile) { state.profile = res.profile; }
            appendLog(enabled ? "已开启启动时自动检查新版本" : "已关闭启动时自动检查新版本");
          })
          .catch(function () { /* ignore */ });
      });
    }
    if ($("btn-diag")) {
      $("btn-diag").addEventListener("click", openDiagnosticsDialog);
    }
    if ($("btn-copy-diag")) {
      $("btn-copy-diag").addEventListener("click", function () {
        copyTextToClipboard(state.diagMarkdown, "脱敏排障报告已复制到剪贴板");
      });
    }
    if ($("btn-copy-ssh-cmd")) {
      $("btn-copy-ssh-cmd").addEventListener("click", function () {
        var txt = $("ssh-cmd-text") ? $("ssh-cmd-text").textContent : "";
        copyTextToClipboard(txt, "SSH 登录命令已复制到剪贴板");
      });
    }
    if ($("btn-write-ssh-cfg")) {
      $("btn-write-ssh-cfg").addEventListener("click", function () {
        if (state.busy) { return; }
        var host = $("gateHost").value.trim() || "192.168.5.1";
        var key = $("sshKey").value.trim() || (state.discovered && state.discovered.default_key) || "";
        post("/api/ssh/write-config", { alias: "zteplus-router", host: host, key_path: key })
          .then(function (res) {
            if (!res || !res.ok) { throw new Error((res && res.error) || "写入失败"); }
            appendLog("已写入 " + res.path + "，现在可在终端直接运行：" + res.command);
            showToast("已写入 " + res.path, "ok");
          })
          .catch(function (err) {
            appendLog("错误: " + err.message);
            showToast("写入 SSH 配置失败：" + err.message, "warn");
          });
      });
    }
    if ($("btn-wizard-pick-pkg")) {
      $("btn-wizard-pick-pkg").addEventListener("click", function () {
        var effCaps = resolveEffectiveCapabilities(state.lastInspect);
        triggerPick("file", litePickPurposeForCaps(effCaps), "zteplusXz");
      });
    }
    if ($("btn-wizard-clear-pkg")) {
      $("btn-wizard-clear-pkg").addEventListener("click", function () {
        if ($("zteplusXz")) { $("zteplusXz").value = ""; }
        hideCloudFallback();
        syncWizardPkgUI();
        updatePresetHints();
        if (state.connected) { saveConfig(true).catch(function () { /* ignore */ }); }
        showToast("已切换回在线官方下载", "neutral");
      });
    }
    if ($("btn-cloud-fallback-pick")) {
      $("btn-cloud-fallback-pick").addEventListener("click", function () {
        var effCaps = resolveEffectiveCapabilities(state.lastInspect);
        triggerPick("file", litePickPurposeForCaps(effCaps), "zteplusXz");
      });
    }
    if ($("btn-cloud-fallback-close")) {
      $("btn-cloud-fallback-close").addEventListener("click", hideCloudFallback);
    }
    if ($("zteplusXz")) {
      $("zteplusXz").addEventListener("input", function () {
        syncWizardPkgUI();
        updatePresetHints();
      });
      $("zteplusXz").addEventListener("change", function () {
        syncWizardPkgUI();
        updatePresetHints();
        if (state.connected) { saveConfig(true).catch(function () { /* ignore */ }); }
      });
    }
    if ($("restoreConfig")) {
      $("restoreConfig").addEventListener("input", function () { syncSmartDisabledStates(); });
      $("restoreConfig").addEventListener("change", function () { syncSmartDisabledStates(); });
    }
    if ($("sshKey")) {
      $("sshKey").addEventListener("change", function () {
        updatePresetHints();
        if (state.connected) { saveConfig(true).catch(function () { /* ignore */ }); }
      });
    }
    if ($("btn-export-migration")) {
      $("btn-export-migration").addEventListener("click", function (e) {
        handleMigrationExportClick(e, $("btn-export-migration"));
      });
    }
    if ($("btn-files-export-migration")) {
      $("btn-files-export-migration").addEventListener("click", function (e) {
        handleMigrationExportClick(e, $("btn-files-export-migration"));
      });
    }
    if ($("btn-import-migration")) {
      $("btn-import-migration").addEventListener("click", function () {
        if ($("migration-upload-input")) { $("migration-upload-input").click(); }
      });
    }
    if ($("btn-files-import-migration")) {
      $("btn-files-import-migration").addEventListener("click", function () {
        if ($("migration-upload-input")) { $("migration-upload-input").click(); }
      });
    }
    if ($("btn-ext-pick-dir")) {
      $("btn-ext-pick-dir").addEventListener("click", function () {
        var bridge = getMobileBridge();
        if (bridge && typeof bridge.pickExternalDir === "function") {
          bridge.pickExternalDir();
        }
      });
    }
    if ($("btn-ext-sync-now")) {
      $("btn-ext-sync-now").addEventListener("click", function () {
        triggerExternalBackupSync(false);
      });
    }
    if ($("btn-ext-clear-dir")) {
      $("btn-ext-clear-dir").addEventListener("click", function () {
        var bridge = getMobileBridge();
        if (bridge && typeof bridge.clearExternalDir === "function") {
          bridge.clearExternalDir();
        }
      });
    }
    if ($("chk-ext-auto-sync")) {
      $("chk-ext-auto-sync").addEventListener("change", function () {
        var bridge = getMobileBridge();
        if (bridge && typeof bridge.setExternalAutoSync === "function") {
          bridge.setExternalAutoSync(!!$("chk-ext-auto-sync").checked);
        }
        refreshAndroidExternalBackup();
      });
    }
    refreshAndroidExternalBackup();
    if ($("ssh-authkeys-details")) {
      $("ssh-authkeys-details").addEventListener("toggle", function () {
        if (!$("ssh-authkeys-details").open) { return; }
        if (!resolveEffectiveCapabilities(state.lastInspect).can_manage_ssh_keys) {
          $("ssh-authkeys-details").open = false;
          return;
        }
        loadAuthorizedKeys();
      });
    }
    if ($("btn-refresh-authkeys")) {
      $("btn-refresh-authkeys").addEventListener("click", loadAuthorizedKeys);
    }
    if ($("btn-self-update-tool")) {
      $("btn-self-update-tool").addEventListener("click", runToolSelfUpdate);
    }
    if ($("btn-upgrade-router")) {
      $("btn-upgrade-router").addEventListener("click", function () {
        if (state.busy) { return; }
        runAction("upgrade-router");
      });
    }
    if ($("update-pill")) {
      $("update-pill").addEventListener("click", function () {
        var b = $("update-banner");
        if (state.connected && b && !b.hidden) {
          setMobileTab("home", false);
          if (b.scrollIntoView) {
            b.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
          }
          return;
        }
        if ($("about-dialog")) {
          renderAboutMeta(state.about);
          renderAboutUpdateStatus(state.updateInfo, "");
          $("about-dialog").showModal();
        }
      });
    }
    $("btn-toggle-gate-pw").addEventListener("click", function () {
      var pw = $("gatePassword");
      var show = pw.type === "password";
      pw.type = show ? "text" : "password";
      $("btn-toggle-gate-pw").textContent = show ? "隐藏" : "显示";
    });
    $("btn-toggle-panel-pw").addEventListener("click", function () {
      var pw = $("panelNewPw");
      var cf = $("panelConfirmPw");
      var show = pw.type === "password";
      pw.type = show ? "text" : "password";
      cf.type = show ? "text" : "password";
      $("btn-toggle-panel-pw").textContent = show ? "隐藏" : "显示";
    });

    if ($("btn-install-success-close")) {
      $("btn-install-success-close").addEventListener("click", function () {
        setInstallSuccessCard(null);
      });
    }
    if ($("btn-telnet-pw-toggle")) {
      $("btn-telnet-pw-toggle").addEventListener("click", toggleTempTelnetPassword);
    }
    if ($("btn-telnet-pw-copy")) {
      $("btn-telnet-pw-copy").addEventListener("click", copyTempTelnetPassword);
    }
    if ($("btn-telnet-pw-close")) {
      $("btn-telnet-pw-close").addEventListener("click", clearTempTelnetPassword);
    }
    $("btn-quick-panel-pw").addEventListener("click", openPanelPasswordDialog);
    $("panel-pw-form").addEventListener("submit", submitPanelPassword);
    var pwRadios = document.querySelectorAll('input[name="pwMode"]');
    for (var r = 0; r < pwRadios.length; r++) {
      pwRadios[r].addEventListener("change", function (ev) {
        $("panel-pw-fields").hidden = ev.target.value === "clear";
        $("panel-pw-error").hidden = true;
      });
    }

    var actionButtons = document.querySelectorAll("[data-action]");
    for (var i = 0; i < actionButtons.length; i++) {
      (function (btn) {
        btn.addEventListener("click", function () { runAction(btn.getAttribute("data-action")); });
      })(actionButtons[i]);
    }

    var pickButtons = document.querySelectorAll("[data-pick]");
    for (var j = 0; j < pickButtons.length; j++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          triggerPick(btn.getAttribute("data-pick"), btn.getAttribute("data-purpose"), btn.getAttribute("data-target"), btn.getAttribute("data-target") === "sshKey");
        });
      })(pickButtons[j]);
    }

    var clearButtons = document.querySelectorAll("[data-clear]");
    for (var k = 0; k < clearButtons.length; k++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var id = btn.getAttribute("data-clear");
          var target = $(id);
          if (target) { target.value = ""; }
          if (id === "sshKey") { $("gateSshKey").value = ""; }
          if (id === "gateSshKey") { $("sshKey").value = ""; }
          if (id === "zteplusXz") {
            hideCloudFallback();
            syncWizardPkgUI();
            showToast("已切换回在线官方下载", "neutral");
          }
          if (id === "restoreConfig") {
            syncSmartDisabledStates();
          }
          updatePresetHints();
          if (state.connected) { saveConfig(true).catch(function () { /* ignore */ }); }
        });
      })(clearButtons[k]);
    }

    var dirButtons = document.querySelectorAll("[data-open-dir]");
    for (var m = 0; m < dirButtons.length; m++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var target = btn.getAttribute("data-open-dir");
          post("/api/open-dir", { target: target }).then(function (res) {
            if (!res.ok) { appendLog("提示: " + (res.error || "无法打开目录")); }
          });
        });
      })(dirButtons[m]);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
