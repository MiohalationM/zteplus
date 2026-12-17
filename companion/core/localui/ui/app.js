// ZTEPlus 一键工具 — local UI controller.
//
// Zero dependencies: no framework, no CDN, no inline eval. The session token is
// kept only in an HttpOnly cookie set by the server, and the client never sees
// it, so an XSS in a log line cannot exfiltrate the token.
(function () {
  "use strict";

  var MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

  var state = {
    busy: false,
    connected: false,
    mode: "wizard", // "wizard" | "advanced"
    es: null,
    lastPercent: 0,
    timeline: Object.create(null),
    discovered: null,
    lastInspect: null,
    profile: null,
    backups: [],
    capabilities: {
      platform: "",
      storage_mode: "user_dir",
      native_picker: true,
      native_dir_picker: true,
      can_open_dir: true,
      upload_supported: true,
      download_supported: true,
    },
    pendingUpload: null,
  };

  function $(id) { return document.getElementById(id); }

  function setRunBadge(text, tone) {
    var b = $("run-badge");
    if (!b) { return; }
    b.textContent = text;
    b.className = "tag " + (tone || "neutral");
  }

  function setBusy(busy) {
    state.busy = busy;
    var buttons = document.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      var id = buttons[i].id;
      var keep = id === "btn-clear-log" || id === "btn-copy-log" || id === "btn-help" ||
        id === "tab-wizard" || id === "tab-advanced" || buttons[i].closest("dialog");
      buttons[i].disabled = busy && !keep;
    }
    if (busy) { setRunBadge("执行中…", "info"); }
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
    $("bar").style.width = p + "%";
    $("percent").textContent = p + "%";
  }

  function timelineEntry(step) {
    var key = String(step);
    if (state.timeline[key]) { return state.timeline[key]; }
    var li = document.createElement("li");
    var badge = document.createElement("span");
    badge.className = "step";
    badge.textContent = "步骤 " + key;
    var text = document.createElement("span");
    li.appendChild(badge);
    li.appendChild(text);
    $("timeline").appendChild(li);
    state.timeline[key] = { li: li, text: text };
    return state.timeline[key];
  }

  function onEvent(evt) {
    var entry = timelineEntry(evt.step);
    entry.text.textContent = evt.title + (evt.detail ? " — " + evt.detail : "");
    entry.li.className = evt.level === "done" ? "done" : (evt.level === "warn" ? "warn" : (evt.level === "error" ? "error" : ""));
    setPercent(evt.percent);
    var prefix = evt.level === "error" ? "错误: " : (evt.level === "warn" ? "提示: " : "");
    appendLog(prefix + evt.title + (evt.detail ? " — " + evt.detail : ""));
  }

  function resetRun() {
    state.timeline = Object.create(null);
    $("timeline").textContent = "";
    setPercent(0);
  }

  function connectEvents() {
    if (state.es) { state.es.close(); }
    var es = new EventSource("/api/events");
    es.onmessage = function (msg) {
      try { onEvent(JSON.parse(msg.data)); } catch (e) { /* ignore malformed frame */ }
    };
    es.onerror = function () { /* EventSource retries automatically */ };
    state.es = es;
  }

  function post(path, body) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    }).then(function (resp) {
      return resp.json().catch(function () { return { ok: false, error: "HTTP " + resp.status }; });
    });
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
    var isAndroid = caps.platform === "android" || caps.storage_mode === "app_internal";
    var vaultNotice = $("vault-storage-notice");
    if (vaultNotice) {
      vaultNotice.textContent = isAndroid
        ? "配置备份保存在软件内部存储中，无需额外权限；卸载 App 会一并清除，建议点「导出」另存到手机下载目录或网盘。"
        : "备份保存在独立数据目录（软件升级/重装不丢失）。同一台路由器有一份备份留底即可，多台电脑同时连入互不影响；也可随时点「导出」另存。";
    }
    if (isAndroid && $("storage-note")) {
      $("storage-note").textContent = "配置备份保存在软件内部存储中，无需额外权限；卸载 App 会一并清除，建议点「导出」另存到手机下载目录或网盘。";
    }
  }

  function loadCapabilities() {
    return fetch("/api/capabilities", { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res || !res.ok) { return; }
        state.capabilities = {
          platform: res.platform || "",
          storage_mode: res.storage_mode || (res.platform === "android" ? "app_internal" : "user_dir"),
          native_picker: !!res.native_picker,
          native_dir_picker: !!res.native_dir_picker,
          can_open_dir: !!res.can_open_dir,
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

  function showGateError(msg) {
    var box = $("gate-error");
    if (!box) { return; }
    if (!msg) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.textContent = msg;
    box.hidden = false;
  }

  function showGate(errorMsg) {
    state.connected = false;
    $("workbench").hidden = true;
    $("connect-gate").hidden = false;
    $("conn-pill").hidden = true;
    $("btn-switch-conn").hidden = true;
    $("gate-auto").hidden = true;
    $("connect-form").hidden = false;
    if (state.profile) {
      $("gateHost").value = state.profile.host || "192.168.5.1";
      $("rememberPassword").checked = state.profile.remember_password !== false;
      $("autoBackup").checked = state.profile.auto_backup !== false;
      $("btn-forget-saved").hidden = !state.profile.has_saved_password;
      if (state.profile.has_saved_password) {
        $("gatePassword").placeholder = "已保存加密密码（留空直接连接，或输入新密码）";
        $("gatePassword").required = false;
      } else {
        $("gatePassword").placeholder = "请输入路由器原厂后台密码";
        $("gatePassword").required = true;
      }
      if (state.profile.effective_work_dir) {
        $("gateWorkDir").placeholder = "默认 " + state.profile.effective_work_dir;
        $("workDir").placeholder = "默认 " + state.profile.effective_work_dir;
      }
    }
    showGateError(errorMsg || "");
    setTimeout(function () {
      var pw = $("gatePassword");
      if (pw && !pw.disabled) { pw.focus(); }
    }, 30);
  }

  function showWorkbench(host) {
    state.connected = true;
    $("connect-gate").hidden = true;
    $("workbench").hidden = false;
    $("conn-pill").hidden = false;
    $("btn-switch-conn").hidden = false;
    $("conn-host").textContent = host || $("gateHost").value.trim() || "192.168.5.1";
  }

  function syncSharedInputs(fromGate) {
    if (fromGate) {
      $("sshKey").value = $("gateSshKey").value.trim();
      $("workDir").value = $("gateWorkDir").value.trim();
    } else {
      $("gateSshKey").value = $("sshKey").value.trim();
      $("gateWorkDir").value = $("workDir").value.trim();
    }
  }

  function configPayload() {
    return {
      host: $("gateHost").value.trim() || "192.168.5.1",
      ssh_key_path: $("sshKey").value.trim(),
      work_dir: $("workDir").value.trim(),
      dropbear: $("dropbear").value.trim(),
      remember_password: $("rememberPassword").checked,
      auto_backup: $("autoBackup").checked,
    };
  }

  function saveConfig(silent) {
    syncSharedInputs(false);
    return post("/api/config", configPayload()).then(function (res) {
      if (!res.ok) { throw new Error(res.error || "保存失败"); }
      if (res.profile) { state.profile = res.profile; }
      if (!silent) { appendLog("连接设置已保存"); }
    });
  }

  function consoleURL(host) {
    return location.protocol + "//" + (host || "192.168.5.1") + ":9099/";
  }

  function backupDownloadURL(relPath) {
    return "/api/backups/download?path=" + encodeURIComponent(relPath);
  }

  function updatePresetHints() {
    var d = state.discovered;
    var pkgNote = $("preset-pkg-note");
    if (pkgNote) {
      var hasZte = !!(($("zteplusXz").value.trim()) || (d && d.default_zteplus_xz));
      var hasCore = !!(($("coreXz").value.trim()) || (d && d.default_core_xz));
      if (hasZte && hasCore) {
        pkgNote.textContent = "已检测到本地安装包（离线快速安装）";
      } else if (hasZte || hasCore) {
        pkgNote.textContent = "已检测到部分本地包，其余在线获取";
      } else {
        pkgNote.textContent = "未发现本地安装包，将从 GitHub Releases 在线获取";
      }
    }
    var keyNote = $("preset-key-note");
    if (keyNote) {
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

    $("btn-quick-full").textContent = ztePresent ? "保留配置修复 ZTEPlus" : "开始一键安装";
    if ($("btn-install")) {
      $("btn-install").textContent = ztePresent ? "保留配置修复 ZTEPlus" : "安装 ZTEPlus";
    }
    if ($("quick-reset-config-wrap")) {
      $("quick-reset-config-wrap").hidden = !ztePresent;
      if (!ztePresent && $("quickResetConfig")) { $("quickResetConfig").checked = false; }
    }
    if ($("install-reset-config-wrap")) {
      $("install-reset-config-wrap").hidden = !ztePresent;
      if (!ztePresent && $("resetConfig")) { $("resetConfig").checked = false; }
    }
    $("btn-quick-ssh").textContent = sshAuthed ? "重新固化 SSH" : "仅开启 SSH";

    var presetConsole = $("btn-preset-console");
    if (presetConsole) {
      presetConsole.hidden = !zteRunning;
      if (zteRunning) { presetConsole.href = consoleURL(host); }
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
      text.textContent = "现在可以直接打开控制台管理网络；需要重置控制台密码、备份或恢复原厂时可随时操作。";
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

  function renderStatus(data) {
    state.lastInspect = data;
    var box = $("status");
    box.textContent = "";
    box.hidden = false;

    var telnetOpen = !!(data.telnet && data.telnet.enabled);
    var sshOpen = !!(data.ssh && data.ssh.open);
    var sshAuthed = !!(data.ssh && data.ssh.authenticated);
    var hostKeyChanged = !!(data.ssh && data.ssh.host_key_changed);
    var zteRunning = !!(data.zteplus && data.zteplus.console_open);
    var zteInstalled = !!(data.zteplus && data.zteplus.installed);

    var telnetPill = $("telnet-pill");
    if (telnetPill) {
      telnetPill.hidden = false;
      telnetPill.textContent = telnetOpen ? "Telnet 已开启" : "Telnet 已关闭";
      telnetPill.className = "tag " + (telnetOpen ? "warn" : "neutral");
    }

    var sshLabel = sshAuthed
      ? ("已连接 (" + (data.ssh.user || "root") + ")")
      : (hostKeyChanged ? "主机指纹已变更" : (sshOpen ? "已开启 · 需选私钥" : "未开启"));
    var sshCls = sshAuthed ? "ok" : ((sshOpen || hostKeyChanged) ? "warn" : "muted-v");

    var openSwitches = 0;
    var totalSwitches = Array.isArray(data.upgrade_switches) ? data.upgrade_switches.length : 0;
    if (totalSwitches > 0) {
      for (var i = 0; i < totalSwitches; i++) {
        if (data.upgrade_switches[i].open) { openSwitches++; }
      }
    }
    var upgLabel = !sshAuthed
      ? "需 SSH 读取"
      : (totalSwitches === 0 ? "未读取" : (openSwitches === 0 ? "已关闭" : ("开启 (" + openSwitches + " 项)")));
    var upgCls = !sshAuthed ? "muted-v" : (totalSwitches === 0 ? "muted-v" : (openSwitches === 0 ? "ok" : "warn"));

    var upgTag = $("upgrade-status-tag");
    if (upgTag) {
      upgTag.textContent = upgLabel;
      upgTag.className = "tag " + (upgCls === "ok" ? "ok" : (upgCls === "warn" ? "warn" : "neutral"));
    }

    var freeLabel = sshAuthed ? formatBytes(data.plugin_free_bytes) : "需 SSH 读取";
    var freeCls = !sshAuthed ? "muted-v" : (data.plugin_free_bytes >= 2621440 ? "ok" : "warn");

    var items = [
      { k: "型号", v: data.model || "未知", cls: data.model ? "ok" : "muted-v" },
      { k: "固件版本", v: data.firmware || "未读取", cls: data.firmware ? "ok" : "muted-v" },
      { k: "SSH (22)", v: sshLabel, cls: sshCls },
      { k: "ZTEPlus", v: zteRunning ? "运行中 (:9099)" : (zteInstalled ? "已安装" : "未安装"), cls: zteRunning ? "ok" : (zteInstalled ? "warn" : "muted-v") },
      { k: "原厂自动升级", v: upgLabel, cls: upgCls },
      { k: "/Plugin 可用", v: freeLabel, cls: freeCls },
    ];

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
      quickPwBtn.hidden = !(zteInstalled || zteRunning);
    }

    if (data.warnings && data.warnings.length) {
      data.warnings.forEach(function (w) { appendLog("提示: " + w); });
    }
    updateGuide(data);
    updatePresetHints();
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
    var wd = ($("workDir").value || $("gateWorkDir").value || "").trim();
    var q = wd ? ("?work_dir=" + encodeURIComponent(wd)) : "";
    return fetch("/api/discover" + q, { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res.ok || !res.data) { return; }
        var d = res.data;
        state.discovered = d;
        if (d.work_dir) {
          $("gateWorkDir").placeholder = "默认 " + d.work_dir;
          $("workDir").placeholder = "默认 " + d.work_dir;
        }
        if (autoFill) {
          if (!$("sshKey").value.trim() && d.default_key) {
            $("sshKey").value = d.default_key;
            $("gateSshKey").value = d.default_key;
          }
          if (!$("dropbear").value.trim() && d.default_dropbear) { $("dropbear").value = d.default_dropbear; }
          if (!$("zteplusXz").value.trim() && d.default_zteplus_xz) { $("zteplusXz").value = d.default_zteplus_xz; }
          if (!$("coreXz").value.trim() && d.default_core_xz) { $("coreXz").value = d.default_core_xz; }
        }
        renderChips("chips-gateSshKey", "gateSshKey", d.ssh_keys);
        renderChips("chips-sshKey", "sshKey", d.ssh_keys);
        renderChips("chips-sshKeyBanner", "sshKey", d.ssh_keys);
        renderChips("chips-dropbear", "dropbear", d.dropbear);
        renderChips("chips-zteplusXz", "zteplusXz", d.zteplus_xz);
        renderChips("chips-coreXz", "coreXz", d.core_xz);
        renderChips("chips-restoreConfig", "restoreConfig", d.config_bins);

        var hint = $("discover-hint");
        if (hint) {
          var found = [];
          if (d.default_key) { found.push("已有私钥"); }
          if (d.default_zteplus_xz && d.default_core_xz) { found.push("本地安装包就绪"); }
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
    if (targetId === "gateWorkDir") { $("workDir").value = pickedPath; }
    if (targetId === "workDir") { $("gateWorkDir").value = pickedPath; }
    updatePresetHints();
    appendLog("已选择路径：" + pickedPath);
    if (targetId === "workDir" || targetId === "gateWorkDir") {
      return saveConfig(true).then(function () { return Promise.all([discoverLocal(false), refreshFiles(), refreshBackups()]); });
    }
    if (inspectAfter && state.connected) {
      return runInspect();
    }
    return Promise.resolve();
  }

  function uploadAcceptForPurpose(purpose) {
    if (state.capabilities.platform === "android") {
      // Android SAF often greys out .xz / .bin / extensionless keys if MIME filters are narrow.
      return "";
    }
    switch (purpose) {
      case "zteplus_xz":
      case "core_xz":
        return ".xz,.tar.gz,.zip";
      case "config_bin":
        return ".bin";
      case "ssh_key":
        return "";
      default:
        return ".xz,.bin,.tar.gz,.zip,.key,.pem";
    }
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
      return;
    }
    var fd = new FormData();
    fd.append("file", file, file.name);
    if (pending.purpose) {
      fd.append("purpose", pending.purpose);
    }
    appendLog("正在导入文件：" + file.name + "…");
    fetch("/api/upload", {
      method: "POST",
      credentials: "same-origin",
      body: fd,
    })
      .then(function (resp) {
        return resp.json().catch(function () { return { ok: false, error: "HTTP " + resp.status }; });
      })
      .then(function (res) {
        if (!res.ok || !res.path) {
          throw new Error(res.error || "导入文件失败");
        }
        appendLog("已导入文件：" + res.name + " (" + formatBytes(res.size) + ")");
        return applyPickedPath(pending.targetId, res.path, pending.inspectAfter)
          .then(function () { return discoverLocal(false); });
      })
      .catch(function (err) {
        appendLog("错误: " + err.message);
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
    var host = $("gateHost").value.trim() || "192.168.5.1";
    var pw = $("gatePassword").value;
    if (!pw && !useSaved) {
      showGateError("请输入路由器原厂管理员密码");
      $("gatePassword").focus();
      return Promise.resolve();
    }
    syncSharedInputs(true);
    showGateError("");
    resetRun();
    setBusy(true);
    if (useSaved && !pw) {
      $("gate-auto").hidden = false;
      $("connect-form").hidden = true;
    }
    appendLog("正在验证路由器原厂密码并检测状态…");

    return post("/api/connect", {
      host: host,
      web_password: pw,
      use_saved_password: !!useSaved,
      remember_password: $("rememberPassword").checked,
      auto_backup: $("autoBackup").checked,
      work_dir: $("gateWorkDir").value.trim(),
      ssh_key_path: $("gateSshKey").value.trim(),
      dropbear: $("dropbear").value.trim(),
    })
      .then(function (res) {
        if (!res.ok) {
          throw new Error(res.error || "连接路由器失败");
        }
        if (res.profile) { state.profile = res.profile; }
        $("gatePassword").value = "";
        showWorkbench(res.data && res.data.host ? res.data.host : host);
        renderStatus(res.data);
        setPercent(100);
        setRunBadge("已连接", "ok");
        if (res.backup && res.backup.dir) {
          appendLog("已自动冷备原厂配置：" + res.backup.dir);
        } else if (res.existing_backup) {
          appendLog("本机已有已校验冷备：" + res.existing_backup);
        }
        return Promise.all([refreshFiles(), refreshBackups(), discoverLocal(false)]);
      })
      .catch(function (err) {
        setRunBadge("连接失败", "warn");
        appendLog("错误: " + err.message);
        showGate(err.message);
      })
      .then(function () { setBusy(false); });
  }

  function forgetSavedPassword() {
    if (state.busy) { return; }
    setBusy(true);
    post("/api/profile/forget", {})
      .then(function (res) {
        if (res.ok && res.data) { state.profile = res.data; }
        $("gatePassword").value = "";
        appendLog("已清除本机保存的路由器密码");
        showGate("");
      })
      .catch(function (err) { appendLog("错误: " + err.message); })
      .then(function () { setBusy(false); });
  }

  function runInspect() {
    resetRun();
    setBusy(true);
    appendLog("开始检测路由器状态…");
    return saveConfig(true)
      .then(function () { return post("/api/inspect", {}); })
      .then(function (res) {
        if (!res.ok) { throw new Error(res.error || "检测失败"); }
        renderStatus(res.data);
        setPercent(100);
        setRunBadge("检测完成", "ok");
        appendLog("检测完成");
      })
      .catch(function (err) {
        setRunBadge("检测失败", "warn");
        appendLog("错误: " + err.message);
      })
      .then(function () { setBusy(false); });
  }

  function quietInspect(delayMs) {
    return new Promise(function (resolve) {
      setTimeout(resolve, delayMs || 500);
    }).then(function () {
      return post("/api/inspect", {});
    }).then(function (res) {
      if (res && res.ok && res.data) {
        renderStatus(res.data);
      }
    }).catch(function () { /* ignore post-action refresh error */ });
  }

  function runAction(kind) {
    resetRun();
    setBusy(true);
    var start = saveConfig(true);
    var shouldRefreshInspect = kind !== "backup";
    var refreshDelay = kind === "restore-full" ? 1600 : 500;

    function isZTEPresent() {
      var d = state.lastInspect;
      return !!(d && d.zteplus && (d.zteplus.installed || d.zteplus.console_open));
    }

    function execute() {
      switch (kind) {
        case "quick-full": {
          var ztePresent = isZTEPresent();
          var resetCfg = ztePresent && $("quickResetConfig") && $("quickResetConfig").checked;
          var cfgMode = resetCfg ? "reset" : (ztePresent ? "preserve" : "auto");
          appendLog(ztePresent
            ? (resetCfg ? "开始重置配置并修复 ZTEPlus…" : "开始保留配置修复 ZTEPlus…")
            : "开始一键安装 ZTEPlus 全套…");
          return post("/api/install", {
            zteplus_xz: $("zteplusXz").value.trim(),
            core_xz: $("coreXz").value.trim(),
            core_name: "meow-rs",
            config_mode: cfgMode,
            auto_ssh: true,
            lock_upgrade: true,
            keep_telnet: false,
            force_key: false,
            dropbear_path: $("dropbear").value.trim(),
          });
        }
        case "quick-ssh":
          appendLog("开始一键开启并固化 SSH…");
          return post("/api/ssh", {
            lock_upgrade: true,
            keep_telnet: false,
            force_key: false,
            dropbear_path: $("dropbear").value.trim(),
          });
        case "telnet-on":
          appendLog("开启 LAN Telnet…");
          return post("/api/telnet", { enable: true });
        case "telnet-off":
          appendLog("关闭 Telnet…");
          return post("/api/telnet", { enable: false });
        case "lock-upgrade":
          appendLog("正在关闭原厂自动升级开关…");
          return post("/api/lock-upgrade", {});
        case "ssh":
          appendLog("开始固化 / 修复 SSH…");
          return post("/api/ssh", {
            lock_upgrade: $("lockUpgrade").checked,
            keep_telnet: $("keepTelnet").checked,
            force_key: $("forceKey").checked,
            dropbear_path: $("dropbear").value.trim(),
          });
        case "install": {
          var advPresent = isZTEPresent();
          var advReset = advPresent && $("resetConfig") && $("resetConfig").checked;
          var advMode = advReset ? "reset" : (advPresent ? "preserve" : "auto");
          appendLog(advPresent
            ? (advReset ? "开始重置配置并修复 ZTEPlus…" : "开始保留配置修复 ZTEPlus…")
            : "开始安装 ZTEPlus…");
          return post("/api/install", {
            zteplus_xz: $("zteplusXz").value.trim(),
            core_xz: $("coreXz").value.trim(),
            core_name: "meow-rs",
            config_mode: advMode,
            auto_ssh: $("autoSsh").checked,
            lock_upgrade: $("lockUpgrade").checked,
            keep_telnet: $("keepTelnet").checked,
            force_key: $("forceKey").checked,
            dropbear_path: $("dropbear").value.trim(),
          });
        }
        case "backup":
          appendLog("开始备份原厂 config.bin…");
          return post("/api/backup", {});
        case "restore-standard":
          return confirmThen(
            "仅卸载 ZTEPlus",
            "将卸载 ZTEPlus 控制台并清理全部防火墙规则，但保留 SSH 访问通道；宽带拨号与 Wi-Fi 配置不受影响。",
            { tier: "standard" },
            false
          );
        case "restore-full":
          var cfgBin = $("restoreConfig").value.trim();
          var delPreSSH = !!($("deletePreExistingSSH") && $("deletePreExistingSSH").checked);
          var desc = "将卸载 ZTEPlus、" +
            (delPreSSH ? "强制移除全部 SSH 固化（含已有/未知归属）" : "移除本工具创建的 SSH 固化") +
            "并关闭 Telnet。" +
            (cfgBin ? ("随后会导入所选原厂备份文件（" + cfgBin + "）覆盖网络设置并重启路由器。") : "当前宽带拨号与 Wi-Fi 配置保留不变。") +
            "本机已保存的冷备与私钥会继续保留，不会自动删除。";
          return confirmThen(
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
        if (!res.ok) { throw new Error(res.error || "操作失败"); }
        if (res.data && res.data.key_path) {
          $("sshKey").value = res.data.key_path;
          $("gateSshKey").value = res.data.key_path;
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
        if (kind === "restore-full" && $("deletePreExistingSSH")) {
          $("deletePreExistingSSH").checked = false;
        }
        setPercent(100);
        if (res.data && res.data.partial) {
          var hasResidue = Array.isArray(res.data.residue) && res.data.residue.length > 0;
          setRunBadge(hasResidue ? "部分完成（存在残留）" : "部分完成（存在告警）", "warn");
          appendLog(hasResidue ? "提示: 操作部分完成，检测到以下残留项：" : "提示: 操作部分完成，请检查以下告警项：");
          if (hasResidue) {
            appendLog("残留项: " + res.data.residue.join(", "));
          }
          if (Array.isArray(res.data.warnings) && res.data.warnings.length) {
            res.data.warnings.forEach(function (w) { appendLog("提示: " + w); });
          }
        } else {
          setRunBadge("已完成", "ok");
          if (res.data && Array.isArray(res.data.warnings) && res.data.warnings.length) {
            res.data.warnings.forEach(function (w) { appendLog("提示: " + w); });
          }
          appendLog("操作完成");
        }
        var after = [refreshFiles(), refreshBackups(), discoverLocal(false)];
        if (shouldRefreshInspect) {
          after.push(quietInspect(refreshDelay));
        }
        return Promise.all(after);
      })
      .catch(function (err) {
        setRunBadge("执行失败", "warn");
        appendLog("错误: " + err.message);
      })
      .then(function () { setBusy(false); });
  }

  function openPanelPasswordDialog() {
    var dlg = $("panel-pw-dialog");
    $("panelNewPw").value = "";
    $("panelConfirmPw").value = "";
    $("panel-pw-error").hidden = true;
    $("panel-pw-error").textContent = "";
    var radios = document.querySelectorAll('input[name="pwMode"]');
    if (radios.length) { radios[0].checked = true; }
    $("panel-pw-fields").hidden = false;
    dlg.showModal();
    setTimeout(function () { $("panelNewPw").focus(); }, 30);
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

    $("panel-pw-dialog").close("ok");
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

  function confirmDialog(title, text, danger) {
    var dialog = $("confirm-dialog");
    $("dialog-title").textContent = title;
    $("dialog-text").textContent = text;
    $("dialog-ok").className = danger ? "danger small" : "primary small";
    return new Promise(function (resolve) {
      function done() {
        dialog.removeEventListener("close", done);
        resolve(dialog.returnValue === "ok");
      }
      dialog.addEventListener("close", done);
      dialog.showModal();
    });
  }

  function confirmThen(title, text, body, danger) {
    return confirmDialog(title, text, danger).then(function (confirmed) {
      if (confirmed) {
        appendLog(title + "：已确认执行");
        return post("/api/restore", body);
      }
      appendLog(title + "：已取消");
      return null;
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
    switchMode("advanced");
    var input = $("restoreConfig");
    if (input) { input.value = item.config_bin_path; }
    var details = $("restore-config-details");
    if (details) { details.open = true; }
    if (state.discovered && state.discovered.config_bins) {
      renderChips("chips-restoreConfig", "restoreConfig", state.discovered.config_bins);
    }
    appendLog("已选用原厂备份用于恢复配置：" + (item.dir_name || item.rel_path));
    var card = $("card-restore");
    if (card && card.scrollIntoView) {
      card.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function deleteBackup(item) {
    if (!item || !item.rel_path || state.busy) { return; }
    var label = item.dir_name || item.rel_path;
    confirmDialog(
      "删除已保存的配置备份",
      "确认删除备份「" + label + "」？删除后无法找回；如果尚未另存到其他位置，建议先点「导出」备份一份。",
      true
    ).then(function (confirmed) {
      if (!confirmed) { return; }
      return fetch("/api/backups?path=" + encodeURIComponent(item.rel_path), {
        method: "DELETE",
        credentials: "same-origin",
      })
        .then(function (resp) {
          return resp.json().catch(function () { return { ok: false, error: "HTTP " + resp.status }; });
        })
        .then(function (res) {
          if (!res || !res.ok) {
            throw new Error((res && res.error) || "删除备份失败");
          }
          var input = $("restoreConfig");
          if (input && item.config_bin_path && input.value.trim() === item.config_bin_path) {
            input.value = "";
          }
          appendLog("已删除配置备份：" + label);
          return Promise.all([refreshBackups(), refreshFiles(), discoverLocal(false)]);
        })
        .catch(function (err) {
          appendLog("错误: " + err.message);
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
      badge.textContent = it.verified ? "已校验" : "未校验";
      head.appendChild(badge);

      if (it.clean_stock === true) {
        var cleanTag = document.createElement("span");
        cleanTag.className = "tag ok";
        cleanTag.textContent = "纯净原厂";
        head.appendChild(cleanTag);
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
      if (it.firmware) { metaParts.push(it.firmware); }
      if (it.host) { metaParts.push(it.host); }
      if (it.clean_stock === false) {
        metaParts.push("含已装插件/非出厂态（仅作留底，不用于导入覆盖原厂）");
      }
      if (metaParts.length) {
        var meta = document.createElement("div");
        meta.className = "muted vault-item-meta";
        meta.textContent = metaParts.join(" · ");
        main.appendChild(meta);
      }

      var dirEl = document.createElement("div");
      dirEl.className = "vault-item-dir";
      dirEl.textContent = it.dir_name || it.rel_path;
      dirEl.title = it.config_bin_path || "";
      main.appendChild(dirEl);

      li.appendChild(main);

      var actions = document.createElement("div");
      actions.className = "row tight vault-item-actions";

      if (it.download_url && state.capabilities.download_supported) {
        var exp = document.createElement("a");
        exp.className = "btn-link ghost tiny";
        exp.href = it.download_url;
        exp.setAttribute("download", "");
        exp.textContent = "导出";
        actions.appendChild(exp);
      }

      if (it.config_bin_path && it.clean_stock !== false) {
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
    return fetch("/api/backups", { credentials: "same-origin" })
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
    return fetch("/api/artifacts", { credentials: "same-origin" })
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
        var backups = $("backups");
        var keys = $("keys");
        backups.textContent = "";
        keys.textContent = "";
        var items = res.data || [];
        var bCount = 0, kCount = 0;
        var seenKeys = Object.create(null);
        var latestDownloadPath = "";

        function addKeyItem(label, path, isLegacy) {
          var norm = path.toLowerCase();
          if (seenKeys[norm]) { return; }
          seenKeys[norm] = true;
          var li = document.createElement("li");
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
          li.appendChild(btn);
          if (isLegacy) {
            var tag = document.createElement("span");
            tag.className = "legacy-tag";
            tag.textContent = "旧目录";
            li.appendChild(tag);
          }
          keys.appendChild(li);
          kCount++;
        }

        items.forEach(function (it) {
          if (it.kind === "backup") {
            var li = document.createElement("li");
            li.className = "backup-item";
            li.title = it.path;
            var nameSpan = document.createElement("span");
            nameSpan.className = "backup-name";
            nameSpan.textContent = it.name;
            if (it.legacy) {
              var tag = document.createElement("span");
              tag.className = "legacy-tag";
              tag.textContent = "旧目录";
              nameSpan.appendChild(tag);
            }
            li.appendChild(nameSpan);
            if (it.download_path && state.capabilities.download_supported) {
              latestDownloadPath = it.download_path;
              var dl = document.createElement("a");
              dl.className = "btn-link ghost tiny backup-dl";
              dl.href = backupDownloadURL(it.download_path);
              dl.setAttribute("download", "");
              dl.textContent = "下载备份";
              li.appendChild(dl);
            }
            backups.appendChild(li);
            bCount++;
          } else {
            addKeyItem(it.name, it.path, !!it.legacy);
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

        if (!bCount) {
          var lb = document.createElement("li");
          lb.className = "muted";
          lb.textContent = "暂无备份";
          backups.appendChild(lb);
        }
        if (!kCount) {
          var lk = document.createElement("li");
          lk.className = "muted";
          lk.textContent = "暂无密钥";
          keys.appendChild(lk);
        }
      })
      .catch(function () { /* ignore */ });
  }

  function loadInitialProfile() {
    return fetch("/api/profile", { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!res.ok || !res.data) { return null; }
        var p = res.data;
        state.profile = p;
        $("gateHost").value = p.host || "192.168.5.1";
        if (p.effective_work_dir) {
          $("gateWorkDir").placeholder = "默认 " + p.effective_work_dir;
          $("workDir").placeholder = "默认 " + p.effective_work_dir;
        }
        if (p.work_dir) {
          $("gateWorkDir").value = p.work_dir;
          $("workDir").value = p.work_dir;
        }
        if (p.ssh_key_path) {
          $("gateSshKey").value = p.ssh_key_path;
          $("sshKey").value = p.ssh_key_path;
        }
        if (p.dropbear) { $("dropbear").value = p.dropbear; }
        $("rememberPassword").checked = p.remember_password !== false;
        $("autoBackup").checked = p.auto_backup !== false;
        return p;
      })
      .catch(function () { return null; });
  }

  function init() {
    if (window.location.search.indexOf("token=") !== -1 && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    fetch("/api/status", { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (res.ok && res.version) { $("version").textContent = "v" + res.version; }
      })
      .catch(function () { /* ignore */ });

    connectEvents();

    var uploadInput = $("file-upload-input");
    if (uploadInput) {
      uploadInput.addEventListener("change", handleFileUploadSelection);
    }

    loadCapabilities()
      .then(function () { return loadInitialProfile(); })
      .then(function (p) {
        return discoverLocal(true).then(function () { return p; });
      })
      .then(function (p) {
        refreshFiles();
        refreshBackups();
        if (p && p.has_saved_password) {
          return connectRouter(true);
        }
        showGate("");
      });

    $("connect-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var hasSaved = !!(state.profile && state.profile.has_saved_password);
      connectRouter(hasSaved && !$("gatePassword").value);
    });
    $("btn-switch-conn").addEventListener("click", function () { showGate(""); });
    $("btn-forget-saved").addEventListener("click", forgetSavedPassword);
    $("btn-forget-top").addEventListener("click", forgetSavedPassword);

    $("tab-wizard").addEventListener("click", function () { switchMode("wizard"); });
    $("tab-advanced").addEventListener("click", function () { switchMode("advanced"); });
    $("btn-goto-advanced").addEventListener("click", function () { switchMode("advanced"); });
    $("btn-goto-restore").addEventListener("click", function () {
      switchMode("advanced");
      var card = $("card-restore");
      if (card && card.scrollIntoView) { card.scrollIntoView({ behavior: "smooth", block: "center" }); }
    });
    function jumpToBackupVault() {
      switchMode("advanced");
      refreshBackups();
      var card = $("card-backup-vault");
      if (card && card.scrollIntoView) { card.scrollIntoView({ behavior: "smooth", block: "center" }); }
    }
    if ($("btn-goto-vault")) {
      $("btn-goto-vault").addEventListener("click", jumpToBackupVault);
    }
    if ($("btn-status-vault")) {
      $("btn-status-vault").addEventListener("click", jumpToBackupVault);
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
    if ($("btn-reset-hostkey")) {
      $("btn-reset-hostkey").addEventListener("click", function () {
        if (state.busy) { return; }
        var host = $("gateHost").value.trim() || "192.168.5.1";
        confirmDialog(
          "重新信任 SSH 主机指纹",
          "将清除本机已固定的 " + host + " SSH 主机指纹并重新检测配对。请确认你正在连接的是自己的路由器（如刚刚重置或重装过 SSH）。",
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
    $("btn-clear-log").addEventListener("click", clearLog);
    $("btn-copy-log").addEventListener("click", function () {
      var text = $("log").textContent;
      if (!text) { return; }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { appendLog("日志已复制到剪贴板"); });
      }
    });
    $("btn-refresh-files").addEventListener("click", function () {
      refreshFiles();
      refreshBackups();
      discoverLocal(false);
    });
    $("btn-help").addEventListener("click", function () { $("help-dialog").showModal(); });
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

    $("btn-open-panel-pw").addEventListener("click", openPanelPasswordDialog);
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
          updatePresetHints();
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
