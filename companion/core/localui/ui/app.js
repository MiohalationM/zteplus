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
    recoveredBusy: false,
    relaunchLock: false,
    connected: false,
    mode: "wizard", // "wizard" | "advanced"
    es: null,
    lastPercent: 0,
    timeline: Object.create(null),
    discovered: null,
    lastInspect: null,
    profile: null,
    profiles: [],
    backups: [],
    gateway: null,
    about: null,
    updateInfo: null,
    checkingUpdates: false,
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
        id === "btn-about" || id === "btn-diag" || id === "btn-copy-ssh-cmd" ||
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
  }

  function resetRun() {
    state.timeline = Object.create(null);
    $("timeline").textContent = "";
    if ($("stage-caption")) {
      $("stage-caption").textContent = "";
      $("stage-caption").hidden = true;
    }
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

  function isSandboxStorage() {
    var caps = state.capabilities || {};
    return caps.platform === "android" || caps.storage_mode === "app_internal" || caps.storage_mode === "sandbox";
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

  function populateProfileSelect(sel, profiles, desired) {
    if (!sel) { return; }
    var current = desired || sel.value || "auto";
    sel.textContent = "";
    var autoOpt = document.createElement("option");
    autoOpt.value = "auto";
    autoOpt.textContent = "自动识别（推荐 · 支持 BE5100 / 问天 BE7200 Pro+）";
    sel.appendChild(autoOpt);
    (Array.isArray(profiles) ? profiles : []).forEach(function (p) {
      if (!p || !p.id) { return; }
      var opt = document.createElement("option");
      opt.value = p.id;
      var label = p.display_name || p.model || p.id;
      if (p.firmware_min) {
        label += " · " + p.firmware_min + "+";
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
      ($("profileId") && $("profileId").value) ||
      ($("gateProfile") && $("gateProfile").value) ||
      "auto";
    populateProfileSelect($("gateProfile"), profiles, desired);
    populateProfileSelect($("profileId"), profiles, desired);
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
    var writeSshCfgBtn = $("btn-write-ssh-cfg");
    if (writeSshCfgBtn) {
      writeSshCfgBtn.hidden = isAndroid;
    }
    var exportMigBtn = $("btn-export-migration");
    if (exportMigBtn) {
      exportMigBtn.hidden = !caps.download_supported;
    }
    var stockAndroidWrap = $("stock-tuning-android-wrap");
    if (stockAndroidWrap) {
      stockAndroidWrap.hidden = !isAndroid;
    }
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

  function showGateError(msg, hints) {
    var box = $("gate-error");
    if (box) {
      if (!msg) {
        box.hidden = true;
        box.textContent = "";
      } else {
        box.textContent = msg;
        box.hidden = false;
      }
    }
    var hintBox = $("gate-hints");
    if (!hintBox) { return; }
    var list = Array.isArray(hints) ? hints.slice() : [];
    var isAndroid = state.capabilities.platform === "android" || state.capabilities.storage_mode === "app_internal";
    if (msg && isAndroid && list.length === 0) {
      list.push("手机端请确认已连接路由器 Wi-Fi，并暂时关闭移动数据加速或 VPN/代理软件后重试。");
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

  function renderGatewayChips() {
    var box = $("gateway-chips");
    if (!box) { return; }
    var gw = state.gateway;
    var cands = (gw && Array.isArray(gw.candidates)) ? gw.candidates : [];
    if (!cands.length || (cands.length === 1 && cands[0] === "192.168.5.1" && (!gw || !gw.detected))) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.textContent = "";
    box.hidden = false;
    var cur = $("gateHost").value.trim();
    cands.forEach(function (ip) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip" + (cur === ip ? " active" : "");
      btn.textContent = (gw && gw.detected === ip) ? ("当前网关 " + ip) : ip;
      btn.addEventListener("click", function () {
        $("gateHost").value = ip;
        renderGatewayChips();
      });
      box.appendChild(btn);
    });
  }

  function showGate(errorMsg, hints) {
    state.connected = false;
    $("workbench").hidden = true;
    $("connect-gate").hidden = false;
    $("conn-pill").hidden = true;
    $("btn-switch-conn").hidden = true;
    $("gate-auto").hidden = true;
    $("connect-form").hidden = false;
    if (state.profile) {
      var defaultHost = state.profile.host || "192.168.5.1";
      if (!state.profile.has_saved_profile && state.gateway && state.gateway.detected) {
        defaultHost = state.gateway.detected;
      }
      $("gateHost").value = defaultHost;
      if ($("gateProfile") && state.profile.profile_id) {
        $("gateProfile").value = state.profile.profile_id;
      }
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
    renderGatewayChips();
    showGateError(errorMsg || "", hints);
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
      if ($("gateProfile") && $("profileId")) {
        $("profileId").value = $("gateProfile").value || "auto";
      }
    } else {
      $("gateSshKey").value = $("sshKey").value.trim();
      $("gateWorkDir").value = $("workDir").value.trim();
      if ($("gateProfile") && $("profileId")) {
        $("gateProfile").value = $("profileId").value || "auto";
      }
    }
  }

  function configPayload() {
    return {
      host: $("gateHost").value.trim() || "192.168.5.1",
      profile_id: ($("profileId") && $("profileId").value) || "auto",
      ssh_key_path: $("sshKey").value.trim(),
      work_dir: $("workDir").value.trim(),
      dropbear: $("dropbear").value.trim(),
      mirror_mode: $("mirrorMode") ? $("mirrorMode").value : "auto",
      mirror_prefix: $("mirrorPrefix") ? $("mirrorPrefix").value.trim() : "",
      remember_password: $("rememberPassword").checked,
      auto_backup: $("autoBackup").checked,
      auto_check_update: $("aboutAutoCheckUpdate") ? $("aboutAutoCheckUpdate").checked : true,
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
        pkgNote.textContent = "已检测到部分本地包，其余在线获取并验签";
      } else {
        var mMode = $("mirrorMode") ? $("mirrorMode").value : "auto";
        if (mMode === "mirror") {
          pkgNote.textContent = "未发现本地安装包，将优先经国内镜像加速获取并做签名校验";
        } else if (mMode === "direct") {
          pkgNote.textContent = "未发现本地安装包，将从 GitHub 官方直连获取并做签名校验";
        } else {
          pkgNote.textContent = "未发现本地安装包，将在线获取并验签（超时自动切国内加速源）";
        }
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

    var profilePill = $("profile-pill");
    var profMeta = findProfileMeta(data.profile_id);
    if (profilePill) {
      if (data.profile_id) {
        var pinned = !!(state.profile && state.profile.profile_pinned);
        var profLabel = (profMeta && profMeta.display_name) ? profMeta.display_name : data.profile_id;
        profilePill.textContent = profLabel + " · " + (pinned ? "手动" : "自动识别");
        profilePill.title = "当前机型档案：" + data.profile_id + (profMeta && profMeta.firmware_min ? ("（最低支持固件 " + profMeta.firmware_min + "）") : "");
        profilePill.hidden = false;
      } else {
        profilePill.hidden = true;
      }
    }

    var st = data.stock_tuning || null;
    var baselineCount = (st && typeof st.baseline_count === "number") ? st.baseline_count : 0;

    // Home-screen Trouble-Only Rescue Banner:
    // NEVER show when :9099 is online; ONLY show when :9099 is down, SSH is authenticated,
    // and recorded AI stock modifications exist.
    var rescueBanner = $("stock-tuning-rescue-banner");
    var rescueItems = $("stock-tuning-rescue-items");
    var rescueDesc = $("stock-tuning-rescue-desc");
    if (rescueBanner) {
      var showRescueBanner = !zteRunning && sshAuthed && !!st && baselineCount > 0;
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

    var stockTuningTag = $("stock-tuning-tag");
    if (stockTuningTag) {
      if (st && st.attestation_valid) {
        stockTuningTag.textContent = "已核验授权";
        stockTuningTag.className = "tag ok";
      } else if (st && st.attestation_present && !st.attestation_valid) {
        stockTuningTag.textContent = "需重新核验";
        stockTuningTag.className = "tag warn";
      } else if (sshAuthed && (zteRunning || zteInstalled)) {
        stockTuningTag.textContent = "待核验备份";
        stockTuningTag.className = "tag neutral";
      } else if (sshAuthed) {
        stockTuningTag.textContent = "SSH 就绪";
        stockTuningTag.className = "tag info";
      } else {
        stockTuningTag.textContent = "需先开启 SSH";
        stockTuningTag.className = "tag neutral";
      }
    }

    var stockStatusNote = $("stock-tuning-status-note");
    if (stockStatusNote) {
      if (st && st.attestation_valid) {
        var bkKind = st.backup_clean_stock === false ? "当前态备份" : "纯净原厂备份";
        var noteParts = ["✓ 已核验原厂备份（" + bkKind + "）"];
        if (st.attested_firmware) { noteParts.push("固件 " + st.attested_firmware); }
        if (st.backup_sha256_short) { noteParts.push("摘要 " + st.backup_sha256_short); }
        stockStatusNote.textContent = noteParts.join(" · ");
        stockStatusNote.className = "stock-tuning-status-note ok";
        stockStatusNote.hidden = false;
      } else if (st && st.attestation_present && !st.attestation_valid) {
        stockStatusNote.textContent = "当前路由器固件版本与上次核验记录不一致，请重新点击「检查原厂备份并授权」。";
        stockStatusNote.className = "stock-tuning-status-note warn";
        stockStatusNote.hidden = false;
      } else {
        stockStatusNote.hidden = true;
        stockStatusNote.textContent = "";
      }
    }

    var telnetPill = $("telnet-pill");
    if (telnetPill) {
      telnetPill.hidden = false;
      telnetPill.textContent = telnetOpen ? "Telnet 已开启 (:23)" : "Telnet 已关闭";
      telnetPill.className = "tag " + (telnetOpen ? "warn" : "ok");
    }
    var telnetCardTag = $("telnet-card-tag");
    if (telnetCardTag) {
      telnetCardTag.textContent = telnetOpen ? "已开启 (:23)" : "已关闭";
      telnetCardTag.className = "tag " + (telnetOpen ? "warn" : "ok");
    }
    var telnetCardDesc = $("telnet-card-desc");
    if (telnetCardDesc) {
      if (telnetOpen) {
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
        if (data.upgrade_switches[i].open) { openSwitches++; }
      }
    }
    var upgLabel = totalSwitches === 0
      ? (sshAuthed ? "未读取" : "待检测")
      : (openSwitches === 0 ? ("已全部关闭 (" + totalSwitches + "/" + totalSwitches + ")") : ("开启 (" + openSwitches + "/" + totalSwitches + " 项)"));
    var upgCls = totalSwitches === 0 ? "muted-v" : (openSwitches === 0 ? "ok" : "warn");

    var upgTag = $("upgrade-status-tag");
    if (upgTag) {
      upgTag.textContent = upgLabel;
      upgTag.className = "tag " + (upgCls === "ok" ? "ok" : (upgCls === "warn" ? "warn" : "neutral"));
    }
    var sshUpgPill = $("ssh-upgrade-pill");
    if (sshUpgPill) {
      sshUpgPill.textContent = totalSwitches === 0
        ? "待检测"
        : (openSwitches === 0 ? "当前已关闭" : ("开启 " + openSwitches + " 项"));
      sshUpgPill.className = "tag " + (upgCls === "ok" ? "ok" : (upgCls === "warn" ? "warn" : "neutral"));
    }
    var upgDesc = $("upgrade-card-desc");
    var upgBtn = $("btn-lock-upgrade");
    if (upgDesc && upgBtn) {
      if (totalSwitches > 0 && openSwitches === 0) {
        upgDesc.textContent = "已检测到当前路由器 " + totalSwitches + " 项原厂后台静默升级开关均已关闭，无需重复操作。";
        upgBtn.textContent = "已全部关闭（再次确认）";
      } else if (totalSwitches > 0) {
        upgDesc.textContent = "当前仍有 " + openSwitches + " 项原厂自动升级开关处于开启状态，建议立即关闭，避免固件静默更新覆盖 SSH 或插件。";
        upgBtn.textContent = "立即关闭原厂自动升级";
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
      if (sshAuthed) {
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
      profile_id: ($("gateProfile") && $("gateProfile").value) || "auto",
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
          var err = new Error(res.error || "连接路由器失败");
          err.networkHints = res.network_hints || [];
          throw err;
        }
        if (res.profile) { state.profile = res.profile; }
        $("gatePassword").value = "";
        showWorkbench(res.data && res.data.host ? res.data.host : host);
        renderStatus(res.data);
        setPercent(100);
        setRunBadge("已连接", "ok");
        if (res.backup && res.backup.dir) {
          if (res.backup.clean_stock === false) {
            appendLog("已自动保存当前配置快照：" + res.backup.dir);
          } else {
            appendLog("已自动备份原厂配置：" + res.backup.dir);
          }
        } else if (res.existing_backup) {
          appendLog("本机已有已校验配置备份：" + res.existing_backup);
        }
        if (!$("aboutAutoCheckUpdate") || $("aboutAutoCheckUpdate").checked) {
          checkForUpdatesQuiet(false);
        }
        return Promise.all([refreshFiles(), refreshBackups(), discoverLocal(false)]);
      })
      .catch(function (err) {
        setRunBadge("连接失败", "warn");
        appendLog("错误: " + err.message);
        showGate(err.message, err.networkHints);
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

  function renderStockTuningResult(tone, text, opts) {
    var box = $("stock-tuning-result");
    if (!box) { return; }
    box.textContent = "";
    var hasChecks = !!(opts && Array.isArray(opts.checks) && opts.checks.length);
    if (!text && !hasChecks) {
      box.hidden = true;
      box.className = "stock-tuning-result";
      return;
    }
    box.className = "stock-tuning-result " + (tone || "");
    if (hasChecks) {
      var ul = document.createElement("ul");
      ul.className = "stock-tuning-checks";
      opts.checks.forEach(function (line) {
        var li = document.createElement("li");
        li.textContent = line;
        ul.appendChild(li);
      });
      box.appendChild(ul);
    }
    if (text) {
      var msg = document.createElement("div");
      msg.textContent = text;
      box.appendChild(msg);
    }
    if (opts && opts.consoleUrl) {
      var actRow = document.createElement("div");
      actRow.className = "row tight stock-tuning-cta";
      var link = document.createElement("a");
      link.className = "btn-link primary small";
      link.href = opts.consoleUrl;
      link.target = "_blank";
      link.rel = "noreferrer";
      link.textContent = "打开 ZTEPlus 控制台（:9099）去开启开关 ↗";
      actRow.appendChild(link);
      box.appendChild(actRow);
    }
    box.hidden = false;
  }

  function runAction(kind) {
    resetRun();
    setBusy(true);
    var start = saveConfig(true);
    var shouldRefreshInspect = kind !== "backup";
    var refreshDelay = (kind === "restore-full" || kind === "telnet-off") ? 2200 : 500;

    function isZTEPresent() {
      var d = state.lastInspect;
      return !!(d && d.zteplus && (d.zteplus.installed || d.zteplus.console_open));
    }

    function confirmRebootIfNeeded(actionKind) {
      var ins = state.lastInspect;
      var sshAuthed = !!(ins && ins.ssh && ins.ssh.authenticated);
      var telnetOpen = !!(ins && ins.telnet && ins.telnet.enabled);
      if (sshAuthed || telnetOpen) {
        return Promise.resolve(true);
      }
      if (actionKind === "install" && $("autoSsh") && !$("autoSsh").checked) {
        return Promise.resolve(true);
      }
      var titleMap = {
        "quick-full": "确认开始：一键安装 ZTEPlus 全套",
        "install": "确认开始：安装 ZTEPlus",
        "quick-ssh": "确认开始：仅开启 SSH",
        "ssh": "确认开始：固化 / 修复 SSH",
        "telnet-on": "确认开启局域网 Telnet",
        "telnet-off": "确认关闭局域网 Telnet",
      };
      var title = titleMap[actionKind];
      if (!title) {
        return Promise.resolve(true);
      }
      var summary = actionKind === "telnet-off"
        ? "当前未检测到活跃的 SSH 或 Telnet 通道（Telnet 可能已是关闭状态）。继续执行将通过原厂配置通道写入关闭设置并重启路由器。"
        : "当前尚未建立 SSH 或 Telnet 通道，工具箱会先备份原厂配置，再开启临时调试入口以完成后续操作（宽带拨号与 Wi-Fi 配置保留不变）。";
      var steps = [
        {
          key: "backup",
          label: "自动备份并校验当前原厂配置",
          status: "run",
          detail: "保留全部宽带拨号与 Wi-Fi 设置，冷备永久保存在本机",
        },
        {
          key: "reboot",
          label: actionKind === "telnet-off" ? "写入关闭 Telnet 配置并重启路由器" : "开启临时调试通道并自动重启路由器",
          status: "prereq",
          detail: "期间 Wi-Fi 与宽带将断开约 1–2 分钟，工具箱全程显示安抚进度并自动等待上线",
        },
      ];
      if (actionKind !== "telnet-on" && actionKind !== "telnet-off") {
        steps.push({
          key: "finish",
          label: (actionKind === "quick-full" || actionKind === "install")
            ? "重启上线后自动固化 SSH、关闭临时 Telnet 并安装 ZTEPlus"
            : "重启上线后自动固化持久公钥 SSH 并关闭临时 Telnet",
          status: "run",
          detail: "全程自动完成，无需手动介入",
        });
      }
      var syntheticPlan = {
        channel: "telnet_reboot",
        will_reboot: true,
        estimated_duration: "约 1–2 分钟",
        steps: steps,
      };
      return confirmDialog(title, summary, false, syntheticPlan, false, "确认并开始（会重启）");
    }

    function execute() {
      switch (kind) {
        case "quick-full":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("一键安装 ZTEPlus：已取消"); return null; }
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
              mirror_mode: $("mirrorMode") ? $("mirrorMode").value : "auto",
              mirror_prefix: $("mirrorPrefix") ? $("mirrorPrefix").value.trim() : "",
              auto_ssh: true,
              lock_upgrade: true,
              keep_telnet: false,
              force_key: false,
              dropbear_path: $("dropbear").value.trim(),
            });
          });
        case "quick-ssh":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("仅开启 SSH：已取消"); return null; }
            appendLog("开始一键开启并固化 SSH…");
            return post("/api/ssh", {
              lock_upgrade: true,
              keep_telnet: false,
              force_key: false,
              dropbear_path: $("dropbear").value.trim(),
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
              dropbear_path: $("dropbear").value.trim(),
            });
          });
        case "install":
          return confirmRebootIfNeeded(kind).then(function (ok) {
            if (!ok) { appendLog("安装 ZTEPlus：已取消"); return null; }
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
              mirror_mode: $("mirrorMode") ? $("mirrorMode").value : "auto",
              mirror_prefix: $("mirrorPrefix") ? $("mirrorPrefix").value.trim() : "",
              auto_ssh: $("autoSsh").checked,
              lock_upgrade: $("lockUpgrade").checked,
              keep_telnet: $("keepTelnet").checked,
              force_key: $("forceKey").checked,
              dropbear_path: $("dropbear").value.trim(),
            });
          });
        case "backup":
          appendLog("开始备份原厂 config.bin…");
          return post("/api/backup", {});
        case "stock-tuning-authorize":
          var sandboxMode = isSandboxStorage();
          var extChecked = !!($("stockTuningExternalExported") && $("stockTuningExternalExported").checked);
          if (sandboxMode && !extChecked) {
            return confirmDialog(
              "请先将原厂配置备份导出到外部存储",
              "手机端配置备份保存在应用内部存储中，卸载应用会一并清除。请先前往「本机已保存的配置备份」点击「导出」将原厂 config.bin 另存至手机下载目录或云盘，再勾选确认后继续。",
              false,
              null,
              true
            ).then(function () {
              appendLog("原厂备份核验与授权：已提示先导出手机外部备份");
              return null;
            });
          }
          var disclaimerItems = [
            "将核验本机真实原厂配置备份（config.bin）与紧急 SSH 恢复通道，确保出问题时随时可恢复。",
            "后续你在控制台（:9099）手动开启开关后，AI 仅可在安全红线内调整 Wi-Fi 信道/频宽/功率、端口转发、UPnP、静态 IP 分配、路由器指示灯、原厂 QoS 及内核网络参数。",
            "Wi-Fi 密码、宽带拨号账号/密码、管理端口对外开放与原厂只读固件始终严禁触碰。",
            "调整无线或网络参数可能引起短暂断网（未确认会自动恢复）；请确认已妥善保存原厂备份，了解并自愿承担调整原厂设置的风险。",
          ];
          if (sandboxMode) {
            disclaimerItems.push("已确认将原厂配置备份（config.bin）导出到手机外部存储或云盘。");
          }
          return confirmDialog(
            "风险提示与免责确认",
            "即将核验本机原厂配置备份与紧急恢复通道，并为路由器写入「AI 调整原厂设置」授权记录。",
            false,
            {
              kind: "list",
              tone: "warn",
              heading: "授权前请仔细阅读",
              items: disclaimerItems,
            },
            false,
            "我已了解风险，核验并授权"
          ).then(function (confirmed) {
            if (!confirmed) {
              appendLog("检查原厂备份并授权：已取消");
              return null;
            }
            appendLog("正在检查原厂配置备份与紧急恢复通道并授权…");
            return post("/api/stock-tuning/authorize", {
              external_exported: sandboxMode ? extChecked : true,
              allow_fresh_backup: true,
            });
          });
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
              return confirmDialog(
                "无需撤销",
                "当前没有需要撤销的 AI 原厂修改。",
                false,
                null,
                true,
                "知道了"
              ).then(function () {
                return { ok: true, _noop: true, data: dry };
              });
            }
            var readableItems = (Array.isArray(dry.human_items) && dry.human_items.length)
              ? dry.human_items
              : ((Array.isArray(dry.changed_items) && dry.changed_items.length)
                ? dry.changed_items
                : ["共 " + count + " 项由 AI 修改过的原厂设置"]);
            var srcText = dry.journal_source === "local_mirror" ? "本机备份记录" : "路由器记录";
            return confirmDialog(
              "确认撤销 AI 做过的原厂修改",
              "检测到 " + count + " 项由 AI 修改过的原厂设置（来源：" + srcText + "）。确认后将通过 SSH 依次恢复为修改前的原厂值并保存；若涉及 Wi-Fi 射频，无线可能短暂断开几秒。",
              true,
              {
                kind: "list",
                tone: "info",
                heading: "以下原厂设置将被恢复",
                items: readableItems,
              },
              false,
              "确认撤销并恢复"
            ).then(function (confirmed) {
              if (!confirmed) {
                appendLog("撤销 AI 做过的原厂修改：已取消");
                return null;
              }
              appendLog("正在通过 SSH 撤销 AI 做过的原厂修改…");
              return post("/api/stock-tuning/rollback", { dry_run: false });
            });
          });
        case "restore-standard":
          return planAndConfirmRestore(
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
            "本机已保存的冷备与私钥会继续保留，不会自动删除。" +
            "注意：如果你只是打算升级中兴官方固件，请不要点「彻底恢复原厂」（会删掉 SSH 通道），请改用「仅卸载面板（保留 SSH）」后再去原厂后台升级。";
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
        if (!res.ok) { throw new Error(res.error || "操作失败"); }
        if (res.data && res.data.key_path) {
          $("sshKey").value = res.data.key_path;
          $("gateSshKey").value = res.data.key_path;
        }
        if (res.data && res.data.fast_path_used) {
          appendLog("已走多设备极速通道追加本机公钥（跳过重复上传 Dropbear）");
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
        if (kind === "restore-full" && $("deletePreExistingSSH")) {
          $("deletePreExistingSSH").checked = false;
        }
        if (kind === "stock-tuning-authorize" && res.data && res.data.attestation) {
          var att = res.data.attestation;
          var isCleanBackup = (typeof res.data.backup_clean_stock === "boolean")
            ? res.data.backup_clean_stock
            : (att.backup_clean_stock !== false && att.clean_stock !== false);
          var bkTypeText = isCleanBackup ? "纯净原厂备份" : "当前态备份";
          var shaShort = (att.backup_sha256 || "").slice(0, 12);
          var activeHost = (state.lastInspect && state.lastInspect.host) || $("gateHost").value.trim() || "192.168.5.1";
          var checks = [
            "已核验匹配当前固件（" + (att.firmware || "未知") + "）的真实配置备份：" + bkTypeText + (shaShort ? (" · 摘要 " + shaShort) : ""),
            "已确认紧急 SSH 恢复通道与原厂后台（:80）正常可用",
            "授权已写入路由器，现在可前往控制台开启「AI 调整原厂设置」开关",
          ];
          renderStockTuningResult("ok", "", {
            checks: checks,
            consoleUrl: consoleURL(activeHost),
          });
          appendLog("原厂备份核验与授权完成（" + bkTypeText + " · 固件 " + (att.firmware || "未知") + "），请前往 ZTEPlus 控制台（:9099）开启开关");
        } else if (kind === "stock-tuning-rollback" && res.data && !res._noop) {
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
        if (shouldRefreshInspect && !res._noop) {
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

  function confirmDialog(title, text, danger, plan, infoOnly, okLabel) {
    var dialog = $("confirm-dialog");
    $("dialog-title").textContent = title;
    $("dialog-text").textContent = text;
    renderPlanBox(plan || null);
    var cancelBtn = $("dialog-cancel");
    var okBtn = $("dialog-ok");
    if (cancelBtn) { cancelBtn.hidden = !!infoOnly; }
    if (okBtn) {
      var defaultLabel = infoOnly ? "知道了" : ((plan && plan.will_reboot) ? "确认执行（会重启）" : "确认执行");
      okBtn.textContent = okLabel || defaultLabel;
      okBtn.className = infoOnly ? "primary small" : (danger ? "danger small" : "primary small");
    }
    return new Promise(function (resolve) {
      function done() {
        dialog.removeEventListener("close", done);
        renderPlanBox(null);
        resolve(dialog.returnValue === "ok");
      }
      dialog.addEventListener("close", done);
      dialog.showModal();
    });
  }

  function confirmThen(title, text, body, danger, plan) {
    return confirmDialog(title, text, danger, plan, false).then(function (confirmed) {
      if (confirmed) {
        appendLog(title + "：已确认执行" + ((plan && plan.will_reboot) ? "（期间将自动重启路由器并等待上线）" : ""));
        return post("/api/restore", body);
      }
      appendLog(title + "：已取消");
      return null;
    });
  }

  function planAndConfirmRestore(title, fallbackText, body, danger) {
    if (body.tier === "full" && !body.restore_config) {
      body.reboot_after = true;
    }
    return post("/api/restore/plan", {
      tier: body.tier,
      restore_config: !!body.restore_config,
      config_bin_path: body.config_bin_path || "",
      delete_pre_existing_ssh: !!body.delete_pre_existing_ssh,
      reboot_after: !!body.reboot_after,
    }).then(function (planRes) {
      var plan = (planRes && planRes.ok && planRes.data) ? planRes.data : null;
      if (!plan) {
        return confirmThen(title, fallbackText, body, danger, null);
      }
      if (plan.already_clean) {
        var msg = plan.nothing_to_do_reason || plan.summary || "当前已是目标状态，无需执行。";
        appendLog("预检结果：" + msg);
        return confirmDialog(title + "（无需执行）", msg, false, plan, true).then(function () {
          return null;
        });
      }
      if (plan.channel === "none") {
        var blockMsg = plan.summary || "当前暂不满足恢复前置条件，请先处理提示项后再试。";
        appendLog("预检提示：" + blockMsg);
        return confirmDialog(title + "（需先处理前置项）", blockMsg, false, plan, true).then(function () {
          return null;
        });
      }
      var summary = plan.summary || fallbackText;
      if (body.tier === "full" && !body.restore_config) {
        summary += "（宽带拨号、Wi-Fi 配置及本机备份/密钥均会保留）";
      }
      return confirmThen(title, summary, body, danger, plan);
    }).catch(function () {
      return confirmThen(title, fallbackText, body, danger, null);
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
        if ($("gateProfile")) { $("gateProfile").value = p.profile_id || "auto"; }
        if ($("profileId")) { $("profileId").value = p.profile_id || "auto"; }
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
        if ($("mirrorMode") && p.mirror_mode) { $("mirrorMode").value = p.mirror_mode; }
        if ($("mirrorPrefix") && p.mirror_prefix) { $("mirrorPrefix").value = p.mirror_prefix; }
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

  function copyTextToClipboard(text, okMsg) {
    if (!text) { return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text)
        .then(function () { appendLog(okMsg || "已复制到剪贴板"); })
        .catch(function () { appendLog("提示: 剪贴板写入失败，请手动选中复制"); });
    } else {
      appendLog("提示: 当前环境不支持自动复制，请手动选中文本复制");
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

  function renderAboutUpdateStatus(info, checkErr) {
    var badge = $("about-update-badge");
    var text = $("about-update-text");
    var selfBtn = $("btn-about-self-update");
    var upgBtn = $("btn-about-upgrade-router");
    if (!badge || !text) { return; }

    var isAndroid = state.capabilities.platform === "android" || state.capabilities.storage_mode === "app_internal";
    var selfLabel = isAndroid ? "一键下载并更新 APK" : "一键更新工具箱";
    if (selfBtn) { selfBtn.textContent = selfLabel; }

    if (checkErr) {
      badge.textContent = "检查失败";
      badge.className = "tag warn";
      text.textContent = "检查更新失败：" + checkErr;
      if (selfBtn) { selfBtn.hidden = true; }
      if (upgBtn) { upgBtn.hidden = true; }
      return;
    }
    if (!info) {
      badge.textContent = "未检查";
      badge.className = "tag neutral";
      text.textContent = "点击「立即检查更新」可向云端获取经 Ed25519 签名校验的最新版本信息。";
      if (selfBtn) { selfBtn.hidden = true; }
      if (upgBtn) { upgBtn.hidden = true; }
      return;
    }

    var latest = info.latest_version ? ("v" + info.latest_version.replace(/^v/i, "")) : "未知";
    var curTool = info.current_tool_version ? ("v" + info.current_tool_version.replace(/^v/i, "")) : ($("version") ? $("version").textContent : "");
    var canSelfUpdate = !!(info.tool_update_available && info.self_update_supported && (!isAndroid || state.capabilities.can_install_apk));

    if (info.tool_update_available || info.router_update_available) {
      badge.textContent = "发现 " + latest;
      badge.className = "tag info";
      var lines = [];
      if (info.tool_update_available) {
        lines.push("工具箱当前 " + curTool + "，可升级至 " + latest + (canSelfUpdate
          ? (isAndroid ? "（支持 App 内验签下载并唤起系统覆盖安装）" : "（支持原地验签替换并重启，免重复系统授权）")
          : "（可前往发行版页面下载）"));
      } else {
        lines.push("工具箱当前 " + curTool + " 已是最新");
      }
      if (info.router_update_available) {
        lines.push("路由器端 ZTEPlus 可平滑升级至 " + latest);
      }
      text.textContent = lines.join("；") + "。";
    } else {
      badge.textContent = "已是最新";
      badge.className = "tag ok";
      var routerNote = info.current_router_version ? ("，路由器端 v" + info.current_router_version.replace(/^v/i, "")) : "";
      text.textContent = "当前工具箱 " + curTool + routerNote + " 已是最新版本（云端最新 " + latest + "，已通过签名校验）。";
    }

    if (selfBtn) { selfBtn.hidden = !canSelfUpdate; }
    if (upgBtn) { upgBtn.hidden = !(info.router_update_available && state.connected); }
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
    var isAndroid = state.capabilities.platform === "android" || state.capabilities.storage_mode === "app_internal";
    var canSelfUpdate = !!(info.tool_update_available && info.self_update_supported && (!isAndroid || state.capabilities.can_install_apk));

    if (pill) {
      pill.textContent = "发现 " + latest;
      pill.hidden = false;
    }
    if (banner) {
      var parts = [];
      if (info.router_update_available) {
        parts.push("路由器端 ZTEPlus 可平滑升级至 " + latest + "（保留密码、规则与配置）");
      }
      if (info.tool_update_available) {
        if (canSelfUpdate) {
          parts.push(isAndroid
            ? ("工具箱已有新版 " + latest + "（支持 App 内验签下载并唤起系统覆盖安装，保留全部冷备与密钥）")
            : ("工具箱已有新版 " + latest + "（支持原地 Ed25519 验签更新并重启，免重复系统授权）"));
        } else {
          parts.push("工具箱客户端已有新版 " + latest);
        }
      }
      if (info.used_mirror) {
        parts.push("已通过签名校验");
      }
      $("update-banner-title").textContent = "发现可更新版本 " + latest;
      $("update-banner-detail").textContent = parts.join("；");
      var selfBtn = $("btn-self-update-tool");
      if (selfBtn) {
        selfBtn.textContent = isAndroid ? "一键下载并更新 APK" : "一键更新工具箱";
        selfBtn.hidden = !canSelfUpdate;
      }
      var upgBtn = $("btn-upgrade-router");
      if (upgBtn) { upgBtn.hidden = !info.router_update_available; }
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
    var isAndroid = state.capabilities.platform === "android" || state.capabilities.storage_mode === "app_internal";
    var latest = (state.updateInfo && state.updateInfo.latest_version)
      ? ("v" + state.updateInfo.latest_version.replace(/^v/i, ""))
      : "最新版本";
    var bodyText = isAndroid
      ? ("将从发布源下载新版 Android 安装包（" + latest + "）并强制校验 Ed25519 签名与 SHA-256 摘要，校验通过后自动唤起系统安装器覆盖更新。本机已保存的冷备、SSH 私钥与加密配置完全保留。")
      : ("将从发布源下载 " + latest + " 并强制校验 Ed25519 签名与 SHA-256 摘要，校验通过后原地替换当前程序并自动重启（macOS / Windows 不再重复弹窗授权）。本机备份、SSH 私钥与加密配置完全保留。");
    confirmDialog(
      "一键更新 ZTEPlus 工具箱至 " + latest,
      bodyText,
      false,
      null,
      false
    ).then(function (confirmed) {
      if (!confirmed) { return; }
      resetRun();
      setBusy(true);
      appendLog("开始下载并验签工具箱更新 " + latest + "…");
      var mMode = $("mirrorMode") ? $("mirrorMode").value : "auto";
      var mPrefix = $("mirrorPrefix") ? $("mirrorPrefix").value.trim() : "";
      return post("/api/updates/self-update", {
        mirror_mode: mMode,
        mirror_prefix: mPrefix,
      })
        .then(function (res) {
          if (!res || !res.ok || !res.data) {
            throw new Error((res && res.error) || "工具箱更新失败");
          }
          var d = res.data;
          setPercent(100);
          var verLabel = d.version ? ("v" + d.version.replace(/^v/i, "")) : latest;
          if (d.relaunching) {
            state.relaunchLock = true;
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
            setRunBadge(isAndroid ? "已唤起安装器" : "已更新", "ok");
            appendLog(d.manual_hint || ("已替换程序至 " + verLabel + "，请重新打开 ZTEPlus 工具箱。"));
            setBusy(false);
          }
        })
        .catch(function (err) {
          setRunBadge("更新失败", "warn");
          appendLog("错误: " + err.message);
          setBusy(false);
        });
    });
  }

  function checkForUpdatesQuiet(manual) {
    if (state.checkingUpdates) { return Promise.resolve(); }
    state.checkingUpdates = true;
    var chkBtn = $("btn-about-check-update");
    if (chkBtn) {
      chkBtn.disabled = true;
      chkBtn.textContent = "检查中…";
    }
    var mMode = $("mirrorMode") ? $("mirrorMode").value : "auto";
    var mPrefix = $("mirrorPrefix") ? $("mirrorPrefix").value.trim() : "";
    var q = "?mirror_mode=" + encodeURIComponent(mMode) + (mPrefix ? ("&mirror_prefix=" + encodeURIComponent(mPrefix)) : "");
    return fetch("/api/updates/check" + q, { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (res && res.ok && res.data) {
          renderUpdateInfo(res.data, "");
          if (manual) {
            var latest = res.data.latest_version ? ("v" + res.data.latest_version.replace(/^v/i, "")) : "";
            appendLog((res.data.tool_update_available || res.data.router_update_available)
              ? ("检查更新完成：发现新版本 " + latest)
              : ("检查更新完成：当前已是最新版本" + (latest ? ("（" + latest + "）") : "")));
          }
        } else if (manual) {
          var errMsg = (res && res.error) || "无法连接发布源";
          renderAboutUpdateStatus(state.updateInfo, errMsg);
          appendLog("提示: 检查更新失败：" + errMsg);
        }
      })
      .catch(function (err) {
        if (manual) {
          var msg = (err && err.message) || "网络不可达";
          renderAboutUpdateStatus(state.updateInfo, msg);
          appendLog("提示: 检查更新失败：" + msg);
        }
      })
      .then(function () {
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
    list.textContent = "";
    var loading = document.createElement("li");
    loading.className = "muted";
    loading.textContent = "正在通过 SSH 读取路由器已授权公钥…";
    list.appendChild(loading);
    fetch("/api/ssh/keys", { credentials: "same-origin" })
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
    confirmDialog(
      "移除已授权 SSH 公钥",
      "确认从路由器移除公钥「" + (item.comment || item.fingerprint) + "」？移除后对应设备将无法再使用该私钥登录路由器，当前设备不受影响。",
      true
    ).then(function (confirmed) {
      if (!confirmed) { return; }
      return post("/api/ssh/keys/remove", { fingerprint: item.fingerprint })
        .then(function (res) {
          if (!res || !res.ok) { throw new Error((res && res.error) || "移除公钥失败"); }
          appendLog("已从路由器移除 SSH 公钥：" + item.fingerprint);
          loadAuthorizedKeys();
        })
        .catch(function (err) { appendLog("错误: " + err.message); });
    });
  }

  function openDiagnosticsDialog() {
    var dlg = $("diag-dialog");
    var pre = $("diag-preview");
    if (!dlg || !pre) { return; }
    state.diagMarkdown = "";
    pre.textContent = "正在生成脱敏排障报告…";
    dlg.showModal();
    fetch("/api/diagnostics", { credentials: "same-origin" })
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
    fetch("/api/migration/import", {
      method: "POST",
      credentials: "same-origin",
      body: fd,
    })
      .then(function (resp) {
        return resp.json().catch(function () { return { ok: false, error: "HTTP " + resp.status }; });
      })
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
        return Promise.all([refreshBackups(), refreshFiles(), discoverLocal(true)]);
      })
      .catch(function (err) {
        appendLog("错误: " + err.message);
      });
  }

  function pollRecoveredRunning() {
    if (!state.recoveredBusy) { return; }
    fetch("/api/status", { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (!state.recoveredBusy) { return; }
        if (res && res.ok && res.running) {
          setTimeout(pollRecoveredRunning, 2000);
          return;
        }
        state.recoveredBusy = false;
        if (!state.relaunchLock) {
          setBusy(false);
          setRunBadge("后台任务已结束", "ok");
          appendLog("后台任务已结束，正在同步路由器最新状态…");
          Promise.all([refreshFiles(), refreshBackups(), discoverLocal(false), quietInspect(400)]);
        }
      })
      .catch(function () {
        if (state.recoveredBusy) {
          setTimeout(pollRecoveredRunning, 2500);
        }
      });
  }

  function init() {
    if (window.location.search.indexOf("token=") !== -1 && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    var serverRunning = false;
    var statusReq = fetch("/api/status", { credentials: "same-origin" })
      .then(function (resp) { return resp.json(); })
      .then(function (res) {
        if (res.ok && res.version) { $("version").textContent = "v" + res.version; }
        if (res.ok && res.gateway) { state.gateway = res.gateway; }
        if (res.ok && Array.isArray(res.profiles)) {
          state.profiles = res.profiles;
          renderProfileOptions(state.profiles);
        }
        if (res.ok && res.running) { serverRunning = true; }
        if (res.ok && res.about) { renderAboutMeta(res.about); }
      })
      .catch(function () { /* ignore */ });

    connectEvents();

    var uploadInput = $("file-upload-input");
    if (uploadInput) {
      uploadInput.addEventListener("change", handleFileUploadSelection);
    }
    var migrationInput = $("migration-upload-input");
    if (migrationInput) {
      migrationInput.addEventListener("change", handleMigrationImportSelection);
    }

    Promise.all([loadCapabilities(), statusReq])
      .then(function () { return loadInitialProfile(); })
      .then(function (p) {
        return discoverLocal(true).then(function () { return p; });
      })
      .then(function (p) {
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
          checkForUpdatesQuiet(false);
        }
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
    if ($("btn-stock-tuning-goto-vault")) {
      $("btn-stock-tuning-goto-vault").addEventListener("click", jumpToBackupVault);
    }
    if ($("gateProfile")) {
      $("gateProfile").addEventListener("change", function () {
        if ($("profileId")) { $("profileId").value = $("gateProfile").value || "auto"; }
      });
    }
    if ($("profileId")) {
      $("profileId").addEventListener("change", function () {
        if ($("gateProfile")) { $("gateProfile").value = $("profileId").value || "auto"; }
        if (state.connected && !state.busy) {
          saveConfig(true).then(function () { return runInspect(); });
        }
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
    if ($("btn-about")) {
      $("btn-about").addEventListener("click", function () {
        renderAboutMeta(state.about);
        renderAboutUpdateStatus(state.updateInfo, "");
        $("about-dialog").showModal();
      });
    }
    if ($("btn-about-check-update")) {
      $("btn-about-check-update").addEventListener("click", function () {
        checkForUpdatesQuiet(true);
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
        if (!state.busy) { runAction("quick-full"); }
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
          })
          .catch(function (err) { appendLog("错误: " + err.message); });
      });
    }
    if ($("btn-import-migration")) {
      $("btn-import-migration").addEventListener("click", function () {
        if ($("migration-upload-input")) { $("migration-upload-input").click(); }
      });
    }
    if ($("ssh-authkeys-details")) {
      $("ssh-authkeys-details").addEventListener("toggle", function () {
        if ($("ssh-authkeys-details").open) { loadAuthorizedKeys(); }
      });
    }
    if ($("btn-refresh-authkeys")) {
      $("btn-refresh-authkeys").addEventListener("click", loadAuthorizedKeys);
    }
    if ($("mirrorMode")) {
      $("mirrorMode").addEventListener("change", function () {
        updatePresetHints();
        if (state.connected) { saveConfig(true); }
      });
    }
    if ($("mirrorPrefix")) {
      $("mirrorPrefix").addEventListener("change", function () {
        updatePresetHints();
        if (state.connected) { saveConfig(true); }
      });
    }
    if ($("btn-self-update-tool")) {
      $("btn-self-update-tool").addEventListener("click", runToolSelfUpdate);
    }
    if ($("btn-upgrade-router")) {
      $("btn-upgrade-router").addEventListener("click", function () {
        if (state.busy) { return; }
        runAction("quick-full");
      });
    }
    if ($("update-pill")) {
      $("update-pill").addEventListener("click", function () {
        var b = $("update-banner");
        if (state.connected && b && !b.hidden && b.scrollIntoView) {
          b.scrollIntoView({ behavior: "smooth", block: "center" });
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
