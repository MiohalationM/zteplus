package localui

import (
	"os/exec"
	"testing"
)

func TestMobileShellTabsDockMenuAndAutoRecheck(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");

function makeEl(id, tag = "button") {
  const attrs = {};
  const handlers = {};
  const classes = new Set();
  return {
    id,
    tag,
    tagName: tag.toUpperCase(),
    hidden: false,
    disabled: false,
    checked: false,
    open: false,
    value: "",
    textContent: "",
    className: "",
    style: {},
    dataset: {},
    children: [],
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, force) {
        const next = force === undefined ? !classes.has(c) : !!force;
        if (next) classes.add(c); else classes.delete(c);
      },
      _has(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k]; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(child) { this.children.push(child); },
    addEventListener(type, fn) { (handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) {
      handlers[type] = (handlers[type] || []).filter(f => f !== fn);
    },
    contains(target) { return target === this || this.children.some(c => c.contains && c.contains(target)); },
    closest() { return null; },
    focus() { this.focused = true; },
    scrollIntoView() { this.scrolled = true; },
    fire(type, extra = {}) {
      const ev = { target: this, preventDefault() {}, stopPropagation() {}, ...extra };
      for (const fn of handlers[type] || []) fn(ev);
    },
  };
}

const byId = new Map();
function el(id, tag) {
  if (!byId.has(id)) byId.set(id, makeEl(id, tag));
  return byId.get(id);
}

const ids = [
  ["workbench", "main"],
  ["connect-gate", "section"],
  ["conn-pill", "span"],
  ["conn-host", "span"],
  ["btn-switch-conn", "button"],
  ["gate-auto", "div"],
  ["connect-form", "form"],
  ["gateHost", "input"],
  ["gatePassword", "input"],
  ["gateWorkDir", "input"],
  ["rememberPassword", "input"],
  ["autoBackup", "input"],
  ["btn-forget-saved", "button"],
  ["rescue-gate", "div"],
  ["rescue-workbench", "div"],
  ["rescue-items", "div"],
  ["plugin-rescue-result", "div"],
  ["card-plugin-rescue", "section"],
  ["mobile-nav", "nav"],
  ["mob-tab-home", "button"],
  ["mob-tab-progress", "button"],
  ["mob-tab-files", "button"],
  ["mob-nav-prog-dot", "span"],
  ["mobile-progress-bar", "div"],
  ["btn-mob-progress-open", "button"],
  ["mob-prog-dot", "span"],
  ["mob-prog-title", "span"],
  ["mob-prog-bar-fill", "div"],
  ["mob-prog-pct", "span"],
  ["btn-mob-progress-close", "button"],
  ["btn-mob-menu", "button"],
  ["topbar-menu", "div"],
  ["btn-dismiss-net-change", "button"],
  ["btn-cancel-auto-connect", "button"],
  ["btn-cloud-fallback-close", "button"],
  ["btn-cloud-fallback-pick", "button"],
  ["cloud-fallback-banner", "div"],
  ["cloud-fallback-msg", "p"],
  ["qduu-chain-banner", "div"],
  ["quickChainStockUU", "input"],
  ["qduu-chain-adv-wrap", "label"],
  ["chainStockUU", "input"],
  ["lockUpgrade", "input"],
  ["keepTelnet", "input"],
  ["forceKey", "input"],
  ["autoSsh", "input"],
  ["wizard-pkg-name", "span"],
  ["btn-wizard-pick-pkg", "button"],
  ["btn-wizard-clear-pkg", "button"],
  ["zteplusXz", "input"],
  ["toast-bar", "div"],
  ["btn-forget-top", "button"],
  ["btn-quick-ssh", "button"],
  ["btn-install", "button"],
  ["btn-ssh", "button"],
  ["restoreConfig", "input"],
  ["restore-config-details", "details"],
  ["gate-error", "div"],
  ["gate-hints", "div"],
  ["gateProfile", "select"],
  ["sshKey", "input"],
  ["gateSshKey", "input"],
  ["log", "pre"],
  ["timeline", "ol"],
  ["stage-caption", "div"],
  ["status", "div"],
  ["guide", "section"],
  ["guide-pill", "span"],
  ["guide-title", "strong"],
  ["guide-text", "p"],
  ["preset-full", "article"],
  ["preset-ssh", "article"],
  ["confirm-dialog", "dialog"],
  ["dialog-title", "h2"],
  ["dialog-text", "p"],
  ["dialog-plan", "div"],
  ["dialog-cancel", "button"],
  ["dialog-ok", "button"],
  ["run-badge", "span"],
  ["bar", "div"],
  ["percent", "span"],
  ["reconnect", "section"],
  ["reconnect-title", "h3"],
  ["reconnect-identity", "p"],
  ["reconnect-advice", "p"],
  ["reconnect-steps", "ul"],
  ["reconnect-details", "details"],
  ["btn-reconnect-close", "button"],
  ["btn-reconnect-next", "button"],
  ["btn-quick-full", "button"],
  ["btn-telnet-on", "button"],
  ["btn-telnet-off", "button"],
  ["btn-lock-upgrade", "button"],
  ["btn-restore-standard", "button"],
  ["btn-restore-full", "button"],
];
for (const [id, tag] of ids) el(id, tag);
el("mobile-nav").hidden = true;
el("mobile-progress-bar").hidden = true;
el("mob-nav-prog-dot").hidden = true;
el("cloud-fallback-banner").hidden = true;
el("toast-bar").hidden = true;
el("btn-forget-top").hidden = true;
el("topbar-menu").appendChild(el("btn-help", "button"));
el("confirm-dialog").showModal = function () { this.open = true; };
el("confirm-dialog").close = function (v) { this.open = false; if (v !== undefined) this.returnValue = v; this.fire("close"); };

const allButtons = [
  el("mob-tab-home"), el("mob-tab-progress"), el("mob-tab-files"),
  el("btn-mob-progress-open"), el("btn-mob-progress-close"), el("btn-mob-menu"),
  el("btn-dismiss-net-change"), el("btn-cancel-auto-connect"), el("btn-cloud-fallback-close"),
  el("btn-quick-full"), el("btn-quick-ssh"), el("btn-install"), el("btn-ssh"),
  el("btn-telnet-on"), el("btn-telnet-off"), el("btn-lock-upgrade"),
  el("btn-restore-standard"), el("btn-restore-full"),
];

const docHandlers = {};
const document = {
  hidden: false,
  getElementById: id => byId.get(id) || null,
  createElement: tag => makeEl("", tag),
  querySelectorAll(sel) {
    if (sel === "button") return allButtons;
    if (sel === 'button[data-action="restore-standard"]') return [el("btn-restore-standard")];
    if (sel === 'button[data-action="restore-full"]') return [el("btn-restore-full")];
    if (sel.startsWith("#") && byId.has(sel.slice(1))) return [byId.get(sel.slice(1))];
    return [];
  },
  addEventListener(type, fn) { (docHandlers[type] ||= []).push(fn); },
  fire(type, ev) { for (const fn of docHandlers[type] || []) fn(ev); },
};

const timers = [];
const scrollCalls = [];
const window = {
  location: { search: "", protocol: "http:", pathname: "/" },
  history: { replaceState() {} },
  addEventListener() {},
  scrollTo(opts) { scrollCalls.push(opts); },
};

// Expose minimal internal hooks cleanly at the end of the IIFE for unit testing
// without mutating production code.
const instrumented = js.replace(
  '  document.addEventListener("DOMContentLoaded", init);',
  '  globalThis.__ui = { state, setMobileTab, syncMobileProgress, setBusy, setPercent, setRunBadge, showGate, showGateError, showWorkbench, renderReconnect, renderStatus, syncSmartDisabledStates, stopAutoRecheck, setMobileMenuOpen, showToast, syncWizardPkgUI, syncForgetTopButton, syncGatePasswordPlaceholder, forgetSavedPassword, runAction, hideCloudFallback, getAutoRecheckConfig: () => ({ max: AUTO_RECHECK_MAX, interval: AUTO_RECHECK_INTERVAL_MS }) };\n  document.addEventListener("DOMContentLoaded", init);'
);
assert.notEqual(instrumented, js, "failed to hook test handle");

let inspectCalls = 0;
let inspectResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { web_ok: false, ports: [] } }) });
let installResponder = async () => ({ ok: true, json: async () => ({ ok: false, error: "下载发布清单失败: 404", error_code: "cloud_download_failed" }) });
let forgetCalls = 0;
let restoreBodySeen = null;
let restoreResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { ssh_kept: true } }) });
async function fetch(path, opts) {
  if (path === "/api/inspect") {
    inspectCalls++;
    return inspectResponder();
  }
  if (path === "/api/config") {
    return { ok: true, json: async () => ({ ok: true }) };
  }
  if (path === "/api/install") {
    return installResponder(opts);
  }
  if (path === "/api/profile/forget") {
    forgetCalls++;
    return { ok: true, json: async () => ({ ok: true, data: { host: "192.168.5.1", has_saved_password: false } }) };
  }
  if (path === "/api/restore/plan") {
    return { ok: true, json: async () => ({ ok: true, data: { channel: "ssh", summary: "ok" } }) };
  }
  if (path === "/api/restore") {
    restoreBodySeen = JSON.parse(opts.body);
    return restoreResponder(opts);
  }
  if (path === "/api/artifacts" || path === "/api/backups" || path === "/api/discover") {
    return { ok: true, json: async () => ({ ok: true, data: [] }) };
  }
  return { ok: true, json: async () => ({ ok: false }) };
}

const ctx = {
  document, window, location: window.location, EventSource: class { close() {} },
  fetch,
  setTimeout(fn, delay) { const t = { fn, delay, cleared: false }; timers.push(t); return t; },
  clearTimeout(t) { if (t) t.cleared = true; },
};
ctx.globalThis = ctx;
vm.runInNewContext(instrumented, ctx, { timeout: 1000 });
const ui = ctx.__ui;

// Wire click handlers matching init() without triggering bootstrap network calls.
el("mob-tab-home").addEventListener("click", () => ui.setMobileTab("home", true));
el("mob-tab-progress").addEventListener("click", () => ui.setMobileTab("progress", true));
el("mob-tab-files").addEventListener("click", () => ui.setMobileTab("files", true));
el("btn-mob-progress-open").addEventListener("click", () => ui.setMobileTab("progress", true));
el("btn-mob-menu").addEventListener("click", () => ui.setMobileMenuOpen(!ui.state.mobMenuOpen));
el("topbar-menu").addEventListener("click", e => {
  if (e.target && e.target.tagName === "BUTTON") ui.setMobileMenuOpen(false);
});
document.addEventListener("click", e => {
  if (!ui.state.mobMenuOpen) return;
  if (el("topbar-menu").contains(e.target) || el("btn-mob-menu").contains(e.target)) return;
  ui.setMobileMenuOpen(false);
});
document.addEventListener("keydown", e => {
  if (ui.state.mobMenuOpen && e.key === "Escape") ui.setMobileMenuOpen(false);
});

(async () => {
  // 1. Connect gate hides mobile nav and floating progress dock.
  ui.showGate("");
  assert.equal(el("mobile-nav").hidden, true);
  assert.equal(el("mobile-progress-bar").hidden, true);

  // 2. Workbench shows mobile nav and initializes data-mob-tab="home".
  ui.showWorkbench("192.168.5.1");
  assert.equal(el("mobile-nav").hidden, false);
  assert.equal(el("workbench").getAttribute("data-mob-tab"), "home");
  assert.equal(el("mob-tab-home").classList._has("active"), true);
  assert.equal(el("mob-tab-home").getAttribute("aria-current"), "page");

  // Idle neutral 0% keeps dock and nav dot hidden.
  ui.setRunBadge("空闲", "neutral");
  ui.setPercent(0);
  assert.equal(el("mobile-progress-bar").hidden, true);
  assert.equal(el("mob-nav-prog-dot").hidden, true);

  // 3. Switching tabs updates data-mob-tab and hides dock on progress tab.
  ui.setRunBadge("执行中…", "info");
  ui.setPercent(42);
  assert.equal(el("mobile-progress-bar").hidden, false);
  assert.equal(el("mob-prog-title").textContent, "执行中…");
  assert.equal(el("mob-prog-pct").textContent, "42%");
  assert.equal(el("mob-prog-bar-fill").style.width, "42%");
  assert.equal(el("mob-prog-dot").className, "mob-prog-dot info");
  assert.equal(el("mob-nav-prog-dot").hidden, false);
  assert.equal(el("mob-nav-prog-dot").className, "mob-nav-dot info");

  el("mob-tab-files").fire("click");
  assert.equal(el("workbench").getAttribute("data-mob-tab"), "files");
  assert.equal(el("mob-tab-files").getAttribute("aria-current"), "page");
  assert.equal(el("mob-tab-home").getAttribute("aria-current"), undefined);
  assert.equal(el("mobile-progress-bar").hidden, false);

  // Clicking #btn-mob-progress-open jumps to progress tab and hides dock.
  el("btn-mob-progress-open").fire("click");
  assert.equal(el("workbench").getAttribute("data-mob-tab"), "progress");
  assert.equal(el("mob-tab-progress").getAttribute("aria-current"), "page");
  assert.equal(el("mobile-progress-bar").hidden, true);
  assert.ok(scrollCalls.length >= 2);

  // 4. setBusy(true) keeps mobile nav, progress open/close, menu, dismiss, cancel, and fallback close enabled.
  ui.setBusy(true);
  for (const id of [
    "mob-tab-home", "mob-tab-progress", "mob-tab-files",
    "btn-mob-progress-open", "btn-mob-progress-close", "btn-mob-menu",
    "btn-dismiss-net-change", "btn-cancel-auto-connect", "btn-cloud-fallback-close",
  ]) {
    assert.equal(el(id).disabled, false, id + " must stay enabled while busy");
  }
  assert.equal(el("btn-mob-progress-close").hidden, true, "dock close hidden while busy");
  assert.equal(el("btn-quick-full").disabled, true);
  ui.setBusy(false);
  assert.equal(el("btn-mob-progress-close").hidden, false, "dock close shown when idle");

  // Auto-dismiss dock after 6000ms on ok tone.
  el("mob-tab-home").fire("click");
  ui.setRunBadge("执行中…", "info");
  assert.equal(el("mobile-progress-bar").hidden, false);
  ui.setRunBadge("已完成", "ok");
  assert.equal(el("mobile-progress-bar").hidden, false);
  const dockTimer = timers.find(t => t.delay === 6000 && !t.cleared);
  assert.ok(dockTimer, "expected 6000ms dock auto-dismiss timer");
  dockTimer.fn();
  assert.equal(el("mobile-progress-bar").hidden, true);

  // Toast shows and auto-hides after 3200ms.
  ui.showToast("已复制到剪贴板", "ok");
  assert.equal(el("toast-bar").hidden, false);
  assert.equal(el("toast-bar").textContent, "已复制到剪贴板");
  assert.equal(el("toast-bar").className, "toast-bar ok");
  const toastTimer = timers.find(t => t.delay === 3200 && !t.cleared);
  assert.ok(toastTimer, "expected 3200ms toast timer");
  toastTimer.fn();
  assert.equal(el("toast-bar").hidden, true);

  // Wizard local package helper syncs label and clear button.
  el("zteplusXz").value = "";
  ui.syncWizardPkgUI();
  assert.equal(el("wizard-pkg-name").textContent, "来源：在线官方签名源");
  assert.equal(el("btn-wizard-clear-pkg").hidden, true);
  el("zteplusXz").value = "/tmp/downloads/zteplus.xz";
  ui.syncWizardPkgUI();
  assert.equal(el("wizard-pkg-name").textContent, "本地包：zteplus.xz");
  assert.equal(el("btn-wizard-clear-pkg").hidden, false);
  el("zteplusXz").value = "";
  ui.syncWizardPkgUI();

  // Cloud download failure opens fallback banner without needsReview / quietInspect.
  const inspectBefore = inspectCalls;
  el("log").textContent = "";
  await ui.runAction("quick-full");
  assert.equal(el("cloud-fallback-banner").hidden, false);
  assert.match(el("cloud-fallback-msg").textContent, /404/);
  assert.equal(el("run-badge").textContent, "云端拉取失败，可改用本地包");
  assert.equal(el("toast-bar").hidden, false);
  assert.doesNotMatch(el("log").textContent, /切勿重复提交/);
  assert.equal(inspectCalls, inspectBefore);
  ui.hideCloudFallback();
  assert.equal(el("cloud-fallback-banner").hidden, true);

  // host_key_changed disables primary actions in renderStatus and avoids needsReview on pre-flight abort.
  ui.renderStatus({ web_ok: true, host: "192.168.5.1", ssh: { open: true, authenticated: false, host_key_changed: true } });
  for (const id of ["btn-quick-full", "btn-quick-ssh", "btn-install", "btn-ssh"]) {
    assert.equal(el(id).disabled, true, id + " must be disabled on host_key_changed");
    assert.match(el(id).title, /信任新主机指纹/);
  }
  ui.setBusy(false);
  assert.equal(el("btn-quick-full").disabled, true, "must stay disabled after setBusy(false)");
  installResponder = async () => ({ ok: true, json: async () => ({ ok: false, error: "主机指纹变更", error_code: "host_key_changed" }) });
  el("log").textContent = "";
  await ui.runAction("quick-full");
  assert.equal(el("run-badge").textContent, "主机指纹已变更");
  assert.doesNotMatch(el("log").textContent, /切勿重复提交/);

  // Calm forget-top hides button without returning to gate.
  ui.state.profile = { host: "192.168.5.1", has_saved_password: true };
  ui.showWorkbench("192.168.5.1");
  assert.equal(el("btn-forget-top").hidden, false);
  ui.forgetSavedPassword(true);
  await new Promise(r => setImmediate(r));
  assert.equal(forgetCalls, 1);
  assert.equal(el("btn-forget-top").hidden, true);
  assert.equal(ui.state.connected, true);

  // Connect gate preserves typed host on login failure and resets pw placeholder when host changes.
  ui.state.profile = { host: "192.168.5.1", has_saved_password: true };
  ui.showGate("");
  el("gateHost").value = "192.168.8.1";
  ui.syncGatePasswordPlaceholder();
  assert.equal(el("gatePassword").required, true);
  assert.equal(el("gatePassword").placeholder, "请输入路由器原厂后台密码");
  ui.showGate("密码错误");
  assert.equal(el("gateHost").value, "192.168.8.1");
  assert.doesNotMatch(el("gate-hints").textContent, /切勿重复提交/);

  // Restore-full only passes restore_config when details is open, clears input/closes on ok, warns on ssh_kept.
  ui.renderStatus({ web_ok: true, host: "192.168.5.1", ssh: { open: true, authenticated: true } });
  el("restoreConfig").value = "/tmp/stock.bin";
  el("restore-config-details").open = false;
  const origConfirm = el("confirm-dialog").showModal;
  el("confirm-dialog").showModal = function () { this.open = true; this.close("ok"); };
  await ui.runAction("restore-full");
  assert.equal(restoreBodySeen.restore_config, false);
  assert.equal(el("run-badge").textContent, "恢复完成（已保留原有 SSH）");
  assert.match(el("run-badge").className, /warn/);
  assert.equal(el("restoreConfig").value, "");
  assert.equal(el("restore-config-details").open, false);
  restoreResponder = async () => ({ ok: true, json: async () => ({
    ok: true, data: { partial: true, ssh_kept: true, residue: ["test-item"] }
  }) });
  el("log").textContent = "";
  await ui.runAction("restore-full");
  assert.equal(el("run-badge").textContent, "部分完成（存在残留）");
  assert.match(el("log").textContent, /已保留原有 SSH/);
  assert.match(el("log").textContent, /test-item/);
  el("confirm-dialog").showModal = origConfirm;
  ui.stopAutoRecheck();

  // 5. Overflow menu toggles without classList.contains, closes on item/outside/Escape.
  el("btn-mob-menu").fire("click");
  assert.equal(el("topbar-menu").classList._has("open"), true);
  assert.equal(el("btn-mob-menu").getAttribute("aria-expanded"), "true");
  document.fire("keydown", { key: "Escape" });
  assert.equal(el("topbar-menu").classList._has("open"), false);
  assert.equal(el("btn-mob-menu").getAttribute("aria-expanded"), "false");
  el("btn-mob-menu").fire("click");
  document.fire("click", { target: el("workbench") });
  assert.equal(el("topbar-menu").classList._has("open"), false);
  el("btn-mob-menu").fire("click");
  el("btn-help").fire("click");
  el("topbar-menu").fire("click", { target: el("btn-help") });
  assert.equal(el("topbar-menu").classList._has("open"), false);

  // 6. Auto-recheck uses 4500ms / 28 max, skips increment on HTTP 409 busy, and #reconnect-details collapses appropriately.
  const cfg = ui.getAutoRecheckConfig();
  assert.equal(cfg.max, 28);
  assert.equal(cfg.interval, 4500);
  el("mob-tab-home").fire("click");
  ui.renderReconnect({ pending: true, title: "待核对", identity: "设备一致", advice: "等待中", steps: [] });
  assert.equal(el("reconnect-details").hidden, true);
  assert.equal(el("reconnect-details").open, false);

  ui.renderReconnect({ pending: true, title: "待核对", identity: "设备标识一致", advice: "等待中", steps: ["步骤 A"] });
  assert.equal(el("reconnect-details").hidden, false);
  assert.equal(el("reconnect-details").open, false);

  ui.renderReconnect({ pending: true, title: "待核对", identity: "设备标识不一致", advice: "请核对", steps: ["步骤 A"] });
  assert.equal(el("reconnect-details").hidden, false);
  assert.equal(el("reconnect-details").open, true);

  // Verify live auto-recheck mirrors (1/28) and does not increment on 409 busy.
  inspectCalls = 0;
  inspectResponder = async () => ({ status: 409, ok: false, json: async () => ({ ok: false, error: "已有任务在运行，请等待完成" }) });
  const busyTry = timers.find(t => t.delay === 4500 && !t.cleared);
  assert.ok(busyTry, "expected 4500ms auto-recheck timer");
  busyTry.fn();
  await new Promise(r => setImmediate(r));
  assert.equal(inspectCalls, 1);

  inspectResponder = async () => ({ status: 200, ok: true, json: async () => ({ ok: true, data: { web_ok: false, ports: [] } }) });
  const first = timers.find(t => t !== busyTry && t.delay === 4500 && !t.cleared);
  assert.ok(first, "expected retry 4500ms auto-recheck timer");
  first.fn();
  await new Promise(r => setImmediate(r));
  assert.equal(inspectCalls, 2);
  assert.match(el("mob-prog-title").textContent, /等待设备重新上线并自动检测 \(1\/28\)/);
  assert.equal(el("mobile-progress-bar").hidden, false);

  const second = timers.find(t => t !== busyTry && t !== first && t.delay === 4500 && !t.cleared);
  assert.ok(second, "expected second 4500ms auto-recheck timer");
  second.fn();
  await new Promise(r => setImmediate(r));
  assert.equal(inspectCalls, 3);
  assert.match(el("mob-prog-title").textContent, /等待设备重新上线并自动检测 \(2\/28\)/);

  ui.stopAutoRecheck();

  const required = ["CloudServer.AutoUpgrade", "CloudServer.ScheduledUpgrade", "TimeUpgrade.TimerSwitch", "Upgrade.UpgradeUserCfgEn"].map(key => {
    const [table, field] = key.split(".");
    return { table, field, value: "0", open: false };
  });
  // 7. Smart disabled states on clean stock, telnet status, upgrade switches, and restoreConfig override.
  el("restoreConfig").value = "";
  ui.renderStatus({
    web_ok: true,
    host: "192.168.5.1",
    ssh: { open: false, authenticated: false },
    telnet: { enabled: false },
    zteplus: { installed: false, console_open: false },
    upgrade_switches: required,
  });
  assert.equal(el("btn-restore-standard").disabled, true);
  assert.equal(el("btn-restore-standard").textContent, "仅卸载面板（未安装）");
  assert.equal(el("btn-restore-full").disabled, true);
  assert.equal(el("btn-restore-full").textContent, "彻底恢复原厂（当前已是原厂）");
  assert.equal(el("btn-telnet-off").disabled, true);
  assert.equal(el("btn-telnet-on").disabled, false);
  assert.equal(el("btn-lock-upgrade").disabled, true);
  assert.equal(el("btn-lock-upgrade").textContent, "已全部关闭");

  // Filling #restoreConfig dynamically re-enables restore-full even on clean stock.
  el("restoreConfig").value = "/tmp/stock.bin";
  ui.syncSmartDisabledStates();
  assert.equal(el("btn-restore-full").disabled, false);
  assert.equal(el("btn-restore-full").textContent, "彻底恢复原厂（会重启）");

  // When telnet is open and panel is installed, telnet-on disables and restore-standard enables.
  ui.renderStatus({
    web_ok: true,
    host: "192.168.5.1",
    ssh: { open: true, authenticated: true },
    telnet: { enabled: true },
    zteplus: { installed: true, console_open: true },
    upgrade_switches: required.slice(0, 3).concat({table: "CloudServer", field: "RandomUpgrade", value: "0", open: false}),
  });
  assert.equal(el("btn-restore-standard").disabled, false);
  assert.equal(el("btn-restore-standard").textContent, "仅卸载面板（免重启）");
  assert.equal(el("btn-telnet-on").disabled, true);
  assert.equal(el("btn-telnet-off").disabled, false);
  assert.equal(el("btn-lock-upgrade").disabled, false);
  assert.notEqual(el("btn-lock-upgrade").textContent, "已全部关闭");
})().catch(err => { console.error(err); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("mobile shell UI check failed: %v\n%s", err, out)
	}
}

func TestQDUUChainStockUUBannerAndPayloadWiringJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");

function makeEl(id, tag = "div") {
  const attrs = {};
  const handlers = {};
  const classes = new Set();
  return {
    id, tag, tagName: tag.toUpperCase(),
    hidden: true, disabled: false, checked: false, open: false, value: "", textContent: "", className: "",
    style: {}, dataset: {}, children: [],
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, f) { const next = f === undefined ? !classes.has(c) : !!f; if (next) classes.add(c); else classes.delete(c); },
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k]; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(child) { this.children.push(child); },
    addEventListener(type, fn) { (handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) { handlers[type] = (handlers[type] || []).filter(f => f !== fn); },
    closest() { return null; },
    focus() {},
    scrollIntoView() { this.scrolled = true; },
    fire(type) { for (const fn of handlers[type] || []) fn({ target: this, preventDefault() {}, stopPropagation() {} }); },
  };
}

const byId = new Map();
function el(id, tag) { if (!byId.has(id)) byId.set(id, makeEl(id, tag)); return byId.get(id); }
const ids = [
  "network-change", "rememberPassword", "autoBackup",
  "qduu-chain-banner", "quickChainStockUU", "qduu-chain-adv-wrap", "chainStockUU",
  "lockUpgrade", "keepTelnet", "forceKey", "autoSsh", "zteplusXz", "restoreConfig",
  "restore-config-details", "gateHost", "gateProfile", "sshKey", "gateSshKey",
  "log", "timeline", "stage-caption", "status", "guide", "guide-pill", "guide-title", "guide-text",
  "preset-full", "preset-ssh", "confirm-dialog", "dialog-title", "dialog-text", "dialog-plan",
  "dialog-cancel", "dialog-ok", "run-badge", "bar", "percent", "toast-bar", "reconnect",
  "btn-quick-full", "btn-quick-ssh", "btn-install", "btn-ssh",
];
for (const id of ids) el(id);
el("gateHost").value = "192.168.5.1";
el("gateProfile").value = "auto";
el("lockUpgrade").checked = true;
el("autoSsh").checked = true;
el("quickChainStockUU").checked = false;
el("chainStockUU").checked = false;
let lastConfirmText = "";
el("confirm-dialog").showModal = function () {
  lastConfirmText = el("dialog-text").textContent;
  this.open = true;
  this.close("ok");
};
el("confirm-dialog").close = function (v) { this.open = false; this.returnValue = v; this.fire("close"); };

const allButtons = [el("btn-quick-full"), el("btn-quick-ssh"), el("btn-install"), el("btn-ssh")];
const document = {
  hidden: false,
  getElementById: id => byId.get(id) || null,
  createElement: tag => makeEl("", tag),
  querySelectorAll(sel) {
    if (sel === "button") return allButtons;
    if (sel.startsWith("#") && byId.has(sel.slice(1))) return [byId.get(sel.slice(1))];
    return [];
  },
  addEventListener() {},
};
const window = { location: { search: "", protocol: "http:", pathname: "/" }, history: { replaceState() {} }, addEventListener() {} };

const seenPosts = [];
let conflictNext = true;
let inspectCalls = 0;
async function fetch(path, opts) {
  const body = opts && opts.body ? JSON.parse(opts.body) : {};
  if (path === "/api/inspect") { inspectCalls++; return { ok: true, json: async () => ({ ok: true, data: { web_ok: true, host: "192.168.5.1", profile_id: "sr7011", support_tier: "full", ssh: { open: true, authenticated: true } } }) }; }
  if (path === "/api/ssh" || path === "/api/install") {
    seenPosts.push({ path, body });
    if (conflictNext) {
      conflictNext = false;
      return { ok: true, json: async () => ({ ok: false, error: "检测到非 ZTEPlus 的原厂 UU 加速器二进制", error_code: "stock_uu_conflict" }) };
    }
    return { ok: true, json: async () => ({ ok: true, data: { installed: true, verified: true } }) };
  }
  if (path === "/api/config") return { ok: true, json: async () => ({ ok: true }) };
  return { ok: true, json: async () => ({ ok: true, data: [] }) };
}

const instrumented = js.replace(
  '  document.addEventListener("DOMContentLoaded", init);',
  '  globalThis.__ui = { state, renderStatus, runAction, showGate, isChainStockUUEnabled, setChainStockUUChecked, syncChainStockUUVisibility };\n  document.addEventListener("DOMContentLoaded", init);'
);
const ctx = {
  document, window, location: window.location, EventSource: class { close() {} }, fetch,
  setTimeout(fn) { return { fn }; }, clearTimeout() {},
};
ctx.globalThis = ctx;
vm.runInNewContext(instrumented, ctx, { timeout: 1000 });
const ui = ctx.__ui;

(async () => {
  // 1) Hidden by default on clean BE5100.
  ui.renderStatus({ web_ok: true, host: "192.168.5.1", profile_id: "be5100", support_tier: "full", ssh: { open: true, authenticated: true } });
  assert.equal(el("qduu-chain-banner").hidden, true);
  assert.equal(el("qduu-chain-adv-wrap").hidden, true);

  // 2) stock_uu_detected shows both Quick banner and Advanced checkbox.
  ui.renderStatus({ web_ok: true, host: "192.168.5.1", profile_id: "sr7011", support_tier: "full", stock_uu_detected: true, ssh: { open: true, authenticated: true } });
  assert.equal(el("qduu-chain-banner").hidden, false);
  assert.equal(el("qduu-chain-adv-wrap").hidden, false);

  // 3) stock_uu_conflict reveals banner without quietInspect and clears needsReview.
  ui.renderStatus({ web_ok: true, host: "192.168.5.1", profile_id: "sr7011", support_tier: "full", ssh: { open: true, authenticated: true } });
  assert.equal(el("qduu-chain-banner").hidden, true);
  assert.equal(el("qduu-chain-adv-wrap").hidden, false);
  const inspBefore = inspectCalls;
  await ui.runAction("quick-full");
  assert.equal(el("qduu-chain-banner").hidden, false);
  assert.equal(el("run-badge").textContent, "检测到原厂 UU 冲突");
  assert.equal(inspectCalls, inspBefore);
  assert.equal(seenPosts[0].body.chain_stock_uu, false);

  // 4) Opting in forwards chain_stock_uu: true across all 5 actions and mentions coexistence in confirm modal.
  ui.setChainStockUUChecked(true);
  seenPosts.length = 0;
  for (const act of ["quick-full", "quick-ssh", "ssh", "install", "upgrade-router"]) {
    lastConfirmText = "";
    await ui.runAction(act);
    assert.match(lastConfirmText, /链式共存（Beta）/, act + " confirm modal must explain UU coexistence");
  }
  assert.equal(seenPosts.length, 5);
  for (const p of seenPosts) {
    assert.equal(p.body.chain_stock_uu, true, p.path + " missing chain_stock_uu=true");
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("QDUU chain-stock-uu UI check failed: %v\n%s", err, out)
	}
}
