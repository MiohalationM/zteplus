package localui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

type unregCountingWeb struct {
	wantPassword string
	model        string
	firmware     string
	configBlob   []byte
	downloads    int
	uploads      int
}

func (w *unregCountingWeb) Login(_ context.Context, pw string) error {
	if pw != w.wantPassword {
		return errors.New("bad password")
	}
	return nil
}
func (w *unregCountingWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: w.model, Firmware: w.firmware}, nil
}
func (w *unregCountingWeb) DownloadConfig(context.Context) ([]byte, error) {
	w.downloads++
	return append([]byte(nil), w.configBlob...), nil
}
func (w *unregCountingWeb) UploadConfig(_ context.Context, blob []byte) error {
	w.uploads++
	w.configBlob = append([]byte(nil), blob...)
	return nil
}
func (w *unregCountingWeb) WaitForReboot(context.Context, int, func(string)) error { return nil }
func (w *unregCountingWeb) CloseIdleConnections()                                  {}

func TestConnectAutoUnregisteredDoesNotFallbackToBE5100AndBlocksWrites(t *testing.T) {
	wd := t.TempDir()
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	srv.enableProfileStore(t.TempDir())
	web := &sr7410ConnectFakeWeb{
		wantPassword: "test-pw",
		model:        "ZXHN E3630",
		firmware:     "V1.0.0.10B5.0000",
	}
	srv.deps = offlineDeps()
	srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

	headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
	rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
		headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool                   `json:"ok"`
		Data    workflow.InspectResult `json:"data"`
		Profile profileView            `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode connect response: %v", err)
	}
	if resp.Data.ProfileID != "" || resp.Data.SupportTier != "" || !resp.Data.Unregistered {
		t.Fatalf("connect data = (profile=%q tier=%q unregistered=%v), want empty profile + unregistered=true",
			resp.Data.ProfileID, resp.Data.SupportTier, resp.Data.Unregistered)
	}
	if resp.Profile.ActiveProfileID != "" || resp.Profile.ProfilePinned {
		t.Fatalf("connect profile = %+v, want empty active_profile_id and unpinned", resp.Profile)
	}
	if srv.config().ProfileID != "" {
		t.Fatalf("server config retained profile_id=%q, want empty", srv.config().ProfileID)
	}

	// Diagnostics should label the device as unregistered rather than BE5100.
	diagRec := do(t, srv.routes(), http.MethodGet, "/api/diagnostics", nil, headers)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics = %d: %s", diagRec.Code, diagRec.Body.String())
	}
	if !strings.Contains(diagRec.Body.String(), "未登记机型") || strings.Contains(diagRec.Body.String(), "ZXSLC SR7100") {
		t.Fatalf("diagnostics mislabeled unregistered device: %s", diagRec.Body.String())
	}

	// Auto mode blocks backup & mutating actions on unregistered models.
	bkRec := do(t, srv.routes(), http.MethodPost, "/api/backup", strings.NewReader(`{}`), headers)
	if bkRec.Code != http.StatusBadRequest || !strings.Contains(bkRec.Body.String(), "暂未登记适配") {
		t.Fatalf("POST /api/backup = %d: %s, want 400 unregistered block", bkRec.Code, bkRec.Body.String())
	}
	telRec := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":true}`), headers)
	if telRec.Code != http.StatusBadRequest || !strings.Contains(telRec.Body.String(), "暂未登记适配") {
		t.Fatalf("POST /api/telnet = %d: %s, want 400 unregistered block", telRec.Code, telRec.Body.String())
	}

	// Pinned force-try mode connects with Unregistered=true and profile_pinned=true.
	recPinned := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"be5100","web_password":"test-pw","auto_backup":false}`),
		headers)
	if recPinned.Code != http.StatusOK {
		t.Fatalf("POST /api/connect (pinned force-try) = %d: %s", recPinned.Code, recPinned.Body.String())
	}
	var pinnedResp struct {
		Data    workflow.InspectResult `json:"data"`
		Profile profileView            `json:"profile"`
	}
	if err := json.Unmarshal(recPinned.Body.Bytes(), &pinnedResp); err != nil {
		t.Fatal(err)
	}
	if pinnedResp.Data.ProfileID != "be5100" || !pinnedResp.Data.Unregistered || !pinnedResp.Profile.ProfilePinned {
		t.Fatalf("pinned force-try response = data(%q, unreg=%v) pinned=%v",
			pinnedResp.Data.ProfileID, pinnedResp.Data.Unregistered, pinnedResp.Profile.ProfilePinned)
	}
	diagPinned := do(t, srv.routes(), http.MethodGet, "/api/diagnostics", nil, headers)
	if diagPinned.Code != http.StatusOK || !strings.Contains(diagPinned.Body.String(), "未登记机型强行套用") {
		t.Fatalf("pinned force-try diagnostics missing notice: %s", diagPinned.Body.String())
	}
}

func TestUnregisteredAutoAndForceTryDisclaimerUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const js = fs.readFileSync("ui/app.js", "utf8");
const exposed = js.replace(
  /\n\}\)\(\);\s*$/,
  "\nwindow.__test = { state, renderStatus, runAction, confirmDialog, syncGateProfileHint, submitPanelPassword, removeAuthorizedKey };\n})();\n"
);

const elements = new Map();
function makeEl(id, tag = "div") {
  const listeners = new Map();
  const classes = new Set();
  const el = {
    id,
    tagName: tag.toUpperCase(),
    textContent: "",
    value: "",
    title: "",
    href: "",
    hidden: false,
    disabled: false,
    checked: false,
    open: false,
    returnValue: "cancel",
    children: [],
    style: {},
    dataset: {},
    className: "",
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      contains: (c) => classes.has(c),
      toggle: (c, f) => { if (f === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); } else if (f) classes.add(c); else classes.delete(c); },
    },
    setAttribute: (k, v) => { el[k] = v; },
    removeAttribute: (k) => { delete el[k]; },
    appendChild: (c) => { el.children.push(c); return c; },
    closest: () => null,
    focus: () => {},
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    removeEventListener: (ev, fn) => {
      if (!listeners.has(ev)) return;
      listeners.set(ev, listeners.get(ev).filter((f) => f !== fn));
    },
    dispatch: (ev) => {
      for (const fn of (listeners.get(ev) || []).slice()) fn({ target: el, preventDefault: () => {} });
    },
    showModal: () => { el.open = true; if (el._onShowModal) el._onShowModal(); },
    close: (rv) => { if (rv !== undefined) el.returnValue = rv; el.open = false; el.dispatch("close"); },
  };
  return el;
}

function getEl(id) {
  if (!elements.has(id)) elements.set(id, makeEl(id));
  return elements.get(id);
}

const bySelector = {
  "#btn-quick-full": [getEl("btn-quick-full")],
  "#btn-install": [getEl("btn-install")],
  "#btn-quick-ssh": [getEl("btn-quick-ssh")],
  "#btn-ssh": [getEl("btn-ssh")],
  'button[data-action="restore-standard"]': [getEl("btn-restore-standard")],
  'button[data-action="restore-full"]': [getEl("btn-restore-full")],
};

const postCalls = [];
const sandbox = {
  console,
  setTimeout: (fn) => { fn(); return 1; },
  clearTimeout: () => {},
  URL,
  URLSearchParams,
  EventSource: function () { this.close = () => {}; },
  fetch: (url, opts) => {
    postCalls.push({ url, method: (opts && opts.method) || "GET", headers: (opts && opts.headers) || {}, body: opts && opts.body });
    const respBody = url === "/api/config" ? { ok: true }
      : url === "/api/telnet" ? { ok: true, data: { enabled: true } }
      : url === "/api/panel-password" ? { ok: true }
      : url === "/api/ssh/keys/remove" ? { ok: true, data: { keys: [] } }
      : { ok: true, data: {} };
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      text: () => Promise.resolve(JSON.stringify(respBody)),
      json: () => Promise.resolve(respBody),
    });
  },
  document: {
    getElementById: getEl,
    querySelectorAll: (sel) => bySelector[sel] || [],
    querySelector: (sel) => (bySelector[sel] || [])[0] || null,
    createElement: (tag) => makeEl("", tag),
    addEventListener: () => {},
    body: makeEl("body", "body"),
  },
  window: {
    location: { search: "", origin: "http://127.0.0.1:18080", hostname: "127.0.0.1", protocol: "http:" },
    matchMedia: () => ({ matches: false }),
    addEventListener: () => {},
  },
};
sandbox.window.document = sandbox.document;
vm.runInNewContext(exposed, sandbox);

const api = sandbox.window.__test;
api.state.profiles = [{ id: "be5100", display_name: "中兴巡天 BE5100（ZXSLC SR7100）", support_tier: "full", capabilities: { tier: "full", can_ssh: true, can_install: true, can_lock_upgrade: true, can_restore_standard: true, can_manage_ssh_keys: true, can_reset_panel_password: true, can_stock_tuning: true } }];
getEl("gateHost").value = "192.168.5.1";
getEl("gateProfile").value = "auto";

(async () => {
  // 1) Auto mode unregistered device: warns clearly and blocks actions.
  api.state.profile = { profile_id: "auto", active_profile_id: "", profile_pinned: false };
  const unregAuto = { host: "192.168.5.1", profile_id: "", support_tier: "", unregistered: true, model: "ZXSLC SR1000", firmware: "V1.0.0.6B6.8000", web_ok: true, telnet: { enabled: false }, ssh: { open: false, authenticated: false }, zteplus: {} };
  api.state.lastInspect = unregAuto;
  api.renderStatus(unregAuto);
  assert.equal(getEl("profile-pill").hidden, false);
  assert.equal(getEl("profile-pill").className, "tag warn");
  assert.match(getEl("profile-pill").textContent, /未登记机型.*ZXSLC SR1000/);
  assert.equal(getEl("btn-quick-full").disabled, true);
  assert.equal(getEl("btn-backup").disabled, true);
  assert.equal(getEl("btn-telnet-on").disabled, true);
  assert.equal(getEl("btn-restore-full").disabled, true);
  await api.runAction("telnet-on");
  assert.equal(postCalls.length, 0, "auto unregistered mode must not POST write action");

  // 2) Pinned force-try mode: requires explicit disclaimer checkbox before write.
  api.state.profile = { profile_id: "be5100", active_profile_id: "be5100", profile_pinned: true };
  getEl("gateProfile").value = "be5100";
  api.syncGateProfileHint();
  assert.equal(getEl("gateProfileHint").hidden, false);
  const unregPinned = { host: "192.168.5.1", profile_id: "be5100", support_tier: "full", unregistered: true, model: "ZXSLC SR1000", firmware: "V1.0.0.6B6.8000", web_ok: true, telnet: { enabled: true }, ssh: { open: false, authenticated: false }, zteplus: {} };
  api.state.lastInspect = unregPinned;
  api.renderStatus(unregPinned);
  assert.match(getEl("profile-pill").textContent, /强行套用/);
  assert.equal(getEl("btn-telnet-on").disabled, true);
  assert.equal(getEl("btn-telnet-off").disabled, false);

  const dlg = getEl("confirm-dialog");
  let sawDisabledUntilAck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ack-wrap").hidden, false, "disclaimer checkbox must be shown");
    assert.equal(getEl("dialog-ok").disabled, true, "confirm button must start disabled until ack is checked");
    sawDisabledUntilAck = true;
    dlg.close("cancel");
  };
  await api.runAction("telnet-off");
  assert.equal(sawDisabledUntilAck, true);
  assert.equal(postCalls.filter((c) => c.url === "/api/telnet").length, 0, "canceling disclaimer must abort write");

  // Now check the disclaimer box and confirm: dialog-ok unlocks and write proceeds.
  let unlockedAfterCheck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ok").disabled, true);
    getEl("dialog-ack").checked = true;
    getEl("dialog-ack").dispatch("change");
    assert.equal(getEl("dialog-ok").disabled, false, "checking disclaimer must enable confirm");
    unlockedAfterCheck = true;
    dlg.close("ok");
  };
  await api.runAction("telnet-off");
  assert.equal(unlockedAfterCheck, true);
  const telCalls = postCalls.filter((c) => c.url === "/api/telnet");
  assert.equal(telCalls.length, 1, "accepted disclaimer must allow write");
  assert.equal(telCalls[0].headers["X-ZTEPlus-Force-Try"], "1", "accepted disclaimer must send X-ZTEPlus-Force-Try: 1");

  // 3) Reset forceTryAckKey and verify submitPanelPassword & removeAuthorizedKey also gate on disclaimer.
  api.state.busy = false;
  api.state.lastInspect = unregPinned;
  api.state.forceTryAckKey = "";
  getEl("panelNewPw").value = "newpass1234";
  getEl("panelConfirmPw").value = "newpass1234";
  let sawPanelAck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ack-wrap").hidden, false);
    assert.equal(getEl("dialog-ok").disabled, true);
    sawPanelAck = true;
    dlg.close("cancel");
  };
  api.submitPanelPassword({ preventDefault: () => {} });
  await new Promise((r) => setImmediate(r));
  assert.equal(sawPanelAck, true, "submitPanelPassword must prompt disclaimer when ack is empty");
  assert.equal(postCalls.filter((c) => c.url === "/api/panel-password").length, 0);

  // Confirm disclaimer for submitPanelPassword: sends X-ZTEPlus-Force-Try: 1.
  dlg._onShowModal = () => {
    getEl("dialog-ack").checked = true;
    getEl("dialog-ack").dispatch("change");
    dlg.close("ok");
  };
  api.submitPanelPassword({ preventDefault: () => {} });
  await new Promise((r) => setImmediate(r));
  const pwCalls = postCalls.filter((c) => c.url === "/api/panel-password");
  assert.equal(pwCalls.length, 1, "accepted disclaimer must allow panel password reset");
  assert.equal(pwCalls[0].headers["X-ZTEPlus-Force-Try"], "1", "panel password reset must carry X-ZTEPlus-Force-Try: 1");

  api.state.busy = false;
  api.state.lastInspect = unregPinned;
  api.state.forceTryAckKey = "";
  let sawKeyAck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ack-wrap").hidden, false);
    assert.equal(getEl("dialog-ok").disabled, true);
    sawKeyAck = true;
    dlg.close("cancel");
  };
  api.removeAuthorizedKey({ fingerprint: "SHA256:other-key", comment: "other" });
  await new Promise((r) => setImmediate(r));
  assert.equal(sawKeyAck, true, "removeAuthorizedKey must prompt disclaimer when ack is empty");
  assert.equal(postCalls.filter((c) => c.url === "/api/ssh/keys/remove").length, 0);

  // Check disclaimer and confirm removeAuthorizedKey: sends X-ZTEPlus-Force-Try: 1.
  let modalStep = 0;
  dlg._onShowModal = () => {
    modalStep++;
    if (modalStep === 1) {
      getEl("dialog-ack").checked = true;
      getEl("dialog-ack").dispatch("change");
    }
    dlg.close("ok");
  };
  api.removeAuthorizedKey({ fingerprint: "SHA256:other-key", comment: "other" });
  await new Promise((r) => setImmediate(r));
  const rmCalls = postCalls.filter((c) => c.url === "/api/ssh/keys/remove");
  assert.equal(rmCalls.length, 1, "accepted disclaimer must allow ssh key removal");
  assert.equal(rmCalls[0].headers["X-ZTEPlus-Force-Try"], "1", "ssh key removal must carry X-ZTEPlus-Force-Try: 1");

  // Auto unregistered mode must block submitPanelPassword & removeAuthorizedKey with no POST.
  api.state.busy = false;
  api.state.profile = { profile_id: "auto", active_profile_id: "", profile_pinned: false };
  api.state.lastInspect = unregAuto;
  getEl("panelNewPw").value = "newpass1234";
  getEl("panelConfirmPw").value = "newpass1234";
  api.submitPanelPassword({ preventDefault: () => {} });
  api.removeAuthorizedKey({ fingerprint: "SHA256:other-key", comment: "other" });
  await new Promise((r) => setImmediate(r));
  assert.equal(postCalls.filter((c) => c.url === "/api/panel-password").length, 1);
  assert.equal(postCalls.filter((c) => c.url === "/api/ssh/keys/remove").length, 1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(node, "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node unregistered UI test failed: %v\n%s", err, string(out))
	}
}

func TestConnectAutoBackupUnregisteredBE3600ProPlusAndEmptyWebSR7999(t *testing.T) {
	be, _ := ztecfg.ProfileByID("be5100")
	for _, tc := range []struct {
		name  string
		model string
		xml   string
	}{
		{
			name:  "BE3600 Pro+ web and DevInfo with shared be5100 key",
			model: "BE3600 Pro+",
			xml:   `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE3600 Pro+"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`,
		},
		{
			name:  "Empty web model with SR7999 DevInfo and shared be5100 key",
			model: "",
			xml:   `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7999"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := ztecfg.Encode([]byte(tc.xml), be.Keys[0], be.DefaultChunkSize())
			if err != nil {
				t.Fatal(err)
			}
			srv := newTestServer(t)
			srv.baseWorkDir = t.TempDir()
			srv.enableProfileStore(t.TempDir())
			web := &unregCountingWeb{
				wantPassword: "test-pw",
				model:        tc.model,
				firmware:     "V1.0.0.4B8.8000",
				configBlob:   blob,
			}
			srv.deps = offlineDeps()
			srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

			headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
			rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
				strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
				headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
			}
			var resp struct {
				Data workflow.InspectResult `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Data.ProfileID != "" || !resp.Data.Unregistered {
				t.Fatalf("connect returned profile=%q unregistered=%v, want empty + true", resp.Data.ProfileID, resp.Data.Unregistered)
			}

			telRec := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":true}`), headers)
			if telRec.Code != http.StatusBadRequest {
				t.Fatalf("POST /api/telnet = %d: %s, want 400", telRec.Code, telRec.Body.String())
			}
			if web.uploads != 0 {
				t.Fatalf("expected 0 config uploads on unregistered model, got %d", web.uploads)
			}
		})
	}
}

func TestUnregisteredAutoAndPinnedForceTryHeaderEnforcement(t *testing.T) {
	be, _ := ztecfg.ProfileByID("be5100")
	xml := `<DB><Tbl name="PortControl" RowCount="1"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl></DB>`
	blob, err := ztecfg.Encode([]byte(xml), be.Keys[0], be.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	srv.baseWorkDir = t.TempDir()
	srv.enableProfileStore(t.TempDir())
	web := &unregCountingWeb{
		wantPassword: "test-pw",
		model:        "ZXSLC SR7999",
		firmware:     "V1.0.0.4B8.8000",
		configBlob:   blob,
	}
	srv.deps = offlineDeps()
	srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

	headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
	// 1) Auto mode on SR7999 blocks /api/ssh/keys/remove.
	rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"test-pw","auto_backup":false}`),
		headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect auto = %d: %s", rec.Code, rec.Body.String())
	}
	rmAuto := do(t, srv.routes(), http.MethodPost, "/api/ssh/keys/remove",
		strings.NewReader(`{"fingerprint":"SHA256:dummy"}`), headers)
	if rmAuto.Code != http.StatusBadRequest || !strings.Contains(rmAuto.Body.String(), "暂未登记适配") {
		t.Fatalf("POST /api/ssh/keys/remove (auto unreg) = %d: %s, want 400", rmAuto.Code, rmAuto.Body.String())
	}

	// 2) Pinned force-try (be5100 on SR7999): direct writes without X-ZTEPlus-Force-Try: 1 must fail with 400.
	recPinned := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"be5100","web_password":"test-pw","auto_backup":false}`),
		headers)
	if recPinned.Code != http.StatusOK {
		t.Fatalf("connect pinned = %d: %s", recPinned.Code, recPinned.Body.String())
	}
	for _, ep := range []struct {
		path string
		body string
	}{
		{"/api/telnet", `{"enable":true}`},
		{"/api/panel-password", `{"clear":true}`},
		{"/api/ssh/keys/remove", `{"fingerprint":"SHA256:dummy"}`},
		{"/api/plugins/rescue", `{"action":"disable-all","host":"192.168.5.1","confirm":true}`},
	} {
		r := do(t, srv.routes(), http.MethodPost, ep.path, strings.NewReader(ep.body), headers)
		if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "免责声明") {
			t.Fatalf("POST %s without Force-Try header = %d: %s, want 400 disclaimer error", ep.path, r.Code, r.Body.String())
		}
	}
	if web.uploads != 0 {
		t.Fatalf("expected 0 uploads without Force-Try header, got %d", web.uploads)
	}

	// 3) With X-ZTEPlus-Force-Try: 1 header, pinned write proceeds normally.
	forceHeaders := map[string]string{
		"X-ZTEPlus-Token":     srv.token,
		"Content-Type":        "application/json",
		"X-ZTEPlus-Force-Try": "1",
	}
	bkRec := do(t, srv.routes(), http.MethodPost, "/api/backup", strings.NewReader(`{}`), headers)
	if bkRec.Code != http.StatusOK {
		t.Fatalf("pinned backup = %d: %s", bkRec.Code, bkRec.Body.String())
	}
	telOK := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":true}`), forceHeaders)
	if telOK.Code != http.StatusOK {
		t.Fatalf("POST /api/telnet with Force-Try header = %d: %s, want 200", telOK.Code, telOK.Body.String())
	}
	if web.uploads != 1 {
		t.Fatalf("expected 1 upload with Force-Try header, got %d", web.uploads)
	}
}

func TestSR7110GenericWebModelSurvivesQuietInspectAfterTelnetEnable(t *testing.T) {
	sr7110, _ := ztecfg.ProfileByID("sr7110")
	xml := `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/></Row></Tbl><Tbl name="PortControl" RowCount="1"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl></DB>`

	for _, webModel := range []string{"ZTE Router", "BE5100Pro+"} {
		t.Run("webModel="+webModel, func(t *testing.T) {
			blob, err := ztecfg.Encode([]byte(xml), sr7110.Keys[0], sr7110.DefaultChunkSize())
			if err != nil {
				t.Fatal(err)
			}
			srv := newTestServer(t)
			srv.baseWorkDir = t.TempDir()
			srv.enableProfileStore(t.TempDir())
			web := &unregCountingWeb{
				wantPassword: "test-pw",
				model:        webModel,
				firmware:     "V1.0.0.4B8.8000",
				configBlob:   blob,
			}
			srv.deps = offlineDeps()
			srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }
			srv.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == workflow.WebPort
			}

			headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
			rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
				strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
				headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
			}
			var connResp struct {
				Data workflow.InspectResult `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &connResp); err != nil {
				t.Fatal(err)
			}
			if connResp.Data.ProfileID != "sr7110" || connResp.Data.Unregistered {
				t.Fatalf("connect = (profile=%q unreg=%v), want (sr7110, false)", connResp.Data.ProfileID, connResp.Data.Unregistered)
			}

			// Enable Telnet via config.bin.
			onRec := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":true}`), headers)
			if onRec.Code != http.StatusOK {
				t.Fatalf("POST /api/telnet enable = %d: %s", onRec.Code, onRec.Body.String())
			}

			// Quiet background inspect must preserve verified sr7110 identity.
			insRec := do(t, srv.routes(), http.MethodPost, "/api/inspect", strings.NewReader(`{"quiet":true}`), headers)
			if insRec.Code != http.StatusOK {
				t.Fatalf("POST /api/inspect quiet = %d: %s", insRec.Code, insRec.Body.String())
			}
			var insResp struct {
				Data workflow.InspectResult `json:"data"`
			}
			if err := json.Unmarshal(insRec.Body.Bytes(), &insResp); err != nil {
				t.Fatal(err)
			}
			if insResp.Data.ProfileID != "sr7110" || insResp.Data.Unregistered {
				t.Fatalf("quiet inspect reverted SR7110: (profile=%q unreg=%v), want (sr7110, false)", insResp.Data.ProfileID, insResp.Data.Unregistered)
			}

			// Closing Telnet right after quiet inspect must succeed (200).
			offRec := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":false}`), headers)
			if offRec.Code != http.StatusOK {
				t.Fatalf("POST /api/telnet disable = %d: %s", offRec.Code, offRec.Body.String())
			}

			// Negative control: swapping the router at the same IP to unregistered BE3600 Pro+
			// must NOT inherit sr7110 on refresh.
			web.model = "BE3600 Pro+"
			swapRec := do(t, srv.routes(), http.MethodPost, "/api/inspect", strings.NewReader(`{}`), headers)
			if swapRec.Code != http.StatusOK {
				t.Fatalf("POST /api/inspect after swap = %d: %s", swapRec.Code, swapRec.Body.String())
			}
			var swapResp struct {
				Data workflow.InspectResult `json:"data"`
			}
			if err := json.Unmarshal(swapRec.Body.Bytes(), &swapResp); err != nil {
				t.Fatal(err)
			}
			if swapResp.Data.ProfileID != "" || !swapResp.Data.Unregistered {
				t.Fatalf("swapped BE3600 Pro+ inherited profile=%q unreg=%v, want empty + true", swapResp.Data.ProfileID, swapResp.Data.Unregistered)
			}
		})
	}
}
