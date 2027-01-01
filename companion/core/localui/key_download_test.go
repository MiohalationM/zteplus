package localui

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeyDownloadSecurityAndArtifacts(t *testing.T) {
	workDir := t.TempDir()
	keysDir := filepath.Join(workDir, "keys")
	uploadsDir := filepath.Join(workDir, "uploads")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(uploadsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	const sampleKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACm5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n"
	keyPath := filepath.Join(keysDir, "zteplus_ed25519")
	if err := os.WriteFile(keyPath, []byte(sampleKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "not_a_key.txt"), []byte("hello world\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploadedKey := filepath.Join(uploadsDir, "20270102-123456-abcd-custom_key")
	if err := os.WriteFile(uploadedKey, []byte(sampleKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploadsDir, "firmware.xz"), []byte("\xfd7zXZ\x00dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	outsideFile := filepath.Join(t.TempDir(), "secret_key")
	if err := os.WriteFile(outsideFile, []byte(sampleKey), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkCreated := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outsideFile, filepath.Join(keysDir, "escape_key")); err == nil {
			symlinkCreated = true
		}
	}

	srv := newServer("test-key-token")
	srv.baseWorkDir = workDir
	srv.platform = "android"
	h := srv.routes()
	auth := map[string]string{"Authorization": "Bearer test-key-token"}

	// 1. Unauthorized request is rejected.
	if rec := do(t, h, http.MethodGet, "/api/keys/download?name=zteplus_ed25519", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/keys/download = %d, want 401", rec.Code)
	}

	// 2. Managed key in keys/ downloads cleanly with strict attachment headers.
	rec := do(t, h, http.MethodGet, "/api/keys/download?source=keys&name=zteplus_ed25519", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET managed key = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != sampleKey {
		t.Fatalf("downloaded key body mismatch: got %q", got)
	}
	if disp := rec.Header().Get("Content-Disposition"); disp != `attachment; filename="zteplus_ed25519"` {
		t.Fatalf("unexpected Content-Disposition: %q", disp)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("missing Content-Length header")
	}

	// 3. HEAD succeeds without body.
	headRec := do(t, h, http.MethodHead, "/api/keys/download?name=zteplus_ed25519", nil, auth)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD key = %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// 4. Uploaded private key works, non-key upload (firmware.xz) is rejected.
	upRec := do(t, h, http.MethodGet, "/api/keys/download?source=uploads&name=20270102-123456-abcd-custom_key", nil, auth)
	if upRec.Code != http.StatusOK || upRec.Body.String() != sampleKey {
		t.Fatalf("GET uploaded key = %d: %s", upRec.Code, upRec.Body.String())
	}
	if badUp := do(t, h, http.MethodGet, "/api/keys/download?source=uploads&name=firmware.xz", nil, auth); badUp.Code != http.StatusForbidden {
		t.Fatalf("non-key upload returned %d, want 403", badUp.Code)
	}
	if badKey := do(t, h, http.MethodGet, "/api/keys/download?source=keys&name=not_a_key.txt", nil, auth); badKey.Code != http.StatusForbidden {
		t.Fatalf("non-key file in keys/ returned %d, want 403", badKey.Code)
	}

	// 5. Traversal, invalid source, .pub, and POST are rejected.
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/keys/download?name=../profile.json", http.StatusBadRequest},
		{http.MethodGet, "/api/keys/download?name=zteplus_ed25519.pub", http.StatusBadRequest},
		{http.MethodGet, "/api/keys/download?source=backups&name=zteplus_ed25519", http.StatusBadRequest},
		{http.MethodGet, "/api/keys/download?name=missing_key", http.StatusNotFound},
		{http.MethodPost, "/api/keys/download?name=zteplus_ed25519", http.StatusMethodNotAllowed},
	} {
		r := do(t, h, tc.method, tc.path, nil, auth)
		if r.Code != tc.want {
			t.Fatalf("%s %s = %d, want %d (%s)", tc.method, tc.path, r.Code, tc.want, r.Body.String())
		}
	}

	// 6. Symlink inside keys/ is strictly forbidden.
	if symlinkCreated {
		if symRec := do(t, h, http.MethodGet, "/api/keys/download?name=escape_key", nil, auth); symRec.Code != http.StatusForbidden {
			t.Fatalf("symlink key returned %d, want 403", symRec.Code)
		}
	}

	// 7. /api/artifacts exposes download_url for regular managed keys and omits it for symlinks.
	artRec := do(t, h, http.MethodGet, "/api/artifacts", nil, auth)
	if artRec.Code != http.StatusOK {
		t.Fatalf("GET /api/artifacts = %d: %s", artRec.Code, artRec.Body.String())
	}
	var artResp struct {
		OK   bool `json:"ok"`
		Data []struct {
			Name        string `json:"name"`
			Kind        string `json:"kind"`
			DownloadURL string `json:"download_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(artRec.Body.Bytes(), &artResp); err != nil {
		t.Fatal(err)
	}
	var foundKeyURL string
	for _, it := range artResp.Data {
		if it.Kind == "key" && it.Name == "zteplus_ed25519" {
			foundKeyURL = it.DownloadURL
		}
		if it.Kind == "key" && it.Name == "escape_key" && it.DownloadURL != "" {
			t.Fatalf("symlink escape_key must not receive download_url: %q", it.DownloadURL)
		}
	}
	if !strings.HasPrefix(foundKeyURL, "/api/keys/download?source=keys&name=zteplus_ed25519") {
		t.Fatalf("expected download_url for zteplus_ed25519, got %q", foundKeyURL)
	}
}

func TestAndroidExportBridgeAndFilesUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");
const html = fs.readFileSync("ui/index.html", "utf8");

assert.ok(html.includes('id="btn-files-export-migration"'), "index.html missing btn-files-export-migration");
assert.ok(html.includes('id="android-ext-backup-block"'), "index.html missing android-ext-backup-block");
assert.ok(html.includes('id="chk-ext-auto-sync"'), "index.html missing chk-ext-auto-sync");

function makeEl(id, tag = "div") {
  const attrs = {};
  const handlers = {};
  const classes = new Set();
  const node = {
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
    href: "",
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
      contains(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs[k] = String(v); if (k === "href") node.href = String(v); },
    getAttribute(k) { return k === "href" ? (attrs.href || node.href || "") : (attrs[k] || null); },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(child) { child.parentNode = node; node.children.push(child); return child; },
    removeChild(child) { node.children = node.children.filter(c => c !== child); },
    addEventListener(type, fn) { (handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) { handlers[type] = (handlers[type] || []).filter(f => f !== fn); },
    closest(sel) { return sel === "a[href]" && node.tagName === "A" && node.getAttribute("href") ? node : null; },
    focus() {},
    scrollIntoView() {},
    click() { node.fire("click"); },
    fire(type, extra = {}) {
      let prevented = false;
      const ev = {
        target: node,
        get defaultPrevented() { return prevented; },
        preventDefault() { prevented = true; },
        stopPropagation() {},
        ...extra,
      };
      for (const fn of handlers[type] || []) fn(ev);
      return ev;
    },
  };
  return node;
}

const byId = new Map();
function el(id, tag) {
  if (!byId.has(id)) byId.set(id, makeEl(id, tag));
  return byId.get(id);
}

const docHandlers = {};
let blobCalls = 0;
let extState = {
  supported: true,
  bound: true,
  permissionLost: false,
  label: "内部存储 / Download/ZTEPlus",
  autoSync: true,
  lastSyncAt: "2027-01-02T03:00:00Z",
  lastSyncName: "zteplus-migration-20270102-030000.zip",
};
const bridgeCalls = [];

const bridge = {
  getExternalBackupState() { return JSON.stringify(extState); },
  saveExport(href) { bridgeCalls.push(["saveExport", href]); },
  pickExternalDir() { bridgeCalls.push(["pickExternalDir"]); },
  clearExternalDir() { bridgeCalls.push(["clearExternalDir"]); },
  setExternalAutoSync(v) { extState.autoSync = !!v; bridgeCalls.push(["setExternalAutoSync", !!v]); },
  syncExternalBackup(href, isAuto) { bridgeCalls.push(["syncExternalBackup", href, !!isAuto]); },
};

const ctx = {
  console,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  encodeURIComponent,
  decodeURIComponent,
  URL: {
    createObjectURL() { blobCalls++; return "blob:http://127.0.0.1/bad"; },
    revokeObjectURL() {},
  },
  URLSearchParams,
  EventSource: class { addEventListener() {} close() {} },
  navigator: { clipboard: { writeText: async () => {} } },
  history: { replaceState() {} },
  location: {
    href: "http://127.0.0.1:18080/?token=tok123",
    search: "?token=tok123",
    pathname: "/",
    hash: "",
    origin: "http://127.0.0.1:18080",
  },
  ZTEPlusAndroid: bridge,
  addEventListener() {},
  removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  fetch: async (url) => {
    const path = String(url).split("?")[0];
    if (path === "/api/status") {
      return { ok: true, status: 200, json: async () => ({ ok: true, running: false, cookie_auth: false, version: "2.4.8", platform: "android", storage_mode: "app_internal" }) };
    }
    if (path === "/api/capabilities") {
      return { ok: true, status: 200, json: async () => ({ ok: true, platform: "android", storage_mode: "app_internal", download_supported: true, upload_supported: true }) };
    }
    if (path === "/api/profile") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { host: "192.168.5.1", profile_id: "auto", effective_work_dir: "/data/user/0/io.zteplus.companion/files/ZTEPlus" } }) };
    }
    if (path === "/api/discover") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { work_dir: "/data/user/0/io.zteplus.companion/files/ZTEPlus", keys_dir: "/data/user/0/io.zteplus.companion/files/ZTEPlus/keys", ssh_keys: [{ name: "zteplus_ed25519", path: "/data/user/0/io.zteplus.companion/files/ZTEPlus/keys/zteplus_ed25519" }] } }) };
    }
    if (path === "/api/backups") {
      return { ok: true, status: 200, json: async () => ({ ok: true, platform: "android", storage_mode: "app_internal", data: [{ dir_name: "20270102-be5100", clean_stock: true, download_url: "/api/backups/download?path=20270102-be5100", bundle_download_url: "/api/backups/download?path=20270102-be5100&format=zip" }] }) };
    }
    if (path === "/api/artifacts") {
      return { ok: true, status: 200, json: async () => ({
        ok: true,
        work_dir: "/data/user/0/io.zteplus.companion/files/ZTEPlus",
        profile_dir: "/data/user/0/io.zteplus.companion/files/ZTEPlus-Tool",
        data: [
          { kind: "backup", name: "20270102-be5100", path: "/data/user/0/io.zteplus.companion/files/ZTEPlus/backups/20270102-be5100", download_path: "20270102-be5100" },
          { kind: "key", name: "zteplus_ed25519", path: "/data/user/0/io.zteplus.companion/files/ZTEPlus/keys/zteplus_ed25519", download_url: "/api/keys/download?source=keys&name=zteplus_ed25519" },
        ],
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, data: {} }) };
  },
  document: {
    body: makeEl("body", "body"),
    documentElement: makeEl("html", "html"),
    getElementById(id) { return el(id); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    createElement(tag) { return makeEl("", tag); },
    addEventListener(type, fn) { (docHandlers[type] ||= []).push(fn); },
  },
};
ctx.window = ctx;
ctx.globalThis = ctx;

vm.runInNewContext(js, ctx);
for (const fn of docHandlers["DOMContentLoaded"] || []) fn();

(async () => {
  for (let i = 0; i < 60; i++) await new Promise(r => setImmediate(r));

  // 1. External backup block should be visible and populated on Android.
  assert.equal(el("android-ext-backup-block").hidden, false, "android-ext-backup-block should be visible");
  assert.equal(el("ext-backup-badge").textContent, "已绑定");
  assert.equal(el("ext-backup-path").textContent, "内部存储 / Download/ZTEPlus");
  assert.equal(el("chk-ext-auto-sync").checked, true);
  assert.ok(el("storage-note").textContent.includes("Android 11+"), "storage note should clarify Android 11+ sandbox");

  // 2. Key item in #keys has an export link pointing to /api/keys/download.
  const keysList = el("keys");
  assert.equal(keysList.children.length, 1, "expected 1 key item");
  const keyLi = keysList.children[0];
  const exportLink = keyLi.children.find(c => c.tagName === "A");
  assert.ok(exportLink, "expected export link next to SSH key");
  assert.equal(exportLink.href, "/api/keys/download?source=keys&name=zteplus_ed25519");

  // 3. Clicking the key export link dispatches to ZTEPlusAndroid.saveExport (never blob:).
  let clickPrevented = false;
  for (const fn of docHandlers["click"] || []) {
    fn({ target: exportLink, get defaultPrevented() { return clickPrevented; }, preventDefault() { clickPrevented = true; } });
  }
  assert.equal(clickPrevented, true);
  assert.deepEqual(bridgeCalls.pop(), ["saveExport", "/api/keys/download?source=keys&name=zteplus_ed25519"]);
  assert.equal(blobCalls, 0, "must never create blob: URL on Android");

  // 4. Clicking #btn-ext-sync-now calls syncExternalBackup with migration export URL.
  el("btn-ext-sync-now").fire("click");
  assert.deepEqual(bridgeCalls.pop(), ["syncExternalBackup", "/api/migration/export?active_key_file=", false]);

  // 5. Android callback updates UI cleanly when unbound.
  extState.bound = false;
  extState.label = "";
  ctx.__zteplusExternalBackupEvent(JSON.stringify({ event: "cleared" }));
  assert.equal(el("ext-backup-badge").textContent, "未绑定");
  assert.equal(el("btn-ext-sync-now").hidden, true);
  assert.equal(el("ext-backup-auto-wrap").hidden, true);

  // 6. Without bridge on Android platform and cookieAuthOK=false, clicking export still NEVER calls createObjectURL.
  delete ctx.ZTEPlusAndroid;
  let fallbackPrevented = false;
  for (const fn of docHandlers["click"] || []) {
    fn({ target: exportLink, get defaultPrevented() { return fallbackPrevented; }, preventDefault() { fallbackPrevented = true; } });
  }
  assert.equal(fallbackPrevented, false, "without bridge on Android, click must pass through to WebView DownloadListener");
  assert.equal(blobCalls, 0, "must never create blob: URL on Android even without JS bridge");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(node, "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node android export UI test failed: %v\n%s", err, string(out))
	}
}

func TestIOSExportBridgeAndSandboxFallbackUI(t *testing.T) {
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
  const node = {
    id, tag, tagName: tag.toUpperCase(),
    hidden: false, disabled: false, checked: false, open: false,
    value: "", textContent: "", className: "", href: "", style: {}, dataset: {}, children: [],
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, force) {
        const next = force === undefined ? !classes.has(c) : !!force;
        if (next) classes.add(c); else classes.delete(c);
      },
      contains(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs[k] = String(v); if (k === "href") node.href = String(v); },
    getAttribute(k) { return k === "href" ? (attrs.href || node.href || "") : (attrs[k] || null); },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(child) { child.parentNode = node; node.children.push(child); return child; },
    removeChild(child) { node.children = node.children.filter(c => c !== child); },
    addEventListener(type, fn) { (handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) { handlers[type] = (handlers[type] || []).filter(f => f !== fn); },
    closest(sel) { return sel === "a[href]" && node.tagName === "A" && node.getAttribute("href") ? node : null; },
    focus() {}, scrollIntoView() {},
    fire(type, extra = {}) {
      let prevented = false;
      const ev = {
        target: node,
        get defaultPrevented() { return prevented; },
        preventDefault() { prevented = true; },
        stopPropagation() {},
        ...extra,
      };
      for (const fn of handlers[type] || []) fn(ev);
      return ev;
    },
  };
  return node;
}

const byId = new Map();
function el(id, tag) {
  if (!byId.has(id)) byId.set(id, makeEl(id, tag));
  return byId.get(id);
}

const docHandlers = {};
let blobCalls = 0;
let extState = {
  supported: true,
  bound: false,
  permissionLost: false,
  label: "",
  autoSync: true,
  lastSyncAt: "",
  lastSyncName: "",
};
const calls = [];
const iosBridge = {
  getExternalBackupState() { return JSON.stringify(extState); },
  saveExport(href) { calls.push(["saveExport", href]); },
  pickExternalDir() { calls.push(["pickExternalDir"]); },
  clearExternalDir() { calls.push(["clearExternalDir"]); },
  setExternalAutoSync(v) { extState.autoSync = !!v; calls.push(["setExternalAutoSync", !!v]); },
  syncExternalBackup(href, isAuto) { calls.push(["syncExternalBackup", href, !!isAuto]); },
};

const ctx = {
  console,
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  encodeURIComponent, decodeURIComponent, URLSearchParams,
  URL: {
    createObjectURL() { blobCalls++; return "blob:http://127.0.0.1/bad"; },
    revokeObjectURL() {},
  },
  EventSource: class { addEventListener() {} close() {} },
  navigator: { clipboard: { writeText: async () => {} } },
  history: { replaceState() {} },
  location: {
    href: "http://127.0.0.1:41234/?token=tokios",
    search: "?token=tokios",
    pathname: "/", hash: "", origin: "http://127.0.0.1:41234",
  },
  ZTEPlusMobile: iosBridge,
  addEventListener() {}, removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  fetch: async (url) => {
    const path = String(url).split("?")[0];
    if (path === "/api/status") {
      return { ok: true, status: 200, json: async () => ({ ok: true, running: false, cookie_auth: false, version: "2.4.8", platform: "ios", storage_mode: "app_internal" }) };
    }
    if (path === "/api/capabilities") {
      return { ok: true, status: 200, json: async () => ({ ok: true, platform: "ios", storage_mode: "app_internal", download_supported: true, upload_supported: true }) };
    }
    if (path === "/api/profile") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { host: "192.168.5.1", profile_id: "auto", effective_work_dir: "/var/mobile/Containers/Data/Application/UUID/Library/Application Support/ZTEPlus" } }) };
    }
    if (path === "/api/discover") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { work_dir: "/var/mobile/ZTEPlus", keys_dir: "/var/mobile/ZTEPlus/keys", ssh_keys: [{ name: "zteplus_ed25519", path: "/var/mobile/ZTEPlus/keys/zteplus_ed25519" }] } }) };
    }
    if (path === "/api/backups") {
      return { ok: true, status: 200, json: async () => ({ ok: true, platform: "ios", storage_mode: "app_internal", data: [{ dir_name: "20270102-be5100", clean_stock: true }] }) };
    }
    if (path === "/api/artifacts") {
      return { ok: true, status: 200, json: async () => ({
        ok: true,
        work_dir: "/var/mobile/ZTEPlus",
        profile_dir: "/var/mobile/ZTEPlus-Tool",
        data: [
          { kind: "key", name: "zteplus_ed25519", path: "/var/mobile/ZTEPlus/keys/zteplus_ed25519", download_url: "/api/keys/download?source=keys&name=zteplus_ed25519" },
        ],
      }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, data: {} }) };
  },
  document: {
    body: makeEl("body", "body"),
    documentElement: makeEl("html", "html"),
    getElementById(id) { return el(id); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    createElement(tag) { return makeEl("", tag); },
    addEventListener(type, fn) { (docHandlers[type] ||= []).push(fn); },
  },
};
ctx.window = ctx;
ctx.globalThis = ctx;

vm.runInNewContext(js, ctx);
for (const fn of docHandlers["DOMContentLoaded"] || []) fn();

(async () => {
  for (let i = 0; i < 60; i++) await new Promise(r => setImmediate(r));

  // 1. iOS displays iOS-specific Files app copy and shows external backup block.
  assert.equal(el("android-ext-backup-block").hidden, false);
  assert.ok(el("storage-note").textContent.includes("文件"), "iOS storage note should mention Files app");
  assert.ok(el("ext-backup-path").textContent.includes("我的 iPhone"), "iOS unbound path hint should mention On My iPhone / iCloud");

  // 2. Clicking export uses ZTEPlusMobile.saveExport (never blob:).
  const keyLi = el("keys").children[0];
  const exportLink = keyLi.children.find(c => c.tagName === "A");
  assert.equal(exportLink.href, "/api/keys/download?source=keys&name=zteplus_ed25519");

  let prevented = false;
  for (const fn of docHandlers["click"] || []) {
    fn({ target: exportLink, get defaultPrevented() { return prevented; }, preventDefault() { prevented = true; } });
  }
  assert.equal(prevented, true);
  assert.deepEqual(calls.pop(), ["saveExport", "/api/keys/download?source=keys&name=zteplus_ed25519"]);
  assert.equal(blobCalls, 0);

  // 3. Even without ZTEPlusMobile bridge, iOS sandbox never converts to blob: URL.
  delete ctx.ZTEPlusMobile;
  let fallbackPrevented = false;
  for (const fn of docHandlers["click"] || []) {
    fn({ target: exportLink, get defaultPrevented() { return fallbackPrevented; }, preventDefault() { fallbackPrevented = true; } });
  }
  assert.equal(fallbackPrevented, false);
  assert.equal(blobCalls, 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(node, "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node iOS export UI test failed: %v\n%s", err, string(out))
	}
}
