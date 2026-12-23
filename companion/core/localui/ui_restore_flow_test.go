package localui

import (
	"os/exec"
	"testing"
)

func TestAppJSRestoreFlowNoDoubleSubmitOrFalseCancel(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH")
	}

	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const text = fs.readFileSync("ui/app.js", "utf8");
function between(start, end) {
  const i = text.indexOf("  function " + start + "(");
  const j = text.indexOf("  function " + end + "(", i + 1);
  assert.ok(i >= 0 && j > i, "missing slice " + start + ".." + end);
  return text.slice(i, j);
}
const code = between("post", "isSandboxStorage") + between("confirmThen", "formatTimestamp");

async function run(mode, tier) {
  let plans = 0, prompts = 0, writes = 0, logs = [];
  const mock = {
    appendLog(m) { logs.push(m); },
    state: { lastInspect: {} },
    isTier1ConfigOnly: () => false,
    body: tier === "full" ? { tier, confirm_full: true, restore_config: false } : { tier },
    confirmDialog(title, message, danger, plan) {
      prompts++;
      return Promise.resolve(mode !== "cancel");
    },
    async fetch(path, opts) {
      if (path === "/api/restore/plan") {
        plans++;
        if (mode === "plan-drop") throw new TypeError("preflight drop");
        return { json: async () => ({ ok: true, data: { channel: "ssh", summary: "fixture" } }) };
      }
      assert.equal(path, "/api/restore");
      assert.equal(opts.method, "POST");
      const sent = JSON.parse(opts.body);
      assert.equal(sent.tier, tier);
      if (tier === "full") {
        assert.equal(sent.confirm_full, true);
        assert.equal(sent.reboot_after, true);
      }
      writes++;
      if (mode === "submit-drop") throw new TypeError("synthetic interrupted response");
      return { json: async () => ({ ok: mode !== "backend-error", error: mode === "backend-error" ? "boom" : "" }) };
    }
  };
  const value = await vm.runInNewContext(code + "\nplanAndConfirmRestore('fixture','fallback',body,body.tier==='full')", mock, { timeout: 500 });
  return { plans, prompts, writes, value, logs };
}

(async () => {
  for (const tier of ["standard", "full"]) {
    const ok = await run("ok", tier);
    assert.deepEqual([ok.plans, ok.prompts, ok.writes, ok.value.ok], [1, 1, 1, true]);

    const cancel = await run("cancel", tier);
    assert.deepEqual([cancel.plans, cancel.prompts, cancel.writes, cancel.value], [1, 1, 0, null]);

    const bErr = await run("backend-error", tier);
    assert.deepEqual([bErr.plans, bErr.prompts, bErr.writes, bErr.value.ok], [1, 1, 1, false]);

    const planDrop = await run("plan-drop", tier);
    assert.deepEqual([planDrop.plans, planDrop.prompts, planDrop.writes, planDrop.value.ok], [1, 1, 1, true]);

    const drop = await run("submit-drop", tier);
    assert.deepEqual([drop.plans, drop.prompts, drop.writes], [1, 1, 1]);
    assert.ok(drop.value !== null, tier + " submit-drop must NOT return null (false cancel)");
    assert.equal(drop.value.ok, false);
    assert.equal(drop.value.unknownOutcome, true);
    assert.equal(drop.value.needsInspect, true);
    assert.ok(drop.value.error.includes("结果未知"), "missing unknown outcome message");
    assert.ok(drop.value.error.includes("重新检测"), "missing re-inspect guidance");
    assert.ok(!drop.logs.some(l => l.includes("已取消")), "must never log cancelled after submit");
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
`
	cmd := exec.Command(nodePath, "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node restore-flow check failed: %v\n%s", err, string(out))
	}
}
