package localui

import (
	"os/exec"
	"testing"
)

func TestReconnectMobileOfflineReplay(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	if out, err := exec.Command(node, "testdata/mobile_replay.js").CombinedOutput(); err != nil {
		t.Fatalf("mobile offline replay: %v\n%s", err, out)
	}
}

func TestReconnectUIReceiptsAndManualNavigation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");
function section(start, end) {
  const i = js.indexOf("  function " + start + "(");
  const j = js.indexOf("  function " + end + "(", i + 1);
  assert.ok(i >= 0 && j > i);
  return js.slice(i, j);
}
const calls = [];
const state = {};
const nodes = {};
function node(id) {
  return nodes[id] || (nodes[id] = { checked: true, appendChild(){}, focus(){ this.focused = true; }, scrollIntoView(){} });
}
let mode = "ok";
let confirm = false;
const env = { state, $:node, document:{createElement:()=>({})},
  confirmDialog:async()=>confirm, switchMode:m=>{state.mode=m}, setBusy:b=>{state.busy=b},
  updateGuide(){}, setRunBadge(){}, appendLog(){},
  async fetch(path, opts) {
    calls.push(path);
    if (path === "/api/reconnect/close") {
      assert.equal(JSON.parse(opts.body).receipt, "current");
      if (mode === "lost-ack") throw new Error("receipt dropped");
      return { json: async()=>({ok:true}) };
    }
    assert.equal(path, "/api/install");
    if (mode === "lost") throw new Error("response dropped");
    return {json:async()=>({ok:true,reconnect_receipt:"current",data:{partial:mode === "partial"}})};
  }
};
vm.runInNewContext(section("post","isSandboxStorage")+section("needsReview","renderStatus"),env);
(async()=>{
  for (mode of ["ok","lost","lost-ack","partial"]) {
    calls.length=0;
    const request=env.post("/api/install",{});
    if (mode==="lost") await assert.rejects(request);
    else {
      const result = await request;
      if (mode==="lost-ack") assert.equal(result.unknownOutcome,true);
    }
    assert.deepEqual(calls, mode==="lost"||mode==="partial"?["/api/install"]:["/api/install","/api/reconnect/close"]);
  }
  calls.length=0;
  mode="ok";
  env.renderReconnect({pending:true,receipt:"current",next:"install",steps:["SSH"]});
  assert.equal(node("btn-reconnect-next").hidden,true);
  env.openRemainingStep();
  assert.equal(state.mode,undefined);
  await env.closeReconnect(); // one-click dismiss without second confirm popup
  assert.deepEqual(calls,["/api/reconnect/close"]);
  assert.ok(!state.reconnect.pending);
  await env.closeReconnect(); // repeat click without receipt does nothing
  assert.deepEqual(calls,["/api/reconnect/close"]);
  env.openRemainingStep();
  assert.equal(state.mode,"advanced");
  assert.equal(node("btn-install").focused,true);
  for (const id of ["autoSsh","forceKey","resetConfig"]) assert.equal(node(id).checked,false);
  env.renderReconnect({next:"backup"});
  env.openRemainingStep();
  assert.equal(node("btn-backup-current").focused,true);
  // Dismissing a review with no next step hides the banner immediately.
  env.renderReconnect({pending:true,receipt:"current",title:"核对",steps:[]});
  await env.closeReconnect();
  assert.equal(state.reconnect,null);
  assert.equal(node("reconnect").hidden,true);
  assert.deepEqual(calls,["/api/reconnect/close","/api/reconnect/close"]);
})().catch(err=>{console.error(err);process.exitCode=1;});
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("reconnect UI: %v\n%s", err, out)
	}
}
