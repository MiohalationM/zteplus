package localui

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"zteplus-companion/core/workflow"
)

func TestRescueLabelAvoidsDuplicateSlug(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");
const i = js.indexOf("  function rescueLabel(");
const j = js.indexOf("  function renderRescue(", i + 1);
assert.ok(i >= 0 && j > i);
const env = {};
vm.runInNewContext(js.slice(i, j), env);
assert.equal(env.rescueLabel({ id: "sample-svc", package: "sample-svc", version: "1.0.0" }), "sample-svc · 1.0.0");
assert.equal(env.rescueLabel({ id: "a1b2c3d4e5f6", package: "sample-svc", version: "1.0.0" }), "sample-svc · 1.0.0 · a1b2c3d4");
assert.equal(env.rescueLabel({ id: "a1b2c3d4e5f6", version: "1.0.0" }), "a1b2c3d4e5f6 · 1.0.0");
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("rescueLabel: %v\n%s", err, out)
	}
}

func TestPluginRescueBoundary(t *testing.T) {
	server := newTestServer(t)
	called := 0
	server.deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
		called++
		return nil, errors.New("private")
	}
	h := server.routes()
	headers := map[string]string{"X-ZTEPlus-Token": server.token, "Content-Type": "application/json"}
	const path = "/api/plugins/rescue"
	if rec := do(t, h, "POST", path, strings.NewReader("{}"), nil); rec.Code != http.StatusUnauthorized {
		t.Fatal("missing auth accepted")
	}
	if rec := do(t, h, "GET", path, nil, headers); rec.Code != http.StatusMethodNotAllowed {
		t.Fatal("unprotected GET")
	}
	for _, input := range []string{
		`{}`,
		`{"action":"disable-all","host":"192.168.5.1"}`,
		`{"action":"direct","host":"192.168.5.1"}`,
		`{"action":"restart","host":"192.168.5.1"}`,
		`{"action":"remove","host":"192.168.5.1","confirm":true}`,
		`{"action":"rollback","host":"192.168.5.1","confirm":true,"id":"bad","etag":"bad"}`,
		`{"action":"recover","host":"192.168.5.1","confirm":false}`,
		`{"action":"delete","host":"192.168.5.1","confirm":true}`,
		`{"action":"recover","host":"other.test","confirm":true}`,
	} {
		rec := do(t, h, "POST", path, strings.NewReader(input), headers)
		if rec.Code < 400 || called != 0 {
			t.Fatal("invalid request reached device")
		}
	}
	rec := do(t, h, "POST", path, strings.NewReader(`{"action":"status","host":"192.168.5.1"}`), headers)
	if rec.Code < 400 || called != 1 || strings.Contains(rec.Body.String(), "private") {
		t.Fatalf("status: %d %d", rec.Code, called)
	}
}
