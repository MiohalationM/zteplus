package app

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlRescueRejectsOtherOperations(t *testing.T) {
	a := signedCore(t, t.TempDir())
	for _, op := range []string{"trial", "confirm", "shutdown", "mcp", "remove", "stop", "rollback", "revoke"} {
		pluginCtl(t, a, http.MethodPost, "/plugins/rescue?op="+op+"&id=unknown&etag=stale", 400)
	}
	pluginCtl(t, a, http.MethodGet, "/plugins/rescue", 400)
	result := pluginCtl(t, a, http.MethodGet, "/plugins", 200)
	if items, ok := result["items"].([]any); !ok || len(items) != 0 {
		t.Fatal("missing empty list")
	}
}

func TestDirectRecoveryAlsoPausesAutomation(t *testing.T) {
	for _, phase := range []string{"direct", "both", "handoff"} {
		dir := t.TempDir()
		config := filepath.Join(dir, "config", "config.json")
		if err := os.MkdirAll(filepath.Dir(config), 0700); err != nil {
			t.Fatal(err)
		}
		if phase != "handoff" {
			if err := os.WriteFile(config+".direct", []byte("recovery"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if phase != "direct" {
			if err := os.WriteFile(config+".plugins-disabled", []byte("disabled"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		a := signedCore(t, dir)
		if !a.pluginHost.disabled.Load() || a.automationPause() != "maintenance" {
			t.Fatal("unprotected launch", phase)
		}
		a.runRules(time.Now())
		if a.automation.started {
			t.Fatal("rules ran before management recovery", phase)
		}
		if phase != "handoff" {
			pluginCtl(t, a, http.MethodPost, "/plugins/recover", 400)
			if a.automationPause() != "maintenance" {
				t.Fatal("direct latch bypassed")
			}
			continue
		}
		pluginCtl(t, a, http.MethodPost, "/plugins/recover", 200)
		if a.automationPause() != "" {
			t.Fatal("management not restored after explicit recovery")
		}
	}
}
