package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
)

type rescueCLITransport struct {
	cliFakeShell
	action string
}

func (s *rescueCLITransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "/proc/capability/boardtype") {
		return "SR7100", "", 0, nil
	}
	if strings.Contains(cmd, "ctl plugins") {
		if strings.Contains(cmd, "ctl plugins disable-all") {
			s.action = "disable-all"
		}
		if strings.Contains(cmd, "ctl plugins recover") {
			s.action = "recover"
		}
		if s.action == "disable-all" {
			return `{"disabled":true,"ready":false,"plugins":{"running":0}}`, "", 0, nil
		}
		return `{"disabled":false,"ready":true,"plugins":{"running":0}}`, "", 0, nil
	}
	if strings.Contains(cmd, "config.json.plugins-disabled") {
		if s.action == "disable-all" {
			return "present", "", 0, nil
		}
		return "absent", "", 0, nil
	}
	return s.cliFakeShell.Run(ctx, cmd)
}

func TestPluginRescueCLI(t *testing.T) {
	prev := cliDeps
	t.Cleanup(func() { cliDeps = prev })
	var sh *rescueCLITransport
	cliDeps = func(workflow.Request) workflow.Deps {
		return workflow.Deps{OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
			sh = &rescueCLITransport{}
			return sh, nil
		}}
	}
	for _, action := range []string{"status", "disable-all", "recover"} {
		sh = nil
		cmd := "plugins-" + action
		var out, stderr bytes.Buffer
		if action != "status" {
			if err := run([]string{"--cli", cmd}, &out, &stderr); err == nil || !strings.Contains(err.Error(), "--host") || sh != nil {
				t.Fatal("write allowed without explicit host")
			}
			if err := run([]string{"--cli", cmd, "--host", "router.test", "--dry-run"}, &out, &stderr); err == nil || sh != nil {
				t.Fatal("dry run wrote")
			}
		}
		if err := run([]string{"--cli", cmd, "--host", "router.test", "--json"}, &out, &stderr); err != nil {
			t.Fatal(err)
		}
		if sh == nil || action != "status" && sh.action != action || !strings.Contains(out.String(), `"action": "`+action+`"`) {
			t.Fatal("wrong plugin command")
		}
	}
}
