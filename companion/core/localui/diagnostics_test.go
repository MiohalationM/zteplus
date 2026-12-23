package localui

import (
	"encoding/json"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
)

func TestBuildDiagnosticReportRedactsSensitiveFields(t *testing.T) {
	ins := &workflow.InspectResult{
		Host: "private-host", ProfileID: "be5100", SupportTier: "full", WebOK: true,
		Model: "private-model", Firmware: "V1.0.0.4B8.8000", Serial: "private-serial", Hardware: "private-hw",
		NetworkHints: []string{"private-address"}, SSH: workflow.SSHSection{Open: true, Authenticated: true, HostKeyFingerprint: "private-pin"},
		ZTEPlus: workflow.PluginFact{Installed: true, Version: "private-payload"},
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{ToolVersion: "1.0.0", Platform: "darwin", LastInspect: ins})
	if rep.Inspect == nil || !rep.Inspect.SSHHostKeyPinned || !strings.Contains(rep.Markdown, "`full`") || !strings.Contains(rep.Markdown, ins.Firmware) {
		t.Fatal("missing approved diagnostic fields")
	}
	for i := 0; i < 2; i++ {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"private-", "network_hints", "recent_events", "detected_gateway", "work_dir", "backups"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("diagnostic report includes forbidden value %s", forbidden)
			}
		}
		ins.Firmware = "private-firmware"
		ins.ProfileID = "private-profile"
		rep = buildDiagnosticReport(diagnosticBuildInput{LastInspect: ins})
	}
}
