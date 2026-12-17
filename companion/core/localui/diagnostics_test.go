package localui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
)

func TestBuildDiagnosticReportRedactsSensitiveFields(t *testing.T) {
	home := filepath.FromSlash("/Users/alice_secret_user")
	workDir := filepath.Join(home, "Documents", "ZTEPlus")

	cleanTrue := true
	cleanFalse := false
	rep := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion:     "1.0.0",
		Platform:        "darwin",
		WorkDir:         workDir,
		HomeDir:         home,
		DetectedGateway: "192.168.5.1",
		MirrorMode:      "auto",
		LastInspect: &workflow.InspectResult{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
			WebOK:     true,
			Model:     "BE5100",
			Firmware:  "V1.0.0.4B8.8000",
			Serial:    "SECRET_SN_99887766",
			SSH:       workflow.SSHSection{Open: true, Authenticated: true},
		},
		Events: []workflow.Event{
			{
				Timestamp: time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC),
				Level:     workflow.LevelWarn,
				Title:     "读取密钥失败 " + filepath.Join(home, "Documents", "ZTEPlus", "keys", "zteplus_ed25519"),
				Detail:    "password=SuperSecret123! -----BEGIN OPENSSH PRIVATE KEY-----",
			},
		},
		Backups: []BackupEntry{
			{DirName: "20260417-stock", CleanStock: &cleanTrue, Firmware: "V1.0.0.4B8.8000"},
			{DirName: "20260417-snapshot", CleanStock: &cleanFalse, Firmware: "V1.0.0.4B8.8000"},
		},
	})

	if strings.Contains(rep.WorkDirRedacted, "alice_secret_user") {
		t.Fatalf("WorkDirRedacted leaked home username: %q", rep.WorkDirRedacted)
	}
	for _, forbidden := range []string{"alice_secret_user", "SECRET_SN_99887766", "SuperSecret123", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(rep.Markdown, forbidden) {
			t.Fatalf("diagnostic markdown leaked %q:\n%s", forbidden, rep.Markdown)
		}
	}
	if rep.Backups.CleanStockCount != 1 || rep.Backups.SnapshotCount != 1 {
		t.Fatalf("unexpected backup counts: %+v", rep.Backups)
	}
	if !strings.Contains(rep.Markdown, "V1.0.0.4B8.8000") {
		t.Fatalf("expected firmware in markdown:\n%s", rep.Markdown)
	}
}
