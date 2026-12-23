package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func createSyntheticVerifiedBackup(t *testing.T, workDir, host, fw string, clean bool) string {
	t.Helper()
	dir := filepath.Join(workDir, "backups", "20261218-120000-stock")
	if !clean {
		dir = filepath.Join(workDir, "backups", "20261218-120000-snapshot")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	prof := ztecfg.DefaultProfiles()[0]
	xml := []byte(`<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	blob, err := ztecfg.Encode(xml, ztecfg.KeyPair{Key: prof.Keys[0].Key, IV: prof.Keys[0].IV}, 65536)
	if err != nil {
		t.Fatalf("Encode synthetic config.bin: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.bin")
	if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, sz, err := FileDigest(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cleanCopy := clean
	if err := WriteManifest(dir, Manifest{
		SchemaVersion: 1, SSHBinding: binding(sum, "ssh", "synthetic-host"),
		CreatedAt:  time.Now().UTC(),
		Host:       host,
		ProfileID:  prof.ID,
		Firmware:   fw,
		CleanStock: &cleanCopy,
		Files:      []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAuthorizeStockTuningGatesAndAttestationUpload(t *testing.T) {
	workDir := t.TempDir()
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "test -d "+ConfigDir):
			return "yes\n", "", 0, nil
		case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
			return "V1.0.0.7B4.8000\n", "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		case strings.Contains(cmd, "mv -f"):
			tr.files[StockTuningAttestationPath] = tr.files[StockTuningAttestationPath+".tmp"]
			return "", "", 0, nil
		}
		return "", "", 1, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
	}
	req := Request{Host: "192.168.5.1", WorkDir: workDir}

	// 1. Fails closed when no verified backup exists locally and no web password provided.
	if _, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{Platform: "darwin"}, nil); !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("expected ErrBackupRequired without backup, got %v", err)
	}

	// 2. Create verified cold backup matching firmware; Android without ExternalExported MUST fail.
	createSyntheticVerifiedBackup(t, workDir, "192.168.5.1", "V1.0.0.7B4.8000", true)
	if _, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{
		Platform:         "android",
		ExternalExported: false,
	}, nil); err == nil {
		t.Fatal("Android without ExternalExported should be rejected")
	}

	// 3. Desktop authorization succeeds and writes firmware-bound attestation JSON.
	res, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{
		ToolVersion: "ZTEPlus-Tool v1.1.0",
		Platform:    "darwin",
	}, nil)
	if err != nil {
		t.Fatalf("AuthorizeStockTuning: %v", err)
	}
	if !res.Attestation.SSHVerified || !res.Attestation.ExternalExported || res.Attestation.Firmware != "V1.0.0.7B4.8000" {
		t.Fatalf("unexpected attestation: %+v", res.Attestation)
	}
	raw := tr.files[StockTuningAttestationPath]
	if len(raw) == 0 {
		t.Fatal("attestation was not uploaded to router")
	}
	var uploaded StockTuningAttestation
	if err := json.Unmarshal(raw, &uploaded); err != nil {
		t.Fatalf("unmarshal uploaded attestation: %v", err)
	}
	if uploaded.BackupSHA256 != res.Attestation.BackupSHA256 || !uploaded.CleanStock {
		t.Fatalf("uploaded attestation mismatch: %+v", uploaded)
	}
}

func TestRollbackStockTuningSSHRescue(t *testing.T) {
	workDir := t.TempDir()
	journal := StockTuningJournal{
		SchemaVersion: 1,
		Firmware:      "V1.0.0.7B4.8000",
		Baseline: map[string]StockTuningBaselineEntry{
			"csp:WLANBase:1:Channel": {
				Kind: "csp_set", Table: "WLANBase", Row: 1, Field: "Channel", OrigValue: "44", RecordedAt: "2026-12-18T12:00:00Z",
			},
			"sysfs:/sys/class/net/br0/queues/rx-0/rps_cpus": {
				Kind: "sysfs", Path: "/sys/class/net/br0/queues/rx-0/rps_cpus", OrigValue: "0", RecordedAt: "2026-12-18T12:00:00Z",
			},
			"csp_add:DHCP4sStaticAddr:02:11:22:33:44:55": {
				Kind: "csp_row_added", Table: "DHCP4sStaticAddr", OrigRow: map[string]string{"Chaddr": "02:11:22:33:44:55", "Yiaddr": "192.168.5.50"}, RecordedAt: "2026-12-18T12:00:00Z",
			},
		},
	}
	journalRaw, _ := json.Marshal(journal)

	var cmds []string
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		cmds = append(cmds, cmd)
		switch {
		case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
			return string(journalRaw), "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB p 'DHCP4sStaticAddr'"):
			return `<Tbl name="DHCP4sStaticAddr"><Row No="0"><DM name="Chaddr" val="02:11:22:33:44:55"/><DM name="Yiaddr" val="192.168.5.50"/></Row></Tbl>`, "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		}
		return "ok\n", "", 0, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false }, // works even when :9099 and :80 are down!
	}
	req := Request{Host: "192.168.5.1", WorkDir: workDir}

	// 1. DryRun previews 3 entries without mutating router.
	dry, err := RollbackStockTuning(context.Background(), req, deps, RollbackStockTuningOptions{DryRun: true}, nil)
	if err != nil || !dry.DryRun || dry.RestoredCount != 3 {
		t.Fatalf("DryRun rollback failed: err=%v res=%+v", err, dry)
	}
	for _, c := range cmds {
		if strings.Contains(c, "DB set") || strings.Contains(c, "DB delr") || strings.Contains(c, "DB save") {
			t.Fatalf("DryRun executed mutating command: %s", c)
		}
	}

	// 2. Real SSH rescue restores WLANBase row 1, deletes DHCP row 0, resets rps_cpus, reloads radio 1, saves DB.
	cmds = nil
	res, err := RollbackStockTuning(context.Background(), req, deps, RollbackStockTuningOptions{}, nil)
	if err != nil {
		t.Fatalf("RollbackStockTuning: %v", err)
	}
	if res.RestoredCount != 3 || !res.DBSaved || len(res.ReloadedRadios) != 1 || res.ReloadedRadios[0] != 1 {
		t.Fatalf("unexpected rollback result: %+v", res)
	}
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{
		"sendcmd 1 DB delr 'DHCP4sStaticAddr' 0",
		"sendcmd 1 DB set 'WLANBase' 1 'Channel' '44'",
		"printf '%s\\n' '0' > '/sys/class/net/br0/queues/rx-0/rps_cpus'",
		"sendcmd 1 wlan_mgr wlansetall 1",
		"sendcmd 1 DB save && sync",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected rescue command %q in:\n%s", want, joined)
		}
	}
	// Verify local mirror journal was written and updated.
	if _, err := os.Stat(localJournalMirrorPath(workDir, "192.168.5.1")); err != nil {
		t.Fatalf("local journal mirror missing: %v", err)
	}
}

func TestAuthorizeStockTuningSR7410AutoDetectAndStrictBackupBinding(t *testing.T) {
	workDir := t.TempDir()
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "test -d "+ConfigDir):
			return "yes\n", "", 0, nil
		case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
			return "V1.0.0.7B4.8000\n", "", 0, nil
		case strings.Contains(cmd, "cat /proc/capability/boardtype"):
			return "type : SR7410\n", "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		case strings.Contains(cmd, "mv -f"):
			tr.files[StockTuningAttestationPath] = tr.files[StockTuningAttestationPath+".tmp"]
			return "", "", 0, nil
		}
		return "", "", 1, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
	}
	req := Request{Host: "192.168.5.1", WorkDir: workDir, ProfileID: "auto"}

	// 1) A BE5100 backup with empty firmware MUST NOT satisfy an SR7410 router.
	createSyntheticVerifiedBackup(t, workDir, "192.168.5.1", "", true)
	if _, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{Platform: "darwin"}, nil); !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("expected ErrBackupRequired for empty-fw BE5100 backup on SR7410, got %v", err)
	}

	// 2) A BE5100 backup even with matching firmware string MUST NOT satisfy an SR7410 router.
	beDir := filepath.Join(workDir, "backups", "20261218-120100-stock")
	if err := os.MkdirAll(beDir, 0o700); err != nil {
		t.Fatal(err)
	}
	beProf, _ := ztecfg.ProfileByID("be5100")
	xml := []byte(`<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	beBlob, _ := ztecfg.Encode(xml, beProf.Keys[0], 65536)
	beCfg := filepath.Join(beDir, "config.bin")
	_ = os.WriteFile(beCfg, beBlob, 0o600)
	beSum, beSz, _ := FileDigest(beCfg)
	clean := true
	_ = WriteManifest(beDir, Manifest{
		SchemaVersion: 1, CreatedAt: time.Now().UTC(), Host: "192.168.5.1",
		ProfileID: "be5100", Firmware: "V1.0.0.7B4.8000", CleanStock: &clean,
		Files: []ManifestEntry{{Path: "config.bin", Size: beSz, SHA256: beSum}},
	})
	if _, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{Platform: "darwin"}, nil); !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("expected ErrBackupRequired for cross-model BE5100 backup on SR7410, got %v", err)
	}

	// 3) Add a matching SR7410 backup: authorization auto-detects sr7410 and binds it.
	srDir := filepath.Join(workDir, "backups", "20261218-120200-stock")
	if err := os.MkdirAll(srDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srProf, _ := ztecfg.ProfileByID("sr7410")
	srBlob, _ := ztecfg.Encode(xml, srProf.Keys[0], 65536)
	srCfg := filepath.Join(srDir, "config.bin")
	_ = os.WriteFile(srCfg, srBlob, 0o600)
	srSum, srSz, _ := FileDigest(srCfg)
	_ = WriteManifest(srDir, Manifest{SSHBinding: binding(srSum, "ssh", "synthetic-host"),
		SchemaVersion: 1, CreatedAt: time.Now().UTC(), Host: "192.168.5.1",
		ProfileID: "sr7410", Firmware: "V1.0.0.7B4.8000", CleanStock: &clean,
		Files: []ManifestEntry{{Path: "config.bin", Size: srSz, SHA256: srSum}},
	})

	res, err := AuthorizeStockTuning(context.Background(), req, deps, AuthorizeStockTuningOptions{Platform: "darwin"}, nil)
	if err != nil {
		t.Fatalf("AuthorizeStockTuning(sr7410): %v", err)
	}
	if res.Attestation.ProfileID != "sr7410" || res.Attestation.BackupSHA256 != srSum {
		t.Fatalf("attestation = %+v, want profile_id=sr7410 sha=%s", res.Attestation, srSum)
	}

	// 4) Pinned profile mismatch (pinned be5100 on live SR7410 boardtype) MUST fail closed.
	pinnedReq := req
	pinnedReq.ProfileID = "be5100"
	if _, err := AuthorizeStockTuning(context.Background(), pinnedReq, deps, AuthorizeStockTuningOptions{Platform: "darwin"}, nil); err == nil || !strings.Contains(err.Error(), "已固定机型档案") {
		t.Fatalf("expected pinned profile mismatch error, got %v", err)
	}
}

func TestSafeRescueSysPathAndValueHardening(t *testing.T) {
	for _, tc := range []struct {
		kind, path string
		want       bool
	}{
		{"sysctl", "/proc/sys/net/netfilter/nf_conntrack_max", true},
		{"sysctl", " /proc/sys/net/netfilter/nf_conntrack_udp_timeout ", true},
		{"sysctl", "/proc/sys/net/netfilter/nf_conntrack_buckets", false},
		{"sysctl", "/proc/sys/kernel/hostname", false},
		{"sysfs", "/sys/class/net/br0/queues/rx-0/rps_cpus", true},
		{"sysfs", "/sys/class/net/eth0.1/queues/rx-0/rps_cpus", true},
		{"sysfs", "/sys/class/net/br0/sub/queues/rx-0/rps_cpus", false},
		{"sysfs", "/sys/class/net/../br0/queues/rx-0/rps_cpus", false},
	} {
		if got := safeRescueSysPath(tc.kind, tc.path); got != tc.want {
			t.Errorf("safeRescueSysPath(%q, %q) = %v, want %v", tc.kind, tc.path, got, tc.want)
		}
	}
	for _, tc := range []struct {
		kind, val string
		want      bool
	}{
		{"sysctl", "60000", true},
		{"sysctl", "60000;reboot", false},
		{"sysfs", "3", true},
		{"sysfs", "0f", true},
		{"sysfs", "xyz", false},
	} {
		if got := safeRescueSysValue(tc.kind, tc.val); got != tc.want {
			t.Errorf("safeRescueSysValue(%q, %q) = %v, want %v", tc.kind, tc.val, got, tc.want)
		}
	}
}

func TestRollbackStockTuningFWPMNamePortMatchAndDeletedRowSafety(t *testing.T) {
	workDir := t.TempDir()
	journal := StockTuningJournal{
		SchemaVersion: 1,
		Firmware:      "V1.0.0.7B4.8000",
		Baseline: map[string]StockTuningBaselineEntry{
			"csp_add:FWPM:ai-test-rule:18000": {
				Kind:    "csp_row_added",
				Table:   "FWPM",
				OrigRow: map[string]string{"Name": "ai-test-rule", "MinExtPort": "18000"},
			},
			"csp_add:DHCP4sStaticAddr:already-gone": {
				Kind:    "csp_row_added",
				Table:   "DHCP4sStaticAddr",
				OrigRow: map[string]string{"Chaddr": "02:99:99:99:99:99", "Yiaddr": "192.168.5.99"},
			},
			"csp_del:DHCP4sStaticAddr:02:11:22:33:44:66": {
				Kind:    "csp_row_deleted",
				Table:   "DHCP4sStaticAddr",
				OrigRow: map[string]string{"Chaddr": "02:11:22:33:44:66", "Yiaddr": "192.168.5.66", "Unused": ""},
			},
		},
	}
	jRaw, _ := json.Marshal(journal)

	dhcpAdded := false
	var cmds []string
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		cmds = append(cmds, cmd)
		switch {
		case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
			return string(jRaw), "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB p 'FWPM'"):
			// Row 0 is an earlier user rule with same Name and different/same port;
			// Row 2 is the added rule with matching Name+MinExtPort -> must delete Row 2 (highest index)!
			return `<Tbl name="FWPM">` +
				`<Row No="0"><DM name="Name" val="ai-test-rule"/><DM name="MinExtPort" val="18000"/></Row>` +
				`<Row No="1"><DM name="Name" val="ai-test-rule"/><DM name="MinExtPort" val="19000"/></Row>` +
				`<Row No="2"><DM name="Name" val="ai-test-rule"/><DM name="MinExtPort" val="18000"/></Row>` +
				`</Tbl>`, "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB p 'DHCP4sStaticAddr'"):
			if !dhcpAdded {
				return `<Tbl name="DHCP4sStaticAddr"><Row No="0"><DM name="Chaddr" val="02:00:00:00:00:01"/><DM name="Yiaddr" val="192.168.5.20"/></Row></Tbl>`, "", 0, nil
			}
			// Non-contiguous newly allocated row number 5!
			return `<Tbl name="DHCP4sStaticAddr"><Row No="0"><DM name="Chaddr" val="02:00:00:00:00:01"/><DM name="Yiaddr" val="192.168.5.20"/></Row><Row No="5"><DM name="Chaddr" val=""/><DM name="Yiaddr" val=""/></Row></Tbl>`, "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB addr 'DHCP4sStaticAddr'"):
			dhcpAdded = true
			return "ok\n", "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		}
		return "ok\n", "", 0, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}

	res, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: workDir}, deps, RollbackStockTuningOptions{}, nil)
	if err != nil {
		t.Fatalf("RollbackStockTuning: %v", err)
	}
	// Already-absent added row must not generate a warning so journal clears cleanly!
	if len(res.Warnings) != 0 || res.RestoredCount != 3 {
		t.Fatalf("unexpected rollback result: %+v", res)
	}
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{
		"sendcmd 1 DB delr 'FWPM' 2",
		"sendcmd 1 DB set 'DHCP4sStaticAddr' 5 'Chaddr' '02:11:22:33:44:66'",
		"sendcmd 1 DB set 'DHCP4sStaticAddr' 5 'Yiaddr' '192.168.5.66'",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected command %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "delr 'FWPM' 0") || strings.Contains(joined, "delr 'FWPM' 1") {
		t.Fatalf("deleted wrong FWPM row in:\n%s", joined)
	}
	if strings.Contains(joined, "'Unused'") {
		t.Fatalf("empty field should have been skipped in:\n%s", joined)
	}

	// Verify DB p failure during csp_row_deleted NEVER falls back to overwriting row 0!
	failJournal := StockTuningJournal{
		SchemaVersion: 1,
		Firmware:      "V1.0.0.7B4.8000",
		Baseline: map[string]StockTuningBaselineEntry{
			"csp_del:DHCP4sStaticAddr:02:aa:bb:cc:dd:ee": {
				Kind:    "csp_row_deleted",
				Table:   "DHCP4sStaticAddr",
				OrigRow: map[string]string{"Chaddr": "02:aa:bb:cc:dd:ee", "Yiaddr": "192.168.5.77"},
			},
		},
	}
	failRaw, _ := json.Marshal(failJournal)
	var failCmds []string
	failTR := newPWFakeTransport()
	failTR.onRun = func(cmd string) (string, string, int, error) {
		failCmds = append(failCmds, cmd)
		switch {
		case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
			return string(failRaw), "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB p 'DHCP4sStaticAddr'"):
			return "", "busy", 1, errors.New("read failed")
		}
		return "ok\n", "", 0, nil
	}
	failDeps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return failTR, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	failRes, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: t.TempDir()}, failDeps, RollbackStockTuningOptions{}, nil)
	if err != nil {
		t.Fatalf("RollbackStockTuning(fail read): %v", err)
	}
	if len(failRes.Warnings) == 0 {
		t.Fatalf("expected warning when DB p fails, got %+v", failRes)
	}
	for _, c := range failCmds {
		if strings.Contains(c, "DB set") || strings.Contains(c, "DB addr") {
			t.Fatalf("DB p read failure must not mutate row 0: ran %q", c)
		}
	}
}

func TestRollbackStockTuningNatPtMapping(t *testing.T) {
	journal := StockTuningJournal{
		SchemaVersion: 1,
		Firmware:      "V1.0.0.7B4.8000",
		Baseline: map[string]StockTuningBaselineEntry{
			"csp:NatPtMapping:nas-https": {
				Kind:    "csp_row_added",
				Table:   "NatPtMapping",
				OrigRow: map[string]string{"Alias": "nas-https", "ExternPort": "18443"},
			},
		},
	}
	raw, _ := json.Marshal(journal)
	var cmds []string
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		cmds = append(cmds, cmd)
		switch {
		case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
			return string(raw), "", 0, nil
		case strings.Contains(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/mtdblock7 32768 10240 22528 31% /Plugin\n", "", 0, nil
		case strings.Contains(cmd, "sendcmd 1 DB p 'NatPtMapping'"):
			return `<Tbl name="NatPtMapping">` +
				`<Row No="0"><DM name="Alias" val="keep-me"/><DM name="ExternPort" val="20000"/></Row>` +
				`<Row No="1"><DM name="Alias" val="nas-https"/><DM name="ExternPort" val="18443"/></Row>` +
				`</Tbl>`, "", 0, nil
		}
		return "ok\n", "", 0, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	res, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: t.TempDir()}, deps, RollbackStockTuningOptions{}, nil)
	if err != nil || len(res.Warnings) != 0 || res.RestoredCount != 1 {
		t.Fatalf("NatPtMapping rollback unexpected result: err=%v res=%+v", err, res)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "sendcmd 1 DB delr 'NatPtMapping' 1") || strings.Contains(joined, "delr 'NatPtMapping' 0") {
		t.Fatalf("unexpected NatPtMapping delete commands:\n%s", joined)
	}
	if len(res.ChangedItems) != 1 || res.ChangedItems[0] != "端口转发" {
		t.Fatalf("ChangedItems = %v, want [端口转发]", res.ChangedItems)
	}
	if len(res.HumanItems) != 1 || !strings.Contains(res.HumanItems[0], "端口转发") || !strings.Contains(res.HumanItems[0], "18443") {
		t.Fatalf("HumanItems = %v, want readable port-forward description", res.HumanItems)
	}
}

func TestAuthorizeStockTuningBackupCleanStockAndSnapshotFallback(t *testing.T) {
	tr := newPWFakeTransport()
	tr.onRun = func(cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "test -d "+ConfigDir):
			return "yes\n", "", 0, nil
		case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
			return "V1.0.0.7B4.8000\n", "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		case strings.Contains(cmd, "mv -f"):
			tr.files[StockTuningAttestationPath] = tr.files[StockTuningAttestationPath+".tmp"]
			return "", "", 0, nil
		}
		return "", "", 1, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
	}

	// 1) Snapshot-only workdir falls back cleanly to verified snapshot and records BackupCleanStock=false.
	snapWorkDir := t.TempDir()
	createSyntheticVerifiedBackup(t, snapWorkDir, "192.168.5.1", "V1.0.0.7B4.8000", false)
	resSnap, err := AuthorizeStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: snapWorkDir}, deps, AuthorizeStockTuningOptions{
		Platform: "darwin",
	}, nil)
	if err != nil {
		t.Fatalf("AuthorizeStockTuning(snapshot fallback): %v", err)
	}
	if resSnap.BackupCleanStock || resSnap.Attestation.CleanStock {
		t.Fatalf("expected BackupCleanStock=false for snapshot fallback, got res=%+v att=%+v", resSnap.BackupCleanStock, resSnap.Attestation)
	}
	if resSnap.Attestation.BackupCleanStock == nil || *resSnap.Attestation.BackupCleanStock != false {
		t.Fatalf("expected Attestation.BackupCleanStock=&false, got %v", resSnap.Attestation.BackupCleanStock)
	}

	// 2) Adding a clean stock backup to the same workdir prefers clean stock over snapshot and records BackupCleanStock=true.
	createSyntheticVerifiedBackup(t, snapWorkDir, "192.168.5.1", "V1.0.0.7B4.8000", true)
	resClean, err := AuthorizeStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: snapWorkDir}, deps, AuthorizeStockTuningOptions{
		Platform: "darwin",
	}, nil)
	if err != nil {
		t.Fatalf("AuthorizeStockTuning(prefer clean stock): %v", err)
	}
	if !resClean.BackupCleanStock || !resClean.Attestation.CleanStock {
		t.Fatalf("expected BackupCleanStock=true when clean stock exists, got res=%+v", resClean)
	}
	if resClean.Attestation.BackupCleanStock == nil || !*resClean.Attestation.BackupCleanStock {
		t.Fatalf("expected Attestation.BackupCleanStock=&true, got %v", resClean.Attestation.BackupCleanStock)
	}
	if !strings.HasSuffix(resClean.BackupDir, "-stock") {
		t.Fatalf("expected -stock backup to be preferred, got %q", resClean.BackupDir)
	}
}

func TestInspectStockTuningBidirectionalAwarenessAndMirroring(t *testing.T) {
	validSHA := strings.Repeat("a1", 32)
	cleanFalse := false
	cleanTrue := true

	t.Run("valid_attestation_all_domains_and_silent_mirroring", func(t *testing.T) {
		workDir := t.TempDir()
		attJSON, _ := json.Marshal(StockTuningAttestation{
			SchemaVersion:    1,
			AttestedBy:       "ZTEPlus-Tool v1.1.0",
			AttestedAt:       "2026-12-19T00:00:00Z",
			Host:             "192.168.5.1",
			ProfileID:        "sr7410",
			Firmware:         "V1.0.0.7B4.8000",
			BackupSHA256:     validSHA,
			CleanStock:       false,
			BackupCleanStock: &cleanFalse,
			ExternalExported: true,
			SSHVerified:      true,
		})
		journalJSON, _ := json.Marshal(StockTuningJournal{
			SchemaVersion: 1,
			Firmware:      "V1.0.0.7B4.8000",
			Baseline: map[string]StockTuningBaselineEntry{
				"csp:WLANBase:0:Channel":                        {Kind: "csp_set", Table: "WLANBase", Row: 0, Field: "Channel", OrigValue: "6"},
				"csp:WLANBase:1:BandWidth":                      {Kind: "csp_set", Table: "WLANBase", Row: 1, Field: "BandWidth", OrigValue: "80MHz"},
				"csp:WLANBase:1:Channel":                        {Kind: "csp_set", Table: "WLANBase", Row: 1, Field: "Channel", OrigValue: "44"},
				"csp:FWPM:nas":                                  {Kind: "csp_row_added", Table: "FWPM", OrigRow: map[string]string{"Name": "nas", "MinExtPort": "18443"}},
				"csp:NatPtMapping:web":                          {Kind: "csp_row_added", Table: "NatPtMapping", OrigRow: map[string]string{"Alias": "web", "ExternPort": "18080"}},
				"csp:UPnPCfg:0:EnableUPnPIGD":                   {Kind: "csp_set", Table: "UPnPCfg", Row: 0, Field: "EnableUPnPIGD", OrigValue: "1"},
				"csp:DHCP4sStaticAddr:mac":                      {Kind: "csp_row_added", Table: "DHCP4sStaticAddr", OrigRow: map[string]string{"Yiaddr": "192.168.5.50"}},
				"csp:LEDCfg:0:EnableLEDCfg":                     {Kind: "csp_set", Table: "LEDCfg", Row: 0, Field: "EnableLEDCfg", OrigValue: "1"},
				"csp:dynQoS:0:Enable":                           {Kind: "csp_set", Table: "dynQoS", Row: 0, Field: "Enable", OrigValue: "0"},
				"sysctl:nf_conntrack_max":                       {Kind: "sysctl", Path: "/proc/sys/net/netfilter/nf_conntrack_max", OrigValue: "60000"},
				"sysfs:/sys/class/net/br0/queues/rx-0/rps_cpus": {Kind: "sysfs", Path: "/sys/class/net/br0/queues/rx-0/rps_cpus", OrigValue: "0"},
			},
		})

		tr := newPWFakeTransport()
		tr.onRun = func(cmd string) (string, string, int, error) {
			switch {
			case strings.Contains(cmd, "softVersion"):
				return "V1.0.0.7B4.8000\n", "", 0, nil
			case strings.Contains(cmd, "boardtype"):
				return "SR7410\n", "", 0, nil
			case strings.HasPrefix(cmd, "df -k"):
				return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
			case strings.Contains(cmd, "bad_blocks"):
				return "0 4\n", "", 0, nil
			case strings.Contains(cmd, "test -e "+PkgDir):
				return "yes\n", "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningAttestationPath)):
				return string(attJSON), "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
				return string(journalJSON), "", 0, nil
			}
			return "", "", 1, nil
		}
		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == SSHPort || port == WebPort || port == ConsolePort
			},
		}

		res, err := Inspect(context.Background(), Request{Host: "192.168.5.1", WorkDir: workDir}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if res.StockTuning == nil {
			t.Fatal("expected res.StockTuning to be populated")
		}
		st := res.StockTuning
		if !st.AttestationPresent || !st.AttestationValid {
			t.Fatalf("expected valid attestation, got %+v", st)
		}
		if st.AttestedFirmware != "V1.0.0.7B4.8000" || st.BackupSHA256Short != validSHA[:12] {
			t.Fatalf("unexpected firmware/sha: %+v", st)
		}
		if st.BackupCleanStock == nil || *st.BackupCleanStock != false {
			t.Fatalf("expected BackupCleanStock=&false, got %v", st.BackupCleanStock)
		}
		if st.BaselineCount != 11 || st.JournalSource != "router" {
			t.Fatalf("unexpected baseline/source: count=%d source=%q", st.BaselineCount, st.JournalSource)
		}
		wantAreas := []string{
			"Wi-Fi 2.4G 射频",
			"Wi-Fi 5G 射频",
			"端口转发",
			"UPnP",
			"静态 IP 分配",
			"路由器指示灯",
			"原厂 QoS",
			"内核网络参数",
		}
		if strings.Join(st.ChangedItems, "|") != strings.Join(wantAreas, "|") {
			t.Fatalf("ChangedItems = %v, want %v", st.ChangedItems, wantAreas)
		}
		// Verify silent local mirror was written with 0600 mode.
		mirrorPath := localJournalMirrorPath(workDir, "192.168.5.1")
		rawMirror, err := os.ReadFile(mirrorPath)
		if err != nil || !strings.Contains(string(rawMirror), "rps_cpus") {
			t.Fatalf("expected silent local mirror at %s, err=%v", mirrorPath, err)
		}
		if fi, err := os.Stat(mirrorPath); err == nil && fi.Mode().Perm() != 0o600 {
			t.Fatalf("mirror file mode = %o, want 0600", fi.Mode().Perm())
		}
	})

	t.Run("firmware_mismatch_invalidates_attestation_and_local_mirror_fallback", func(t *testing.T) {
		workDir := t.TempDir()
		mirrorPath := localJournalMirrorPath(workDir, "192.168.5.1")
		if err := os.MkdirAll(filepath.Dir(mirrorPath), 0o700); err != nil {
			t.Fatal(err)
		}
		localJournal, _ := json.Marshal(StockTuningJournal{
			SchemaVersion: 1,
			Firmware:      "V1.0.0.7B4.8000",
			Baseline: map[string]StockTuningBaselineEntry{
				"sysfs:/sys/class/net/br0/queues/rx-0/rps_cpus": {
					Kind: "sysfs", Path: "/sys/class/net/br0/queues/rx-0/rps_cpus", OrigValue: "0",
				},
			},
		})
		if err := os.WriteFile(mirrorPath, localJournal, 0o600); err != nil {
			t.Fatal(err)
		}

		staleAtt, _ := json.Marshal(StockTuningAttestation{
			SchemaVersion:    1,
			AttestedBy:       "ZTEPlus-Tool v1.1.0",
			Firmware:         "V1.0.0.7B3.8000", // older firmware -> mismatch
			BackupSHA256:     validSHA,
			CleanStock:       true,
			BackupCleanStock: &cleanTrue,
			ExternalExported: true,
			SSHVerified:      true,
		})

		tr := newPWFakeTransport()
		tr.onRun = func(cmd string) (string, string, int, error) {
			switch {
			case strings.Contains(cmd, "softVersion"):
				return "V1.0.0.7B4.8000\n", "", 0, nil
			case strings.Contains(cmd, "bad_blocks"):
				return "0 4\n", "", 0, nil
			case strings.HasPrefix(cmd, "df -k"):
				return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningAttestationPath)):
				return string(staleAtt), "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
				// Simulate damaged/missing router journal!
				return "", "no such file", 1, errors.New("missing")
			}
			return "", "", 1, nil
		}
		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == SSHPort // console :9099 is DOWN!
			},
		}

		res, err := Inspect(context.Background(), Request{Host: "192.168.5.1", WorkDir: workDir}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect should never fail when stock tuning files are missing/damaged: %v", err)
		}
		if res.StockTuning == nil {
			t.Fatal("expected res.StockTuning from attestation + local mirror")
		}
		st := res.StockTuning
		if !st.AttestationPresent || st.AttestationValid {
			t.Fatalf("expected AttestationPresent=true AttestationValid=false on firmware mismatch, got %+v", st)
		}
		if st.BackupCleanStock == nil || !*st.BackupCleanStock {
			t.Fatalf("expected BackupCleanStock=&true, got %v", st.BackupCleanStock)
		}
		if st.JournalSource != "local_mirror" || st.BaselineCount != 1 {
			t.Fatalf("expected local_mirror fallback with baseline_count=1, got %+v", st)
		}
		if len(st.ChangedItems) != 1 || st.ChangedItems[0] != "内核网络参数" {
			t.Fatalf("ChangedItems = %v, want [内核网络参数]", st.ChangedItems)
		}
	})

	t.Run("corrupt_router_files_never_fail_inspect", func(t *testing.T) {
		tr := newPWFakeTransport()
		tr.onRun = func(cmd string) (string, string, int, error) {
			switch {
			case strings.Contains(cmd, "softVersion"):
				return "V1.0.0.7B4.8000\n", "", 0, nil
			case strings.Contains(cmd, "bad_blocks"):
				return "0 4\n", "", 0, nil
			case strings.HasPrefix(cmd, "df -k"):
				return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningAttestationPath)):
				return "{corrupt-json", "", 0, nil
			case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
				return "{corrupt-journal", "", 0, nil
			}
			return "", "", 1, nil
		}
		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}

		res, err := Inspect(context.Background(), Request{Host: "192.168.5.1"}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect failed on corrupt stock tuning files: %v", err)
		}
		if res.StockTuning == nil || !res.StockTuning.AttestationPresent || res.StockTuning.AttestationValid || res.StockTuning.BaselineCount != 0 {
			t.Fatalf("unexpected StockTuning on corrupt files: %+v", res.StockTuning)
		}
	})
}

func (*pwFakeTransport) HostKeyFingerprint() string { return "synthetic-host" }
