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
		SchemaVersion: 1,
		CreatedAt:     time.Now().UTC(),
		Host:          host,
		ProfileID:     prof.ID,
		Firmware:      fw,
		CleanStock:    &cleanCopy,
		Files:         []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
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
	_ = WriteManifest(srDir, Manifest{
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
}
