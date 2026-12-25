package stocktune

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/hwprofile"
)

type memFS struct {
	mu    sync.Mutex
	files map[string]string
	dirs  map[string][]string
}

func newMemFS() *memFS {
	return &memFS{files: map[string]string{}, dirs: map[string][]string{}}
}

type stubInfo struct{ name string }

func (s stubInfo) Name() string       { return s.name }
func (s stubInfo) Size() int64        { return 0 }
func (s stubInfo) Mode() fs.FileMode  { return 0o644 }
func (s stubInfo) ModTime() time.Time { return time.Time{} }
func (s stubInfo) IsDir() bool        { return false }
func (s stubInfo) Sys() any           { return nil }

type stubDirEnt struct{ name string }

func (d stubDirEnt) Name() string               { return d.name }
func (d stubDirEnt) IsDir() bool                { return false }
func (d stubDirEnt) Type() fs.FileMode          { return 0 }
func (d stubDirEnt) Info() (fs.FileInfo, error) { return stubInfo{d.name}, nil }

func (m *memFS) ReadFile(path string) ([]byte, error) {
	m.mu.Lock()
	if v, ok := m.files[path]; ok {
		m.mu.Unlock()
		return []byte(v), nil
	}
	m.mu.Unlock()
	return os.ReadFile(path)
}

func (m *memFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/sys/") {
		m.files[path] = string(data)
		return nil
	}
	return os.WriteFile(path, data, perm)
}

func (m *memFS) Stat(path string) (os.FileInfo, error) {
	m.mu.Lock()
	if _, ok := m.files[path]; ok {
		m.mu.Unlock()
		return stubInfo{filepath.Base(path)}, nil
	}
	m.mu.Unlock()
	return os.Stat(path)
}

func (m *memFS) ReadDir(path string) ([]os.DirEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if list, ok := m.dirs[path]; ok {
		out := make([]os.DirEntry, len(list))
		for i, n := range list {
			out[i] = stubDirEnt{n}
		}
		return out, nil
	}
	return nil, os.ErrNotExist
}

type fakeCSP struct {
	mu           sync.Mutex
	tables       map[string][]map[string]string
	static       map[string]string
	calls        []string
	dbSaves      int
	reloads      []int
	failSave     bool
	failSetField string
}

func newFakeCSP() *fakeCSP {
	return &fakeCSP{
		tables: map[string][]map[string]string{
			"WLANBase": {
				{"Band": "0", "RadioStatus": "1", "Channel": "7", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "1", "TxPower": "1"},
				{"Band": "1", "RadioStatus": "1", "Channel": "44", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "1", "TxPower": "1"},
			},
			"WLANAD": {
				{"DeviceName": "Mac", "MACAddr": "02:00:00:00:00:10", "RSSI": "-42", "SNR": "50", "MCS": "11", "TXRate": "2402000", "RXRate": "1729400", "CurrentMode": "11be", "Antenna": "2", "BeamForming": "1", "RetransCount": "10", "LastPMKId": "SUPERSECRETPMK123456"},
			},
			"DHCP4sStaticAddr": {},
			"FWPM":             {},
			"UPnPCfg":          {{"EnableUPnPIGD": "0"}},
			"LEDCfg":           {{"EnableLEDCfg": "1"}},
			"dynQoS":           {{"Enable": "1", "UpRate": "2500", "DownRate": "2500"}},
		},
		static: map[string]string{
			"sendcmd 1 wlan_mgr cardbase":           "CardBaseInfo [0]:\nbCardIn: 1\n",
			"sendcmd 1 wlan_mgr get_channel_list 0": "2.4G channel_list=1,2,3,4,5,6,7,8,9,10,11,12,13\n",
			"sendcmd 1 wlan_mgr get_channel_list 1": "5G channel_list=36,40,44,48,52,56,60,64,149,153,157,161\n",
			"/sbin/iw dev":                          "phy#2\n\tInterface wlan4\n\t\tssid HOME-5G\n\t\tchannel 44 (5220 MHz), width: 160 MHz\n\t\ttxpower 29.00 dBm\nphy#1\n\tInterface wlan0\n\t\tssid HOME-2G\n\t\tchannel 7 (2442 MHz), width: 20 MHz\n\t\ttxpower 30.00 dBm\n",
			"/sbin/thermaltool -i wifi0 -get":       "sensor temperature: 53\ncurrent level: 0\n",
			"/sbin/thermaltool -i wifi1 -get":       "sensor temperature: 57\ncurrent level: 0\n",
		},
	}
}

func (f *fakeCSP) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := name
	for _, a := range args {
		key += " " + a
	}
	f.calls = append(f.calls, key)
	if v, ok := f.static[key]; ok {
		return []byte(v), nil, nil
	}
	if name == "sendcmd" && len(args) >= 3 && args[0] == "1" && args[1] == "DB" {
		switch args[2] {
		case "all":
			var sb strings.Builder
			i := 1
			for t := range f.tables {
				sb.WriteString(strings.Repeat(" ", 0))
				sb.WriteString(t + "\n")
				i++
			}
			return []byte("1\tWLANBase\n2\tWLANAD\n3\tDHCP4sStaticAddr\n4\tFWPM\n5\tUPnPCfg\n6\tLEDCfg\n7\tdynQoS\n"), nil, nil
		case "p":
			rows := f.tables[args[3]]
			var sb strings.Builder
			sb.WriteString(`<Tbl name="` + args[3] + `">` + "\n")
			for idx, r := range rows {
				sb.WriteString(`<Row No="` + itoa(idx) + `">` + "\n")
				for k, v := range r {
					sb.WriteString(`<DM name="` + k + `" val="` + v + `"/>` + "\n")
				}
				sb.WriteString("</Row>\n")
			}
			sb.WriteString("</Tbl>\n")
			return []byte(sb.String()), nil, nil
		case "set":
			tbl, rowIdx, field, val := args[3], atoiSimple(args[4]), args[5], args[6]
			if f.failSetField != "" && field == f.failSetField {
				return nil, []byte("simulated set failure"), os.ErrPermission
			}
			if rowIdx >= 0 && rowIdx < len(f.tables[tbl]) {
				f.tables[tbl][rowIdx][field] = val
			}
			return []byte("ok\n"), nil, nil
		case "addr":
			tbl := args[3]
			f.tables[tbl] = append(f.tables[tbl], map[string]string{})
			return []byte("ok\n"), nil, nil
		case "delr":
			tbl, rowIdx := args[3], atoiSimple(args[4])
			if rowIdx >= 0 && rowIdx < len(f.tables[tbl]) {
				f.tables[tbl] = append(f.tables[tbl][:rowIdx], f.tables[tbl][rowIdx+1:]...)
			}
			return []byte("ok\n"), nil, nil
		case "save":
			if f.failSave {
				return nil, []byte("simulated save failure"), os.ErrPermission
			}
			f.dbSaves++
			return []byte("ok\n"), nil, nil
		}
	}
	if name == "sendcmd" && len(args) == 4 && args[1] == "wlan_mgr" && args[2] == "wlansetall" {
		f.reloads = append(f.reloads, atoiSimple(args[3]))
		return []byte("ok\n"), nil, nil
	}
	return nil, nil, os.ErrNotExist
}

func itoa(n int) string { return strconv.Itoa(n) }
func atoiSimple(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n = n*10 + int(r-'0')
		}
	}
	return n
}

func writeValidAttestation(t *testing.T, dir, fw string) {
	t.Helper()
	att := Attestation{
		SchemaVersion:    1,
		AttestedBy:       "ZTEPlus-Tool v1.1.0",
		AttestedAt:       "2026-12-18T12:00:00Z",
		Host:             "192.168.5.1",
		ProfileID:        "sr7410",
		Firmware:         fw,
		BackupSHA256:     strings.Repeat("a", 64),
		CleanStock:       true,
		ExternalExported: true,
		SSHVerified:      true,
	}
	raw, _ := json.Marshal(att)
	if err := os.WriteFile(AttestationPath(dir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCSPRedactionAndWhitelist(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	csp := newFakeCSP()
	eng := NewEngine(Options{
		ConfigDir: dir,
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd: true,
			CSPTables:  map[string]bool{"WLANAD": true},
		},
	})
	defer eng.Close()

	// Non-whitelisted credential tables MUST be rejected.
	for _, forbidden := range []string{"WLANPSK", "UserInfo", "TelnetCfg", "DevAuthInfo"} {
		if _, err := eng.InspectCSP(context.Background(), forbidden); err == nil {
			t.Fatalf("expected error for forbidden CSP table %s", forbidden)
		}
	}

	// Whitelisted WLANAD MUST redact LastPMKId.
	rep, err := eng.InspectCSP(context.Background(), "WLANAD")
	if err != nil {
		t.Fatalf("InspectCSP(WLANAD): %v", err)
	}
	if rep.RowCount != 1 {
		t.Fatalf("row count = %d, want 1", rep.RowCount)
	}
	if got := rep.Rows[0].Fields["LastPMKId"]; got != "<REDACTED>" {
		t.Fatalf("LastPMKId leaked: %q", got)
	}
	if rep.Rows[0].Fields["MCS"] != "11" {
		t.Fatalf("non-secret MCS missing: %+v", rep.Rows[0].Fields)
	}
}

func TestInspectHardwarePerfAndWiFi(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/sys/net/netfilter/nf_conntrack_count"] = "120\n"
	fs.files["/proc/sys/net/netfilter/nf_conntrack_max"] = "60000\n"
	fs.files["/proc/meminfo"] = "MemTotal: 679284 kB\nMemAvailable: 360000 kB\nSlab: 168932 kB\nCached: 94196 kB\n"
	fs.files["/proc/zte/sys/ffe/ffeinfo"] = "version:3.6.6\nenable:1\nmax flow:120000\ncurr:15\nhigh_wm:112500\noverflow_cnt:0\nslowpathcnt:1234\n"
	fs.files["/proc/softirqs"] = "                CPU0       CPU1\n      NET_RX:  950000     50000\n"
	fs.files["/proc/tempsensor"] = "temp: 52 C  volt: 866 mV\n"
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	fs.dirs["/sys/class/mtd"] = []string{"mtd0", "mtd0ro", "mtd1"}
	fs.files["/sys/class/mtd/mtd0/bad_blocks"] = "0\n"
	fs.files["/sys/class/mtd/mtd1/bad_blocks"] = "0\n"

	csp := newFakeCSP()
	eng := NewEngine(Options{
		ConfigDir: dir,
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd:     true,
			HasIW:          true,
			IWPath:         "/sbin/iw",
			HasThermalTool: true,
			HasTempSensor:  true,
			HasWlanMgr:     true,
			WiFiApplyMode:  "wlan_mgr_hot",
		},
	})
	defer eng.Close()

	perf, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("InspectHardwarePerf: %v", err)
	}
	if perf.ConntrackMax != 60000 || perf.FFE.MaxFlows != 120000 || !perf.FFE.Enabled {
		t.Fatalf("conntrack/ffe mismatch: %+v", perf)
	}
	if perf.NetRXCPU0SharePct < 94.9 || perf.NetRXCPU0SharePct > 95.1 {
		t.Fatalf("NetRXCPU0SharePct = %v, want 95.0", perf.NetRXCPU0SharePct)
	}
	if len(perf.Thermals) != 3 || perf.Thermals[0].TempC != 52 || perf.Thermals[0].VoltageMV != 866 {
		t.Fatalf("thermals mismatch: %+v", perf.Thermals)
	}
	if perf.MTDCount != 2 || perf.MTDBadBlocks != 0 {
		t.Fatalf("mtd mismatch: count=%d bad=%d", perf.MTDCount, perf.MTDBadBlocks)
	}

	// Verify whole-flash mtd0 is not double-counted alongside child partitions.
	fs.files["/sys/class/mtd/mtd0/name"] = "whole flash\n"
	fs.files["/sys/class/mtd/mtd0/bad_blocks"] = "4\n"
	fs.files["/sys/class/mtd/mtd1/name"] = "plugin\n"
	fs.files["/sys/class/mtd/mtd1/bad_blocks"] = "4\n"
	perf2, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("InspectHardwarePerf(dedup): %v", err)
	}
	if perf2.MTDBadBlocks != 4 {
		t.Fatalf("MTDBadBlocks = %d, want 4 (mtd0 whole flash must not double-count)", perf2.MTDBadBlocks)
	}

	wifiRep, err := eng.InspectWiFi(context.Background(), hwprofile.Profile{WiFiVendor: "qualcomm", HasMLO: true})
	if err != nil {
		t.Fatalf("InspectWiFi: %v", err)
	}
	if len(wifiRep.Radios) != 2 || len(wifiRep.Radios[1].LegalChannels) != 12 || len(wifiRep.Stations) != 1 {
		t.Fatalf("wifi report mismatch: %+v", wifiRep)
	}
}

func TestAttestationFirmwareBindingAndAndroidGate(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"

	// Missing attestation -> invalid.
	if st := CheckAttestation(fs, dir, ""); st.Valid || st.Present {
		t.Fatalf("missing attestation should be invalid: %+v", st)
	}

	// Valid attestation matching firmware -> valid.
	writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
	if st := CheckAttestation(fs, dir, ""); !st.Valid || !st.FirmwareMatch {
		t.Fatalf("valid attestation rejected: %+v", st)
	}

	// Firmware upgrade immediately auto-invalidates Level 3!
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.8B4.8000\n"
	if st := CheckAttestation(fs, dir, ""); st.Valid || st.FirmwareMatch {
		t.Fatalf("firmware change did not invalidate attestation: %+v", st)
	}

	// Android without ExternalExported must be rejected.
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
	att := Attestation{
		SchemaVersion:    1,
		AttestedBy:       "ZTEPlus-Tool Android v1.1.0",
		AttestedAt:       "2026-12-18T12:00:00Z",
		Firmware:         "V1.0.0.7B4.8000",
		BackupSHA256:     strings.Repeat("b", 64),
		ExternalExported: false,
		SSHVerified:      true,
	}
	raw, _ := json.Marshal(att)
	_ = os.WriteFile(AttestationPath(dir), raw, 0o600)
	if st := CheckAttestation(fs, dir, ""); st.Valid {
		t.Fatalf("Android without external export should be rejected: %+v", st)
	}
}

func TestTwoStageReadinessAwareWiFiRollbackAndConfirm(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
	csp := newFakeCSP()

	var radioReady atomic.Bool
	eng := NewEngine(Options{
		ConfigDir: dir,
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd:    true,
			HasWlanMgr:    true,
			WiFiApplyMode: "wlan_mgr_hot",
		},
		Timing: &TimingPolicy{
			PollInterval:      10 * time.Millisecond,
			WiFiReadyGuard:    300 * time.Millisecond,
			WiFiConfirmWindow: 80 * time.Millisecond,
			FastConfirmWindow: 80 * time.Millisecond,
		},
		ReadyProbe: func(context.Context, int) bool { return radioReady.Load() },
	})
	defer eng.Close()

	// 1. Apply 5G channel 149: enters Stage 1 (waiting_ready).
	ch := 149
	res, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch})
	if err != nil {
		t.Fatalf("WiFiTune apply: %v", err)
	}
	if res.Stage != "waiting_ready" || res.TransactionID == "" {
		t.Fatalf("expected waiting_ready stage, got %+v", res)
	}
	// While radio is NOT ready yet, waiting 100ms (> WiFiConfirmWindow 80ms) must NOT trigger rollback!
	time.Sleep(100 * time.Millisecond)
	st := eng.Status()
	if st.Pending == nil || st.Pending.Stage != "waiting_ready" {
		t.Fatalf("Stage 1 burned confirm window prematurely: %+v", st.Pending)
	}
	// Concurrent second write must be rejected while pending.
	ch2 := 36
	if _, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch2}); err == nil {
		t.Fatal("concurrent write accepted while transaction pending")
	}

	// 2. Radio finishes DFS/scan -> becomes ready -> enters Stage 2 -> NO confirm -> auto-rollback!
	radioReady.Store(true)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if eng.Status().Pending == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if eng.Status().Pending != nil {
		t.Fatal("auto-rollback did not fire after Stage 2 confirm window expired")
	}
	csp.mu.Lock()
	gotCh := csp.tables["WLANBase"][1]["Channel"]
	gotAuto := csp.tables["WLANBase"][1]["AutoChannelEnabled"]
	saves := csp.dbSaves
	csp.mu.Unlock()
	if gotCh != "44" || gotAuto != "1" || saves != 0 {
		t.Fatalf("auto-rollback failed: Channel=%s Auto=%s dbSaves=%d", gotCh, gotAuto, saves)
	}

	// 3. Apply again, wait for radio readiness (waiting_confirm), and explicitly Confirm -> DB save called & baseline recorded!
	res2, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch})
	if err != nil {
		t.Fatalf("second WiFiTune apply: %v", err)
	}
	waitStage(t, eng, "waiting_confirm")
	conf, err := eng.Confirm(context.Background(), res2.TransactionID)
	if err != nil || !conf.Committed {
		t.Fatalf("Confirm failed: %v %+v", err, conf)
	}
	csp.mu.Lock()
	saves = csp.dbSaves
	gotCh = csp.tables["WLANBase"][1]["Channel"]
	csp.mu.Unlock()
	if saves != 1 || gotCh != "149" {
		t.Fatalf("after Confirm: saves=%d Channel=%s", saves, gotCh)
	}

	// 4. Second tweak to channel 36 + Confirm must NOT overwrite original factory baseline ("44")!
	res3, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch2})
	if err != nil {
		t.Fatalf("third WiFiTune apply: %v", err)
	}
	waitStage(t, eng, "waiting_confirm")
	if _, err := eng.Confirm(context.Background(), res3.TransactionID); err != nil {
		t.Fatalf("Confirm third: %v", err)
	}

	// 5. RollbackAll must restore original factory channel "44" and AutoChannelEnabled "1"!
	rb, err := eng.RollbackAll(context.Background())
	if err != nil || !rb.RolledBack {
		t.Fatalf("RollbackAll failed: %v %+v", err, rb)
	}
	csp.mu.Lock()
	gotCh = csp.tables["WLANBase"][1]["Channel"]
	gotAuto = csp.tables["WLANBase"][1]["AutoChannelEnabled"]
	csp.mu.Unlock()
	if gotCh != "44" || gotAuto != "1" {
		t.Fatalf("RollbackAll did not restore original factory baseline: ch=%s auto=%s", gotCh, gotAuto)
	}
}

func TestPermanentRedlinesRejected(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
	fs.files["/proc/sys/net/netfilter/nf_conntrack_max"] = "60000\n"
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
	csp := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir,
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		Hardware:  hwprofile.Profile{Tier: hwprofile.TierStandard, CPUCores: 2},
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd: true,
			HasWlanMgr: true,
		},
	})
	defer eng.Close()

	// Forwarding router management ports (:22, :80, :9099) or gateway IP is forbidden!
	for _, p := range []int{22, 80, 9099} {
		if _, err := eng.PortForward(context.Background(), PortForwardRequest{
			DryRun: true, Action: "upsert", Name: "bad", Protocol: "TCP", ExternalPort: p, InternalIP: "192.168.5.10",
		}); err == nil {
			t.Fatalf("management port %d forwarding accepted!", p)
		}
	}
	if _, err := eng.PortForward(context.Background(), PortForwardRequest{
		DryRun: true, Action: "upsert", Name: "gw", Protocol: "TCP", ExternalPort: 18080, InternalIP: "192.168.5.1",
	}); err == nil {
		t.Fatal("forwarding to router gateway IP accepted!")
	}

	// DHCP static lease outside subnet or targeting gateway IP is forbidden!
	if _, err := eng.DHCPLeases(context.Background(), DHCPLeaseRequest{
		DryRun: true, Action: "upsert", MAC: "02:00:00:00:00:55", IP: "10.0.0.5",
	}); err == nil {
		t.Fatal("out-of-subnet DHCP lease accepted!")
	}
	if _, err := eng.DHCPLeases(context.Background(), DHCPLeaseRequest{
		DryRun: true, Action: "upsert", MAC: "02:00:00:00:00:55", IP: "192.168.5.1",
	}); err == nil {
		t.Fatal("gateway IP DHCP lease accepted!")
	}

	// Invalid Wi-Fi channel or 160MHz on 2.4G is forbidden!
	badCh := 177
	if _, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{DryRun: true, Band: "5g", Channel: &badCh}); err == nil {
		t.Fatal("illegal 5G channel 177 accepted!")
	}
	badBW := "160MHz"
	if _, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{DryRun: true, Band: "2.4g", Bandwidth: &badBW}); err == nil {
		t.Fatal("160MHz on 2.4G accepted!")
	}

	// Runtime conntrack above BE5100 standard ceiling (40000) or invalid RPS mask is forbidden!
	tooHigh := 90000
	if _, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{DryRun: true, ConntrackMax: &tooHigh}); err == nil {
		t.Fatal("conntrack 90000 accepted on standard tier!")
	}
	if _, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{DryRun: true, RPSCPUs: map[string]string{"br0": "ff"}}); err == nil {
		t.Fatal("out-of-range RPS mask ff accepted on 2-core CPU!")
	}
}

func TestStage1GuardrailTimeoutAndCancelAndOtherDomains(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
	fs.files["/proc/sys/net/netfilter/nf_conntrack_max"] = "60000\n"
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
	csp := newFakeCSP()

	var autoRolled atomic.Int32
	eng := NewEngine(Options{
		ConfigDir: dir,
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd:    true,
			HasWlanMgr:    true,
			WiFiApplyMode: "wlan_mgr_hot",
		},
		Timing: &TimingPolicy{
			PollInterval:      10 * time.Millisecond,
			WiFiReadyGuard:    60 * time.Millisecond,
			WiFiConfirmWindow: 120 * time.Millisecond,
			FastConfirmWindow: 200 * time.Millisecond,
		},
		ReadyProbe: func(context.Context, int) bool { return false }, // radio never comes back
		OnAutoRollback: func(_ PendingTx, _ string) {
			autoRolled.Add(1)
		},
	})
	defer eng.Close()

	// 1. Stage 1 guardrail ceiling triggers automatic rollback when radio never becomes ready.
	ch := 149
	if _, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch}); err != nil {
		t.Fatalf("WiFiTune: %v", err)
	}
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if eng.Status().Pending == nil && autoRolled.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if eng.Status().Pending != nil || autoRolled.Load() != 1 {
		t.Fatalf("Stage 1 guardrail did not auto-rollback: pending=%v count=%d", eng.Status().Pending, autoRolled.Load())
	}
	csp.mu.Lock()
	if csp.tables["WLANBase"][1]["Channel"] != "44" {
		t.Fatalf("channel not restored after Stage 1 guardrail: %s", csp.tables["WLANBase"][1]["Channel"])
	}
	csp.mu.Unlock()

	// 2. RuntimeTune + explicit Cancel immediately reverts RPS mask.
	res, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{
		RPSCPUs: map[string]string{"br0": "3"},
	})
	if err != nil || !res.Applied || res.TransactionID == "" {
		t.Fatalf("RuntimeTune apply failed: %v %+v", err, res)
	}
	if got := strings.TrimSpace(fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"]); got != "3" {
		t.Fatalf("rps_cpus not applied: %q", got)
	}
	can, err := eng.Cancel(context.Background(), res.TransactionID)
	if err != nil || !can.RolledBack {
		t.Fatalf("Cancel failed: %v %+v", err, can)
	}
	if got := strings.TrimSpace(fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"]); got != "0" {
		t.Fatalf("rps_cpus not reverted on Cancel: %q", got)
	}

	// 3. DHCP static lease upsert -> Confirm -> list -> RollbackAll removes added row.
	dRes, err := eng.DHCPLeases(context.Background(), DHCPLeaseRequest{
		Action: "upsert", Name: "NAS", MAC: "02:11:22:33:44:55", IP: "192.168.5.50",
	})
	if err != nil || !dRes.Applied {
		t.Fatalf("DHCPLeases upsert failed: %v %+v", err, dRes)
	}
	if _, err := eng.Confirm(context.Background(), dRes.TransactionID); err != nil {
		t.Fatalf("Confirm DHCP: %v", err)
	}
	// 4. PortForward upsert + UPnP + SystemPrefs LED toggle -> Confirm -> RollbackAll.
	pfRes, err := eng.PortForward(context.Background(), PortForwardRequest{
		Action: "upsert", Name: "WebApp", Protocol: "TCP", ExternalPort: 18443, InternalIP: "192.168.5.50", InternalPort: 8443,
	})
	if err != nil || !pfRes.Applied {
		t.Fatalf("PortForward upsert failed: %v %+v", err, pfRes)
	}
	if _, err := eng.Confirm(context.Background(), pfRes.TransactionID); err != nil {
		t.Fatalf("Confirm PF: %v", err)
	}
	ledOff := false
	spRes, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff})
	if err != nil || !spRes.Applied {
		t.Fatalf("SystemPrefs failed: %v %+v", err, spRes)
	}
	if _, err := eng.Confirm(context.Background(), spRes.TransactionID); err != nil {
		t.Fatalf("Confirm SystemPrefs: %v", err)
	}
	if eng.Status().BaselineCount < 3 {
		t.Fatalf("expected >=3 baseline entries, got %d", eng.Status().BaselineCount)
	}

	// RollbackAll restores LED=1 and removes added DHCP & FWPM rows.
	rb, err := eng.RollbackAll(context.Background())
	if err != nil || !rb.RolledBack {
		t.Fatalf("RollbackAll failed: %v %+v", err, rb)
	}
	csp.mu.Lock()
	defer csp.mu.Unlock()
	if csp.tables["LEDCfg"][0]["EnableLEDCfg"] != "1" {
		t.Fatalf("LEDCfg not restored: %+v", csp.tables["LEDCfg"])
	}
	if len(csp.tables["DHCP4sStaticAddr"]) != 0 {
		t.Fatalf("DHCP4sStaticAddr row not removed on RollbackAll: %+v", csp.tables["DHCP4sStaticAddr"])
	}
	if len(csp.tables["FWPM"]) != 0 {
		t.Fatalf("FWPM row not removed on RollbackAll: %+v", csp.tables["FWPM"])
	}
}

func TestV11FixesP0AndP1Regressions(t *testing.T) {
	t.Run("CheckAttestation_FailClosedOnEmptyCurFW", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		// Deliberately omit /proc/zte/verinfo/softVersion and pass empty fallback.
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		st := CheckAttestation(fs, dir, "")
		if st.Valid || st.FirmwareMatch {
			t.Fatalf("expected fail-closed when curFW is empty, got %+v", st)
		}
	})

	t.Run("IsSensitiveField_RedactsCredentialsAndKeepsSafeCounts", func(t *testing.T) {
		mustRedact := []string{
			"TLSPW", "ScbCode", "HostName", "SambaUser", "User", "PPPUsr",
			"DialUser", "UserID", "Account", "CloudAccount", "SessionID",
			"Cert", "Cookie", "Salt", "LoginName", "Credential",
		}
		for _, k := range mustRedact {
			if !IsSensitiveField(k) {
				t.Errorf("IsSensitiveField(%q) = false, want true", k)
			}
		}
		mustAllow := []string{
			"UserNum", "MaxUserNum", "UserCount", "SessionCount", "MaxSession",
			"TxPower", "PowerEnhance", "InternalHost", "SSIDIsolationEnable", "Channel",
		}
		for _, k := range mustAllow {
			if IsSensitiveField(k) {
				t.Errorf("IsSensitiveField(%q) = true, want false", k)
			}
		}
	})

	t.Run("Parsers_TempSensor_ThermalTool_FFE_SingleLineCSP_DBAll", func(t *testing.T) {
		tr, ok := parseTempSensor([]byte("temp: 54 C\nvoltage:867 (mV)\n"))
		if !ok || tr.TempC != 54 || tr.VoltageMV != 867 {
			t.Fatalf("parseTempSensor failed on no-space colon: %+v ok=%v", tr, ok)
		}

		tt, ok := parseThermalTool("wifi0", []byte("  sensor temperature: 54, current level: 2\n"))
		if !ok || tt.TempC != 54 || tt.Level != 2 {
			t.Fatalf("parseThermalTool single-line failed: %+v ok=%v", tt, ok)
		}
		// Real SR7410 multi-line histogram output: trailing "level: 0..3, entry count: ..."
		// and threshold lines must NEVER overwrite "current level: 0".
		ttHist, ok := parseThermalTool("wifi0", []byte(strings.Join([]string{
			"  sensor temperature: 54, current level: 0",
			"  level: 0, entry count: 0, duty cycle spent: 0",
			"  level: 1, entry count: 0, duty cycle spent: 0",
			"  level: 2, entry count: 0, duty cycle spent: 0",
			"  level: 3, entry count: 0, duty cycle spent: 0",
			"  level: 3, low thres: 105, high thres: 115",
		}, "\n")))
		if !ok || ttHist.TempC != 54 || ttHist.Level != 0 {
			t.Fatalf("parseThermalTool histogram overwrote current level: %+v ok=%v", ttHist, ok)
		}
		// Must not panic on empty RHS after level:
		_, _ = parseThermalTool("wifi1", []byte("sensor temperature: 51\ncurrent level:   \n"))

		ffe := parseFFEInfo([]byte("version:3.6.6\nenable:1\nmax flow:120000\ncurr:0\nnpuinfo:\nenable:0\nnpuflowcnt:42\n"))
		if !ffe.Enabled || ffe.Current != 0 || ffe.NPUFlows != 42 {
			t.Fatalf("parseFFEInfo wrong: %+v", ffe)
		}
		rawJSON, err := json.Marshal(ffe)
		if err != nil || !strings.Contains(string(rawJSON), `"current_flows":0`) {
			t.Fatalf("FFEPerf.Current omitted zero value in JSON: %s (err=%v)", rawJSON, err)
		}

		rows, redacted := ParseCSPRows([]byte(`<Tbl name="DevInfo"><Row No="0"><DM name="HostName" val="ZTE-AABBCC"/><DM name="ScbCode" val="SCB123"/><DM name="Model" val="SR7410"/></Row></Tbl>`), true)
		if len(rows) != 1 || rows[0].Fields["Model"] != "SR7410" || rows[0].Fields["HostName"] != "<REDACTED>" || rows[0].Fields["ScbCode"] != "<REDACTED>" || len(redacted) != 2 {
			t.Fatalf("single-line ParseCSPRows failed: rows=%+v redacted=%v", rows, redacted)
		}

		// ProbeCapabilities: flexible DB all formats + empty fallback when 0 matched.
		fs := newMemFS()
		fs.files["/bin/sendcmd"] = ""
		csp1 := newFakeCSP()
		csp1.static["sendcmd 1 DB all"] = "WLANBase\n0 FWPM 2\n<Tbl name=\"LEDCfg\"/>\n"
		caps1 := ProbeCapabilities(context.Background(), fs, csp1)
		if !caps1.CSPTables["WLANBase"] || !caps1.CSPTables["FWPM"] || !caps1.CSPTables["LEDCfg"] || caps1.CSPTables["UPnPCfg"] {
			t.Fatalf("ProbeCapabilities flexible DB all mismatch: %+v", caps1.CSPTables)
		}
		csp2 := newFakeCSP()
		csp2.static["sendcmd 1 DB all"] = "unrecognized output format\n"
		caps2 := ProbeCapabilities(context.Background(), fs, csp2)
		if len(caps2.CSPTables) != 0 {
			t.Fatalf("ProbeCapabilities should leave CSPTables empty on 0 matches, got %+v", caps2.CSPTables)
		}
	})

	t.Run("ValidateLANClientIP_FailClosedAndNon24", func(t *testing.T) {
		for _, badGW := range []string{"", "0.0.0.0", "*", "127.0.0.1", "10.0.0.1"} {
			eng := NewEngine(Options{
				ConfigDir: t.TempDir(), RouterIP: badGW, LanCIDR: "192.168.5.0/24",
				SkipProbe: true, FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			})
			if _, err := eng.validateLANClientIP("192.168.5.20"); err == nil {
				t.Fatalf("RouterIP=%q should fail closed in validateLANClientIP", badGW)
			}
			eng.Close()
		}
		// /23 subnet: 192.168.4.255 and 192.168.5.0 are valid host IPs; .4.0 and .5.255 are network/broadcast.
		eng23 := NewEngine(Options{
			ConfigDir: t.TempDir(), RouterIP: "192.168.4.1", LanCIDR: "192.168.4.0/23",
			SkipProbe: true, FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		})
		defer eng23.Close()
		if _, err := eng23.validateLANClientIP("192.168.4.255"); err != nil {
			t.Fatalf("192.168.4.255 should be valid in /23: %v", err)
		}
		if _, err := eng23.validateLANClientIP("192.168.5.0"); err != nil {
			t.Fatalf("192.168.5.0 should be valid in /23: %v", err)
		}
		if _, err := eng23.validateLANClientIP("192.168.5.255"); err == nil {
			t.Fatal("192.168.5.255 broadcast in /23 must be rejected")
		}
		// /25 subnet: 192.168.5.127 is broadcast.
		eng25 := NewEngine(Options{
			ConfigDir: t.TempDir(), RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/25",
			SkipProbe: true, FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		})
		defer eng25.Close()
		if _, err := eng25.validateLANClientIP("192.168.5.127"); err == nil {
			t.Fatal("192.168.5.127 broadcast in /25 must be rejected")
		}
	})

	t.Run("FWPMProtocolEnum_And_DHCPLeasePrimaryKeyRollback", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		// Seed 2 existing DHCP rows to test row-index shifting + delete->re-add conflict handling.
		csp.tables["DHCP4sStaticAddr"] = []map[string]string{
			{"Enable": "1", "Alias": "orig0", "Chaddr": "02:aa:bb:cc:dd:00", "Yiaddr": "192.168.5.50", "IPRouters": "192.168.5.1"},
			{"Enable": "1", "Alias": "orig1", "Chaddr": "02:aa:bb:cc:dd:01", "Yiaddr": "192.168.5.51", "IPRouters": "192.168.5.1"},
		}
		eng := NewEngine(Options{
			ConfigDir: dir, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp,
			Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{"FWPM": true, "DHCP4sStaticAddr": true}},
		})
		defer eng.Close()

		// 1. FWPM upsert TCP -> Protocol="0", cancel removes row cleanly!
		res, err := eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "game", Protocol: "TCP", ExternalPort: 18999, InternalIP: "192.168.5.90", InternalPort: 8999,
		})
		if err != nil || !res.Applied {
			t.Fatalf("FWPM upsert TCP failed: %v", err)
		}
		if got := csp.tables["FWPM"][0]["Protocol"]; got != "0" {
			t.Fatalf("FWPM Protocol for TCP = %q, want \"0\"", got)
		}
		if _, err := eng.Cancel(context.Background(), res.TransactionID); err != nil {
			t.Fatalf("FWPM Cancel failed: %v", err)
		}
		if len(csp.tables["FWPM"]) != 0 {
			t.Fatalf("FWPM row leaked after Cancel: %+v", csp.tables["FWPM"])
		}

		// 2. FWPM upsert BOTH -> "2", confirm, edit to UDP -> "1" + new port, confirm -> RollbackAll removes row!
		res, err = eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "svc", Protocol: "BOTH", ExternalPort: 19001, InternalIP: "192.168.5.91", InternalPort: 9001,
		})
		if err != nil {
			t.Fatalf("FWPM add BOTH: %v", err)
		}
		if got := csp.tables["FWPM"][0]["Protocol"]; got != "2" {
			t.Fatalf("FWPM Protocol for BOTH = %q, want \"2\"", got)
		}
		if _, err := eng.Confirm(context.Background(), res.TransactionID); err != nil {
			t.Fatalf("confirm FWPM add: %v", err)
		}
		res, err = eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "svc", Protocol: "UDP", ExternalPort: 19002, InternalIP: "192.168.5.91", InternalPort: 9002,
		})
		if err != nil {
			t.Fatalf("FWPM edit UDP: %v", err)
		}
		if got := csp.tables["FWPM"][0]["Protocol"]; got != "1" {
			t.Fatalf("FWPM Protocol for UDP = %q, want \"1\"", got)
		}
		if _, err := eng.Confirm(context.Background(), res.TransactionID); err != nil {
			t.Fatalf("confirm FWPM edit: %v", err)
		}

		// 3. DHCP: add MAC2 -> confirm -> edit MAC2 Alias/IP -> confirm;
		//    delete Row 0 (MAC0) -> confirm -> re-add MAC0 with new IP -> confirm;
		//    edit MAC1 (shifted row index!) -> confirm.
		for _, req := range []DHCPLeaseRequest{
			{Action: "upsert", Name: "qa_add", MAC: "02:aa:bb:cc:dd:ee", IP: "192.168.5.99"},
			{Action: "upsert", Name: "qa_edited", MAC: "02:aa:bb:cc:dd:ee", IP: "192.168.5.100"},
			{Action: "delete", MAC: "02:aa:bb:cc:dd:00"},
			{Action: "upsert", Name: "readded0", MAC: "02:aa:bb:cc:dd:00", IP: "192.168.5.150"},
			{Action: "upsert", Name: "edited1", MAC: "02:aa:bb:cc:dd:01", IP: "192.168.5.151"},
		} {
			r, err := eng.DHCPLeases(context.Background(), req)
			if err != nil {
				t.Fatalf("DHCP %+v failed: %v", req, err)
			}
			if _, err := eng.Confirm(context.Background(), r.TransactionID); err != nil {
				t.Fatalf("DHCP confirm %+v failed: %v", req, err)
			}
		}

		// Status().RecentEntries must be newest-first.
		entries := eng.Status().RecentEntries
		if len(entries) < 2 || !strings.Contains(entries[0].Summary, "02:aa:bb:cc:dd:01") {
			t.Fatalf("RecentEntries not newest-first: first=%+v", entries[0])
		}

		// RollbackAll restores exact factory state: FWPM empty, MAC2 deleted, MAC0 & MAC1 restored without duplicates!
		rb, err := eng.RollbackAll(context.Background())
		if err != nil || len(rb.Warnings) > 0 {
			t.Fatalf("RollbackAll failed or warned: err=%v warnings=%v", err, rb.Warnings)
		}
		if len(csp.tables["FWPM"]) != 0 {
			t.Fatalf("FWPM not empty after RollbackAll: %+v", csp.tables["FWPM"])
		}
		if len(csp.tables["DHCP4sStaticAddr"]) != 2 {
			t.Fatalf("expected exactly 2 restored DHCP rows, got %d: %+v", len(csp.tables["DHCP4sStaticAddr"]), csp.tables["DHCP4sStaticAddr"])
		}
		byMAC := map[string]map[string]string{}
		for _, r := range csp.tables["DHCP4sStaticAddr"] {
			byMAC[r["Chaddr"]] = r
		}
		if byMAC["02:aa:bb:cc:dd:00"]["Yiaddr"] != "192.168.5.50" || byMAC["02:aa:bb:cc:dd:00"]["Alias"] != "orig0" {
			t.Fatalf("MAC0 not restored cleanly: %+v", byMAC["02:aa:bb:cc:dd:00"])
		}
		if byMAC["02:aa:bb:cc:dd:01"]["Yiaddr"] != "192.168.5.51" || byMAC["02:aa:bb:cc:dd:01"]["Alias"] != "orig1" {
			t.Fatalf("MAC1 not restored cleanly: %+v", byMAC["02:aa:bb:cc:dd:01"])
		}
	})

	t.Run("WLANBaseBandFirst_ConfirmDBSaveRetry_RuntimeReset_TCP7500_IsRadioReadyFailClosed", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		fs.files["/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"] = "7500\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		// Swapped WLANBase order: Row 0 has Band="1" (5G), Row 1 has Band="0" (2.4G), Row 2 has Band="2" (6G).
		csp.tables["WLANBase"] = []map[string]string{
			{"Band": "1", "RadioStatus": "1", "Channel": "44", "AutoChannelEnabled": "0", "BandWidth": "4", "PowerEnhance": "1", "TxPower": "1"},
			{"Band": "0", "RadioStatus": "1", "Channel": "7", "AutoChannelEnabled": "0", "BandWidth": "0", "PowerEnhance": "1", "TxPower": "1"},
			{"Band": "2", "RadioStatus": "1", "Channel": "37", "AutoChannelEnabled": "0", "BandWidth": "4", "PowerEnhance": "1", "TxPower": "1"},
		}
		eng := NewEngine(Options{
			ConfigDir: dir, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp,
			Capabilities: &Capabilities{HasSendcmd: true, HasIW: true, IWPath: "/sbin/iw", HasWlanMgr: false, WiFiApplyMode: "db_only", CSPTables: map[string]bool{"WLANBase": true}},
		})
		defer eng.Close()

		// InspectWiFi resolves swapped Band rows cleanly (never misclassifying Band=2 as 2.4G).
		wRep, err := eng.InspectWiFi(context.Background(), hwprofile.Profile{WiFiVendor: "qualcomm"})
		if err != nil || len(wRep.Radios) != 2 {
			t.Fatalf("InspectWiFi swapped rows failed: err=%v radios=%+v", err, wRep.Radios)
		}
		if wRep.Radios[0].Band != "2.4G" || wRep.Radios[0].CardIdx != 1 || wRep.Radios[1].Band != "5G" || wRep.Radios[1].CardIdx != 0 {
			t.Fatalf("WLANBase Band-first cardIdx wrong: %+v", wRep.Radios)
		}

		// WiFiTune on 5G with !HasWlanMgr (db_only) uses Row 0 and enters Stage 2 directly (not Stage 1).
		ch := 149
		wtRes, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch})
		if err != nil || wtRes.Stage != "waiting_confirm" {
			t.Fatalf("db_only WiFiTune should skip Stage 1: err=%v res=%+v", err, wtRes)
		}
		if csp.tables["WLANBase"][0]["Channel"] != "149" {
			t.Fatalf("5G Band=1 at Row 0 was not updated: %+v", csp.tables["WLANBase"])
		}
		// Simulate DB save failure -> pending tx MUST remain intact!
		csp.mu.Lock()
		csp.failSave = true
		csp.mu.Unlock()
		if _, err := eng.Confirm(context.Background(), wtRes.TransactionID); err == nil {
			t.Fatal("expected Confirm to fail on DB save error")
		}
		if eng.Status().Pending == nil {
			t.Fatal("e.pending was cleared despite DB save failure")
		}
		// RuntimeTune(Reset) must reject while pending tx exists!
		if _, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{Reset: true}); err == nil {
			t.Fatal("RuntimeTune(Reset) should reject while pending tx exists")
		}
		csp.mu.Lock()
		csp.failSave = false
		csp.mu.Unlock()
		if _, err := eng.Confirm(context.Background(), wtRes.TransactionID); err != nil {
			t.Fatalf("retry Confirm after DB save recovery failed: %v", err)
		}

		// tcp_timeout_established accepts 7500 and 14400, and RuntimeTune(Reset) prunes sysctl baseline!
		t14400 := 14400
		rtRes, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{TCPTimeoutEstSec: &t14400})
		if err != nil || !rtRes.Applied {
			t.Fatalf("RuntimeTune tcp_timeout_established=14400 failed: %v", err)
		}
		if _, err := eng.Confirm(context.Background(), rtRes.TransactionID); err != nil {
			t.Fatalf("confirm RuntimeTune: %v", err)
		}
		if _, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{Reset: true}); err != nil {
			t.Fatalf("RuntimeTune(Reset) failed: %v", err)
		}
		if got := strings.TrimSpace(fs.files["/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"]); got != "7500" {
			t.Fatalf("RuntimeTune(Reset) did not restore 7500, got %q", got)
		}
		j := loadJournal(fs, dir)
		if _, exists := j.Baseline["sysctl:nf_conntrack_tcp_timeout_established"]; exists {
			t.Fatal("RuntimeTune(Reset) did not prune sysctl key from Baseline")
		}

		// isRadioReady must fail closed when iw dev returns an error.
		csp.mu.Lock()
		delete(csp.static, "/sbin/iw dev")
		csp.mu.Unlock()
		if eng.isRadioReady(context.Background(), 1, "5G") {
			t.Fatal("isRadioReady returned true on iw error (must fail closed)")
		}
	})

	t.Run("ConcurrentStartTransaction_NoTOCTOU_And_CloseUndoesApplied", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		fs.files["/proc/sys/net/netfilter/nf_conntrack_max"] = "60000\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		eng := NewEngine(Options{
			ConfigDir: dir, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp,
			Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{"LEDCfg": true}},
		})
		defer eng.Close()

		var wg sync.WaitGroup
		var okCount atomic.Int32
		ledOff := false
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if res, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff}); err == nil && res.Applied {
					okCount.Add(1)
				}
			}()
		}
		wg.Wait()
		if okCount.Load() != 1 {
			t.Fatalf("expected exactly 1 concurrent transaction to succeed, got %d", okCount.Load())
		}
	})

	t.Run("RollbackAllPreservesBaselineOnDBSaveError_AddCSPRowRollback_JournalCompact", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		eng := NewEngine(Options{
			ConfigDir: dir, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp,
			Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{"LEDCfg": true, "FWPM": true}},
		})
		defer eng.Close()

		// addCSPRow cleans up partially added row on DB set error.
		csp.mu.Lock()
		csp.failSetField = "MinExtPort"
		csp.mu.Unlock()
		if err := eng.addCSPRow(context.Background(), "FWPM", map[string]string{"Name": "broken", "MinExtPort": "19999"}); err == nil {
			t.Fatal("expected addCSPRow to fail on simulated set error")
		}
		if len(csp.tables["FWPM"]) != 0 {
			t.Fatalf("addCSPRow leaked partial row on error: %+v", csp.tables["FWPM"])
		}
		csp.mu.Lock()
		csp.failSetField = ""
		csp.mu.Unlock()

		// RollbackAll preserves CSP baseline keys when DB save fails, then clears them on retry.
		ledOff := false
		r, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff})
		if err != nil {
			t.Fatalf("SystemPrefs: %v", err)
		}
		if _, err := eng.Confirm(context.Background(), r.TransactionID); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		csp.mu.Lock()
		csp.failSave = true
		csp.mu.Unlock()
		rb1, err := eng.RollbackAll(context.Background())
		if err != nil || len(rb1.Warnings) == 0 {
			t.Fatalf("expected DB save warning on RollbackAll: err=%v warnings=%v", err, rb1.Warnings)
		}
		if eng.Status().BaselineCount == 0 {
			t.Fatal("RollbackAll wiped j.Baseline despite DB save failure")
		}
		csp.mu.Lock()
		csp.failSave = false
		csp.mu.Unlock()
		rb2, err := eng.RollbackAll(context.Background())
		if err != nil || len(rb2.Warnings) > 0 {
			t.Fatalf("retry RollbackAll failed: err=%v warnings=%v", err, rb2.Warnings)
		}
		if eng.Status().BaselineCount != 0 {
			t.Fatalf("BaselineCount not cleared after clean retry RollbackAll: %d", eng.Status().BaselineCount)
		}

		// Already-absent csp_row_added row clears baseline cleanly without sticky warnings.
		addRes, err := eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "manual_del", Protocol: "TCP", ExternalPort: 19010, InternalIP: "192.168.5.92", InternalPort: 9010,
		})
		if err != nil {
			t.Fatalf("PortForward add: %v", err)
		}
		if _, err := eng.Confirm(context.Background(), addRes.TransactionID); err != nil {
			t.Fatalf("Confirm add: %v", err)
		}
		// Simulate user manually removing the row outside ZTEPlus before RollbackAll.
		csp.mu.Lock()
		csp.tables["FWPM"] = nil
		csp.mu.Unlock()
		rbAbsent, err := eng.RollbackAll(context.Background())
		if err != nil || len(rbAbsent.Warnings) > 0 || eng.Status().BaselineCount != 0 {
			t.Fatalf("already-absent csp_row_added left sticky baseline/warning: err=%v warnings=%v baseline=%d", err, rbAbsent.Warnings, eng.Status().BaselineCount)
		}

		// saveJournal compacts an oversized single entry (>32 KiB) while preserving Baseline.
		bigChanges := make([]ChangeItem, 400)
		for i := range bigChanges {
			bigChanges[i] = ChangeItem{
				Kind:      "csp_add_row",
				Key:       "csp:FWPM:big",
				Before:    strings.Repeat("x", 64),
				After:     strings.Repeat("y", 64),
				RowFields: map[string]string{"Name": "big", "Description": strings.Repeat("z", 128)},
			}
		}
		j := Journal{
			SchemaVersion: 1,
			Baseline: map[string]BaselineEntry{
				"csp:LEDCfg:0:EnableLEDCfg": {Kind: "csp_set", Table: "LEDCfg", Row: 0, Field: "EnableLEDCfg", OrigValue: "1"},
			},
			Entries: []JournalEntry{{TxID: "big-tx", Tool: "stock_port_forward", Summary: "huge", Status: "committed", Changes: bigChanges}},
		}
		if err := saveJournal(fs, dir, j, 0, func(string) (int64, error) { return 30 << 20, nil }); err != nil {
			t.Fatalf("saveJournal failed to compact oversized single entry: %v", err)
		}
		reloaded := loadJournal(fs, dir)
		if _, ok := reloaded.Baseline["csp:LEDCfg:0:EnableLEDCfg"]; !ok {
			t.Fatal("saveJournal compaction lost Baseline")
		}
	})

	t.Run("NatPtMapping_ActiveTableAndRollback", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		csp.tables["NatPtMapping"] = nil
		eng := NewEngine(Options{
			ConfigDir: dir, FallbackFirmware: "V1.0.0.7B4.8000", AllowFallbackFirmware: true, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp, SkipProbe: true,
			Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{"NatPtMapping": true, "FWPM": true, "UPnPCfg": true}},
		})
		defer eng.Close()

		addRes, err := eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "nas-https", Protocol: "tcp", ExternalPort: 18443, InternalIP: "192.168.5.30", InternalPort: 8443,
		})
		if err != nil {
			t.Fatalf("NatPtMapping upsert: %v", err)
		}
		if len(csp.tables["NatPtMapping"]) != 1 || len(csp.tables["FWPM"]) != 0 {
			t.Fatalf("expected NatPtMapping=1 FWPM=0, got NatPt=%d FWPM=%d", len(csp.tables["NatPtMapping"]), len(csp.tables["FWPM"]))
		}
		row := csp.tables["NatPtMapping"][0]
		if row["Protocol"] != "TCP" || row["Alias"] != "nas-https" || row["AllInterface"] != "1" || row["ViewName"] != "DEV.NAT.PtMapping1" || row["ExternPort"] != "18443" || row["InternalClient"] != "192.168.5.30" {
			t.Fatalf("unexpected NatPtMapping row: %+v", row)
		}
		if _, err := eng.Confirm(context.Background(), addRes.TransactionID); err != nil {
			t.Fatalf("confirm NatPtMapping: %v", err)
		}
		rbRes, err := eng.RollbackAll(context.Background())
		if err != nil || len(rbRes.Warnings) > 0 || len(csp.tables["NatPtMapping"]) != 0 || eng.Status().BaselineCount != 0 {
			t.Fatalf("NatPtMapping RollbackAll failed: err=%v warnings=%v rows=%+v baseline=%d", err, rbRes.Warnings, csp.tables["NatPtMapping"], eng.Status().BaselineCount)
		}
	})

	t.Run("WiFiReadyWaitsForWlanMgrIdleAndGrace", func(t *testing.T) {
		if !isWlanMgrBusy([]byte("g_bConfigPidIdle = 0  \nbCardIn = 1\n")) {
			t.Fatal("expected g_bConfigPidIdle = 0 to be busy")
		}
		if isWlanMgrBusy([]byte("g_bConfigPidIdle = 1  \nbCardIn = 1\n")) {
			t.Fatal("expected g_bConfigPidIdle = 1 to be idle")
		}
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
		writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
		csp := newFakeCSP()
		csp.static["/sbin/iw dev"] = "phy#0\n\tInterface wlan0\n\t\tchannel 7 (2442 MHz), width: 20 MHz\n"
		csp.static["sendcmd 1 wlan_mgr status"] = "g_bConfigPidIdle = 0  \nbCardIn = 1\n"
		eng := NewEngine(Options{
			ConfigDir: dir, FallbackFirmware: "V1.0.0.7B4.8000", AllowFallbackFirmware: true,
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp, SkipProbe: true,
			Capabilities: &Capabilities{HasSendcmd: true, HasWlanMgr: true, HasIW: true, IWPath: "/sbin/iw", WiFiApplyMode: "wlan_mgr", CSPTables: map[string]bool{"WLANBase": true}},
			Timing: &TimingPolicy{
				PollInterval:      15 * time.Millisecond,
				WiFiSettleGrace:   25 * time.Millisecond,
				WiFiReadyGuard:    2 * time.Second,
				WiFiConfirmWindow: 2 * time.Second,
				FastConfirmWindow: 2 * time.Second,
			},
		})
		defer eng.Close()

		ch := 6
		res, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "2.4g", Channel: &ch})
		if err != nil {
			t.Fatalf("WiFiTune: %v", err)
		}
		if res.Stage != "waiting_ready" {
			t.Fatalf("initial stage = %q, want waiting_ready", res.Stage)
		}
		// Even after settle grace + several polls, g_bConfigPidIdle=0 must keep Stage 1 waiting!
		time.Sleep(80 * time.Millisecond)
		if st := eng.Status(); st.Pending == nil || st.Pending.Stage != "waiting_ready" {
			t.Fatalf("stage transitioned early while g_bConfigPidIdle=0: %+v", st.Pending)
		}
		// Once wlan_mgr becomes idle, Stage 1 transitions cleanly to waiting_confirm!
		csp.mu.Lock()
		csp.static["sendcmd 1 wlan_mgr status"] = "g_bConfigPidIdle = 1  \nbCardIn = 1\n"
		csp.mu.Unlock()
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if st := eng.Status(); st.Pending != nil && st.Pending.Stage == "waiting_confirm" {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st := eng.Status(); st.Pending == nil || st.Pending.Stage != "waiting_confirm" {
			t.Fatalf("stage did not transition after g_bConfigPidIdle=1: %+v", st.Pending)
		}
		if _, err := eng.Cancel(context.Background(), res.TransactionID); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
	})
}

func TestConfirmWordingRuntimeVsPersisted(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.7B4.8000\n"
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	writeValidAttestation(t, dir, "V1.0.0.7B4.8000")
	csp := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir,
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		Hardware:  hwprofile.Profile{Tier: hwprofile.TierPro, CPUCores: 2},
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd: true,
			CSPTables:  map[string]bool{"LEDCfg": true},
		},
	})
	defer eng.Close()

	rtRes, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{
		RPSCPUs: map[string]string{"br0": "3"},
	})
	if err != nil {
		t.Fatalf("RuntimeTune apply: %v", err)
	}
	rtConf, err := eng.Confirm(context.Background(), rtRes.TransactionID)
	if err != nil {
		t.Fatalf("RuntimeTune confirm: %v", err)
	}
	if !strings.HasPrefix(rtConf.Summary, "已确认保留（仅当前运行态生效，重启后恢复默认）：") {
		t.Fatalf("runtime confirm summary missing runtime-only note: %q", rtConf.Summary)
	}
	if strings.Contains(rtConf.Summary, "落盘") {
		t.Fatalf("runtime confirm summary falsely claimed persistence: %q", rtConf.Summary)
	}

	ledOff := false
	spRes, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff})
	if err != nil {
		t.Fatalf("SystemPrefs apply: %v", err)
	}
	spConf, err := eng.Confirm(context.Background(), spRes.TransactionID)
	if err != nil {
		t.Fatalf("SystemPrefs confirm: %v", err)
	}
	if !strings.HasPrefix(spConf.Summary, "已确认保留并落盘：") {
		t.Fatalf("persisted confirm summary mismatch: %q", spConf.Summary)
	}
}

func TestInspectWiFiMediaTekTargetMACsAndBandFallback(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	csp := newFakeCSP()
	csp.tables["WLANAD"] = []map[string]string{
		{"DeviceName": "IoT-1", "MACAddr": "02:00:00:00:00:11", "WLANViewName": "DEV.WIFI.AP1", "RSSI": "-50"},
		{"DeviceName": "IoT-2", "MACAddr": "02:00:00:00:00:12", "WLANViewName": "DEV.WIFI.AP2", "RSSI": "-55"},
		{"DeviceName": "Laptop", "MACAddr": "02:00:00:00:00:21", "WLANViewName": "DEV.WIFI.AP5", "RSSI": "-40"},
		{"DeviceName": "Tablet", "MACAddr": "02:00:00:00:00:22", "ViewName": "dev.wifi.ap6.ad1", "RSSI": "-45"},
		{"DeviceName": "Idle5G", "MACAddr": "02:00:00:00:00:23", "WLANViewName": "DEV.WIFI.AP5", "RSSI": "-60"},
		{"DeviceName": "Idle5G-Dup", "MACAddr": "02:00:00:00:00:23", "WLANViewName": "DEV.WIFI.AP5", "RSSI": "-60"},
		{"DeviceName": "UnknownBand", "MACAddr": "02:00:00:00:00:24", "RSSI": "-48"},
	}
	// SR7100 4B8 quirk: `iw station dump` returns only the first station per radio.
	csp.static["/sbin/iw dev wlan0 station dump"] = "Station 02:00:00:00:00:11 (on wlan0)\n\trx bytes:\t100\n\ttx bytes:\t200\n\tsignal:\t-51 dBm\n\ttx bitrate:\t144.4 MBit/s MCS 15 20MHz\n"
	csp.static["/sbin/iw dev wlan4 station dump"] = "Station 02:00:00:00:00:21 (on wlan4)\n\trx bytes:\t300\n\ttx bytes:\t400\n\tsignal:\t-41 dBm\n\ttx bitrate:\t2401.9 MBit/s HE-MCS 11 160MHz\n"
	// Per-MAC `iw station get` answers extra clients (leaving 02:00:00:00:00:23 absent to test WLANAD fallback).
	csp.static["/sbin/iw dev wlan0 station get 02:00:00:00:00:12"] = "Station 02:00:00:00:00:12 (on wlan0)\n\trx bytes:\t110\n\ttx bytes:\t210\n\tsignal:\t-56 dBm\n\ttx bitrate:\t72.2 MBit/s MCS 7 20MHz\n"
	csp.static["/sbin/iw dev wlan4 station get 02:00:00:00:00:22"] = "Station 02:00:00:00:00:22 (on wlan4)\n\trx bytes:\t310\n\ttx bytes:\t410\n\tsignal:\t-46 dBm\n\ttx bitrate:\t1200.9 MBit/s HE-MCS 11 80MHz\n"
	csp.static["/sbin/iw dev wlan4 station get 02:00:00:00:00:24"] = "Station 02:00:00:00:00:24 (on wlan4)\n\trx bytes:\t320\n\ttx bytes:\t420\n\tsignal:\t-49 dBm\n\ttx bitrate:\t866.7 MBit/s VHT-MCS 9 80MHz\n"

	eng := NewEngine(Options{
		ConfigDir: dir,
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd:    true,
			HasIW:         true,
			IWPath:        "/sbin/iw",
			HasWlanMgr:    true,
			WiFiApplyMode: "wlan_mgr_hot",
		},
	})
	defer eng.Close()

	rep, err := eng.InspectWiFi(context.Background(), hwprofile.Profile{WiFiVendor: "mediatek"})
	if err != nil {
		t.Fatalf("InspectWiFi: %v", err)
	}

	if len(rep.Stations) != 6 {
		t.Fatalf("stations count = %d, want 6: %+v", len(rep.Stations), rep.Stations)
	}
	wantByMAC := map[string]struct {
		iface string
		band  string
	}{
		"02:00:00:00:00:11": {iface: "wlan0", band: "2.4G"},
		"02:00:00:00:00:12": {iface: "wlan0", band: "2.4G"},
		"02:00:00:00:00:21": {iface: "wlan4", band: "5G"},
		"02:00:00:00:00:22": {iface: "wlan4", band: "5G"},
		"02:00:00:00:00:23": {iface: "wlan4", band: "5G"},
		"02:00:00:00:00:24": {iface: "wlan4", band: "5G"},
	}
	for _, st := range rep.Stations {
		want, ok := wantByMAC[st.MAC]
		if !ok {
			t.Fatalf("unexpected station MAC %q: %+v", st.MAC, st)
		}
		if st.Iface != want.iface || st.Band != want.band {
			t.Fatalf("station %s iface/band = %q/%q, want %q/%q", st.MAC, st.Iface, st.Band, want.iface, want.band)
		}
	}

	radioClients := map[string]int{}
	for _, r := range rep.Radios {
		radioClients[r.Band] = r.ClientCount
	}
	if radioClients["2.4G"] != 2 || radioClients["5G"] != 4 {
		t.Fatalf("radio client counts = %+v, want 2.4G=2 5G=4", radioClients)
	}

	csp.mu.Lock()
	wlanadReads := 0
	for _, c := range csp.calls {
		if c == "sendcmd 1 DB p WLANAD" {
			wlanadReads++
		}
		if c == "/sbin/iw dev wlan0 station get 02:00:00:00:00:22" {
			t.Fatalf("known 5G MAC was unnecessarily queried on wlan0: %v", csp.calls)
		}
	}
	csp.mu.Unlock()
	if wlanadReads != 1 {
		t.Fatalf("WLANAD read %d times, want 1", wlanadReads)
	}
}

func TestInspectHardwarePerfNetRXDelta(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	curTime := time.Date(2026, 12, 20, 3, 30, 0, 0, time.UTC)
	fs.files["/proc/softirqs"] = "                CPU0       CPU1\n      NET_RX:   98000       2000\n"

	eng := NewEngine(Options{
		ConfigDir: dir,
		FS:        fs,
		SkipProbe: true,
		Now:       func() time.Time { return curTime },
	})
	defer eng.Close()

	// 1. First call: cumulative share populated, delta fields empty.
	p1, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("call 1: %v", err)
	}
	if p1.NetRXCPU0SharePct < 97.9 || p1.NetRXCPU0SharePct > 98.1 {
		t.Fatalf("call 1 NetRXCPU0SharePct = %v, want 98.0", p1.NetRXCPU0SharePct)
	}
	if p1.NetRXDeltaPerCPU != nil || p1.NetRXDeltaCPU0SharePct != nil || p1.NetRXDeltaWindowSec != 0 {
		t.Fatalf("call 1 expected nil/empty delta fields, got %+v", p1)
	}

	// 2. Second call 10s later: CPU0 +800, CPU1 +200 -> 80.0%.
	curTime = curTime.Add(10 * time.Second)
	fs.files["/proc/softirqs"] = "                CPU0       CPU1\n      NET_RX:   98800       2200\n"
	p2, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("call 2: %v", err)
	}
	if len(p2.NetRXDeltaPerCPU) != 2 || p2.NetRXDeltaPerCPU[0] != 800 || p2.NetRXDeltaPerCPU[1] != 200 {
		t.Fatalf("call 2 NetRXDeltaPerCPU = %v, want [800 200]", p2.NetRXDeltaPerCPU)
	}
	if p2.NetRXDeltaCPU0SharePct == nil || *p2.NetRXDeltaCPU0SharePct != 80.0 {
		t.Fatalf("call 2 NetRXDeltaCPU0SharePct = %v, want 80.0", p2.NetRXDeltaCPU0SharePct)
	}
	if p2.NetRXDeltaWindowSec != 10.0 {
		t.Fatalf("call 2 NetRXDeltaWindowSec = %v, want 10.0", p2.NetRXDeltaWindowSec)
	}

	// 3. Third call with counter decrease: gracefully omits delta and resets baseline.
	curTime = curTime.Add(10 * time.Second)
	fs.files["/proc/softirqs"] = "                CPU0       CPU1\n      NET_RX:     100         50\n"
	p3, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("call 3: %v", err)
	}
	if p3.NetRXDeltaPerCPU != nil || p3.NetRXDeltaCPU0SharePct != nil || p3.NetRXDeltaWindowSec != 0 {
		t.Fatalf("call 3 expected omitted delta after counter decrease, got %+v", p3)
	}

	// 4. Fourth call after reset: computes fresh delta from reset baseline (0% on CPU0 stays serialized).
	curTime = curTime.Add(5 * time.Second)
	fs.files["/proc/softirqs"] = "                CPU0       CPU1\n      NET_RX:     100        150\n"
	p4, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("call 4: %v", err)
	}
	if len(p4.NetRXDeltaPerCPU) != 2 || p4.NetRXDeltaPerCPU[0] != 0 || p4.NetRXDeltaPerCPU[1] != 100 {
		t.Fatalf("call 4 NetRXDeltaPerCPU = %v, want [0 100]", p4.NetRXDeltaPerCPU)
	}
	if p4.NetRXDeltaCPU0SharePct == nil || *p4.NetRXDeltaCPU0SharePct != 0.0 || p4.NetRXDeltaWindowSec != 5.0 {
		t.Fatalf("call 4 delta mismatch: share=%v win=%v", p4.NetRXDeltaCPU0SharePct, p4.NetRXDeltaWindowSec)
	}
	raw, err := json.Marshal(p4)
	if err != nil || !strings.Contains(string(raw), `"net_rx_delta_cpu0_share_pct":0`) {
		t.Fatalf("expected 0 delta share to be serialized, got %s (err=%v)", raw, err)
	}
}

func TestNextNatPtMappingViewNameAndUpsert(t *testing.T) {
	t.Run("nextNatPtMappingViewName", func(t *testing.T) {
		cases := []struct {
			name string
			rows []CSPRow
			want string
		}{
			{
				name: "empty_table",
				rows: nil,
				want: "DEV.NAT.PtMapping1",
			},
			{
				name: "invalid_view_names_ignored",
				rows: []CSPRow{
					{Fields: map[string]string{"ViewName": ""}},
					{Fields: map[string]string{"ViewName": "DEV.NAT.PtMapping"}},
					{Fields: map[string]string{"ViewName": "12345"}},
					{Fields: map[string]string{"ViewName": "DEV.NAT.PtMapping99999999999999999999999999"}},
				},
				want: "DEV.NAT.PtMapping1",
			},
			{
				name: "be5100_stock_row",
				rows: []CSPRow{
					{Fields: map[string]string{"ViewName": "DEV.NAT.PtMapping1"}},
				},
				want: "DEV.NAT.PtMapping2",
			},
			{
				name: "legacy_natpm_prefix_inherited",
				rows: []CSPRow{
					{Fields: map[string]string{"ViewName": "DEV.NAT.NatPM2"}},
				},
				want: "DEV.NAT.NatPM3",
			},
			{
				name: "mixed_prefixes_no_suffix_collision",
				rows: []CSPRow{
					{Fields: map[string]string{"ViewName": "DEV.NAT.PtMapping1"}},
					{Fields: map[string]string{"ViewName": "DEV.NAT.NatPM4"}},
				},
				want: "DEV.NAT.PtMapping5",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := nextNatPtMappingViewName(tc.rows); got != tc.want {
					t.Fatalf("nextNatPtMappingViewName() = %q, want %q", got, tc.want)
				}
			})
		}
	})

	newNatPtEngine := func(t *testing.T, initialRows []map[string]string) (*Engine, *fakeCSP) {
		t.Helper()
		dir := t.TempDir()
		fs := newMemFS()
		fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
		writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
		csp := newFakeCSP()
		csp.tables["NatPtMapping"] = initialRows
		eng := NewEngine(Options{
			ConfigDir: dir, FallbackFirmware: "V1.0.0.4B8.8000", AllowFallbackFirmware: true, RouterIP: "192.168.5.1", LanCIDR: "192.168.5.0/24",
			FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
			FS:        fs, Cmd: csp, SkipProbe: true,
			Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{"NatPtMapping": true, "FWPM": true, "UPnPCfg": true}},
		})
		t.Cleanup(eng.Close)
		return eng, csp
	}

	t.Run("upsert_preserves_stock_be5100_row_on_cancel_and_rollback", func(t *testing.T) {
		stockRow := map[string]string{
			"ViewName":             "DEV.NAT.PtMapping1",
			"Enable":               "1",
			"Alias":                "stock-rule",
			"AllInterface":         "1",
			"Protocol":             "TCP",
			"ExternPort":           "28080",
			"ExternPortEndRange":   "28080",
			"InternalClient":       "02:00:00:00:00:aa",
			"InternalPort":         "8080",
			"InternalPortEndRange": "8080",
		}
		eng, csp := newNatPtEngine(t, []map[string]string{cloneStringMap(stockRow)})

		assertStockRowIntact := func(contextLabel string) {
			t.Helper()
			if len(csp.tables["NatPtMapping"]) != 1 {
				t.Fatalf("%s: expected 1 row, got %d: %+v", contextLabel, len(csp.tables["NatPtMapping"]), csp.tables["NatPtMapping"])
			}
			got := csp.tables["NatPtMapping"][0]
			for k, want := range stockRow {
				if got[k] != want {
					t.Fatalf("%s: stock row field %s = %q, want %q", contextLabel, k, got[k], want)
				}
			}
		}

		// Upsert + Cancel preserves stock row untouched.
		res1, err := eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "extra-https", Protocol: "TCP", ExternalPort: 18443, InternalIP: "192.168.5.30", InternalPort: 8443,
		})
		if err != nil {
			t.Fatalf("upsert 1: %v", err)
		}
		if len(csp.tables["NatPtMapping"]) != 2 {
			t.Fatalf("expected 2 rows after upsert 1, got %+v", csp.tables["NatPtMapping"])
		}
		if csp.tables["NatPtMapping"][1]["ViewName"] != "DEV.NAT.PtMapping2" {
			t.Fatalf("new row ViewName = %q, want DEV.NAT.PtMapping2", csp.tables["NatPtMapping"][1]["ViewName"])
		}
		for k, want := range stockRow {
			if csp.tables["NatPtMapping"][0][k] != want {
				t.Fatalf("upsert 1 mutated stock row field %s: got %q, want %q", k, csp.tables["NatPtMapping"][0][k], want)
			}
		}
		if _, err := eng.Cancel(context.Background(), res1.TransactionID); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		assertStockRowIntact("after Cancel")

		// Upsert + Confirm + RollbackAll preserves stock row untouched.
		res2, err := eng.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "extra-https", Protocol: "TCP", ExternalPort: 18443, InternalIP: "192.168.5.30", InternalPort: 8443,
		})
		if err != nil {
			t.Fatalf("upsert 2: %v", err)
		}
		if csp.tables["NatPtMapping"][1]["ViewName"] != "DEV.NAT.PtMapping2" {
			t.Fatalf("new row ViewName = %q, want DEV.NAT.PtMapping2", csp.tables["NatPtMapping"][1]["ViewName"])
		}
		if _, err := eng.Confirm(context.Background(), res2.TransactionID); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		rbRes, err := eng.RollbackAll(context.Background())
		if err != nil || len(rbRes.Warnings) > 0 || eng.Status().BaselineCount != 0 {
			t.Fatalf("RollbackAll failed: err=%v warnings=%v baseline=%d", err, rbRes.Warnings, eng.Status().BaselineCount)
		}
		assertStockRowIntact("after RollbackAll")
	})

	t.Run("upsert_inherits_natpm_and_avoids_mixed_prefix_collision", func(t *testing.T) {
		engNatPM, cspNatPM := newNatPtEngine(t, []map[string]string{
			{"ViewName": "DEV.NAT.NatPM2", "Alias": "legacy-rule", "Enable": "1", "Protocol": "TCP", "ExternPort": "28081", "InternalClient": "192.168.5.20"},
		})
		res1, err := engNatPM.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "new-legacy", Protocol: "UDP", ExternalPort: 18444, InternalIP: "192.168.5.31", InternalPort: 8444,
		})
		if err != nil {
			t.Fatalf("NatPM upsert: %v", err)
		}
		if got := cspNatPM.tables["NatPtMapping"][1]["ViewName"]; got != "DEV.NAT.NatPM3" {
			t.Fatalf("NatPM new ViewName = %q, want DEV.NAT.NatPM3", got)
		}
		if _, err := engNatPM.Cancel(context.Background(), res1.TransactionID); err != nil {
			t.Fatalf("NatPM Cancel: %v", err)
		}

		engMixed, cspMixed := newNatPtEngine(t, []map[string]string{
			{"ViewName": "DEV.NAT.PtMapping1", "Alias": "pt-rule", "Enable": "1", "Protocol": "TCP", "ExternPort": "28082", "InternalClient": "02:00:00:00:00:aa"},
			{"ViewName": "DEV.NAT.NatPM4", "Alias": "pm-rule", "Enable": "1", "Protocol": "TCP", "ExternPort": "28083", "InternalClient": "192.168.5.21"},
		})
		res2, err := engMixed.PortForward(context.Background(), PortForwardRequest{
			Action: "upsert", Name: "new-mixed", Protocol: "TCP", ExternalPort: 18445, InternalIP: "192.168.5.32", InternalPort: 8445,
		})
		if err != nil {
			t.Fatalf("mixed upsert: %v", err)
		}
		if got := cspMixed.tables["NatPtMapping"][2]["ViewName"]; got != "DEV.NAT.PtMapping5" {
			t.Fatalf("mixed new ViewName = %q, want DEV.NAT.PtMapping5", got)
		}
		if _, err := engMixed.Cancel(context.Background(), res2.TransactionID); err != nil {
			t.Fatalf("mixed Cancel: %v", err)
		}
	})
}

func TestInspectHardwarePerfMediaTekIRQsAndAllPortsRPS(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/interrupts"] = strings.Join([]string{
		"           CPU0       CPU1",
		" 42:     120000      30000     GICv3  74 Level     mt7992-vec_data0",
		" 43:      90000      15000     GICv3  75 Level     mt7993-vec_data0",
		" 44:      60000       5000     GICv3  76 Level     woe0_tx",
		" 45:       1000        200     GICv3  77 Level     mtk_eth",
		" 46:     999999          0     GICv3  78 Level     arch_timer",
	}, "\n") + "\n"
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	fs.files["/sys/class/net/eth0/queues/rx-0/rps_cpus"] = "3\n"
	fs.files["/sys/class/net/eth2/queues/rx-0/rps_cpus"] = "2\n"
	fs.files["/sys/class/net/eth3/queues/rx-0/rps_cpus"] = "1\n"
	fs.files["/sys/class/net/eth4/queues/rx-0/rps_cpus"] = "3\n"
	fs.files["/sys/class/net/wlan1/queues/rx-0/rps_cpus"] = "0\n"
	fs.files["/sys/class/net/wlan7/queues/rx-0/rps_cpus"] = "3\n"

	eng := NewEngine(Options{
		ConfigDir: dir,
		FS:        fs,
		SkipProbe: true,
	})
	defer eng.Close()

	perf, err := eng.InspectHardwarePerf(context.Background())
	if err != nil {
		t.Fatalf("InspectHardwarePerf: %v", err)
	}
	wantIRQs := []string{"mt7992-vec_data0", "mt7993-vec_data0", "woe0_tx", "mtk_eth"}
	if len(perf.TopIRQs) != len(wantIRQs) {
		t.Fatalf("TopIRQs count = %d, want %d: %+v", len(perf.TopIRQs), len(wantIRQs), perf.TopIRQs)
	}
	for i, want := range wantIRQs {
		if !strings.Contains(perf.TopIRQs[i].Name, want) {
			t.Fatalf("TopIRQs[%d].Name = %q, want contains %q", i, perf.TopIRQs[i].Name, want)
		}
	}
	wantRPS := map[string]string{
		"br0": "0", "eth0": "3", "eth2": "2", "eth3": "1", "eth4": "3", "wlan1": "0", "wlan7": "3",
	}
	if len(perf.RPSCPUs) != len(wantRPS) {
		t.Fatalf("RPSCPUs = %+v, want %+v", perf.RPSCPUs, wantRPS)
	}
	for iface, want := range wantRPS {
		if got := perf.RPSCPUs[iface]; got != want {
			t.Fatalf("RPSCPUs[%s] = %q, want %q", iface, got, want)
		}
	}
}

func TestWriteWithoutAttestationAllowedAndClosedRejected(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/sys/class/net/br0/queues/rx-0/rps_cpus"] = "0\n"
	csp := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir,
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		Hardware:  hwprofile.Profile{Tier: hwprofile.TierStandard, CPUCores: 2},
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
		FS:        fs,
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd: true,
			CSPTables:  map[string]bool{"LEDCfg": true},
		},
	})

	// Optional attestation telemetry stays invalid when no file / live firmware exist.
	if st := eng.Attestation(); st.Valid {
		t.Fatalf("expected optional attestation telemetry invalid, got %+v", st)
	}

	// RuntimeTune succeeds directly without attestation and rolls back cleanly on Cancel.
	rtRes, err := eng.RuntimeTune(context.Background(), RuntimeTuneRequest{
		RPSCPUs: map[string]string{"br0": "3"},
	})
	if err != nil || !rtRes.Applied || rtRes.TransactionID == "" {
		t.Fatalf("RuntimeTune without attestation failed: err=%v res=%+v", err, rtRes)
	}
	if _, err := eng.Cancel(context.Background(), rtRes.TransactionID); err != nil {
		t.Fatalf("Cancel RuntimeTune failed: %v", err)
	}

	// SystemPrefs succeeds directly without attestation and rolls back cleanly on Cancel.
	ledOff := false
	spRes, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff})
	if err != nil || !spRes.Applied || spRes.TransactionID == "" {
		t.Fatalf("SystemPrefs without attestation failed: err=%v res=%+v", err, spRes)
	}
	if _, err := eng.Cancel(context.Background(), spRes.TransactionID); err != nil {
		t.Fatalf("Cancel SystemPrefs failed: %v", err)
	}

	// Once Close()d, requireWriteGate rejects further writes.
	eng.Close()
	if _, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff}); err == nil || !strings.Contains(err.Error(), "调优引擎已停止") {
		t.Fatalf("expected closed engine write rejection, got %v", err)
	}
}

type usrIWFS struct{ *memFS }

func (f usrIWFS) Stat(path string) (os.FileInfo, error) {
	if path == "/sbin/iw" {
		return nil, os.ErrNotExist
	}
	return f.memFS.Stat(path)
}

func TestProbedIWPathUsedForReadinessAndTelemetry(t *testing.T) {
	fs := usrIWFS{newMemFS()}
	fs.files["/usr/sbin/iw"] = ""
	cmd := newFakeCSP()
	cmd.static["/usr/sbin/iw dev"] = cmd.static["/sbin/iw dev"]
	delete(cmd.static, "/sbin/iw dev")
	e := NewEngine(Options{ConfigDir: t.TempDir(), FS: fs, Cmd: cmd})
	defer e.Close()
	if !e.caps.HasIW || !e.isRadioReady(t.Context(), 1, "5G") {
		t.Fatalf("iw unavailable: %+v", e.caps)
	}
	cmd.calls = nil
	if _, err := e.InspectWiFi(t.Context(), hwprofile.Profile{WiFiVendor: "mediatek"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(cmd.calls, "\n"), "/usr/sbin/iw dev wlan4 station dump") {
		t.Fatal(cmd.calls)
	}
}

func TestSystemPrefsSyncsLedTimerCfgAndRollsBack(t *testing.T) {
	csp := newFakeCSP()
	csp.tables["LedTimerCfg"] = []map[string]string{{"LedSchedule": "1", "LedOpenTime": "0", "LedCloseTime": "0"}}
	eng := NewEngine(Options{
		ConfigDir: t.TempDir(),
		FS:        newMemFS(),
		Cmd:       csp,
		Capabilities: &Capabilities{
			HasSendcmd: true,
			CSPTables:  map[string]bool{"LEDCfg": true, "LedTimerCfg": true},
		},
	})
	defer eng.Close()

	ledOff := false
	dryRes, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{DryRun: true, LEDEnabled: &ledOff})
	if err != nil || !dryRes.DryRun {
		t.Fatalf("SystemPrefs dry-run failed: err=%v res=%+v", err, dryRes)
	}
	assertCSPReloadWarning := func(label string, warnings []string) {
		t.Helper()
		joined := strings.Join(warnings, "\n")
		for _, want := range []string{"LEDCfg", "LedTimerCfg", "dynQoS", "cspd", "重启", "Web"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s missing CSP reload warning token %q in %v", label, want, warnings)
			}
		}
	}
	assertCSPReloadWarning("dry-run", dryRes.Warnings)

	res, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &ledOff})
	if err != nil || !res.Applied {
		t.Fatalf("SystemPrefs LED off failed: err=%v res=%+v", err, res)
	}
	assertCSPReloadWarning("applied", res.Warnings)
	csp.mu.Lock()
	gotLED := csp.tables["LEDCfg"][0]["EnableLEDCfg"]
	gotSched := csp.tables["LedTimerCfg"][0]["LedSchedule"]
	csp.mu.Unlock()
	if gotLED != "0" || gotSched != "0" {
		t.Fatalf("after LED off: EnableLEDCfg=%q LedSchedule=%q, want 0/0", gotLED, gotSched)
	}

	if _, err := eng.Cancel(context.Background(), res.TransactionID); err != nil {
		t.Fatalf("Cancel SystemPrefs: %v", err)
	}
	csp.mu.Lock()
	gotLED = csp.tables["LEDCfg"][0]["EnableLEDCfg"]
	gotSched = csp.tables["LedTimerCfg"][0]["LedSchedule"]
	csp.mu.Unlock()
	if gotLED != "1" || gotSched != "1" {
		t.Fatalf("after rollback: EnableLEDCfg=%q LedSchedule=%q, want 1/1", gotLED, gotSched)
	}
}

func TestVirtualCardWiredOnlyGuard(t *testing.T) {
	t.Run("wired_only_inspect_and_tune_fail_closed", func(t *testing.T) {
		dir := t.TempDir()
		fs := newMemFS()
		csp := newFakeCSP()
		csp.tables["WLANBase"] = []map[string]string{
			{"ViewName": "DEV.WIFI.RD1", "Band": "0", "VirtualCard": "1", "RadioStatus": "1", "Channel": "0", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "0", "TxPower": "1"},
			{"ViewName": "DEV.WIFI.RD2", "Band": "1", "VirtualCard": "1", "RadioStatus": "1", "Channel": "0", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "0", "TxPower": "1"},
		}
		csp.tables["WLANAD"] = nil

		eng := NewEngine(Options{
			ConfigDir: dir,
			FS:        fs,
			Cmd:       csp,
			Capabilities: &Capabilities{
				HasSendcmd:    true,
				HasIW:         false,
				HasWlanMgr:    true,
				WiFiApplyMode: "wlan_mgr_hot",
				CSPTables:     map[string]bool{"WLANBase": true, "WLANAD": true},
			},
		})
		defer eng.Close()

		// a) InspectWiFi marks both 2.4G and 5G entries Virtual: true and skips wlan_mgr get_channel_list.
		rep, err := eng.InspectWiFi(context.Background(), hwprofile.Profile{BoardType: "SR1010", WiFiVendor: "generic"})
		if err != nil {
			t.Fatalf("InspectWiFi on wired-only VirtualCard=1 failed: %v", err)
		}
		if len(rep.Radios) != 2 {
			t.Fatalf("expected 2 virtual radio entries, got %d: %+v", len(rep.Radios), rep.Radios)
		}
		for i, wantBand := range []string{"2.4G", "5G"} {
			r := rep.Radios[i]
			if r.Band != wantBand || !r.Virtual || len(r.LegalChannels) != 0 {
				t.Fatalf("radio[%d] = %+v, want band=%s Virtual=true empty LegalChannels", i, r, wantBand)
			}
		}
		csp.mu.Lock()
		for _, c := range csp.calls {
			if strings.Contains(c, "wlan_mgr get_channel_list") {
				csp.mu.Unlock()
				t.Fatalf("InspectWiFi should skip wlan_mgr get_channel_list for VirtualCard=1, calls=%v", csp.calls)
			}
		}
		csp.calls = nil
		csp.mu.Unlock()

		// b) WiFiTune fails closed with unsupported_on_device for both DryRun=true and DryRun=false,
		// without executing any sendcmd DB set or starting a transaction.
		ch24 := 6
		ch5 := 149
		for _, tc := range []struct {
			band   string
			ch     int
			dryRun bool
		}{
			{"2.4g", ch24, true},
			{"2.4g", ch24, false},
			{"5g", ch5, true},
			{"5g", ch5, false},
		} {
			ch := tc.ch
			_, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{
				DryRun:  tc.dryRun,
				Band:    tc.band,
				Channel: &ch,
			})
			if err == nil {
				t.Fatalf("WiFiTune(band=%s, dryRun=%v) unexpectedly succeeded on VirtualCard=1", tc.band, tc.dryRun)
			}
			if !strings.Contains(err.Error(), "unsupported_on_device") || !strings.Contains(err.Error(), "VirtualCard=1") {
				t.Fatalf("WiFiTune(band=%s, dryRun=%v) err = %q, want unsupported_on_device + VirtualCard=1", tc.band, tc.dryRun, err.Error())
			}
			if eng.Status().Pending != nil {
				t.Fatalf("WiFiTune(band=%s, dryRun=%v) left unexpected pending tx: %+v", tc.band, tc.dryRun, eng.Status().Pending)
			}
		}
		csp.mu.Lock()
		defer csp.mu.Unlock()
		for _, c := range csp.calls {
			if strings.Contains(c, "DB set") || strings.Contains(c, "wlansetall") || strings.Contains(c, "get_channel_list") {
				t.Fatalf("WiFiTune on VirtualCard=1 executed forbidden command %q (all calls: %v)", c, csp.calls)
			}
		}
		if csp.dbSaves != 0 || len(csp.reloads) != 0 {
			t.Fatalf("WiFiTune on VirtualCard=1 mutated router state: dbSaves=%d reloads=%v", csp.dbSaves, csp.reloads)
		}
	})

	t.Run("normal_wireless_virtualcard_zero_or_omitted", func(t *testing.T) {
		for _, vc := range []string{"0", ""} {
			label := "omitted"
			if vc != "" {
				label = "zero"
			}
			t.Run(label, func(t *testing.T) {
				dir := t.TempDir()
				fs := newMemFS()
				csp := newFakeCSP()
				if vc != "" {
					csp.tables["WLANBase"][0]["VirtualCard"] = vc
					csp.tables["WLANBase"][1]["VirtualCard"] = vc
				}
				eng := NewEngine(Options{
					ConfigDir: dir,
					FS:        fs,
					Cmd:       csp,
					Capabilities: &Capabilities{
						HasSendcmd:    true,
						HasIW:         true,
						IWPath:        "/sbin/iw",
						HasWlanMgr:    true,
						WiFiApplyMode: "wlan_mgr_hot",
						CSPTables:     map[string]bool{"WLANBase": true, "WLANAD": true},
					},
					Timing: &TimingPolicy{
						PollInterval:      10 * time.Millisecond,
						WiFiReadyGuard:    200 * time.Millisecond,
						WiFiConfirmWindow: 200 * time.Millisecond,
					},
					ReadyProbe: func(context.Context, int) bool { return true },
				})
				defer eng.Close()

				rep, err := eng.InspectWiFi(context.Background(), hwprofile.Profile{WiFiVendor: "qualcomm"})
				if err != nil {
					t.Fatalf("InspectWiFi failed: %v", err)
				}
				if len(rep.Radios) != 2 {
					t.Fatalf("expected 2 radios, got %+v", rep.Radios)
				}
				for i, r := range rep.Radios {
					if r.Virtual {
						t.Fatalf("radio[%d] unexpectedly marked Virtual=true: %+v", i, r)
					}
					if len(r.LegalChannels) == 0 {
						t.Fatalf("radio[%d] missing LegalChannels: %+v", i, r)
					}
				}
				rawJSON, err := json.Marshal(rep.Radios)
				if err != nil || strings.Contains(string(rawJSON), `"virtual"`) {
					t.Fatalf("non-virtual radios should omit virtual JSON field: %s (err=%v)", rawJSON, err)
				}

				ch := 149
				dryRes, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{DryRun: true, Band: "5g", Channel: &ch})
				if err != nil || !dryRes.DryRun || len(dryRes.Changes) == 0 {
					t.Fatalf("WiFiTune dry-run failed on normal wireless router: err=%v res=%+v", err, dryRes)
				}
				res, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch})
				if err != nil || !res.Applied || res.TransactionID == "" {
					t.Fatalf("WiFiTune apply failed on normal wireless router: err=%v res=%+v", err, res)
				}
				if _, err := eng.Cancel(context.Background(), res.TransactionID); err != nil {
					t.Fatalf("Cancel WiFiTune failed: %v", err)
				}
			})
		}
	})
}

func TestProbeCapabilitiesWiredOnlySR1010IgnoresVirtualWlanMgr(t *testing.T) {
	fs := newMemFS()
	fs.files["/bin/sendcmd"] = ""
	csp := newFakeCSP()
	csp.static["sendcmd 1 wlan_mgr cardbase"] = "CardBaseInfo [0]:\nbCardIn: 1\nbRadioEnabled: 1\niCardIndex: 0\n"

	caps := ProbeCapabilities(context.Background(), fs, csp)
	if caps.HasWlanMgr || caps.WiFiApplyMode != "unsupported" {
		t.Fatalf("wired-only router without local Wi-Fi stack should stay unsupported, got %+v", caps)
	}

	// Adding a real local Wi-Fi tool restores wlan_mgr_hot detection.
	fs.files["/sbin/iw"] = ""
	capsWithWiFi := ProbeCapabilities(context.Background(), fs, csp)
	if !capsWithWiFi.HasWlanMgr || capsWithWiFi.WiFiApplyMode != "wlan_mgr_hot" {
		t.Fatalf("wireless router with /sbin/iw should detect wlan_mgr_hot, got %+v", capsWithWiFi)
	}
}
