package rpkg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScheduleParsingAndNext(t *testing.T) {
	s, err := ParseSchedule("@every 5m")
	if err != nil {
		t.Fatalf("@every 5m: %v", err)
	}
	base := time.Date(2026, 12, 25, 4, 0, 15, 0, time.UTC)
	if got := s.Next(base); !got.Equal(base.Add(5 * time.Minute)) {
		t.Fatalf("@every 5m next = %v, want %v", got, base.Add(5*time.Minute))
	}

	cron, err := ParseSchedule("*/15 4 * * *")
	if err != nil {
		t.Fatalf("cron: %v", err)
	}
	want := time.Date(2026, 12, 25, 4, 15, 0, 0, time.UTC)
	if got := cron.Next(base); !got.Equal(want) {
		t.Fatalf("cron next = %v, want %v", got, want)
	}

	// Sunday=7 normalization.
	sun, err := ParseSchedule("0 3 * * 7")
	if err != nil {
		t.Fatalf("sunday=7: %v", err)
	}
	gotSun := sun.Next(base) // 2026-12-25 is Friday -> Sunday is 2026-12-27
	wantSun := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	if !gotSun.Equal(wantSun) {
		t.Fatalf("sunday=7 next = %v, want %v", gotSun, wantSun)
	}

	for _, bad := range []string{"", "@every 5s", "@every 999h", "@every bogus", "* * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5-2 * * * *"} {
		if _, err := ParseSchedule(bad); err == nil {
			t.Errorf("expected schedule %q to fail", bad)
		}
	}
}

func TestScheduleNextDSTSpringForward(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("America/New_York tzdata unavailable: %v", err)
	}
	base := time.Date(2026, 3, 8, 1, 30, 0, 0, ny)

	// 0 3 * * * across 2026-03-08 02:00->03:00 DST gap must land at 2026-03-08 03:00:00 EDT.
	cron3, err := ParseSchedule("0 3 * * *")
	if err != nil {
		t.Fatalf("parse 0 3 * * *: %v", err)
	}
	got3 := cron3.Next(base)
	want3 := time.Date(2026, 3, 8, 3, 0, 0, 0, ny)
	if !got3.Equal(want3) {
		t.Fatalf("0 3 * * * Next(%v) = %v, want %v", base, got3, want3)
	}

	// 0 2 * * * skips nonexistent 2026-03-08 02:00 and lands at 2026-03-09 02:00:00 EDT.
	cron2, err := ParseSchedule("0 2 * * *")
	if err != nil {
		t.Fatalf("parse 0 2 * * *: %v", err)
	}
	got2 := cron2.Next(base)
	want2 := time.Date(2026, 3, 9, 2, 0, 0, 0, ny)
	if !got2.Equal(want2) {
		t.Fatalf("0 2 * * * Next(%v) = %v, want %v", base, got2, want2)
	}
}

func TestManifestPageStaticOnlyAndExtractOptions(t *testing.T) {
	// L2: kind=page strictly requires static_dir and rejects port/auto_port/unix_socket.
	validPage := Manifest{
		Format:  1,
		ID:      "static-page",
		Name:    "Static Page",
		Version: "1.0.0",
		Arch:    ArchAny,
		Kind:    KindPage,
		WebUI:   &WebUISpec{StaticDir: "web"},
	}
	if err := validPage.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid page rejected: %v", err)
	}
	for _, badUI := range []*WebUISpec{
		nil,
		{StaticDir: "   "},
		{Port: 9118},
		{StaticDir: "web", Port: 9118},
		{StaticDir: "web", AutoPort: true},
		{StaticDir: "web", UnixSocket: true},
	} {
		p := validPage
		p.WebUI = badUI
		if err := p.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected page with web_ui=%+v to fail", badUI)
		}
	}
	pageWithActions := validPage
	pageWithActions.Actions = []ActionSpec{{ID: "act", Label: "Act", Command: "bin/act.sh"}}
	if err := pageWithActions.NormalizeAndValidate(); err == nil {
		t.Fatal("expected page plugin with actions to fail")
	}

	// M8: EstimatedDiskBytes, AllocBlockSize, and MaxFiles enforcement.
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(`{"format":1,"id":"disk-opt","name":"Disk Opt","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh"}`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin/run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "a.txt"), []byte("1"), 0o644)
	var pkgBuf bytes.Buffer
	rep, err := Pack(context.Background(), src, &pkgBuf, PackOptions{Format: "tar"})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if rep.EstimatedDiskBytes != 3*DefaultAllocBlockSize {
		t.Fatalf("EstimatedDiskBytes = %d, want %d", rep.EstimatedDiskBytes, 3*DefaultAllocBlockSize)
	}
	// Exceeds MaxFiles (3 files vs cap 2).
	if _, err := ExtractWithOptions(context.Background(), bytes.NewReader(pkgBuf.Bytes()), int64(pkgBuf.Len()), t.TempDir(), nil, ExtractOptions{
		MaxFiles: 2,
	}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("MaxFiles=2 err = %v, want ErrTooLarge", err)
	}
	// Exceeds block-aligned MaxExpanded (3 * 32768 > 65536 even though logical bytes < 1 KiB).
	if _, err := ExtractWithOptions(context.Background(), bytes.NewReader(pkgBuf.Bytes()), int64(pkgBuf.Len()), t.TempDir(), nil, ExtractOptions{
		MaxExpanded:    64 << 10,
		AllocBlockSize: 32 << 10,
	}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("AllocBlockSize=32KiB err = %v, want ErrTooLarge", err)
	}

	// M9: TolerateChmodErr ignores chmod failure on non-POSIX filesystems.
	origChmod := chmodFile
	chmodFile = func(string, os.FileMode) error { return errors.New("operation not permitted") }
	t.Cleanup(func() { chmodFile = origChmod })

	if _, err := ExtractWithOptions(context.Background(), bytes.NewReader(pkgBuf.Bytes()), int64(pkgBuf.Len()), t.TempDir(), nil, ExtractOptions{
		TolerateChmodErr: false,
	}); err == nil {
		t.Fatal("expected chmod error when TolerateChmodErr=false")
	}
	if _, err := ExtractWithOptions(context.Background(), bytes.NewReader(pkgBuf.Bytes()), int64(pkgBuf.Len()), t.TempDir(), nil, ExtractOptions{
		TolerateChmodErr: true,
	}); err != nil {
		t.Fatalf("expected TolerateChmodErr=true to ignore chmod error, got %v", err)
	}
}

func TestHostVersionSatisfies(t *testing.T) {
	cases := []struct {
		host, min string
		want      bool
	}{
		{"2.1.0", "", true},
		{"2.1.0", "2.1.0", true},
		{"2.1.0-rc1", "2.1.0", false},
		{"2.1.0", "2.1.0-rc1", true},
		{"2.1.0-rc2", "2.1.0-rc1", true},
		{"2.1.0-rc1", "2.1.0-rc2", false},
		{"2.1.0-rc.10", "2.1.0-rc.2", true},
		{"2.1.0-alpha.1", "2.1.0-alpha", true},
		{"2.1.0-alpha", "2.1.0-alpha.1", false},
		{"2.1.0+build.1", "2.1.0", true},
		{"2.1.0-rc1+build.1", "2.1.0", false},
		{"v2.1.3-beta.1", "2.1.0", true},
		{"2.10.0", "2.2.0", true},
		{"2.0.5", "2.1.0", false},
		{"1.9.9", "2.0.0", false},
		{"dev", "2.1.0", false},
		{"2.1.0-", "2.1.0", false},
	}
	for _, tc := range cases {
		if got := HostVersionSatisfies(tc.host, tc.min); got != tc.want {
			t.Errorf("HostVersionSatisfies(%q, %q) = %v, want %v", tc.host, tc.min, got, tc.want)
		}
	}
}

func TestManifestV11ValidationRules(t *testing.T) {
	// Valid runtime package.
	rt := Manifest{
		Format:         1,
		ID:             "official-kit",
		Name:           "Official Kit",
		Version:        "1.0.0",
		MinHostVersion: "2.1.0",
		Arch:           ArchARM64,
		Kind:           KindRuntime,
		Entry:          "bin/zteplus-kit",
		EntryMode:      EntryModeXZRuntime,
	}
	if err := rt.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid runtime manifest rejected: %v", err)
	}

	// Runtime package cannot be privileged, have network, web_ui, or nested requires_pkg.
	badRT := rt
	badRT.Privileged = true
	if err := badRT.NormalizeAndValidate(); err == nil {
		t.Fatal("expected privileged runtime to fail")
	}
	badRT = rt
	badRT.RequiresPkg = &PackageDependency{ID: "other-rt"}
	if err := badRT.NormalizeAndValidate(); err == nil {
		t.Fatal("expected chained runtime dependency to fail")
	}

	// Valid service with auto_port, unix_socket mutual exclusion, healthcheck, reload, host_api, requires, requires_pkg.
	svc := Manifest{
		Format:         1,
		ID:             "smart-ddns",
		Name:           "Smart DDNS",
		Version:        "1.0.0",
		MinHostVersion: "2.1.0",
		Arch:           ArchAny,
		Kind:           KindService,
		Entry:          "bin/run.sh",
		Reload:         "SIGHUP",
		RequiresPkg:    &PackageDependency{ID: "official-kit", MinVersion: "1.0.0", Repo: "MiohalationM/zteplus-official-kit"},
		Requires:       &Requirements{MinRAMMB: 256, Capabilities: []string{"usb"}, Storage: StorageUSBPreferred},
		HostAPI:        []string{"devices:read", "network:read", "events:sub", "summary:write"},
		WebUI:          &WebUISpec{UnixSocket: true, Mount: "panel"},
		Healthcheck:    &HealthcheckSpec{HTTPPath: "/health"},
		Network:        &NetworkSpec{AutoDNSPort: true, AutoRedirectTCP: true, RedirectCIDRs: []string{"198.18.0.0/15"}},
	}
	if err := svc.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid v1.1 service rejected: %v", err)
	}
	if svc.Reload != "sighup" {
		t.Fatalf("reload = %q, want sighup", svc.Reload)
	}
	if svc.Healthcheck.IntervalS != 30 || svc.Healthcheck.TimeoutS != 3 || svc.Healthcheck.Retries != 3 {
		t.Fatalf("healthcheck defaults not applied: %+v", svc.Healthcheck)
	}

	// Reject self dependency.
	badSelf := svc
	badSelf.RequiresPkg = &PackageDependency{ID: svc.ID}
	if err := badSelf.NormalizeAndValidate(); err == nil {
		t.Fatal("expected self-dependency to fail")
	}
	// Reject static port + auto_port.
	badUI := svc
	badUI.WebUI = &WebUISpec{Port: 9118, AutoPort: true}
	if err := badUI.NormalizeAndValidate(); err == nil {
		t.Fatal("expected port + auto_port to fail")
	}
	// Reject schedule on service.
	badSched := svc
	badSched.Schedule = "@every 5m"
	if err := badSched.NormalizeAndValidate(); err == nil {
		t.Fatal("expected schedule on service to fail")
	}
	// Reject unknown host_api scope.
	badScope := svc
	badScope.HostAPI = []string{"root:exec"}
	if err := badScope.NormalizeAndValidate(); err == nil {
		t.Fatal("expected invalid host_api scope to fail")
	}
}

func TestUISchemaSemanticTypesAndValues(t *testing.T) {
	raw := []byte(`{
		"fields": [
			{"key": "dev", "label": "设备", "type": "device", "required": true},
			{"key": "devs", "label": "设备组", "type": "devices"},
			{"key": "iface", "label": "网口", "type": "interface", "default": "br0"},
			{"key": "dir", "label": "USB目录", "type": "usb_path"}
		]
	}`)
	schema, err := ParseUISchema(raw)
	if err != nil {
		t.Fatalf("ParseUISchema: %v", err)
	}
	vals, err := ValidateValues(schema, map[string]any{
		"dev":   "aa:bb:cc:dd:ee:01",
		"devs":  []any{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"},
		"iface": "br-lan",
		"dir":   "/mnt/usb1_1/media",
	}, nil)
	if err != nil {
		t.Fatalf("ValidateValues: %v", err)
	}
	if vals["iface"] != "br-lan" || vals["dir"] != "/mnt/usb1_1/media" {
		t.Fatalf("unexpected validated values: %+v", vals)
	}
	if _, err := ValidateValues(schema, map[string]any{
		"dev": "aa:bb:cc:dd:ee:01",
		"dir": "../etc/passwd",
	}, nil); err == nil {
		t.Fatal("expected path traversal usb_path to fail")
	}
}

func TestXZRuntimeEntryRemainsCompressedOnExtract(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz binary not available")
	}
	src := t.TempDir()
	binDir := filepath.Join(src, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho hello-xz-runtime\n"
	if err := os.WriteFile(filepath.Join(binDir, "app"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		Format:    1,
		ID:        "xz-demo",
		Name:      "XZ Runtime Demo",
		Version:   "1.0.0",
		Arch:      ArchAny,
		Kind:      KindTask,
		Entry:     "bin/app",
		EntryMode: EntryModeXZRuntime,
		Schedule:  "@every 5m",
	}
	mBytes, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), mBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	var pkgBuf bytes.Buffer
	rep, err := Pack(context.Background(), src, &pkgBuf, PackOptions{Format: "tar", XZEntry: true})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if rep.Manifest.EntryMode != EntryModeXZRuntime {
		t.Fatalf("EntryMode = %q", rep.Manifest.EntryMode)
	}
	dst := t.TempDir()
	if _, err := Extract(context.Background(), bytes.NewReader(pkgBuf.Bytes()), int64(pkgBuf.Len()), dst, nil); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	// Under xz_runtime, bin/app.xz must remain compressed on flash and raw bin/app must NOT exist.
	if _, err := os.Stat(filepath.Join(dst, "bin", "app.xz")); err != nil {
		t.Fatalf("expected bin/app.xz to remain on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "bin", "app")); !os.IsNotExist(err) {
		t.Fatalf("expected raw bin/app NOT to be extracted on flash under xz_runtime")
	}
	// DecompressXZFile should unpack cleanly into tmpfs target.
	tmpOut := filepath.Join(t.TempDir(), "app")
	if err := DecompressXZFile(context.Background(), filepath.Join(dst, "bin", "app.xz"), tmpOut, MaxExpanded); err != nil {
		t.Fatalf("DecompressXZFile: %v", err)
	}
	got, err := os.ReadFile(tmpOut)
	if err != nil || !strings.Contains(string(got), "hello-xz-runtime") {
		t.Fatalf("decompressed content mismatch: %q, err=%v", string(got), err)
	}
}

func TestManifestWebUIDeviceActionValidation(t *testing.T) {
	base := func() Manifest {
		return Manifest{
			Format:  1,
			ID:      "dev-slot",
			Name:    "Device Slot",
			Version: "1.0.0",
			Arch:    ArchAny,
			Kind:    KindService,
			Entry:   "bin/run.sh",
			WebUI: &WebUISpec{
				UnixSocket: true,
				DeviceAction: &DeviceActionSpec{
					Label: "限速与连接",
				},
			},
		}
	}
	m := base()
	if err := m.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid device_action rejected: %v", err)
	}
	if m.WebUI.DeviceAction.Path != "/#mac={mac}" {
		t.Fatalf("default path = %q, want /#mac={mac}", m.WebUI.DeviceAction.Path)
	}

	mHash := base()
	mHash.WebUI.DeviceAction.Path = "#mac={mac}&ip={ip}"
	if err := mHash.NormalizeAndValidate(); err != nil {
		t.Fatalf("hash path rejected: %v", err)
	}

	badCases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"empty_label", func(m *Manifest) { m.WebUI.DeviceAction.Label = "   " }},
		{"long_label", func(m *Manifest) { m.WebUI.DeviceAction.Label = strings.Repeat("a", 33) }},
		{"no_listener", func(m *Manifest) { m.WebUI.UnixSocket = false }},
		{"external_url", func(m *Manifest) { m.WebUI.DeviceAction.Path = "https://evil.test/#mac={mac}" }},
		{"protocol_relative", func(m *Manifest) { m.WebUI.DeviceAction.Path = "//evil.test/x" }},
		{"traversal", func(m *Manifest) { m.WebUI.DeviceAction.Path = "/../secret" }},
		{"whitespace", func(m *Manifest) { m.WebUI.DeviceAction.Path = "/#mac= {mac}" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			bad := base()
			tc.mutate(&bad)
			if err := bad.NormalizeAndValidate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
