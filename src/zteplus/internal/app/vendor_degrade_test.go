package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/hwprofile"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
)

type emptyFS struct{}

func (emptyFS) ReadFile(string) ([]byte, error)             { return nil, os.ErrNotExist }
func (emptyFS) WriteFile(string, []byte, os.FileMode) error { return os.ErrPermission }
func (emptyFS) Stat(string) (os.FileInfo, error)            { return nil, os.ErrNotExist }
func (emptyFS) ReadDir(string) ([]os.DirEntry, error)       { return nil, os.ErrNotExist }

type missingCmdRunner struct {
	calls int
}

func (m *missingCmdRunner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	m.calls++
	return nil, nil, errors.New("executable file not found in $PATH")
}

func TestGenericLinuxGracefulDegradation(t *testing.T) {
	ctx := context.Background()
	fs := emptyFS{}
	cmd := &missingCmdRunner{}

	// 1. hwprofile falls back cleanly without /proc/capability/boardtype or sendcmd.
	hw := hwprofile.Probe(ctx, fs, cmd)
	if hw.BoardType != "" {
		t.Fatalf("BoardType = %q, want empty on generic host", hw.BoardType)
	}
	if hw.WiFiVendor != "generic" {
		t.Fatalf("WiFiVendor = %q, want generic", hw.WiFiVendor)
	}
	if hw.Tier != hwprofile.TierStandard {
		t.Fatalf("Tier = %q, want standard fallback", hw.Tier)
	}
	if hw.USB.Present {
		t.Fatal("USB.Present should be false without portinfo")
	}
	if cmd.calls != 0 {
		t.Fatalf("hwprofile invoked sendcmd %d times when portinfo is absent", cmd.calls)
	}

	// 2. stocktune degrades to unsupported without sendcmd and reports no crash/spurious errors.
	caps := stocktune.ProbeCapabilities(ctx, fs, cmd)
	if caps.HasSendcmd {
		t.Fatal("HasSendcmd should be false when sendcmd is missing")
	}
	if caps.WiFiApplyMode != "unsupported" {
		t.Fatalf("WiFiApplyMode = %q, want unsupported", caps.WiFiApplyMode)
	}
	if caps.ReadinessMode != "none" {
		t.Fatalf("ReadinessMode = %q, want none", caps.ReadinessMode)
	}
	if cmd.calls != 0 {
		t.Fatalf("ProbeCapabilities ran %d commands when sendcmd is absent", cmd.calls)
	}
	eng := stocktune.NewEngine(stocktune.Options{
		ConfigDir: t.TempDir(),
		FS:        fs,
		Cmd:       cmd,
		Hardware:  hw,
	})
	defer eng.Close()
	if st := eng.Status(); st.Capabilities.HasSendcmd {
		t.Fatal("engine Status reported HasSendcmd=true on generic host")
	}
	if _, err := eng.InspectCSP(ctx, "DevInfo"); err == nil || !strings.Contains(err.Error(), "unsupported_on_device") {
		t.Fatalf("InspectCSP err = %v, want unsupported_on_device", err)
	}
	if wifiRep, err := eng.InspectWiFi(ctx, hw); err != nil {
		t.Fatalf("InspectWiFi failed on generic host: %v", err)
	} else if wifiRep.WiFiApplyMode != "unsupported" {
		t.Fatalf("InspectWiFi.WiFiApplyMode = %q, want unsupported", wifiRep.WiFiApplyMode)
	}
	if _, err := eng.InspectHardwarePerf(ctx); err != nil {
		t.Fatalf("InspectHardwarePerf failed on generic host: %v", err)
	}

	// 3. VendorOrch reports absent cleanly when proc root has no ZTE vendor daemons.
	vo := stewards.NewVendorOrch(filepath.Join(t.TempDir(), "missing-proc"), nil)
	vs := vo.Scan()
	if vs.UU.Detected || vs.UU.Running || vs.UU.State != "absent" {
		t.Fatalf("unexpected UU status: %+v", vs.UU)
	}
	if vs.Wanchen.Detected || vs.Wanchen.Running || vs.Wanchen.State != "absent" {
		t.Fatalf("unexpected Wanchen status: %+v", vs.Wanchen)
	}
	if vs.Recommended != "" {
		t.Fatalf("unexpected recommendation on generic host: %q", vs.Recommended)
	}
}

func TestAppNewUsesCustomDataDir(t *testing.T) {
	t.Setenv("ZTEPLUS_DATA_DIR", "")
	root := filepath.Join(t.TempDir(), "custom-root")
	rt := filepath.Join(t.TempDir(), "run")
	a, err := New(Options{
		DataDir:    root,
		RuntimeDir: rt,
		Plane:      &fakePlane{},
	})
	if err != nil {
		t.Fatalf("app.New with DataDir: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	cfg := a.Store().Get()
	if cfg.DataDir != root {
		t.Fatalf("cfg.DataDir = %q, want %q", cfg.DataDir, root)
	}
	wantPaths := []string{
		a.Store().Path(),
		a.binDir,
		cfg.Plugins.Dir,
		cfg.Plugins.ConfigDir,
		cfg.Adblock.Lists[0],
		a.snapshotsDir(),
	}
	for _, p := range wantPaths {
		if !strings.HasPrefix(p, root) {
			t.Fatalf("path %q not under DataDir %q", p, root)
		}
		if strings.Contains(p, "/Plugin") {
			t.Fatalf("path %q leaked /Plugin", p)
		}
	}
}
