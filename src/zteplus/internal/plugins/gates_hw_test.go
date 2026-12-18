package plugins

import (
	"context"
	"errors"
	"strings"
	"testing"

	"zteplus/internal/config"
)

func validBaseManifest() Manifest {
	return Manifest{
		ID:           "usb-webdav",
		Name:         "USB WebDAV",
		Version:      "1.0.0",
		FirmwareMin:  "V1.0.0.4B8.8000",
		Arch:         "aarch64",
		MemoryMB:     16,
		Entry:        "webdav",
		BinarySHA256: strings.Repeat("a", 64),
	}
}

func TestManifestValidateHardwareGates(t *testing.T) {
	m := validBaseManifest()
	m.MinRAMMB = 768
	m.RequiresCapabilities = []string{"usb", "pro_ram"}
	if err := m.Validate(); err != nil {
		t.Fatalf("valid hardware-gated manifest rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"negative min_ram_mb", func(x *Manifest) { x.MinRAMMB = -1 }},
		{"excessive min_ram_mb", func(x *Manifest) { x.MinRAMMB = 20000 }},
		{"bad capability token uppercase", func(x *Manifest) { x.RequiresCapabilities = []string{"USB"} }},
		{"bad capability token space", func(x *Manifest) { x.RequiresCapabilities = []string{"usb 3"} }},
		{"too many capabilities", func(x *Manifest) {
			x.RequiresCapabilities = make([]string, 17)
			for i := range x.RequiresCapabilities {
				x.RequiresCapabilities[i] = "cap"
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := validBaseManifest()
			tc.mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestGateArchEnforcesRAMAndCapabilities(t *testing.T) {
	dir := t.TempDir()
	baseCfg := config.PluginConfig{
		Dir:             dir,
		ConfigDir:       dir,
		FlashFloorBytes: config.DefaultFlashFloorBytes,
		MemoryCapMB:     32,
		CurrentFirmware: "V1.0.0.7B4.8000",
	}

	// Standard BE5100 host: 512 MiB RAM, MediaTek Wi-Fi only (no usb, no pro_ram).
	be5100, err := NewManager(Options{
		Config:           baseCfg,
		HostRAMMB:        512,
		HostCapabilities: []string{"wifi_mediatek"},
	})
	if err != nil {
		t.Fatalf("NewManager be5100: %v", err)
	}

	// Pro BE7200 Pro+ host: 1024 MiB RAM, usb + pro_ram + 25g + mlo + qualcomm.
	be7200, err := NewManager(Options{
		Config:           baseCfg,
		HostRAMMB:        1024,
		HostCapabilities: []string{"25g", "mlo", "pro_ram", "usb", "wifi_qualcomm"},
	})
	if err != nil {
		t.Fatalf("NewManager be7200: %v", err)
	}

	// Legacy manager with unset HostCapabilities (nil) and unset HostRAMMB (0).
	legacy, err := NewManager(Options{Config: baseCfg})
	if err != nil {
		t.Fatalf("NewManager legacy: %v", err)
	}

	// 1. Standard plugin without extra requirements passes on all hosts.
	plainArch := &Archive{Manifest: validBaseManifest()}
	for _, m := range []*Manager{be5100, be7200, legacy} {
		if err := m.gateArch(context.Background(), plainArch); err != nil {
			t.Fatalf("plain plugin rejected unexpectedly: %v", err)
		}
	}

	// 2. min_ram_mb=768 rejected on 512 MiB BE5100 with GateMemory, accepted on 1024 MiB BE7200 Pro+.
	ramMF := validBaseManifest()
	ramMF.MinRAMMB = 768
	ramArch := &Archive{Manifest: ramMF}
	var ge *GateError
	if err := be5100.gateArch(context.Background(), ramArch); !errors.As(err, &ge) || ge.Gate != GateMemory {
		t.Fatalf("be5100 min_ram_mb err = %v, want GateMemory", err)
	}
	if err := be7200.gateArch(context.Background(), ramArch); err != nil {
		t.Fatalf("be7200 rejected min_ram_mb=768: %v", err)
	}

	// 3. requires_capabilities=["usb"] rejected on BE5100 with GateArch, accepted on BE7200 Pro+.
	usbMF := validBaseManifest()
	usbMF.RequiresCapabilities = []string{"usb", "pro_ram"}
	usbArch := &Archive{Manifest: usbMF}
	ge = nil
	if err := be5100.gateArch(context.Background(), usbArch); !errors.As(err, &ge) || ge.Gate != GateArch {
		t.Fatalf("be5100 requires_capabilities err = %v, want GateArch", err)
	}
	if err := be7200.gateArch(context.Background(), usbArch); err != nil {
		t.Fatalf("be7200 rejected usb+pro_ram plugin: %v", err)
	}
	// Legacy manager with nil HostCapabilities skips capability gate for backward compatibility.
	if err := legacy.gateArch(context.Background(), usbArch); err != nil {
		t.Fatalf("legacy manager with nil HostCapabilities rejected plugin: %v", err)
	}
}
