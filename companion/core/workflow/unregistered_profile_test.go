package workflow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func TestInspectAutoUnregisteredDoesNotFallbackToBE5100(t *testing.T) {
	for _, tc := range []struct {
		name     string
		model    string
		firmware string
	}{
		{"AX5400 Pro E3630", "ZXHN E3630", "V1.0.0.10B5.0000"},
		{"Nebula SR1000", "ZXSLC SR1000", "V1.0.0.6B6.8000"},
		{"Unregistered E2639", "ZXHN E2639", "V1.0.9"},
		{"Carrier E1630", "ZXHN E1630", "V1.0.0.1B1.8000"},
		{"Unregistered BE3600 Pro+", "BE3600 Pro+", "V1.0.0.1B2.8000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := Deps{
				NewWeb: func(Request) WebAPI {
					return &fakeWeb{
						password:   "test-pw",
						deviceInfo: WebDeviceInfo{Model: tc.model, Firmware: tc.firmware},
					}
				},
				OpenSSH: func(context.Context, Request) (Transport, error) {
					return nil, sshclient.ErrHostKeyChanged
				},
				Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
					return port == WebPort || port == SSHPort
				},
			}
			res, err := Inspect(context.Background(), Request{
				Host:        "192.168.5.1",
				WebPassword: "test-pw",
				ProfileID:   "auto",
			}, deps, nil)
			if err != nil {
				t.Fatalf("Inspect(auto): %v", err)
			}
			if res.ProfileID != "" || res.SupportTier != "" {
				t.Fatalf("Inspect(auto) fell back to profile=%q tier=%q, want empty", res.ProfileID, res.SupportTier)
			}
			if !res.Unregistered {
				t.Fatal("expected res.Unregistered=true for unregistered device")
			}
			if res.Model != tc.model || res.Firmware != tc.firmware {
				t.Fatalf("Inspect model/fw = (%q, %q), want (%q, %q)", res.Model, res.Firmware, tc.model, tc.firmware)
			}
			hasUnregWarn := false
			for _, w := range res.Warnings {
				if strings.Contains(w, "低于支持基线") {
					t.Errorf("unregistered model got BE5100 firmware warning: %q", w)
				}
				if strings.Contains(w, "暂未登记适配") {
					hasUnregWarn = true
				}
			}
			if !hasUnregWarn {
				t.Fatalf("expected unregistered warning, got %v", res.Warnings)
			}
		})
	}
}

func TestInspectPinnedForceTryMarksUnregisteredOnlyForUnknownDevice(t *testing.T) {
	t.Run("pinned be5100 on unregistered SR1000 sets Unregistered", func(t *testing.T) {
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR1000", Firmware: "V1.0.0.6B6.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "be5100",
		}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect(pinned): %v", err)
		}
		if res.ProfileID != "be5100" || !res.Unregistered {
			t.Fatalf("Inspect(pinned unregistered) = (profile=%q, unregistered=%v), want (be5100, true)", res.ProfileID, res.Unregistered)
		}
	})

	t.Run("pinned be5100 on real SR7100 stays normal", func(t *testing.T) {
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "be5100",
		}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect(pinned): %v", err)
		}
		if res.ProfileID != "be5100" || res.Unregistered {
			t.Fatalf("Inspect(pinned real SR7100) = (profile=%q, unregistered=%v), want (be5100, false)", res.ProfileID, res.Unregistered)
		}
	})
}

func TestBackupStockAutoRejectsExplicitUnregisteredBoardCode(t *testing.T) {
	be, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("be5100 profile missing")
	}
	// Even if an unregistered model like ZXSLC SR7999 uses a key present in
	// be5100's legacy fallback key pool, auto BackupStock must not mislabel it.
	blob, err := ztecfg.Encode([]byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7999"/></Row></Tbl></DB>`),
		be.Keys[4], be.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{
				password:   "test-pw",
				configBlob: blob,
				deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7999", Firmware: "V1.0.0.4B8.8000"},
			}
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := BackupStock(context.Background(), Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "auto",
	}, deps, nil); err == nil || !strings.Contains(err.Error(), "未登记机型") {
		t.Fatalf("BackupStock(auto SR7999) err = %v, want unregistered rejection", err)
	}
}

func TestBackupStockAndPopulateAutoRejectUnregisteredSharedKey(t *testing.T) {
	be, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("be5100 profile missing")
	}
	sharedKey := be.Keys[0]

	cases := []struct {
		name     string
		webModel string
		xml      string
	}{
		{
			name:     "BE3600 Pro+ web and DevInfo with shared key",
			webModel: "BE3600 Pro+",
			xml:      `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE3600 Pro+"/></Row></Tbl></DB>`,
		},
		{
			name:     "BE3600 Pro+ web with empty DevInfo and shared key",
			webModel: "BE3600 Pro+",
			xml:      `<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`,
		},
		{
			name:     "Empty web with explicit SR7999 DevInfo and shared key",
			webModel: "",
			xml:      `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7999"/></Row></Tbl></DB>`,
		},
		{
			name:     "Empty web with SR7999 ModelName and shared SR7110 HostName",
			webModel: "",
			xml:      `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7999"/><DM name="HostName" val="ZXSLC SR7110-000000"/></Row></Tbl></DB>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := ztecfg.Encode([]byte(tc.xml), sharedKey, be.DefaultChunkSize())
			if err != nil {
				t.Fatal(err)
			}
			deps := Deps{
				NewWeb: func(Request) WebAPI {
					return &fakeWeb{
						password:   "test-pw",
						configBlob: blob,
						deviceInfo: WebDeviceInfo{Model: tc.webModel, Firmware: "V1.0.0.4B8.8000"},
					}
				},
				Probe: func(context.Context, string, int, time.Duration) bool { return false },
			}
			if _, err := BackupStock(context.Background(), Request{
				Host:        "192.168.5.1",
				WebPassword: "test-pw",
				WorkDir:     t.TempDir(),
				ProfileID:   "auto",
			}, deps, nil); err == nil || !strings.Contains(err.Error(), "未登记机型") {
				t.Fatalf("BackupStock(auto) err = %v, want unregistered rejection", err)
			}

			cfgPath := filepath.Join(t.TempDir(), "config.bin")
			if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
				t.Fatal(err)
			}
			ins := &InspectResult{
				Host:         "192.168.5.1",
				WebOK:        true,
				Model:        tc.webModel,
				Firmware:     "V1.0.0.4B8.8000",
				Unregistered: true,
			}
			PopulateInspectFromConfigBin(ins, cfgPath, "auto")
			if ins.ProfileID != "" || !ins.Unregistered {
				t.Fatalf("PopulateInspectFromConfigBin = (profile=%q unregistered=%v), want empty + true", ins.ProfileID, ins.Unregistered)
			}
		})
	}

	t.Run("real SR7110 with BE5100Pro+ web still resolves via DevInfo", func(t *testing.T) {
		sr7110, _ := ztecfg.ProfileByID("sr7110")
		xml := `<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/></Row></Tbl></DB>`
		blob, err := ztecfg.Encode([]byte(xml), sr7110.Keys[0], sr7110.DefaultChunkSize())
		if err != nil {
			t.Fatal(err)
		}
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{Model: "BE5100Pro+", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		bk, err := BackupStock(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "auto",
		}, deps, nil)
		if err != nil {
			t.Fatalf("BackupStock(auto SR7110): %v", err)
		}
		if bk.ProfileID != "sr7110" {
			t.Fatalf("BackupStock ProfileID = %q, want sr7110", bk.ProfileID)
		}
		ins := &InspectResult{
			Host:         "192.168.5.1",
			WebOK:        true,
			Model:        "BE5100Pro+",
			Firmware:     "V1.0.0.4B8.8000",
			Unregistered: true,
		}
		PopulateInspectFromConfigBin(ins, bk.ConfigPath, "auto")
		if ins.ProfileID != "sr7110" || ins.Unregistered {
			t.Fatalf("PopulateInspectFromConfigBin(SR7110) = (profile=%q unregistered=%v), want (sr7110, false)", ins.ProfileID, ins.Unregistered)
		}
	})
}

func TestInspectSharedE1630RejectsExplicitZXHNE1630(t *testing.T) {
	makeDeps := func(devInfoXML string) Deps {
		return Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					deviceInfo: WebDeviceInfo{Model: "ZXHN E1630", Firmware: "V1.0.0.7B6.8000"},
				}
			},
			OpenSSH: func(context.Context, Request) (Transport, error) {
				tr := newPWFakeTransport()
				tr.onRun = func(cmd string) (string, string, int, error) {
					switch {
					case strings.Contains(cmd, "/proc/capability/boardtype"):
						return "type       : E1630\n", "", 0, nil
					case strings.Contains(cmd, "DevInfo"):
						return devInfoXML, "", 0, nil
					default:
						return "", "", 0, nil
					}
				}
				return tr, nil
			},
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == WebPort || port == SSHPort
			},
		}
	}

	t.Run("auto mode stays unregistered", func(t *testing.T) {
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "auto",
		}, makeDeps(`<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E1630"/></Row></Tbl>`), nil)
		if err != nil {
			t.Fatalf("Inspect(auto): %v", err)
		}
		if res.ProfileID != "" || !res.Unregistered {
			t.Fatalf("Inspect(auto ZXHN E1630 / E1630) = (profile=%q unreg=%v), want empty + true", res.ProfileID, res.Unregistered)
		}
	})

	t.Run("pinned e2631 marks Unregistered=true", func(t *testing.T) {
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "e2631",
		}, makeDeps(""), nil)
		if err != nil {
			t.Fatalf("Inspect(pinned e2631): %v", err)
		}
		if res.ProfileID != "e2631" || !res.Unregistered {
			t.Fatalf("Inspect(pinned e2631 on ZXHN E1630 / E1630) = (profile=%q unreg=%v), want (e2631, true)", res.ProfileID, res.Unregistered)
		}
	})

	t.Run("probeTransportProfile rejects shared E1630 with ZXHN E1630 DevInfo", func(t *testing.T) {
		tr := newPWFakeTransport()
		tr.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "DevInfo") {
				return `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E1630"/></Row></Tbl>`, "", 0, nil
			}
			return "", "", 0, nil
		}
		if got, ok := probeTransportProfile(context.Background(), tr, "E1630"); ok {
			t.Fatalf("probeTransportProfile(E1630 + ZXHN E1630) matched %q, want false", got.ID)
		}
	})
}

func TestSetTelnetAutoRejectsUnregisteredSSHBoard(t *testing.T) {
	for _, tc := range []struct {
		name      string
		boardType string
		devInfo   string
	}{
		{"unregistered SR7999 board", "type : SR7999\n", ""},
		{"shared E1630 with ZXHN E1630 DevInfo", "type : E1630\n", `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E1630"/></Row></Tbl>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := false
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				switch {
				case strings.Contains(cmd, "/proc/capability/boardtype"):
					return tc.boardType, "", 0, nil
				case strings.Contains(cmd, "DevInfo"):
					return tc.devInfo, "", 0, nil
				case strings.Contains(cmd, "DB save") || strings.Contains(cmd, "TelnetCfg"):
					saved = true
					return "", "", 0, nil
				default:
					return "", "", 0, nil
				}
			}
			deps := Deps{
				OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
				Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
			}
			_, err := SetTelnet(context.Background(), Request{
				Host:      "192.168.5.1",
				ProfileID: "auto",
			}, deps, true, nil)
			if err == nil || !strings.Contains(err.Error(), "暂未登记适配") {
				t.Fatalf("SetTelnet(auto) err = %v, want unregistered rejection", err)
			}
			if saved {
				t.Fatal("SetTelnet(auto) executed sendcmd write on unregistered SSH board")
			}
		})
	}
}
