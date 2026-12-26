package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

func TestUnknownControlResultNeverReplays(t *testing.T) {
	for _, fail := range []string{"mkdir /tmp/.zteplus-maintenance", "ctl auth", "/proc/self/stat"} {
		tr := newPWFakeTransport()
		hit := false
		tr.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, fail) {
				hit = true
				return "", "", 1, errors.New("unknown")
			}
			if strings.Contains(cmd, "ctl.sock") && fail == "ctl auth" {
				return runtimeDir + "/bin/zteplus", "", 0, nil
			}
			if strings.Contains(cmd, "test -f "+ConfigPath) {
				return "yes", "", 0, nil
			}
			return "", "", 0, nil
		}
		_, err := ResetPanelPassword(context.Background(), Request{ProfileID: "be5100"}, Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }, Probe: func(context.Context, string, int, time.Duration) bool { return false }}, ResetPanelPasswordOptions{Clear: true}, nil)
		if err == nil || !hit || tr.files[ConfigPath+".pwtmp"] != nil {
			t.Fatalf("unverified %s hit=%v err=%v", fail, hit, err)
		}
	}
}

func TestAcquireMaintenanceDistinguishesTransportErrorFromBusyLock(t *testing.T) {
	trErr := newPWFakeTransport()
	transportBoom := errors.New("telnet: command timed out after 10s")
	trErr.onRun = func(cmd string) (string, string, int, error) {
		return "", "", 1, transportBoom
	}
	if _, err := acquireMaintenance(context.Background(), trErr); !errors.Is(err, transportBoom) {
		t.Fatalf("transport failure = %v, want wrapped %v", err, transportBoom)
	}

	trBusy := newPWFakeTransport()
	trBusy.onRun = func(cmd string) (string, string, int, error) {
		return "", "", 1, nil
	}
	if _, err := acquireMaintenance(context.Background(), trBusy); err == nil || !strings.Contains(err.Error(), "无法取得维护锁") {
		t.Fatalf("busy lock = %v, want lock contention error", err)
	}
}

func TestOpenWriteTransportRetriesPostRebootUnreadyTelnetShell(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{password: "pw", configBlob: stockBlob, deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}}

	attempts := 0
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			attempts++
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				if cmd == postRebootFlashReadyCmd {
					return "/Plugin rw\nREADY", "", 0, nil
				}
				return "", "", 0, nil
			}
			if attempts == 1 {
				tr.onRun = func(cmd string) (string, string, int, error) {
					return "", "", 1, errors.New("telnet: connection closed")
				}
			}
			return tr, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "be5100"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	tr, telBoot, rebooted, _, err := openWriteTransportDetailed(context.Background(), req, deps, backup, nil)
	if err != nil {
		t.Fatalf("openWriteTransportDetailed failed: %v", err)
	}
	_ = tr.Close()
	if !telBoot || !rebooted || attempts != 2 {
		t.Fatalf("got telBoot=%v rebooted=%v attempts=%d, want true/true/2", telBoot, rebooted, attempts)
	}
}

func TestOpenWriteTransportFailsFastOnRepeatedTelnetShellTimeout(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{password: "pw", configBlob: stockBlob, deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}}

	attempts := 0
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			attempts++
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				return "", "", 1, fmt.Errorf("%w after 10s", telnet.ErrTimeout)
			}
			return tr, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{Host: "192.168.5.1", WebPassword: "pw", WorkDir: workDir, ProfileID: "be5100"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	_, _, _, _, err = openWriteTransportDetailed(context.Background(), req, deps, backup, nil)
	if err == nil || !strings.Contains(err.Error(), "Shell 未就绪") {
		t.Fatalf("err = %v, want shell readiness timeout error", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want fast break at 2", attempts)
	}
}
