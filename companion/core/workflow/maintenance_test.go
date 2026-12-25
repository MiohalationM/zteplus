package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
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
