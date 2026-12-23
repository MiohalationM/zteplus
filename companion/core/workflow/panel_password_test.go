package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type pwFakeTransport struct {
	files map[string][]byte
	onRun func(cmd string) (string, string, int, error)
}

func newPWFakeTransport() *pwFakeTransport {
	return &pwFakeTransport{files: map[string][]byte{}}
}

func (f *pwFakeTransport) Run(_ context.Context, cmd string) (string, string, int, error) {
	if f.onRun != nil {
		return f.onRun(cmd)
	}
	return "", "", 0, nil
}

func (f *pwFakeTransport) UploadBytes(_ context.Context, remotePath string, data []byte, _ uint32) error {
	f.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (f *pwFakeTransport) DownloadBytes(_ context.Context, remotePath string) ([]byte, error) {
	b, ok := f.files[remotePath]
	if !ok {
		return nil, fmt.Errorf("missing %s", remotePath)
	}
	return append([]byte(nil), b...), nil
}

func (f *pwFakeTransport) Close() error { return nil }

func TestHashPanelPasswordFormat(t *testing.T) {
	if _, err := HashPanelPassword("short"); err == nil {
		t.Fatal("accepted password shorter than 8 characters")
	}
	h, err := HashPanelPassword("zteplus-reset-1234")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || parts[1] != "210000" {
		t.Fatalf("unexpected hash format: %q", h)
	}
}

func TestResetPanelPasswordLiveCtlPath(t *testing.T) {
	tr := newPWFakeTransport()
	tr.files[ConfigPath] = []byte(`{"auth":{"setup_complete":true,"password_hash":"old"}}`)
	tr.onRun = func(cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "test -f "+ConfigPath):
			return "yes\n", "", 0, nil
		case strings.Contains(cmd, "ctl.sock"):
			return runtimeDir + "/bin/zteplus\n", "", 0, nil
		case strings.Contains(cmd, "ctl auth reset-password"):
			if strings.Contains(cmd, "MySuperSecret99!") {
				t.Errorf("plaintext password leaked into shell command: %s", cmd)
			}
			raw := tr.files[runtimeDir+"/tmp/.pwreset.json"]
			var p map[string]any
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatalf("invalid ctl payload: %v", err)
			}
			h, _ := p["password_hash"].(string)
			if !strings.HasPrefix(h, "pbkdf2-sha256$210000$") {
				t.Fatalf("unexpected hash in ctl payload: %q", h)
			}
			return `{"ok":true}`, "", 0, nil
		}
		return "", "", 0, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	var events []Event
	res, err := ResetPanelPassword(context.Background(), Request{Host: "192.168.5.1"}, deps,
		ResetPanelPasswordOptions{NewPassword: "MySuperSecret99!"},
		func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatalf("ResetPanelPassword: %v", err)
	}
	if res.Path != "ctl" || res.Mode != "set" || res.Restarted || !res.ConsoleOpen {
		t.Fatalf("unexpected result: %+v", res)
	}
	for _, ev := range events {
		if strings.Contains(ev.Title+ev.Detail, "MySuperSecret99!") {
			t.Fatalf("plaintext password leaked in event: %+v", ev)
		}
	}
}

func TestResetPanelPasswordFallbackConfigPath(t *testing.T) {
	tr := newPWFakeTransport()
	origCfg := `{"listen":"0.0.0.0:9099","proxy":{"mode":"hybrid"},"auth":{"setup_complete":true,"password_hash":"old","ha_token":"keep-ha","session_epoch":3}}`
	tr.files[ConfigPath] = []byte(origCfg)
	stopped := false
	startCmd := ""
	tr.onRun = func(cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "test -f "+ConfigPath):
			return "yes\n", "", 0, nil
		case strings.Contains(cmd, "ctl.sock"):
			return "no\n", "", 0, nil
		case strings.HasPrefix(cmd, "df -k"):
			return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
		case strings.Contains(cmd, "stop.sh"):
			stopped = true
			return "", "", 0, nil
		case strings.Contains(cmd, "mv "+ConfigPath+".pwtmp "+ConfigPath):
			tr.files[ConfigPath] = tr.files[ConfigPath+".pwtmp"]
			return "", "", 0, nil
		case strings.Contains(cmd, "start.sh"):
			startCmd = cmd
			return "", "", 0, nil
		}
		return "", "", 0, nil
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	res, err := ResetPanelPassword(context.Background(), Request{Host: "192.168.5.1"}, deps,
		ResetPanelPasswordOptions{Clear: true}, nil)
	if err != nil {
		t.Fatalf("ResetPanelPassword fallback: %v", err)
	}
	wantBg := BusyBox + " nohup /bin/sh " + AppDir + "/start.sh </dev/null >/dev/null 2>&1 &"
	if res.Path != "config" || res.Mode != "clear" || !res.Restarted || !stopped || !strings.Contains(startCmd, wantBg) {
		t.Fatalf("unexpected fallback result: %+v stopped=%v startCmd=%q", res, stopped, startCmd)
	}
	var updated map[string]any
	if err := json.Unmarshal(tr.files[ConfigPath], &updated); err != nil {
		t.Fatalf("updated config invalid JSON: %v", err)
	}
	if updated["listen"] != "0.0.0.0:9099" {
		t.Fatalf("unrelated config fields were lost: %v", updated)
	}
	authMap := updated["auth"].(map[string]any)
	if authMap["setup_complete"] != false {
		t.Fatalf("setup_complete = %v, want false", authMap["setup_complete"])
	}
	if _, exists := authMap["password_hash"]; exists {
		t.Fatalf("password_hash was not deleted: %v", authMap["password_hash"])
	}
	if authMap["ha_token"] != "keep-ha" {
		t.Fatalf("ha_token lost: %v", authMap["ha_token"])
	}
	if int(authMap["session_epoch"].(float64)) != 4 {
		t.Fatalf("session_epoch = %v, want 4", authMap["session_epoch"])
	}
}
