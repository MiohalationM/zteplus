package localui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
)

type sshKeysFakeShell struct {
	authKeys []byte
}

func (f *sshKeysFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "mv -f") && strings.Contains(cmd, "authorized_keys") {
		return "", "", 0, nil
	}
	return "", "", 0, nil
}

func (f *sshKeysFakeShell) UploadBytes(_ context.Context, remote string, data []byte, _ uint32) error {
	if strings.Contains(remote, "authorized_keys") {
		f.authKeys = append([]byte(nil), data...)
	}
	return nil
}

func (f *sshKeysFakeShell) DownloadBytes(_ context.Context, remote string) ([]byte, error) {
	if strings.Contains(remote, "authorized_keys") {
		return append([]byte(nil), f.authKeys...), nil
	}
	return nil, os.ErrNotExist
}

func (f *sshKeysFakeShell) Close() error { return nil }

func TestExtrasEndpointsDiagnosticsMigrationSSHKeysAndUpdates(t *testing.T) {
	workDir := t.TempDir()
	cleanBlob := buildSyntheticConfigBin(t, false)
	cleanTrue := true
	seedBackupDir(t, workDir, "20260417-120000-stock", cleanBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		Model:         "BE5100",
		Firmware:      "V1.0.0.4B8.8000",
		CleanStock:    &cleanTrue,
	}, true)

	kp1, err := sshclient.GenerateEd25519Keypair("device-a")
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := sshclient.GenerateEd25519Keypair("device-b")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(workDir, "keys", "zteplus_ed25519")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(keyPath, kp1.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}

	fakeShell := &sshKeysFakeShell{
		authKeys: []byte(kp1.PublicKeyLine + "\n" + kp2.PublicKeyLine + "\n"),
	}

	// Sign a synthetic manifest with a fresh Ed25519 release key and override
	// BuiltinReleasePublicKey for this offline test.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origPub := workflow.BuiltinReleasePublicKey
	workflow.BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { workflow.BuiltinReleasePublicKey = origPub })

	fakeSHA := strings.Repeat("a", 64)
	payload := "ZTEPLUS-MANIFEST-V1\nversion=1.2.0\nbuild=abc1234\npublished_at=2026-12-18T00:00:00Z\nurl=https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz\nsha256=" + fakeSHA + "\nsize=1024\n"
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	manifestJSON, _ := json.Marshal(map[string]any{
		"version":            "1.2.0",
		"build":              "abc1234",
		"published_at":       "2026-12-18T00:00:00Z",
		"url":                "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz",
		"sha256":             fakeSHA,
		"size":               1024,
		"manifest_signature": sig,
	})

	srv := newServer("test-token-extras")
	srv.version = "1.0.0"
	srv.baseWorkDir = workDir
	srv.gatewayProbe = func() GatewayInfo {
		return GatewayInfo{Detected: "192.168.31.1", Source: "default_route", Candidates: []string{"192.168.31.1", "192.168.5.1"}}
	}
	srv.setConfig(serverConfig{
		Host:       "192.168.5.1",
		SSHKeyPath: keyPath,
		MirrorMode: "auto",
	})
	srv.setLastInspect(&workflow.InspectResult{
		Host:     "192.168.5.1",
		Model:    "BE5100",
		Firmware: "V1.0.0.4B8.8000",
		WebOK:    true,
		SSH:      workflow.SSHSection{Open: true, Authenticated: true, User: "Z500_w9bZ"},
		ZTEPlus:  workflow.PluginFact{Installed: true, ConsoleOpen: true, Version: "1.0.0"},
	})
	srv.deps = workflow.Deps{
		OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
			return fakeShell, nil
		},
		DownloadArtifact: func(_ context.Context, rawURL, _ string) ([]byte, error) {
			if strings.HasPrefix(rawURL, "https://github.com/") {
				return nil, fmt.Errorf("simulated direct timeout")
			}
			// Succeed on first mirror fallback.
			return manifestJSON, nil
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": "test-token-extras"}

	// 1) Status exposes gateway & mirror_defaults.
	rec := do(t, h, http.MethodGet, "/api/status", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"192.168.31.1"`) || !strings.Contains(rec.Body.String(), "gh-proxy.org") {
		t.Fatalf("status missing gateway or mirror_defaults: %s", rec.Body.String())
	}

	// 2) Diagnostics JSON + Markdown download.
	rec = do(t, h, http.MethodGet, "/api/diagnostics", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "V1.0.0.4B8.8000") {
		t.Fatalf("diagnostics failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodGet, "/api/diagnostics?download=1", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "zteplus-diagnostics-") {
		t.Fatalf("diagnostics download failed: %d", rec.Code)
	}

	// 3) SSH authorized keys list & revoke non-active key & refuse active key.
	rec = do(t, h, http.MethodGet, "/api/ssh/keys", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), kp2.Fingerprint) || !strings.Contains(rec.Body.String(), "IdentitiesOnly=yes") {
		t.Fatalf("ssh keys list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/ssh/keys/remove", strings.NewReader(`{"fingerprint":"`+kp1.Fingerprint+`"}`), hdrs)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when removing active key, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/ssh/keys/remove", strings.NewReader(`{"fingerprint":"`+kp2.Fingerprint+`"}`), hdrs)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), kp2.Fingerprint) {
		t.Fatalf("remove non-active key failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4) Update check via mirror fallback + Ed25519 signature verification.
	rec = do(t, h, http.MethodGet, "/api/updates/check", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("updates check HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var updResp struct {
		OK   bool                       `json:"ok"`
		Data workflow.UpdateCheckResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updResp); err != nil || !updResp.OK {
		t.Fatalf("updates check parse failed: %v body=%s", err, rec.Body.String())
	}
	if !updResp.Data.ToolUpdateAvailable || !updResp.Data.RouterUpdateAvailable || updResp.Data.LatestVersion != "1.2.0" {
		t.Fatalf("unexpected update result: %+v", updResp.Data)
	}

	// 5) Migration bundle export -> import into another server's workDir.
	rec = do(t, h, http.MethodGet, "/api/migration/export", nil, hdrs)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("migration export failed: %d %s", rec.Code, rec.Body.String())
	}
	exportedZip := rec.Body.Bytes()

	dstWork := t.TempDir()
	srv2 := newServer("test-token-2")
	srv2.baseWorkDir = dstWork
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "zteplus-migration.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(fw, bytes.NewReader(exportedZip)); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/migration/import", &body)
	req.Host = "127.0.0.1:18080"
	req.Header.Set("X-ZTEPlus-Token", "test-token-2")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec2 := httptest.NewRecorder()
	srv2.routes().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "20260417-120000-stock") {
		t.Fatalf("migration import failed: %d %s", rec2.Code, rec2.Body.String())
	}
}
