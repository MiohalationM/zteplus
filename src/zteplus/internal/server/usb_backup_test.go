package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/usbstore"
)

type usbBackupMockBackend struct {
	*devmock.Backend
	status     server.USBBackupStatus
	statusErr  error
	syncItem   server.USBBackupEntry
	syncErr    error
	syncSecret []bool
	files      map[string][]byte
	readErr    error
	deleteErr  error
}

func (m *usbBackupMockBackend) USBBackupStatus() (server.USBBackupStatus, error) {
	if m.statusErr != nil {
		return server.USBBackupStatus{}, m.statusErr
	}
	return m.status, nil
}

func (m *usbBackupMockBackend) ListUSBBackups() ([]server.USBBackupEntry, error) {
	if m.statusErr != nil {
		return nil, m.statusErr
	}
	if !m.status.Available {
		return nil, rpkghost.ErrUSBUnavailable
	}
	return m.status.Items, nil
}

func (m *usbBackupMockBackend) SyncBackupToUSB(_ context.Context, includeSecrets bool) (server.USBBackupEntry, error) {
	m.syncSecret = append(m.syncSecret, includeSecrets)
	if includeSecrets {
		return server.USBBackupEntry{}, server.ErrUSBBackupSecretsUnsupported
	}
	if m.syncErr != nil {
		return server.USBBackupEntry{}, m.syncErr
	}
	m.status.Items = append([]server.USBBackupEntry{m.syncItem}, m.status.Items...)
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	m.files[m.syncItem.Name] = []byte(`{"Created":"2026-12-25T13:30:00Z"}`)
	return m.syncItem, nil
}

func (m *usbBackupMockBackend) ReadUSBBackup(name string) ([]byte, error) {
	if !server.ValidUSBBackupName(name) {
		return nil, server.ErrUSBBackupInvalidName
	}
	if m.readErr != nil {
		return nil, m.readErr
	}
	b, ok := m.files[name]
	if !ok {
		return nil, server.ErrUSBBackupNotFound
	}
	return b, nil
}

func (m *usbBackupMockBackend) DeleteUSBBackup(name string) error {
	if !server.ValidUSBBackupName(name) {
		return server.ErrUSBBackupInvalidName
	}
	if m.deleteErr != nil {
		return m.deleteErr
	}
	if _, ok := m.files[name]; !ok {
		return server.ErrUSBBackupNotFound
	}
	delete(m.files, name)
	next := make([]server.USBBackupEntry, 0, len(m.status.Items))
	for _, it := range m.status.Items {
		if it.Name != name {
			next = append(next, it)
		}
	}
	m.status.Items = next
	return nil
}

func TestUSBBackupEndpointsAuthAndGracefulUnavailable(t *testing.T) {
	_, _, ts := testServer(t, true)
	c := newClient(t, ts)

	// Unauthenticated requests are rejected with 401.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/system/backup/usb"},
		{http.MethodPost, "/api/v1/system/backup/usb"},
		{http.MethodGet, "/api/v1/system/backup/usb/zteplus-backup-20261225-000000.zteplus"},
		{http.MethodDelete, "/api/v1/system/backup/usb/zteplus-backup-20261225-000000.zteplus"},
	} {
		resp, _, _ := c.do(ep.method, ep.path, nil, ep.method != http.MethodGet)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
	}

	c.login()

	// Missing CSRF on mutating endpoints returns 403.
	for _, ep := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/system/backup/usb"},
		{http.MethodDelete, "/api/v1/system/backup/usb/zteplus-backup-20261225-000000.zteplus"},
	} {
		resp, _, _ := c.do(ep.method, ep.path, nil, false)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("missing CSRF %s %s = %d, want 403", ep.method, ep.path, resp.StatusCode)
		}
	}

	// Backend without USB backup capability gracefully returns 200 {available:false, items:[]}.
	resp, body, _ := c.do(http.MethodGet, "/api/v1/system/backup/usb", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/system/backup/usb = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if avail, _ := body["available"].(bool); avail {
		t.Fatalf("expected available=false, got %+v", body)
	}
	if items, ok := body["items"].([]any); !ok || len(items) != 0 {
		t.Fatalf("expected empty items array, got %+v", body)
	}
}

func TestUSBBackupEndpointsLifecycleAndValidation(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}

	mock := &usbBackupMockBackend{
		Backend: base,
		status: server.USBBackupStatus{
			Available:  true,
			MountPoint: "/mnt/usb1_1",
			Items:      []server.USBBackupEntry{},
		},
		syncItem: server.USBBackupEntry{
			Name:      "zteplus-backup-20261225-150000.zteplus",
			SizeBytes: 34,
			ModTime:   "2026-12-25T15:00:00Z",
		},
	}
	s := server.New(mock, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()

	// 1. GET status returns available=true and mount_point.
	resp, body, _ := c.do(http.MethodGet, "/api/v1/system/backup/usb", nil, false)
	if resp.StatusCode != http.StatusOK || body["available"] != true || body["mount_point"] != "/mnt/usb1_1" {
		t.Fatalf("GET status = %d %+v", resp.StatusCode, body)
	}

	// 2. POST with empty body defaults include_secrets=false and returns item + items.
	resp, body, _ = c.do(http.MethodPost, "/api/v1/system/backup/usb", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST sync empty body = %d %+v", resp.StatusCode, body)
	}
	if len(mock.syncSecret) != 1 || mock.syncSecret[0] != false {
		t.Fatalf("syncSecret calls = %+v, want [false]", mock.syncSecret)
	}
	if items, _ := body["items"].([]any); len(items) != 1 {
		t.Fatalf("expected 1 item after sync, got %+v", body)
	}

	// 3. POST with include_secrets=true returns 400 secrets_unsupported.
	resp, body, _ = c.do(http.MethodPost, "/api/v1/system/backup/usb", map[string]any{"include_secrets": true}, true)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "secrets_unsupported" {
		t.Fatalf("POST include_secrets=true = %d %+v", resp.StatusCode, body)
	}

	// 4. GET download returns .zteplus attachment with nosniff.
	resp, _, raw := c.do(http.MethodGet, "/api/v1/system/backup/usb/"+mock.syncItem.Name, nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET download = %d %s", resp.StatusCode, raw)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="zteplus-backup-20261225-150000.zteplus"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Content-Type = %q, want application/octet-stream", ct)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if !strings.Contains(string(raw), `"Created":"2026-12-25T13:30:00Z"`) {
		t.Fatalf("unexpected download body: %s", raw)
	}

	// 5. Invalid names and missing files return 400 / 404.
	for _, bad := range []string{"bad.zteplus", "zteplus-backup-a..b.zteplus", "zteplus-backup-.zteplus", "zteplus-backup-20261225-150000.json"} {
		resp, body, _ = c.do(http.MethodGet, "/api/v1/system/backup/usb/"+bad, nil, false)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_name" {
			t.Fatalf("GET invalid %q = %d %+v", bad, resp.StatusCode, body)
		}
		resp, body, _ = c.do(http.MethodDelete, "/api/v1/system/backup/usb/"+bad, nil, true)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_name" {
			t.Fatalf("DELETE invalid %q = %d %+v", bad, resp.StatusCode, body)
		}
	}
	resp, _, _ = c.do(http.MethodGet, "/api/v1/system/backup/usb/zteplus-backup-missing.zteplus", nil, false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET missing = %d, want 404", resp.StatusCode)
	}

	// 6. Space error maps cleanly to 409 usb_insufficient_space.
	mock.syncErr = usbstore.ErrInsufficientSpace
	resp, body, _ = c.do(http.MethodPost, "/api/v1/system/backup/usb", map[string]any{"include_secrets": false}, true)
	if resp.StatusCode != http.StatusConflict || body["error"] != "usb_insufficient_space" {
		t.Fatalf("POST insufficient space = %d %+v", resp.StatusCode, body)
	}
	mock.syncErr = nil

	// 7. DELETE removes snapshot and returns remaining items=[].
	resp, body, _ = c.do(http.MethodDelete, "/api/v1/system/backup/usb/"+mock.syncItem.Name, nil, true)
	if resp.StatusCode != http.StatusOK || body["ok"] != true {
		t.Fatalf("DELETE = %d %+v", resp.StatusCode, body)
	}
	if items, ok := body["items"].([]any); !ok || len(items) != 0 {
		t.Fatalf("expected empty items after delete, got %+v", body)
	}
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/system/backup/usb/"+mock.syncItem.Name, nil, true)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second DELETE = %d, want 404", resp.StatusCode)
	}

	// 8. Ensure AIToolCount matches the current 32-tool built-in catalog.
	if server.AIToolCount != 32 {
		t.Fatalf("AIToolCount = %d, want 32", server.AIToolCount)
	}
}
