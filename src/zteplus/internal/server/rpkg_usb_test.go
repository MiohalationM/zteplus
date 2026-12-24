package server_test

import (
	"net/http"
	"testing"
)

func TestRPKGUSBAndBackupPluginRecipeEndpoints(t *testing.T) {
	_, _, ts := testServer(t, true)
	c := newClient(t, ts)

	// Unauthenticated requests are rejected.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/rpkg/usb"},
		{http.MethodPost, "/api/v1/rpkg/usb/bind"},
		{http.MethodPost, "/api/v1/rpkg/usb/eject"},
		{http.MethodPost, "/api/v1/rpkg/usb/unbind"},
		{http.MethodGet, "/api/v1/system/backup/plugin-recipes"},
		{http.MethodDelete, "/api/v1/system/backup/plugin-recipes"},
	} {
		resp, _, _ := c.do(ep.method, ep.path, nil, ep.method != http.MethodGet)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
	}

	c.login()

	// GET /api/v1/rpkg/usb returns valid beta JSON structure.
	resp, body, _ := c.do(http.MethodGet, "/api/v1/rpkg/usb", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/rpkg/usb = %d, want 200", resp.StatusCode)
	}
	if beta, _ := body["beta"].(bool); !beta {
		t.Fatalf("expected beta=true in USB status, got %+v", body)
	}

	// GET /api/v1/system/backup/plugin-recipes returns empty list initially.
	resp, body, _ = c.do(http.MethodGet, "/api/v1/system/backup/plugin-recipes", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/system/backup/plugin-recipes = %d, want 200", resp.StatusCode)
	}
	if _, ok := body["recipes"]; !ok {
		t.Fatalf("missing recipes key in response: %+v", body)
	}

	// DELETE /api/v1/system/backup/plugin-recipes succeeds idempotently.
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/system/backup/plugin-recipes", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/v1/system/backup/plugin-recipes = %d, want 200", resp.StatusCode)
	}

	// Invalid storage query parameter on /api/v1/rpkg/install is rejected cleanly.
	resp, _, _ = c.do(http.MethodPost, "/api/v1/rpkg/install?storage=nfs", nil, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/rpkg/install?storage=nfs = %d, want 400", resp.StatusCode)
	}
}
