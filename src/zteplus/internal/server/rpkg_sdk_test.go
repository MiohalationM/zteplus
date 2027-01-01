package server_test

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRPKGSDKEndpoints(t *testing.T) {
	_, _, ts := testServer(t, true)
	c := newClient(t, ts)

	cases := []struct {
		path     string
		wantType string
		mustHave []string
	}{
		{
			path:     "/api/v1/rpkg-sdk/theme.css",
			wantType: "text/css; charset=utf-8",
			mustHave: []string{
				`data-theme="dark"`,
				`prefers-color-scheme: dark`,
				`data-embedded="1"`,
				"--bg:",
				"--panel:",
				"--shadow-card:",
				"data-zp-follow",
				"--zp-primary",
			},
		},
		{
			path:     "/api/v1/rpkg-sdk/bridge.js",
			wantType: "application/javascript; charset=utf-8",
			mustHave: []string{
				"zteplus-rpkg-height",
				"zteplus-rpkg-toast",
				"dataset.embedded",
				"zpSkin",
				"--zp-",
				"data-accent",
				"ZTEPlusSDK",
				"apiBase",
				"syncHeight",
				"context",
				"toast",
			},
		},
	}

	for _, tc := range cases {
		// Unauthenticated requests must be rejected.
		resp, _, _ := c.do(http.MethodGet, tc.path, nil, false)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s: got %d, want 401", tc.path, resp.StatusCode)
		}
	}

	c.login()

	for _, tc := range cases {
		resp, _, raw := c.do(http.MethodGet, tc.path, nil, false)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("authenticated GET %s: got %d, want 200", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.wantType {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.path, got, tc.wantType)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", tc.path, got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "private, max-age=300" {
			t.Fatalf("GET %s Cache-Control = %q, want private, max-age=300", tc.path, got)
		}
		body := string(raw)
		if strings.TrimSpace(body) == "" {
			t.Fatalf("GET %s returned empty body", tc.path)
		}
		if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
			t.Fatalf("GET %s must not contain external URLs", tc.path)
		}
		for _, needle := range tc.mustHave {
			if !strings.Contains(body, needle) {
				t.Fatalf("GET %s missing %q", tc.path, needle)
			}
		}
	}

	// Authenticated GET /api/v1/rpkg-sdk/context returns cross-vendor runtime context.
	resp, bodyMap, _ := c.do(http.MethodGet, "/api/v1/rpkg-sdk/context", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/rpkg-sdk/context status=%d want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("context Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if br, _ := bodyMap["lan_bridge"].(string); br == "" {
		t.Fatalf("expected non-empty lan_bridge in sdk context: %+v", bodyMap)
	}
}

func TestRPKGSDKAssetParityWithCmdRPKG(t *testing.T) {
	for _, name := range []string{"rpkg-theme.css", "rpkg-bridge.js"} {
		serverBytes, err := os.ReadFile(filepath.Join("assets", name))
		if err != nil {
			t.Fatalf("read server asset %s: %v", name, err)
		}
		cliBytes, err := os.ReadFile(filepath.Join("..", "..", "cmd", "rpkg", "assets", name))
		if err != nil {
			t.Fatalf("read cmd/rpkg asset %s: %v", name, err)
		}
		if !bytes.Equal(serverBytes, cliBytes) {
			t.Fatalf("SDK asset %s diverged between internal/server/assets and cmd/rpkg/assets", name)
		}
	}
}
