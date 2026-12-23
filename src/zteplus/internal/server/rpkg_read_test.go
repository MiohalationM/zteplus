package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

func TestMCPPluginProjectionOmitsSecretsAndConfig(t *testing.T) {
	inv := rpkghost.Inventory{
		Available: true,
		Items: []rpkghost.Item{
			{
				ID:              "demo-svc",
				SignatureStatus: rpkg.SigUnsigned,
				State:           "running",
				Running:         true,
				Autostart:       true,
				RSSBytes:        4096,
				CgroupActive:    true,
				CrashCount:      2,
				LastError:       "bind: address already in use",
				Manifest: rpkg.Manifest{
					ID:          "demo-svc",
					Name:        "Demo",
					Version:     "1.0.0",
					Arch:        "arm64",
					Kind:        "service",
					CPUAffinity: "non_cpu0",
				},
				NetworkStatus: rpkghost.NetworkStatus{
					DNSActive:      true,
					DNSAnswered:    42,
					DNSFallback:    3,
					RedirectActive: true,
					RedirectChain:  "ZTEPLUS_PLG_DEMO",
					IPv6NAT:        true,
				},
				Config:      map[string]any{"secret": "private-value"},
				ConfigFiles: map[string]string{"config.yaml": "password: private-password"},
				ETag:        "private-etag",
			},
		},
	}
	b, err := json.Marshal(pluginReadView(inv))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("private")) || !bytes.Contains(b, []byte(`"demo-svc"`)) {
		t.Fatalf("unexpected MCP projection: %s", b)
	}
	var decoded struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(b, &decoded); err != nil || len(decoded.Items) != 1 {
		t.Fatalf("decode projection: err=%v raw=%s", err, b)
	}
	it := decoded.Items[0]
	for k, want := range map[string]any{
		"dns_answered":   float64(42),
		"dns_fallback":   float64(3),
		"redirect_chain": "ZTEPLUS_PLG_DEMO",
		"ipv6_nat":       true,
		"cgroup_active":  true,
		"cpu_affinity":   "non_cpu0",
		"crash_count":    float64(2),
		"last_error":     "bind: address already in use",
	} {
		if it[k] != want {
			t.Fatalf("field %s=%v want %v (raw=%s)", k, it[k], want, b)
		}
	}
}

func TestMCPPluginProjectionSanitizesLastError(t *testing.T) {
	rawErr := "hook failed\ntoken=tok-secret-99 Bearer bearer-secret-88 https://user:urlpass-77@example.invalid/api " + strings.Repeat("中", 90)
	inv := rpkghost.Inventory{
		Available: true,
		Items: []rpkghost.Item{
			{
				ID:        "demo-err",
				State:     "failed",
				LastError: rawErr,
			},
		},
	}
	view := pluginReadView(inv)
	items := view["items"].([]map[string]any)
	got, _ := items[0]["last_error"].(string)
	for _, secret := range []string{"tok-secret-99", "bearer-secret-88", "urlpass-77"} {
		if strings.Contains(got, secret) {
			t.Fatalf("last_error leaked %q: %q", secret, got)
		}
	}
	if strings.ContainsAny(got, "\r\n") || len(got) > 200 || !strings.HasSuffix(got, "…") {
		t.Fatalf("last_error not sanitized/capped (%d bytes): %q", len(got), got)
	}
}
