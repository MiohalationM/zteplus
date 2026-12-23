package server_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDNSAPIRequiresSession(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/dns"},
		{http.MethodPatch, "/api/v1/dns"},
		{http.MethodPost, "/api/v1/dns/probe"},
		{http.MethodPost, "/api/v1/dns/cache/clear"},
	} {
		resp, out, _ := c.do(tc.method, tc.path, map[string]any{}, true)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated=%d", tc.method, tc.path, resp.StatusCode)
		}
		if out["error"] != "unauthorized" {
			t.Fatalf("%s %s body=%v", tc.method, tc.path, out)
		}
	}
}

func TestDNSMutationsRequireCSRFAndSameOrigin(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	// Missing CSRF header.
	req, err := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/dns", strings.NewReader(`{"strategy":"race"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF accepted: %d", resp.StatusCode)
	}
	// Cross-origin with a valid CSRF token.
	req, err = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/dns/cache/clear", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CSRF-Token", c.csrf)
	req.Header.Set("Origin", "http://evil.example")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err = c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin accepted: %d", resp.StatusCode)
	}
}

func TestDNSGetReturnsConfigPresetsAndCache(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /dns=%d %s", resp.StatusCode, raw)
	}
	cfg, ok := out["config"].(map[string]any)
	if !ok {
		t.Fatalf("config missing: %s", raw)
	}
	for _, key := range []string{"strategy", "upstreams", "stock_fallback", "cache_enabled", "cache_size", "min_ttl", "max_ttl", "anti_pollution", "anti_dot", "quic_reject"} {
		if _, ok := cfg[key]; !ok {
			t.Fatalf("config.%s missing: %s", key, raw)
		}
	}
	if cfg["strategy"] != "fastest" || cfg["stock_fallback"] != true || cfg["cache_enabled"] != true {
		t.Fatalf("config defaults=%v", cfg)
	}
	presets, ok := out["presets"].([]any)
	if !ok || len(presets) != 25 {
		t.Fatalf("presets=%d, want 25", len(presets))
	}
	firstPreset := presets[0].(map[string]any)
	for _, key := range []string{"protocol", "group", "provider", "tags"} {
		if _, ok := firstPreset[key]; !ok {
			t.Fatalf("preset.%s missing: %v", key, firstPreset)
		}
	}
	if out["proxy_ready"] != false {
		t.Fatalf("proxy_ready=%v, want false", out["proxy_ready"])
	}
	if out["proxy_mode"] != "bypass" {
		t.Fatalf("proxy_mode=%v, want bypass", out["proxy_mode"])
	}
	if out["active_scope"] != "local_resolver" {
		t.Fatalf("active_scope=%v, want local_resolver", out["active_scope"])
	}
	cache, ok := out["cache"].(map[string]any)
	if !ok {
		t.Fatalf("cache missing: %s", raw)
	}
	for _, key := range []string{"entries", "capacity", "hits", "misses", "hit_rate"} {
		if _, ok := cache[key]; !ok {
			t.Fatalf("cache.%s missing: %s", key, raw)
		}
	}
	if _, ok := out["upstreams_health"]; !ok {
		t.Fatalf("upstreams_health missing: %s", raw)
	}
	if out["effective_stock"] == "" {
		t.Fatalf("effective_stock missing: %s", raw)
	}
}

func TestDNSPatchUpdatesConfig(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	body := map[string]any{
		"strategy":       "race",
		"stock_fallback": true,
		"cache_enabled":  true,
		"cache_size":     1024,
		"min_ttl":        20,
		"max_ttl":        300,
		"anti_pollution": false,
		"anti_dot":       true,
		"quic_reject":    false,
		"upstreams": []map[string]any{
			{"id": "alidns-doh", "name": "阿里 DNS (DoH)", "address": "https://223.5.5.5/dns-query", "role": "domestic", "enabled": true},
			{"id": "dnspod-doh", "name": "腾讯 DNSPod (DoH)", "address": "https://1.12.12.12/dns-query", "role": "domestic", "enabled": true},
			{"id": "cf-doh", "name": "Cloudflare (DoH)", "address": "https://1.1.1.1/dns-query", "role": "overseas", "enabled": false},
		},
	}
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/dns", body, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PATCH /dns=%d %s", resp.StatusCode, raw)
	}
	cfg := out["config"].(map[string]any)
	if cfg["strategy"] != "race" || cfg["cache_size"] != float64(1024) {
		t.Fatalf("config not applied: %v", cfg)
	}
	if cfg["anti_dot"] != true || cfg["quic_reject"] != false {
		t.Fatalf("dataplane switches not applied: %v", cfg)
	}
	ups := cfg["upstreams"].([]any)
	if len(ups) != 3 {
		t.Fatalf("upstreams=%v", ups)
	}
	// The mock backend must keep the change for a later GET.
	resp, out, _ = c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if resp.StatusCode != 200 || out["config"].(map[string]any)["strategy"] != "race" {
		t.Fatal("PATCH was not persisted")
	}
	_ = be
}

func TestDNSPatchRejectsInvalidUpstream(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	body := map[string]any{
		"upstreams": []map[string]any{
			{"id": "bad", "name": "bad", "address": "http://1.1.1.1/dns-query", "role": "domestic", "enabled": true},
		},
	}
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/dns", body, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid upstream accepted: %d %s", resp.StatusCode, raw)
	}
	if out["error"] != "invalid_dns" {
		t.Fatalf("error=%v", out["error"])
	}
}

func TestDNSProbeEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	body := map[string]any{
		"upstreams": []map[string]any{
			{"id": "alidns-doh", "name": "阿里", "address": "https://223.5.5.5/dns-query", "role": "domestic"},
			{"id": "cf-doh", "name": "CF", "address": "https://1.1.1.1/dns-query", "role": "overseas"},
		},
	}
	resp, out, raw := c.do(http.MethodPost, "/api/v1/dns/probe", body, true)
	if resp.StatusCode != 200 {
		t.Fatalf("probe=%d %s", resp.StatusCode, raw)
	}
	results, ok := out["results"].([]any)
	if !ok || len(results) == 0 {
		t.Fatalf("results=%v", out["results"])
	}
	first := results[0].(map[string]any)
	for _, key := range []string{"address", "ok", "rtt_ms"} {
		if _, ok := first[key]; !ok {
			t.Fatalf("probe.%s missing: %s", key, raw)
		}
	}
	if _, ok := out["recommended_domestic"]; !ok {
		t.Fatalf("recommended_domestic missing: %s", raw)
	}
	if _, ok := out["recommended_overseas"]; !ok {
		t.Fatalf("recommended_overseas missing: %s", raw)
	}
	if out["proxy_ready"] != false {
		t.Fatalf("proxy_ready=%v, want false", out["proxy_ready"])
	}

	// Default empty-body probe includes all 25 external presets and excludes local stock.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/dns/probe", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("default probe=%d %s", resp.StatusCode, raw)
	}
	results = out["results"].([]any)
	if len(results) != 25 {
		t.Fatalf("default probe results=%d, want 25 external presets (no local stock)", len(results))
	}
	var sawDomEnc, sawDomUDP bool
	for _, item := range results {
		e := item.(map[string]any)
		if e["id"] == "stock" || e["stock"] == true || e["address"] == "192.168.5.1:53" {
			t.Fatalf("local stock unexpectedly included in default probe: %v", e)
		}
		if e["group"] == "domestic_encrypted" && e["ok"] == true {
			sawDomEnc = true
		}
		if e["group"] == "domestic_udp" && e["ok"] == true {
			sawDomUDP = true
		}
		if e["role"] == "overseas" {
			t.Fatalf("overseas preset unexpectedly included in default probe: %v", e)
		}
	}
	if !sawDomEnc || !sawDomUDP {
		t.Fatalf("sawDomEnc=%v sawDomUDP=%v", sawDomEnc, sawDomUDP)
	}
	for _, rec := range out["recommended_domestic"].([]any) {
		if rec == "stock" {
			t.Fatalf("recommended_domestic should exclude stock: %v", out["recommended_domestic"])
		}
	}
	udpRecs, ok := out["recommended_domestic_udp"].([]any)
	if !ok || len(udpRecs) == 0 {
		t.Fatalf("recommended_domestic_udp missing or empty: %s", raw)
	}
	for _, rec := range udpRecs {
		if rec == "stock" {
			t.Fatalf("recommended_domestic_udp must exclude stock: %v", udpRecs)
		}
	}
}

func TestDNSNoProxySkipsOverseasProbe(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /dns=%d %s", resp.StatusCode, raw)
	}
	if out["proxy_ready"] != false || out["proxy_mode"] != "bypass" || out["active_scope"] != "local_resolver" {
		t.Fatalf("bypass dns status=%s", raw)
	}
	// Explicit overseas upstream is skipped cleanly when no proxy is configured.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/dns/probe", map[string]any{
		"upstreams": []map[string]any{
			{"id": "cf-doh", "name": "Cloudflare (DoH)", "address": "https://1.1.1.1/dns-query", "role": "overseas"},
		},
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("bypass probe=%d %s", resp.StatusCode, raw)
	}
	if out["proxy_ready"] != false {
		t.Fatalf("bypass probe proxy_ready=%v", out["proxy_ready"])
	}
	var sawSkipped int
	for _, item := range out["results"].([]any) {
		e := item.(map[string]any)
		if e["role"] == "overseas" {
			if e["ok"] != false || e["skipped"] != true || e["via_proxy"] != true {
				t.Fatalf("expected skipped overseas entry, got %v", e)
			}
			sawSkipped++
		}
	}
	if sawSkipped != 1 {
		t.Fatalf("sawSkipped=%d, want 1", sawSkipped)
	}
	if recs := out["recommended_overseas"].([]any); len(recs) != 0 {
		t.Fatalf("recommended_overseas=%v, want empty", recs)
	}
}

func TestDNSProbeRejectsSSRF(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	body := map[string]any{
		"upstreams": []map[string]any{
			{"id": "lan", "name": "LAN", "address": "https://192.168.5.1/dns-query", "role": "domestic"},
		},
	}
	resp, out, raw := c.do(http.MethodPost, "/api/v1/dns/probe", body, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("SSRF probe accepted: %d %s", resp.StatusCode, raw)
	}
	if out["error"] != "probe_failed" {
		t.Fatalf("error=%v", out["error"])
	}
}

func TestDNSCacheClearEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("cache clear=%d %s", resp.StatusCode, raw)
	}
	if out["ok"] != true {
		t.Fatalf("ok=%v", out["ok"])
	}
	if _, ok := out["cleared"]; !ok {
		t.Fatalf("cleared missing: %s", raw)
	}
}

func TestDNSResponseShapeIsJSON(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, _, raw := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("content-type=%q", ct)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}

func TestDNSAutoProbePatchAndAdblockFeedMetaAPI(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	// 1. PATCH /api/v1/dns auto_probe_hours & auto_apply, and verify setting hours=0 resets auto_apply=false.
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/dns", map[string]any{
		"auto_probe_hours": 12,
		"auto_apply":       true,
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PATCH auto_probe=%d %s", resp.StatusCode, raw)
	}
	cfg := out["config"].(map[string]any)
	if cfg["auto_probe_hours"] != float64(12) || cfg["auto_apply"] != true {
		t.Fatalf("auto_probe config mismatch: %v", cfg)
	}
	if out["next_auto_probe_at"] == nil || out["next_auto_probe_at"] == "" {
		t.Fatalf("next_auto_probe_at missing: %s", raw)
	}
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/dns", map[string]any{
		"auto_probe_hours": 0,
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PATCH auto_probe off=%d %s", resp.StatusCode, raw)
	}
	cfg = out["config"].(map[string]any)
	if cfg["auto_probe_hours"] != float64(0) || cfg["auto_apply"] != false {
		t.Fatalf("disabling auto_probe_hours did not reset auto_apply=false: %v", cfg)
	}

	// 2. GET /api/v1/feeds/adblock returns 17 presets, 16 slots, and meta with 3 bundles.
	resp, out, raw = c.do(http.MethodGet, "/api/v1/feeds/adblock", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET feeds/adblock=%d %s", resp.StatusCode, raw)
	}
	presets, ok := out["presets"].([]any)
	if !ok || len(presets) != 17 {
		t.Fatalf("ad presets=%d, want 17", len(presets))
	}
	sources, ok := out["sources"].(map[string]any)
	if !ok || len(sources) != 16 {
		t.Fatalf("ad sources=%d, want 16", len(sources))
	}
	meta, ok := out["meta"].(map[string]any)
	if !ok {
		t.Fatalf("meta missing: %s", raw)
	}
	if meta["max_lists"] != float64(16) || meta["max_rules"] != float64(800000) || meta["auto_refresh"] != true || meta["refresh_hours"] != float64(24) {
		t.Fatalf("unexpected ad meta: %v", meta)
	}
	bundles, ok := meta["bundles"].([]any)
	if !ok || len(bundles) != 3 {
		t.Fatalf("bundles=%v, want 3", meta["bundles"])
	}

	// 3. Batch install + unified settings + refresh_all via HTTP API.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/feeds/adblock", map[string]any{
		"action":  "install_batch",
		"presets": []string{"awavenue", "anti_ad"},
	}, true)
	if resp.StatusCode != 200 || out["online"] != true {
		t.Fatalf("install_batch=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/feeds/adblock", map[string]any{
		"action":       "settings",
		"auto_refresh": false,
	}, true)
	if resp.StatusCode != 200 || out["online"] != true {
		t.Fatalf("settings auto_refresh=false: %d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/feeds/adblock", map[string]any{
		"action": "refresh_all",
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("refresh_all=%d %s", resp.StatusCode, raw)
	}
}
