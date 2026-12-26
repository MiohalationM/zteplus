package server_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"zteplus/internal/mcp"
	"zteplus/internal/server"
)

// Simulate a human changing one checkbox at a time on an isolated router.
func TestManualToolSelectionMatchesMCP(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	token := enableAI(t, c)
	res, _, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": true}, true)
	if res.StatusCode != http.StatusOK {
		t.Fatal("stock opt-in failed")
	}
	res, _, _ = c.do(http.MethodPost, "/api/v1/ai/stock-web/verify", map[string]any{"password": "ok", "enable": true}, true)
	if res.StatusCode != http.StatusOK {
		t.Fatal("stock web opt-in failed")
	}
	catalog := server.AIToolCatalog()
	list := func(t *testing.T) map[string]bool {
		t.Helper()
		resp, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", token, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
		var out struct {
			Result mcp.ListToolsResult `json:"result"`
		}
		if resp.StatusCode != 200 || json.Unmarshal(raw, &out) != nil {
			t.Fatal("tools/list failed")
		}
		names := map[string]bool{}
		for _, tool := range out.Result.Tools {
			names[tool.Name] = true
		}
		return names
	}
	for _, item := range catalog {
		t.Run(item.Name, func(t *testing.T) {
			resp, admin, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"disabled_tools": []string{item.Name}}, true)
			names := list(t)
			if resp.StatusCode != 200 || admin["enabled_tool_count"] != float64(len(catalog)-1) || len(names) != len(catalog)-1 || names[item.Name] {
				t.Fatal("disabled tool disagrees with MCP list")
			}
			before := be.AIStatus().WriteCalls
			code, _, failed, _ := mcpCallTool(t, ts, token, item.Name, nil)
			if code != 200 || !failed || be.AIStatus().WriteCalls != before {
				t.Fatal("disabled operation not rejected cleanly")
			}
			resp, admin, _ = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"disabled_tools": []string{}}, true)
			names = list(t)
			if resp.StatusCode != 200 || admin["enabled_tool_count"] != float64(len(catalog)) || len(names) != len(catalog) || !names[item.Name] {
				t.Fatal("re-enabled tool missing")
			}
		})
	}
}

func TestManualDomainBatchAndMCPPreviewAgree(t *testing.T) {
	for _, from := range []string{"whitelist", "blacklist"} {
		t.Run(from, func(t *testing.T) {
			_, _, ts := testServer(t, false)
			c := newClient(t, ts)
			c.login()
			tok := enableAI(t, c)
			to := "whitelist"
			if from == to {
				to = "blacklist"
			}
			path := "/api/v1/adblock/" + from
			first, second := from+".example", "other-"+from+".example"
			lookup := func(domain string) map[string]any {
				_, out, failed, _ := mcpCallTool(t, ts, tok, "adblock_lookup", map[string]any{"domain": domain})
				if failed {
					t.Fatal("cannot read back manual rule")
				}
				return out
			}
			post := func(domains ...string) int {
				resp, _, _ := c.do(http.MethodPost, path, map[string]any{"domains": domains}, true)
				return resp.StatusCode
			}
			if post(first, "invalid domain") != http.StatusBadRequest || lookup(first)["in_"+from] != false {
				t.Fatal("invalid manual batch changed the first rule")
			}
			for _, empty := range []string{"", "   "} {
				params := map[string]any{"domain": empty, "domains": []string{first}}
				r, _, _ := c.do(http.MethodPost, path, params, true)
				if r.StatusCode != http.StatusBadRequest || lookup(first)["in_"+from] != false {
					t.Error("blank domain field was ignored in a manual batch")
				}
				params["action"] = from + "_add"
				params["domains"] = []string{second}
				_, _, rejected, _ := mcpCallTool(t, ts, tok, "adblock_control", params)
				if !rejected || lookup(second)["in_"+from] != false {
					t.Error("blank domain field was ignored in an MCP batch")
				}
			}
			if post(first, second, first+".") != http.StatusOK || lookup(first)["in_"+from] != true || lookup(second)["in_"+from] != true {
				t.Fatal("valid manual batch did not reach MCP")
			}
			for _, merge := range []bool{false, true} {
				_, out, failed, _ := mcpCallTool(t, ts, tok, "config_push", map[string]any{
					"merge": merge, "adblock": map[string]any{to: []string{first, first + "."}},
				})
				changes, _ := out["changes"].([]any)
				if failed || out["valid"] != true || !slices.Contains(changes, any("adblock."+from+": +0 -1")) ||
					!slices.Contains(changes, any("adblock."+to+": +1 -0")) {
					t.Errorf("merge=%t: preview must show both sides of move: %v", merge, changes)
				}
				if lookup(first)["in_"+from] != true {
					t.Fatal("preview changed rule")
				}
			}
			_, _, failed, _ := mcpCallTool(t, ts, tok, "config_push", map[string]any{
				"dry_run": false, "adblock": map[string]any{to: []string{first}},
			})
			got := lookup(first)
			if failed || got["in_"+from] != false || got["in_"+to] != true || lookup(second)["in_"+from] != true {
				t.Fatal("applied move differs from preview")
			}
		})
	}
}

func TestRejectedManualPermissionPatchLeavesCurrentGrantsIntact(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	enableAI(t, c)
	before := be.AIStatus()
	resp, _, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{
		"allow_write": false, "allow_stock_tuning": true,
	}, true)
	after := be.AIStatus()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("contradictory grants returned %d", resp.StatusCode)
	}
	if before.AllowWrite != after.AllowWrite || before.AllowStockTuning != after.AllowStockTuning || before.EnabledToolCount != after.EnabledToolCount {
		t.Errorf("rejected change altered permissions: %d -> %d tools", before.EnabledToolCount, after.EnabledToolCount)
	}
}

func TestMCPClearCacheReportsPostChangeState(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	cacheEntries := func() float64 {
		t.Helper()
		resp, data, _ := c.do(http.MethodGet, "/api/v1/dns", nil, false)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET dns: %d", resp.StatusCode)
		}
		return data["cache"].(map[string]any)["entries"].(float64)
	}
	before := cacheEntries()
	if before == 0 {
		t.Fatal("expected a populated test cache")
	}
	_, out, failed, _ := mcpCallTool(t, ts, tok, "dns_update", map[string]any{"clear_cache": true})
	if failed || out["cache_cleared"] != before {
		t.Fatalf("expected %v entries cleared, got %v", before, out["cache_cleared"])
	}
	reported := out["dns"].(map[string]any)["cache"].(map[string]any)["entries"]
	if actual := cacheEntries(); actual != 0 || reported != actual {
		t.Fatalf("after clearing %v entries: MCP=%v, manual=%v", before, reported, actual)
	}
}

func TestMCPWriteAndManualReadback(t *testing.T) {
	type input = map[string]any
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	resp, _, _ := c.do(http.MethodPatch, "/api/v1/ai", input{"allow_stock_tuning": true}, true)
	if resp.StatusCode != 200 {
		t.Fatal("enable stock tuning")
	}
	call := func(t *testing.T, name string, args input) input {
		t.Helper()
		code, out, isErr, raw := mcpCallTool(t, ts, tok, name, args)
		if isErr || code != 200 {
			t.Fatalf("%s failed: %s", name, raw)
		}
		return out
	}
	read := func(t *testing.T, path string) input {
		t.Helper()
		r, out, _ := c.do(http.MethodGet, "/api/v1/"+path, nil, false)
		if r.StatusCode != 200 {
			t.Fatalf("read %s: %d", path, r.StatusCode)
		}
		return out
	}
	t.Run("dns_update", func(t *testing.T) {
		call(t, "dns_update", input{"strategy": "failover", "cache_enabled": false})
		cfg := read(t, "dns")["config"].(input)
		if cfg["strategy"] != "failover" || cfg["cache_enabled"] != false {
			t.Fatal("DNS setting not applied")
		}
		r, _, _ := c.do(http.MethodPatch, "/api/v1/dns", input{"strategy": "fastest"}, true)
		if r.StatusCode != 200 || call(t, "dns_status", nil)["config"].(input)["strategy"] != "fastest" {
			t.Fatal("manual DNS change not visible")
		}
	})
	t.Run("adblock_control", func(t *testing.T) {
		call(t, "adblock_control", input{"action": "blacklist_add", "domain": "audit.example"})
		r, out, _ := c.do(http.MethodPost, "/api/v1/feeds/adblock", input{"action": "lookup", "domain": "audit.example"}, true)
		if r.StatusCode != 200 || out["decision"] != "blocked" && out["decision"] != "blacklisted" {
			t.Fatalf("lookup after add: %v", out["decision"])
		}
		r, _, _ = c.do(http.MethodDelete, "/api/v1/adblock/blacklist/audit.example", nil, true)
		if r.StatusCode != 200 || call(t, "adblock_lookup", input{"domain": "audit.example"})["in_blacklist"] != false {
			t.Fatal("manual removal not visible")
		}
	})
	t.Run("device_update", func(t *testing.T) {
		call(t, "device_update", input{"ip": "192.168.5.14", "alias": "desk-audit"})
		for _, dev := range read(t, "devices")["devices"].([]any) {
			if dev.(input)["alias"] == "desk-audit" {
				return
			}
		}
		t.Fatal("alias not visible")
	})
	t.Run("utilities_manage", func(t *testing.T) {
		call(t, "utilities_manage", input{"action": "sidestore_set", "enabled": true})
		if read(t, "sidestore")["enabled"] != true {
			t.Fatal("SideStore state not visible")
		}
	})
	t.Run("config_push", func(t *testing.T) {
		// This subtest can also be run independently of utilities_manage.
		if resp, _, _ := c.do(http.MethodPatch, "/api/v1/sidestore", input{"enabled": true}, true); resp.StatusCode != http.StatusOK {
			t.Fatal("could not prepare manual setting")
		}
		before := be.AIStatus().WriteCalls
		patch := input{"sidestore": input{"enabled": false}}
		if call(t, "config_push", patch)["dry_run"] != true || read(t, "sidestore")["enabled"] != true || be.AIStatus().WriteCalls != before {
			t.Fatal("preview modified state")
		}
		patch["dry_run"] = false
		out := call(t, "config_push", patch)
		if out["applied"] != true || read(t, "sidestore")["enabled"] != false || be.AIStatus().WriteCalls != before+1 {
			t.Fatal("apply failed")
		}
	})
	t.Run("conflicting_manual_rules", func(t *testing.T) {
		for _, dry := range []bool{true, false} {
			before := be.AIStatus().WriteCalls
			_, out, failed, _ := mcpCallTool(t, ts, tok, "config_push", input{
				"dry_run": dry,
				"adblock": input{"whitelist": []string{"MiXeD.Example."}, "blacklist": []string{"mixed.example"}},
			})
			// A preview returns a validation report. Applying invalid input must
			// also return a tool error and an explicit applied=false.
			if failed == dry || out["valid"] != false || (!dry && out["applied"] != false) || be.AIStatus().WriteCalls != before {
				t.Errorf("dry_run=%v: conflicting normalized rule accepted or applied", dry)
			}
			got := call(t, "adblock_lookup", input{"domain": "mixed.example"})
			if got["in_whitelist"] != false || got["in_blacklist"] != false {
				t.Error("conflicting request changed a list")
			}
		}
	})
	t.Run("config_backup", func(t *testing.T) {
		out := call(t, "config_backup", input{"action": "create", "name": "audit-test", "pin": true})
		id := out["id"].(string)
		r, pr, _ := c.do(http.MethodPost, "/api/v1/system/snapshots/"+id+"/preview", input{}, true)
		if r.StatusCode != 200 || pr["valid"] != true || pr["snapshot"].(input)["pinned"] != true {
			t.Fatal("manual preview failed")
		}
		r, _, _ = c.do(http.MethodPost, "/api/v1/system/snapshots/"+id+"/pin", input{"pinned": false}, true)
		if r.StatusCode != 200 || call(t, "config_backup", input{"action": "preview", "id": id})["snapshot"].(input)["pinned"] != false {
			t.Fatal("manual unpin not visible")
		}
	})
	for _, tc := range []struct {
		name string
		args input
	}{
		{"stock_runtime_tune", input{"rps_cpus": input{"br0": "3"}}},
		{"stock_wifi_tune", input{"band": "5g", "channel": 149}},
		{"stock_dhcp_leases", input{"action": "upsert", "ip": "192.168.5.184", "mac": "02:00:00:00:00:ab", "name": "audit"}},
		{"stock_port_forward", input{"action": "upsert", "protocol": "TCP", "external_port": 18081, "internal_ip": "192.168.5.184", "internal_port": 18081, "name": "audit"}},
		{"stock_system_prefs", input{"led_enabled": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := be.AIStatus().WriteCalls
			if out := call(t, tc.name, tc.args); out["dry_run"] != true || be.AIStatus().WriteCalls != before {
				t.Fatal("default must preview")
			}
			tc.args["dry_run"] = false
			active := call(t, tc.name, tc.args)
			id, _ := active["transaction_id"].(string)
			if id == "" || active["applied"] != true || be.AIStatus().WriteCalls != before+1 {
				t.Fatalf("expected a pending change; got %v", active)
			}
			st := read(t, "ai/stock-tuning")
			if st["pending"].(input)["transaction_id"] != id {
				t.Fatal("manual transaction mismatch")
			}
			r, rb, _ := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/cancel", input{"transaction_id": id}, true)
			if r.StatusCode != 200 || rb["rolled_back"] != true || read(t, "ai/stock-tuning")["pending"] != nil {
				t.Fatal("manual cancellation failed")
			}
		})
	}
	t.Run("stock_tuning_control", func(t *testing.T) {
		tx := call(t, "stock_system_prefs", input{"led_enabled": false, "dry_run": false})
		id := tx["transaction_id"].(string)
		n := be.AIStatus().WriteCalls
		call(t, "stock_tuning_control", input{"action": "status"})
		if be.AIStatus().WriteCalls != n {
			t.Fatal("status counted as mutation")
		}
		result := call(t, "stock_tuning_control", input{"action": "cancel", "tx_id": id})
		if result["rolled_back"] != true || read(t, "ai/stock-tuning")["pending"] != nil {
			t.Fatal("MCP cancel failed")
		}
	})
}

func TestMCPDNSChangesMatchManualSettings(t *testing.T) {
	type input = map[string]any
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	resp, _, _ := c.do(http.MethodPatch, "/api/v1/dns", input{
		"strategy": "fastest", "stock_fallback": true, "cache_enabled": true,
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("manual DNS setup failed")
	}
	before := be.AIStatus().WriteCalls
	preview := func(patch input) []any {
		t.Helper()
		code, out, failed, raw := mcpCallTool(t, ts, tok, "config_push", input{"dns": patch})
		if code != http.StatusOK || failed || out["dry_run"] != true || out["valid"] != true {
			t.Fatalf("DNS preview failed: %s", raw)
		}
		return out["changes"].([]any)
	}
	if got := preview(input{"cache_enabled": true, "strategy": "fastest", "stock_fallback": true}); len(got) != 0 {
		t.Errorf("unchanged values reported as changes: %v", got)
	}
	if got := preview(input{"cache_enabled": false, "strategy": "fastest"}); !slices.Equal(got, []any{"dns: cache_enabled=true->false"}) {
		t.Errorf("preview did not identify the changed setting: %v", got)
	}
	_, dns, _ := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if dns["config"].(input)["cache_enabled"] != true || be.AIStatus().WriteCalls != before {
		t.Fatal("DNS preview mutated state")
	}
}

func TestMCPDNSNoopPreservesSnapshots(t *testing.T) {
	type input = map[string]any
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	call := func(name string, args input) input {
		t.Helper()
		code, out, failed, raw := mcpCallTool(t, ts, tok, name, args)
		if code != http.StatusOK || failed {
			t.Fatalf("%s failed: %s", name, raw)
		}
		return out
	}
	_, dns, _ := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	on := dns["config"].(input)["cache_enabled"].(bool)
	before := be.AIStatus().WriteCalls
	push := func(value bool) input {
		return call("config_push", input{"dry_run": false, "dns": input{"cache_enabled": value}})
	}
	unchanged := push(on)
	if unchanged["applied"] != false || unchanged["backup_snapshot_id"] != nil ||
		call("config_backups_list", nil)["count"] != float64(0) || be.AIStatus().WriteCalls != before {
		t.Fatalf("unchanged DNS must not create a backup or record a write: %v", unchanged)
	}
	changed := push(!on)
	if changed["applied"] != true || changed["backup_snapshot_id"] == nil ||
		call("config_backups_list", nil)["count"] != float64(1) || be.AIStatus().WriteCalls != before+1 {
		t.Fatal("a real DNS change must still create a protection snapshot and count as one write")
	}
	_, after, _ := c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if after["config"].(input)["cache_enabled"] != !on {
		t.Fatal("DNS change missing in manual readback")
	}
}

func TestMCPDNSDualWANValidationMatchesManualSettings(t *testing.T) {
	type input = map[string]any
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	before := be.AIStatus().WriteCalls
	for _, dns := range []input{
		{"dual_wan_mode": "invalid"},
		{"dual_wan_mode": "custom", "wan2_upstreams": []input{}},
		{"wan2_upstreams": []input{{"id": "test", "name": "test", "role": "domestic", "address": "invalid address"}}},
	} {
		for _, dry := range []bool{true, false} {
			_, out, failed, _ := mcpCallTool(t, ts, tok, "config_push", input{"dry_run": dry, "dns": dns})
			if failed == dry || out["valid"] != false || out["backup_snapshot_id"] != nil || be.AIStatus().WriteCalls != before {
				t.Errorf("dry_run=%v: invalid WAN2 settings accepted or written", dry)
			}
		}
	}
	settings := input{"dual_wan_mode": "custom", "wan2_upstreams": []input{{
		"id": "test", "name": "test", "role": "domestic", "address": "192.0.2.1:53", "enabled": true,
	}}}
	resp, _, _ := c.do(http.MethodPatch, "/api/v1/dns", settings, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("manual WAN2 setup failed")
	}
	_, out, failed, _ := mcpCallTool(t, ts, tok, "config_push", input{"dns": settings})
	if failed || out["valid"] != true || len(out["changes"].([]any)) != 0 {
		t.Fatal("replaying the manual WAN2 settings should produce no changes")
	}
	_, out, failed, _ = mcpCallTool(t, ts, tok, "config_push", input{"dns": input{"dual_wan_mode": "stock"}})
	if failed || out["valid"] != true || !slices.Equal(out["changes"].([]any), []any{"dns: dual_wan_mode=custom->stock"}) {
		t.Fatal("mode preview must use the actual WAN2 state")
	}
}
