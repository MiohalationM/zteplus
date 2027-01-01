package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/mcp"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/rpkghost"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
	"zteplus/internal/stockweb"
	"zteplus/internal/util"
)

const aiServerInstructions = "ZTEPlus router MCP server (BE3600 Pro / BE5100 / BE5100 Pro+ / BE6800 Pro+ / BE7200 Pro+ / BE7200 Max / 星云 MAX & compatible ZTE routers; generic Linux/OpenWrt via platform adapter). Read zteplus://guide for hardware redlines, FFE offload caveat, :1054/:53 DNS & AdBlock pipeline, RPKG v1.1 plugin/USB diagnostics, and stock system tuning safeguards. Always diagnose with read-only tools first (including stock_wifi_status / stock_hardware_perf / stock_csp_inspect), preview changes with dry_run=true, and confirm or cancel pending Level-3 stock tuning transactions explicitly."

const aiBuiltinGuide = `# ZTEPlus Router Operations & Debugging Guide

## 1. Hardware & Kernel Constraints (Multi-Model ZTE Routers)
- **Hardware Tiers**:
  - **Compact** (e.g. BE3600 Pro / ZXSLC SR7011, 256 MiB RAM, ZX279129 with ARMv8 aes_ce): Layout 2 Direct-ELF mode (no .xz double-copy), 32 MiB tmpfs, 64 MiB plugin cgroup budget, 24 MiB Go heap, 250k adblock.
  - **Standard** (e.g. BE5100 / BE5100 Pro+ / BE6800 Pro+ / 星云 MAX SR1010, 512 MiB RAM, ZX279133): 128 MiB plugin cgroup budget, 800k adblock.
  - **Pro** (e.g. BE7200 Pro+ SR7410 / BE7200 Max SR7420, 1 GiB RAM, ZX279133): 256 MiB plugin cgroup budget, Wi-Fi 7 MLO.
  - Inspect router_status and stock_hardware_perf to check live RAM, has_aes_ce, thermals, conntrack, and FFE limits.
- **Dual-Core RPS Caveat (empirically verified on SR7011)**: Avoid pairing RPS+RFS with single-core CPU1-pinned workloads (can degrade throughput by 20-35%). Prefer pure RPS (rps_cpus=3, rps_flow_cnt=0) with dual-core 0-1 affinity for multi-stream traffic.
- **Flash (JFFS2 / UBIFS)**: Mandatory >= 2.5 MiB free floor on /Plugin. Never waste flash writes; logs/telemetry live in tmpfs (/var/run/zteplus).
- **Kernel**: Legacy iptables v1.4.x (no nftables, no ipset, no TPROXY).
- **FFE/NPU Offload Caveat**: Established direct LAN<->WAN flows offloaded to hardware FFE bypass Linux slowpath after initial packets. DNS (:53), TCP SYN/SYN-ACK, TLS ClientHello, ICMP errors, and :1054 / sidestore packets ALWAYS traverse Linux and are captured by net_capture.

## 2. DNS & AdBlock Pipeline (Clean Compliant Edition)
- **Dataplane**: Regular LAN<->WAN traffic uses stock/FFE forwarding. ZTEPlus provides encrypted DNS, domain filtering, device management, and plugin support.
- **DNS Listeners**:
  - :1054 (local resolver): adblock + LAN hosts + DoH/DoT/UDP optimiser (fastest/race/failover) + LRU cache + stock :53 fallback.
  - :53 (stock dnsmasq): ISP/factory resolver.
- **Device Roles**: adblock_only (local DNS + adblock, direct WAN) | direct_clean (bypass adblock & DNS hijack — recommended for consoles & UU Accelerator).

## 3. Site Failure & Performance Diagnosis Playbook
1. Run adblock_lookup(domain) to check if adblock or LAN hosts intercepted it.
2. Run dns_logs(domain=...) to inspect winning upstream, rcode, and returned IPs.
3. Run net_probe(target=domain) to verify DNS resolution and direct TCP/TLS/HTTP reachability.
4. Run dns_logs(domain=domain) and router_iptables_stats() to verify DNS filtering and firewall counters.
5. Run stock_wifi_status(summary_only=true) and stock_hardware_perf(include_network=true) (Level-1 read-only) to inspect Wi-Fi samples, FFE overflow/slowpath, per-CPU NET_RX skew, and SoC/Wi-Fi thermals.
6. If still unclear, run router_iptables_stats(include_conntrack=true, client_ip=...) and a targeted 5s net_capture(iface="br0", client_ip=..., domain_contains=...).

### Stock diagnostics with read-only access
Use stock_wifi_status, stock_hardware_perf and stock_csp_inspect with Level 1 access. For a diagnosis, explain the evidence, what remains uncertain, and one manual check or adjustment at a time. Direct the owner to Open stock admin in Manage > AI & MCP. Use the stock home page only. Do not request write access for diagnosis or assume a firmware-specific settings URL.

Start with stock_wifi_status(summary_only=true) and stock_hardware_perf(include_network=true). The first returns per-band samples without device identifiers. Weak RSSI (≤ -75 dBm) and low SNR (< 20 dB) use separate valid sample counts. RX/TX minima may come from different clients. Compare two samples before attributing slowness. Request client details only for a specific need.
The second adds network observations. Missing means unknown. A global address on br0 does not prove prefix delegation. IPv6 default route presence does not prove Internet connectivity. station_links counts readable local apcli carriers only. Never infer Mesh node count, outages or wired backhaul. DHCP range totals include configured ranges regardless of enable state. Unique host-table addresses may be stale or static. Never derive free leases. clock.sntp_applied means ZTEPlus moved the clock forward on its last check. False does not prove a clock fault or reveal stock NTP settings. Check the stock home page for uncertain results.

### Optional plugin tools
The 33 built-in tools are independent of plugin_status_<id>. Refresh tools/list after a grant change. An approved plugin exposes its read-only diagnostic tool even while stopped, backing off, failed, waiting_usb, or usb_detached so crashes and startup errors can be investigated; call it with optional include_logs=true to retrieve up to the last 30 lines (<= 4 KiB) of secret-redacted in-memory stdout/stderr logs. Distinguish host-observed state, memory, cgroup, CPU affinity, network hook counters, health_state, sanitized runtime_summary, and crash/error fields from plugin logs. No plugin install, control, configuration or author instructions are provided through these tools.

### Observability & digest shortcuts
- Start broad triage with router_digest(window="24h") for a compact JSON bundle (health, traffic/telemetry & PCDN suspects with local-transfer caveats, devices/rate-source coverage, DNS totals/top domains/devices, recent incident snapshots, per-band Wi-Fi quality without client IDs, and warn/error log highlights). Pass sections=[...] to narrow payload size.
- router_logs supports source="kernel" (dmesg) and "boot" (ssh/zteplus boot logs), plus level="warn_error" and since_minutes (1..10080). All lines are secret-scrubbed before filtering.
- router_iptables_stats supports conntrack_summary=true (conntrack_top_n 1..20) for single-pass protocol/state/client/port aggregation enriched with device MAC & alias.
- traffic_stats supports include_devices=true (device_days 1..30, include_daily), include_telemetry=true (telemetry_window 24h|72h|7d|30d), and include_incidents=true (incident_limit 1..64).
- dns_status supports include_analytics=true (analytics_limit 1..25) for bounded top blocked/failing/queried/devices and upstream P50/P95 latencies (admin MCP only; RPKG dns:read exposes privacy-safe aggregates only).
- stock_hardware_perf supports include_processes=true (stat/status only, never cmdline/environ) and include_routes=true.

### RPKG v1.1, shared runtimes, USB storage (Beta) & cross-vendor platforms
- **Shared runtimes & dependencies**: kind="runtime" packages (for example zteplus-box) serve flat 1-level requires_pkg dependents (both strict thin-shell and optional: true soft-reuse). Inspect depended_by and missing_dependency in router_status(include_plugins=true) when diagnosing missing or locked runtimes.
- **Scheduled tasks (0-RAM idle)**: kind="task" plugins with schedule (@every 30s..168h or 5-field cron) run on demand without occupying resident RAM. Check schedule, last_run_at, last_run_ok, and next_run_at.
- **Health, summaries & dynamic listeners**: health_state reports healthy/unhealthy liveness probe results; runtime_summary is strictly sanitized (secret-redacted and capped via rpkghost.SanitizeMCPSummary). Dynamic listeners expose active_admin_port, active_dns_port, active_redirect_tcp, and active_redirect_udp when non-zero.
- **USB external storage (Beta)**: Call router_status(include_plugins=true) or router_status(include_usb=true) to inspect storage_location ("internal"/"usb") and read-only usb_storage volume status. States waiting_usb and usb_detached mean the bound volume is unmounted or ejected (never write large files to /Plugin). On noexec FAT32/exFAT volumes, executable entries stage by SHA-256 in tmpfs .exec-cache.
- **Portable backup recipes**: After restoring a .zteplus backup or snapshot, router_status(include_plugins=true) / router_status(include_usb=true) exposes pending_plugin_recipes_count (integer count only, never raw recipe values or secrets). Restores never auto-download plugins.
- **Cross-vendor platforms (internal/platform)**: On non-ZTE generic Linux/OpenWrt platforms (GenericAdapter), stock_tuning degrades cleanly (features.stock_tuning=false, Level-3 stock tuning unsupported/locked) while core DNS, adblock, devices, and RPKG plugins continue operating. The dataplane currently requires legacy iptables (1.4/1.6/1.8-legacy) and degrades cleanly when an nftables-only environment is detected (native nftables dataplane is not supported).

### Wired links and routing
Use stock_hardware_perf. Compare ethernet counters across two samples. Missing results are unknown. A down carrier may mean an unused port. Driver speed is not an end-to-end throughput measurement. Do not infer the physical WAN jack from an eth index. ipv4_default_route describes the kernel main table only. It does not confirm the stock WAN address, DNS readiness or policy routing.

### BE5100 red Internet LED (V1.0.0.4B8.8000)
- Use stock_csp_inspect on WanDetectStatus, WANCIP (DHCP/static) and WANCPPP (PPPoE) where available. Check routed vs bridged service first. The three tables expose selected fields only. An omitted address or DNS field tells you nothing about its presence.
- On this 4B8 build, WanDetectStatus.Enable=0 is the factory default. cspd skips the wan_detect HTTP probe at startup. Do not enable it just to diagnose the LED.
- With Enable=0, integrate_mgr (ProInterLEDStatus) turns the LED green for a main IPv4 WAN with an address, a default route and usable IPv4 WAN DNS visible to stock firmware (IsV4DNSOKByWANCID), or when IPv6 is fully ready. Otherwise it stays red. Check stock WAN status locally. A working ZTEPlus resolver alone does not establish stock WAN DNS readiness.

## 4. Safe Tuning & Configuration Workflow
- Never alter admin password, sessions, AI/HA tokens, or self-update state (excluded by design).
- Before ZTEPlus config tuning, call config_backups_list() to check existing router snapshots. If has_baseline is false, create a pinned baseline snapshot first via config_backup(action="create", name="baseline", pin=true) so you can always roll back cleanly.
- For multi-section ZTEPlus tuning, inspect config_export first, preview with config_push(dry_run=true), review changes/warnings, then apply with config_push(dry_run=false).
- For Level-3 stock router tuning (stock_runtime_tune, stock_wifi_tune, stock_dhcp_leases, stock_port_forward, stock_system_prefs — requires explicit admin opt-in via allow_write + allow_stock_tuning):
  1. Always call with dry_run=true first (the default) and show the exact diff/warnings to the user.
  2. When applying (dry_run=false), changes enter a readiness-aware auto-rollback window (Stage 1 waits for radio/DFS UP; Stage 2 counts down for explicit confirmation; never persists to flash before confirm).
  3. After verifying connectivity, call stock_tuning_control(action="confirm", transaction_id=...) or let the user confirm/cancel in the Web UI. Use stock_tuning_control(action="rollback_all") or ZTEPlus-Tool (zteplus-tool --cli rollback-stock-tuning) to restore every tuned stock key back to its original pre-tuning baseline.
- For stock :80 web admin controls (stock_web_status + stock_web_manage — requires explicit admin password verification & opt-in via allow_stock_web; write calls also require allow_write):
  1. Call stock_web_status(sections=[...]) first to inspect NAT mode (fullcone/port_restricted), firewall level & anti-DoS, scheduled smart reboot, EasyMesh roam RSSI thresholds, DMZ host, per-MAC stock rate limits, and USB Samba toggle.
  2. Always preview writes with stock_web_manage(..., dry_run=true) first (the default), then apply with dry_run=false only after confirming the diff.
  3. Each call logs into local 127.0.0.1:80 on demand and logs out immediately. Never attempts to read or modify passwords, WAN/PPPoE credentials, Wi-Fi SSID/PSK, factory reset, or firmware upgrades.
- Always re-verify with router_doctor and net_probe after changes.
`

func (s *Server) buildMCPServer() *mcp.Server {
	srv := mcp.NewServer(mcp.ServerInfo{
		Name:    "zteplus",
		Title:   "ZTEPlus Router",
		Version: model.Version,
	}, aiServerInstructions)

	s.registerReadTools(srv)
	s.registerWriteTools(srv)
	s.registerResources(srv)
	s.registerPrompts(srv)
	return srv
}

// ---- Read-Only Tools (1..18) ----

func (s *Server) registerReadTools(srv *mcp.Server) {
	// 1. router_status
	s.registerDigestTool(srv)
	srv.RegisterTool(mcp.ToolDef{
		Name:        "router_status",
		Title:       "Router Status",
		Description: "Get live ZTEPlus router status (WAN traffic, EasyMesh sub-router nodes when paired, DNS/adblock, devices summary, storage, alerts, clock, update_pending), optionally including security, UU/Wanchen vendor coexistence status, v2.1 plugin diagnostics (health_state, sanitized runtime_summary, storage_location, dependencies, schedule, active dynamic ports), USB external storage (Beta) status, and pending backup plugin recipe count.",
		InputSchema: `{
  "properties": {
    "include_plugins": {
      "description": "Show signed plugin identities, health_state, sanitized runtime_summary, storage_location, dependencies, schedule, active dynamic ports, usb_storage (Beta), and pending_plugin_recipes_count. Read only. No configuration, raw recipes, grant tokens, or approval actions.",
      "type": "boolean"
    },
    "include_security": {
      "description": "Include SecGuard and silent-upgrade lock status",
      "type": "boolean"
    },
    "include_usb": {
      "description": "Include read-only USB external storage (Beta) volume status and pending_plugin_recipes_count (integer count only).",
      "type": "boolean"
    },
    "include_vendors": {
      "description": "Include UU Accelerator and Wanchen coexistence status",
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				IncludeSecurity bool `json:"include_security"`
				IncludeVendors  bool `json:"include_vendors"`
				IncludePlugins  bool `json:"include_plugins"`
				IncludeUSB      bool `json:"include_usb"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			st := s.be.Status()
			st.UptimeS = int64(time.Since(s.started).Seconds())
			st.UpdatePending = s.be.UpdatePending()
			out := map[string]any{"status": st}
			if args.IncludeSecurity {
				out["security"] = s.be.Security()
			}
			if args.IncludeVendors {
				out["vendors"] = s.be.Vendors()
			}
			if args.IncludePlugins {
				if b, ok := s.be.(interface{ RPKGList() rpkghost.Inventory }); ok {
					out["plugins"] = enrichPluginReadView(b.RPKGList())
				} else {
					out["plugins"] = map[string]any{"available": false}
				}
			}
			if args.IncludePlugins || args.IncludeUSB {
				if b, ok := s.be.(interface{ USBStorageStatusAny() any }); ok {
					out["usb_storage"] = b.USBStorageStatusAny()
				}
				if b, ok := s.be.(interface{ PendingPluginRecipesJSON() any }); ok {
					out["pending_plugin_recipes_count"] = countRecipeItems(b.PendingPluginRecipesJSON())
				}
			}
			return mcp.JSONResult(out, fmt.Sprintf("mode=%s core=%s", st.Mode, st.Core.State)), nil
		},
	})

	// 2. router_doctor
	srv.RegisterTool(mcp.ToolDef{
		Name:        "router_doctor",
		Title:       "Router Health Doctor",
		Description: "Run the 4-part router health check (clock, WAN, DNS, adblock/flash storage) and return actionable findings, local health metrics and recent automation outcomes when available.",
		InputSchema: `{
  "properties": {},
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, _ json.RawMessage) (mcp.ToolResult, error) {
			rep, err := s.be.Doctor(ctx)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := fmt.Sprintf("overall=%s (%d checks)", rep.Overall, len(rep.Checks))
			if be, ok := s.be.(automationBackend); ok {
				v := be.Automation()
				return mcp.JSONResult(struct {
					DoctorReport
					Health   HealthSample  `json:"health"`
					Previous *HealthSample `json:"previous,omitempty"`
					History  []RuleRun     `json:"automation_history,omitempty"`
				}{rep, v.Current, v.Previous, v.History}, summary), nil
			}
			return mcp.JSONResult(rep, summary), nil
		},
	})

	// 3. router_logs
	srv.RegisterTool(mcp.ToolDef{
		Name:        "router_logs",
		Title:       "Router Logs",
		Description: "Read secret-scrubbed logs from tmpfs, kernel (dmesg), boot logs, active alerts, recent AI audit events or a compact combined view ('all'). Request 'timeline' separately for recent host operations and outcomes in newest-first order.",
		InputSchema: `{
  "properties": {
    "contains": {
      "description": "Case-insensitive substring filter",
      "type": "string"
    },
    "cursor": {
      "description": "Timeline only. Pass next_cursor to read older operations. Discard earlier pages on a gap.",
      "maxLength": 128,
      "type": "string"
    },
    "level": {
      "description": "Optional severity filter ('all' or 'warn_error')",
      "enum": [
        "all",
        "warn_error"
      ],
      "type": "string"
    },
    "lines": {
      "description": "Maximum lines/entries to return (default 100)",
      "maximum": 300,
      "minimum": 1,
      "type": "integer"
    },
    "since_minutes": {
      "description": "Optional lookback window in minutes (1..10080)",
      "maximum": 10080,
      "minimum": 1,
      "type": "integer"
    },
    "source": {
      "description": "Log source (default 'all'). Timeline scans up to 50 entries per page and filters by kind or result.",
      "enum": [
        "all",
        "init",
        "daemon",
        "alerts",
        "ai",
        "timeline",
        "kernel",
        "boot"
      ],
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Source       string `json:"source"`
				Lines        int    `json:"lines"`
				Contains     string `json:"contains"`
				Cursor       string `json:"cursor"`
				Level        string `json:"level"`
				SinceMinutes int    `json:"since_minutes"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			source := strings.ToLower(strings.TrimSpace(args.Source))
			if source == "" {
				source = "all"
			}
			level, err := validateLogLevel(args.Level)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.SinceMinutes < 0 || args.SinceMinutes > 10080 {
				return mcp.ErrorResult("since_minutes must be 1..10080"), nil
			}
			lines := clampInt(args.Lines, 100, 1, 300)
			needle := strings.ToLower(strings.TrimSpace(args.Contains))
			if len(args.Cursor) > 128 || args.Cursor != "" && source != "timeline" {
				return mcp.ErrorResult("invalid timeline cursor"), nil
			}
			sinceCutoff := time.Time{}
			if args.SinceMinutes > 0 {
				sinceCutoff = time.Now().Add(-time.Duration(args.SinceMinutes) * time.Minute)
			}

			filterAlerts := func(limit int) []model.Alert {
				alerts := s.be.Status().Alerts
				out := make([]model.Alert, 0, len(alerts))
				for _, al := range alerts {
					if level == "warn_error" && al.Level != "warn" && al.Level != "error" {
						continue
					}
					if !sinceCutoff.IsZero() && !al.Time.IsZero() && al.Time.Before(sinceCutoff) {
						continue
					}
					if needle != "" && !strings.Contains(strings.ToLower(al.Code+" "+al.Message), needle) {
						continue
					}
					out = append(out, al)
				}
				if len(out) > limit {
					out = out[len(out)-limit:]
				}
				return out
			}
			filterAI := func(limit int) []AIAuditEvent {
				calls := s.be.AIStatus().RecentCalls
				out := make([]AIAuditEvent, 0, len(calls))
				for _, ev := range calls {
					if level == "warn_error" && ev.OK {
						continue
					}
					if !sinceCutoff.IsZero() && ev.Time != "" {
						if ts, perr := time.Parse(time.RFC3339, ev.Time); perr == nil && ts.Before(sinceCutoff) {
							continue
						}
					}
					if needle != "" && !strings.Contains(strings.ToLower(ev.Tool+" "+ev.Summary+" "+ev.Error), needle) {
						continue
					}
					out = append(out, ev)
				}
				if len(out) > limit {
					out = out[:limit]
				}
				return out
			}

			tailOpts := func(src string, maxLines int) netcap.LogTailOpts {
				return netcap.LogTailOpts{
					Source:       src,
					Lines:        maxLines,
					Contains:     args.Contains,
					Level:        level,
					SinceMinutes: args.SinceMinutes,
					ScrubSecrets: true,
				}
			}

			switch source {
			case "timeline":
				backend, ok := s.be.(timelineBackend)
				if !ok {
					return mcp.ErrorResult("timeline unavailable"), nil
				}
				page, err := backend.TimelinePage(min(lines, 50), args.Cursor)
				if err != nil {
					return mcp.ErrorResult("timeline unavailable or invalid cursor"), nil
				}
				view := timelineReadView(page, needle)
				return mcp.JSONResult(view, fmt.Sprintf("timeline: %d events", len(view.Events))), nil
			case "init", "daemon":
				rep, err := s.be.ReadLogs(ctx, tailOpts(source, lines))
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(rep, fmt.Sprintf("%s: %d lines", source, len(rep.Lines))), nil
			case "kernel":
				kb, ok := s.be.(kernelLogsBackend)
				if !ok {
					return mcp.ErrorResult("kernel logs unavailable"), nil
				}
				rep, err := kb.ReadKernelLogs(ctx, tailOpts("kernel", lines))
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(rep, fmt.Sprintf("kernel: %d lines", len(rep.Lines))), nil
			case "boot":
				bb, ok := s.be.(bootLogsBackend)
				if !ok {
					return mcp.ErrorResult("boot logs unavailable"), nil
				}
				rep, err := bb.ReadBootLogs(tailOpts("boot", lines))
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(rep, fmt.Sprintf("boot: %d lines", len(rep.Lines))), nil
			case "alerts":
				list := filterAlerts(lines)
				return mcp.JSONResult(map[string]any{"source": "alerts", "count": len(list), "alerts": list}, fmt.Sprintf("alerts: %d", len(list))), nil
			case "ai":
				list := filterAI(lines)
				return mcp.JSONResult(map[string]any{"source": "ai", "count": len(list), "recent_calls": list}, fmt.Sprintf("ai calls: %d", len(list))), nil
			case "all":
				daemonRep, _ := s.be.ReadLogs(ctx, tailOpts("daemon", min(lines, 80)))
				initRep, _ := s.be.ReadLogs(ctx, tailOpts("init", min(lines, 40)))
				alerts := filterAlerts(min(lines, 30))
				aiCalls := filterAI(min(lines, 20))
				return mcp.JSONResult(map[string]any{
					"source":   "all",
					"daemon":   daemonRep,
					"init":     initRep,
					"alerts":   alerts,
					"ai_calls": aiCalls,
				}, fmt.Sprintf("all logs (daemon=%d alerts=%d)", len(daemonRep.Lines), len(alerts))), nil
			default:
				return mcp.ErrorResult("source must be one of: all, init, daemon, alerts, ai, timeline, kernel, boot"), nil
			}
		},
	})

	// 4. router_iptables_stats
	srv.RegisterTool(mcp.ToolDef{
		Name:        "router_iptables_stats",
		Title:       "iptables & Conntrack Stats",
		Description: "Inspect packet/byte counters of ZTEPLUS_* iptables/ip6tables chains, optionally query filtered Linux nf_conntrack 5-tuple entries, or request a compact device-enriched conntrack summary.",
		InputSchema: `{
  "properties": {
    "client_ip": {
      "description": "Filter conntrack entries by client IP",
      "type": "string"
    },
    "conntrack_limit": {
      "description": "Max conntrack entries (default 100)",
      "maximum": 300,
      "minimum": 1,
      "type": "integer"
    },
    "conntrack_summary": {
      "description": "Return compact protocol/state/client/port aggregation enriched with device MAC and alias",
      "type": "boolean"
    },
    "conntrack_top_n": {
      "description": "Top clients/ports count for conntrack_summary (default 10)",
      "maximum": 20,
      "minimum": 1,
      "type": "integer"
    },
    "include_conntrack": {
      "description": "Also read /proc/net/nf_conntrack snapshot",
      "type": "boolean"
    },
    "include_ipv6": {
      "description": "Include ip6tables chains (default true)",
      "type": "boolean"
    },
    "port": {
      "description": "Filter conntrack entries by port",
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "proto": {
      "description": "Filter conntrack entries by protocol",
      "enum": [
        "tcp",
        "udp",
        "icmp"
      ],
      "type": "string"
    },
    "tables": {
      "items": {
        "enum": [
          "nat",
          "mangle",
          "filter"
        ],
        "type": "string"
      },
      "type": "array"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				IncludeIPv6      *bool    `json:"include_ipv6"`
				Tables           []string `json:"tables"`
				IncludeConntrack bool     `json:"include_conntrack"`
				ClientIP         string   `json:"client_ip"`
				Port             int      `json:"port"`
				Proto            string   `json:"proto"`
				ConntrackLimit   int      `json:"conntrack_limit"`
				ConntrackSummary bool     `json:"conntrack_summary"`
				ConntrackTopN    int      `json:"conntrack_top_n"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			incV6 := true
			if args.IncludeIPv6 != nil {
				incV6 = *args.IncludeIPv6
			}
			iptRep, err := s.be.IptablesStats(ctx, netcap.IPTablesOpts{
				IncludeIPv6: incV6,
				Tables:      args.Tables,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			out := map[string]any{"iptables": iptRep}
			summary := fmt.Sprintf("%d chains", len(iptRep.Chains))
			if args.IncludeConntrack {
				ctRep, ctErr := s.be.ConntrackStats(netcap.ConntrackOpts{
					ClientIP: strings.TrimSpace(args.ClientIP),
					Port:     args.Port,
					Proto:    strings.TrimSpace(args.Proto),
					Limit:    args.ConntrackLimit,
				})
				if ctErr != nil {
					out["conntrack_error"] = ctErr.Error()
				} else {
					out["conntrack"] = ctRep
					summary = fmt.Sprintf("%d chains, %d/%d conntrack", len(iptRep.Chains), ctRep.Matched, ctRep.Total)
				}
			}
			if args.ConntrackSummary {
				topN := clampInt(args.ConntrackTopN, 10, 1, 20)
				if csb, ok := s.be.(conntrackSummaryBackend); ok {
					cs, csErr := csb.ConntrackSummary(netcap.ConntrackSummaryOpts{TopN: topN})
					if csErr != nil {
						out["conntrack_summary_error"] = csErr.Error()
					} else {
						out["conntrack_summary"] = cs
						summary += fmt.Sprintf(", summary=%d/%d", cs.Total, cs.Max)
					}
				} else {
					out["conntrack_summary_error"] = "conntrack summary unavailable"
				}
			}
			return mcp.JSONResult(out, summary), nil
		},
	})

	// 5. dns_logs
	srv.RegisterTool(mcp.ToolDef{
		Name:        "dns_logs",
		Title:       "DNS Query Logs",
		Description: "Query the in-memory DNS query ring (:1054 local resolver) with filters for domain, client IP, action, listener, and errors_only.",
		InputSchema: `{
  "properties": {
    "action": {
      "description": "Action filter (e.g. blocked, allowed, whitelisted, blacklisted, error)",
      "type": "string"
    },
    "client": {
      "description": "Client IP filter",
      "type": "string"
    },
    "domain": {
      "description": "Case-insensitive domain substring filter",
      "type": "string"
    },
    "errors_only": {
      "description": "Only include DNS resolution errors (non-zero RCode or error action, excluding normal adblock blocked/blacklisted NXDOMAIN entries)",
      "type": "boolean"
    },
    "limit": {
      "description": "Max entries to return (default 100)",
      "maximum": 500,
      "minimum": 1,
      "type": "integer"
    },
    "listener": {
      "description": "Optional listener filter (default all; full hosts serve :1054 as 'real')",
      "enum": [
        "real"
      ],
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Limit      int    `json:"limit"`
				Domain     string `json:"domain"`
				Client     string `json:"client"`
				Action     string `json:"action"`
				Listener   string `json:"listener"`
				ErrorsOnly bool   `json:"errors_only"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			limit := clampInt(args.Limit, 100, 1, 500)
			queryLimit := limit
			if args.ErrorsOnly {
				queryLimit = 500
			}
			entries := s.be.FilterDNSLogs(dnsguard.LogFilter{
				Limit:          queryLimit,
				DomainContains: strings.TrimSpace(args.Domain),
				ClientIP:       strings.TrimSpace(args.Client),
				Action:         strings.TrimSpace(args.Action),
				Listener:       strings.TrimSpace(args.Listener),
			})
			if args.ErrorsOnly {
				filtered := make([]dnsguard.LogEntry, 0, len(entries))
				for _, e := range entries {
					action := strings.ToLower(strings.TrimSpace(e.Action))
					isErrAction := strings.Contains(action, "err") || action == "failed"
					isAdblock := action == "blocked" || action == "blacklisted"
					if isErrAction || (e.RCode != 0 && !isAdblock) {
						filtered = append(filtered, e)
					}
				}
				if len(filtered) > limit {
					filtered = filtered[len(filtered)-limit:]
				}
				entries = filtered
			}
			if entries == nil {
				entries = []dnsguard.LogEntry{}
			}
			return mcp.JSONResult(map[string]any{"count": len(entries), "entries": entries}, fmt.Sprintf("%d dns log entries", len(entries))), nil
		},
	})

	// 6. adblock_lookup
	srv.RegisterTool(mcp.ToolDef{
		Name:        "adblock_lookup",
		Title:       "Adblock & LAN Host Lookup",
		Description: "Check whether a domain is blocked, whitelisted, blacklisted, or overridden by LAN custom dns.hosts.",
		InputSchema: `{
  "properties": {
    "domain": {
      "description": "Domain name to look up",
      "type": "string"
    }
  },
  "required": [
    "domain"
  ],
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Domain string `json:"domain"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			domain := strings.TrimSpace(args.Domain)
			if domain == "" {
				return mcp.ErrorResult("domain is required"), nil
			}
			st, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "lookup", Domain: domain})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			norm, _ := dnsguard.NormalizeDomain(domain)
			if norm == "" {
				norm = strings.ToLower(strings.TrimSuffix(domain, "."))
			}
			var hostOverride *DNSHostView
			for _, h := range s.be.DNS().Config.Hosts {
				if strings.EqualFold(strings.TrimSuffix(h.Domain, "."), norm) {
					cp := h
					hostOverride = &cp
					break
				}
			}
			white, black := s.be.ManualRules()
			out := map[string]any{
				"domain":        norm,
				"decision":      st.Decision,
				"reason":        st.Reason,
				"matches":       st.Matches,
				"in_whitelist":  slices.Contains(white, norm),
				"in_blacklist":  slices.Contains(black, norm),
				"host_override": hostOverride,
			}
			return mcp.JSONResult(out, fmt.Sprintf("%s -> %s", norm, st.Decision)), nil
		},
	})

	// 8. net_capture
	srv.RegisterTool(mcp.ToolDef{
		Name:        "net_capture",
		Title:       "Bounded Live Packet Capture",
		Description: "Run a single-flight bounded AF_PACKET capture on a router interface (br0, wan, tun0, sidestore, lo, any), decoding IPv4/IPv6/TCP/UDP/ICMP/DNS/TLS-SNI and flagging anomalies (SYN no-reply, RST, ICMP unreachable, DNS errors, rogue DNS, DoT, QUIC).",
		InputSchema: `{
  "properties": {
    "client_ip": {
      "description": "Filter by source or destination IP",
      "type": "string"
    },
    "domain_contains": {
      "description": "Case-insensitive substring match on DNS QName or TLS SNI",
      "type": "string"
    },
    "duration_sec": {
      "description": "Capture duration in seconds (default 5, max 30)",
      "maximum": 30,
      "minimum": 1,
      "type": "integer"
    },
    "iface": {
      "description": "Interface: br0 (default), wan, tun0, sidestore, lo, any, or concrete name",
      "type": "string"
    },
    "include_packets": {
      "description": "Include per-packet timeline alongside flow summaries (default true)",
      "type": "boolean"
    },
    "max_packets": {
      "description": "Max timeline packets (default 200, max 500)",
      "maximum": 500,
      "minimum": 1,
      "type": "integer"
    },
    "port": {
      "description": "Filter by TCP/UDP port (0 = any)",
      "maximum": 65535,
      "minimum": 0,
      "type": "integer"
    },
    "proto": {
      "description": "Protocol filter",
      "enum": [
        "all",
        "tcp",
        "udp",
        "icmp",
        "dns",
        "tls"
      ],
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Iface          string `json:"iface"`
				DurationSec    int    `json:"duration_sec"`
				MaxPackets     int    `json:"max_packets"`
				ClientIP       string `json:"client_ip"`
				Port           int    `json:"port"`
				Proto          string `json:"proto"`
				DomainContains string `json:"domain_contains"`
				IncludePackets *bool  `json:"include_packets"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			iface := strings.TrimSpace(args.Iface)
			if iface == "" {
				iface = "br0"
			}
			if strings.EqualFold(iface, "wan") {
				wan := strings.TrimSpace(s.be.Status().WAN.Iface)
				if wan == "" {
					return mcp.ErrorResult("WAN 接口当前不可用，无法解析 iface='wan'"), nil
				}
				iface = wan
			}
			durSec := clampInt(args.DurationSec, 5, 1, 30)
			maxPkts := clampInt(args.MaxPackets, 200, 1, 500)
			opts := netcap.CaptureOpts{
				Iface:          iface,
				Duration:       time.Duration(durSec) * time.Second,
				MaxPackets:     maxPkts,
				ClientIP:       strings.TrimSpace(args.ClientIP),
				Port:           args.Port,
				Proto:          strings.ToLower(strings.TrimSpace(args.Proto)),
				DomainContains: strings.TrimSpace(args.DomainContains),
				IncludePackets: args.IncludePackets,
			}
			if opts.Port == 0 {
				opts.ExcludePorts = s.captureExcludePorts()
			}
			rep, err := s.be.NetCapture(ctx, opts)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(rep, fmt.Sprintf("%s: %d matched, %d flows (%dms)", rep.Stats.Iface, rep.Stats.TotalMatched, rep.Stats.FlowCount, rep.Stats.ElapsedMS)), nil
		},
	})

	// 9. net_probe
	srv.RegisterTool(mcp.ToolDef{
		Name:        "net_probe",
		Title:       "Active DNS & Direct Reachability Probe",
		Description: "Actively test a domain/host:port/URL from the router: compares local DNS resolvers (:1054 real, :53 stock, or custom) and checks direct TCP, TLS handshake/cert, and optional HTTP HEAD.",
		InputSchema: `{
  "properties": {
    "dns_server": {
      "description": "Optional additional DNS server (ip:port, https://..., tls://...)",
      "type": "string"
    },
    "http_head": {
      "description": "Send HTTP HEAD after TCP/TLS",
      "type": "boolean"
    },
    "http_path": {
      "description": "HTTP HEAD path (default '/')",
      "type": "string"
    },
    "mode": {
      "description": "Use direct for DNS and direct reachability (default), or dns for DNS only.",
      "enum": [
        "direct",
        "dns"
      ],
      "type": "string"
    },
    "port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "qtype": {
      "enum": [
        "A",
        "AAAA",
        "HTTPS"
      ],
      "type": "string"
    },
    "target": {
      "description": "Domain, host:port, or http(s):// URL",
      "type": "string"
    },
    "timeout_ms": {
      "description": "Per-stage timeout in ms (default 5000)",
      "maximum": 15000,
      "minimum": 500,
      "type": "integer"
    }
  },
  "required": [
    "target"
  ],
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Target    string `json:"target"`
				Port      int    `json:"port"`
				QType     string `json:"qtype"`
				Mode      string `json:"mode"`
				DNSServer string `json:"dns_server"`
				HTTPHead  bool   `json:"http_head"`
				HTTPPath  string `json:"http_path"`
				TimeoutMS int    `json:"timeout_ms"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			target := strings.TrimSpace(args.Target)
			if target == "" {
				return mcp.ErrorResult("target is required"), nil
			}
			mode := strings.ToLower(strings.TrimSpace(args.Mode))
			if mode == "" {
				mode = "direct"
			}
			checkDirect := mode == "direct"
			if !checkDirect && mode != "dns" {
				return mcp.ErrorResult("mode must be one of: direct, dns"), nil
			}
			timeoutMS := clampInt(args.TimeoutMS, 5000, 500, 15000)
			opts := netcap.ProbeOpts{
				Target:      target,
				Port:        args.Port,
				QType:       strings.ToUpper(strings.TrimSpace(args.QType)),
				CheckDirect: &checkDirect,
				CheckHTTP:   args.HTTPHead,
				HTTPPath:    strings.TrimSpace(args.HTTPPath),
				Timeout:     time.Duration(timeoutMS) * time.Millisecond,
			}
			if ds := strings.TrimSpace(args.DNSServer); ds != "" {
				opts.DNSTargets = []netcap.DNSProbeTarget{{Label: "custom", Address: ds}}
			}
			rep, err := s.be.NetProbe(ctx, opts)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(rep, fmt.Sprintf("%s:%d -> %s", rep.Host, rep.Port, rep.Verdict)), nil
		},
	})

	// 10. dns_status
	srv.RegisterTool(mcp.ToolDef{
		Name:        "dns_status",
		Title:       "DNS Optimiser Status",
		Description: "Read DNS optimiser configuration, upstream health/latency stats, LRU cache stats, LAN hosts, active DNS scope, and optional bounded DNS analytics.",
		InputSchema: `{
  "properties": {
    "analytics_limit": {
      "description": "Max top entries per analytics category (default 10)",
      "maximum": 25,
      "minimum": 1,
      "type": "integer"
    },
    "include_analytics": {
      "description": "Include bounded top blocked/failing/queried domains, top devices, and upstream P50/P95 latencies (default false)",
      "type": "boolean"
    },
    "include_presets": {
      "description": "Include the built-in 25-upstream preset catalog (default false)",
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				IncludePresets   bool `json:"include_presets"`
				IncludeAnalytics bool `json:"include_analytics"`
				AnalyticsLimit   int  `json:"analytics_limit"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			st := s.be.DNS()
			if !args.IncludePresets {
				st.Presets = nil
			}
			summary := fmt.Sprintf("strategy=%s scope=%s upstreams=%d", st.Config.Strategy, st.ActiveScope, len(st.Config.Upstreams))
			if args.IncludeAnalytics {
				limit := clampInt(args.AnalyticsLimit, 10, 1, 25)
				if da, ok := s.be.(dnsAnalyticsBackend); ok {
					an := da.DNSAnalytics(limit)
					return mcp.JSONResult(struct {
						DNSStatus
						Analytics *dnsguard.DNSAnalytics `json:"analytics,omitempty"`
					}{st, &an}, summary), nil
				}
			}
			return mcp.JSONResult(st, summary), nil
		},
	})

	// 11. dns_probe
	srv.RegisterTool(mcp.ToolDef{
		Name:        "dns_probe",
		Title:       "Benchmark DNS Upstreams",
		Description: "Probe configured and preset DNS upstreams (or a custom candidate list) for latency and recommendations.",
		InputSchema: `{
  "properties": {
    "domain": {
      "description": "Optional probe domain",
      "type": "string"
    },
    "upstreams": {
      "items": {
        "properties": {
          "address": {
            "type": "string"
          },
          "id": {
            "type": "string"
          },
          "name": {
            "type": "string"
          },
          "role": {
            "enum": [
              "domestic"
            ],
            "type": "string"
          }
        },
        "type": "object"
      },
      "type": "array"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[DNSProbeRequest](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			res, err := s.be.ProbeDNS(ctx, args)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(res, fmt.Sprintf("probed %d upstreams", len(res.Results))), nil
		},
	})

	// 14. devices_list
	srv.RegisterTool(mcp.ToolDef{
		Name:        "devices_list",
		Title:       "LAN Devices & Utilities",
		Description: "List discovered/configured LAN devices (filterable by online_only and search query), optionally including WOL devices, IPv6 suffix allow rules, and SideStore status.",
		InputSchema: `{
  "properties": {
    "include_utilities": {
      "description": "Include WOL devices, IPv6 rules, and SideStore status",
      "type": "boolean"
    },
    "online_only": {
      "description": "Only return online devices",
      "type": "boolean"
    },
    "query": {
      "description": "Case-insensitive filter matching MAC, IP, hostname, alias, vendor, or role",
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				OnlineOnly       bool   `json:"online_only"`
				Query            string `json:"query"`
				IncludeUtilities bool   `json:"include_utilities"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(args.Query))
			all := s.be.Devices()
			list := make([]model.Device, 0, len(all))
			for _, d := range all {
				if args.OnlineOnly && !d.Online {
					continue
				}
				if q != "" {
					hay := strings.ToLower(d.MAC + " " + d.IP + " " + d.Hostname + " " + d.Alias + " " + d.Vendor + " " + string(d.Role))
					if !strings.Contains(hay, q) {
						continue
					}
				}
				list = append(list, d)
			}
			out := map[string]any{"count": len(list), "total": len(all), "devices": list}
			if args.IncludeUtilities {
				out["wol_devices"] = s.be.WOLDevices()
				out["ipv6_rules"] = s.be.IPv6Rules()
				out["sidestore"] = s.be.SideStore()
			}
			return mcp.JSONResult(out, fmt.Sprintf("%d/%d devices", len(list), len(all))), nil
		},
	})

	// 15. config_export
	srv.RegisterTool(mcp.ToolDef{
		Name:        "config_export",
		Title:       "Export Secret-Free Config",
		Description: "Export a secret-free declarative JSON snapshot of DNS/hosts, Adblock, Devices, WOL, IPv6 rules, and SideStore (excludes all passwords, tokens, and API secrets).",
		InputSchema: `{
  "properties": {},
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, _ json.RawMessage) (mcp.ToolResult, error) {
			doc := s.buildSecretFreeConfig(ctx)
			return mcp.JSONResult(doc, "exported secret-free router config"), nil
		},
	})
	// 16. traffic_stats
	srv.RegisterTool(mcp.ToolDef{
		Name:        "traffic_stats",
		Title:       "WAN Traffic & Resource Trends",
		Description: "Read live WAN throughput/CPU/RAM/conntrack samples, 24h minute history buckets, WAN PCDN upload/download ratio, and optional per-device traffic, 15m telemetry buckets, and incident snapshots.",
		InputSchema: `{
  "properties": {
    "device_days": {
      "description": "Rolling day window for include_devices (default 7)",
      "maximum": 30,
      "minimum": 1,
      "type": "integer"
    },
    "history_limit": {
      "description": "Maximum trailing history buckets to return (default 60)",
      "maximum": 1440,
      "minimum": 1,
      "type": "integer"
    },
    "incident_limit": {
      "description": "Max incident snapshots to return (default 20)",
      "maximum": 64,
      "minimum": 1,
      "type": "integer"
    },
    "include_daily": {
      "description": "Include per-day breakdown rows when include_devices=true",
      "type": "boolean"
    },
    "include_devices": {
      "description": "Include per-MAC traffic ledger report with WAN local-transfer cross-check",
      "type": "boolean"
    },
    "include_history": {
      "description": "Include minute-level traffic history buckets (default true)",
      "type": "boolean"
    },
    "include_incidents": {
      "description": "Include recent anomaly incident snapshots",
      "type": "boolean"
    },
    "include_telemetry": {
      "description": "Include in-memory 15m aggregated telemetry summary and buckets",
      "type": "boolean"
    },
    "live_samples": {
      "description": "Number of recent live 2s telemetry samples (default 30)",
      "maximum": 300,
      "minimum": 1,
      "type": "integer"
    },
    "telemetry_window": {
      "description": "Telemetry window (default '24h')",
      "enum": [
        "24h",
        "72h",
        "7d",
        "30d"
      ],
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				LiveSamples      int    `json:"live_samples"`
				IncludeHistory   *bool  `json:"include_history"`
				HistoryLimit     int    `json:"history_limit"`
				IncludeDevices   bool   `json:"include_devices"`
				DeviceDays       int    `json:"device_days"`
				IncludeDaily     bool   `json:"include_daily"`
				IncludeTelemetry bool   `json:"include_telemetry"`
				TelemetryWindow  string `json:"telemetry_window"`
				IncludeIncidents bool   `json:"include_incidents"`
				IncidentLimit    int    `json:"incident_limit"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			winLabel, winDur, _, err := parseTelemetryWindow(args.TelemetryWindow)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			liveN := clampInt(args.LiveSamples, 30, 1, 300)
			samples := s.be.Live(liveN)
			if samples == nil {
				samples = []model.TrafficSample{}
			}
			st := s.be.Status()

			var peakRx, peakTx int64
			var sumRx, sumTx int64
			var peakCPU float64
			var minMemAvail uint64
			for i, sm := range samples {
				if sm.RxBps > peakRx {
					peakRx = sm.RxBps
				}
				if sm.TxBps > peakTx {
					peakTx = sm.TxBps
				}
				sumRx += sm.RxBps
				sumTx += sm.TxBps
				if sm.CPUPercent > peakCPU {
					peakCPU = sm.CPUPercent
				}
				if i == 0 || (sm.MemAvailable > 0 && sm.MemAvailable < minMemAvail) {
					minMemAvail = sm.MemAvailable
				}
			}
			summary := map[string]any{
				"sample_count":            len(samples),
				"peak_rx_bps":             peakRx,
				"peak_tx_bps":             peakTx,
				"peak_cpu_percent":        peakCPU,
				"min_mem_available_bytes": minMemAvail,
				"core_rss_bytes":          st.Core.RSSBytes,
			}
			if len(samples) > 0 {
				summary["avg_rx_bps"] = sumRx / int64(len(samples))
				summary["avg_tx_bps"] = sumTx / int64(len(samples))
				summary["latest"] = samples[len(samples)-1]
			}
			out := map[string]any{
				"wan":     st.WAN,
				"summary": summary,
				"live":    samples,
			}
			incHist := args.IncludeHistory == nil || *args.IncludeHistory
			if incHist {
				hist := s.be.History()
				limit := clampInt(args.HistoryLimit, 60, 1, 1440)
				if len(hist) > limit {
					hist = hist[len(hist)-limit:]
				}
				if hist == nil {
					hist = []model.TrafficBucket{}
				}
				out["history"] = hist
				out["history_count"] = len(hist)
			}
			if args.IncludeDevices {
				if dt, ok := s.be.(deviceTrafficBackend); ok {
					rep := dt.DeviceTraffic(clampInt(args.DeviceDays, 7, 1, 30), args.IncludeDaily)
					const maxMCPDailyRows = 500
					if args.IncludeDaily && len(rep.Daily) > maxMCPDailyRows {
						total := len(rep.Daily)
						rep.Daily = rep.Daily[total-maxMCPDailyRows:]
						out["devices"] = struct {
							stewards.DeviceTrafficReport
							DailyTruncated  bool `json:"daily_truncated"`
							DailyTotalCount int  `json:"daily_total_count"`
						}{
							DeviceTrafficReport: rep,
							DailyTruncated:      true,
							DailyTotalCount:     total,
						}
					} else {
						out["devices"] = rep
					}
				} else {
					out["devices_error"] = "device traffic unavailable"
				}
			}
			if args.IncludeTelemetry {
				if tb, ok := s.be.(telemetryBackend); ok {
					buckets := tb.ReadTelemetryBuckets(winDur, 288)
					if buckets == nil {
						buckets = []stewards.TelemetryBucket{}
					}
					out["telemetry"] = map[string]any{
						"window":       winLabel,
						"summary":      tb.TelemetrySummary(winDur),
						"bucket_count": len(buckets),
						"buckets":      buckets,
					}
				} else {
					out["telemetry_error"] = "telemetry unavailable"
				}
			}
			if args.IncludeIncidents {
				if tb, ok := s.be.(telemetryBackend); ok {
					incLimit := clampInt(args.IncidentLimit, 20, 1, 64)
					var since time.Time
					if args.TelemetryWindow != "" {
						since = time.Now().UTC().Add(-winDur)
					}
					incs := tb.ReadIncidents("", since, incLimit)
					if incs == nil {
						incs = []stewards.IncidentSnapshot{}
					}
					out["incidents"] = incs
				} else {
					out["incidents_error"] = "incidents unavailable"
				}
			}
			return mcp.JSONResult(out, fmt.Sprintf("live=%d peak_rx=%d peak_tx=%d", len(samples), peakRx, peakTx)), nil
		},
	})

	// 17. adblock_status
	srv.RegisterTool(mcp.ToolDef{
		Name:        "adblock_status",
		Title:       "Adblock Lists, Budgets & Presets",
		Description: "Inspect adblock runtime state, all configured rule list slots (adblock..adblock16), merged rule & flash budgets, whitelist/blacklist rules, and optionally the built-in 17 presets and 3 curated bundles.",
		InputSchema: `{
  "properties": {
    "include_manual": {
      "description": "Include manual whitelist \u0026 blacklist domains (default true)",
      "type": "boolean"
    },
    "include_presets": {
      "description": "Include all 17 built-in adblock presets and 3 bundles (default false)",
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				IncludePresets bool  `json:"include_presets"`
				IncludeManual  *bool `json:"include_manual"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			type adSlotEntry struct {
				Slot   string     `json:"slot"`
				Status FeedStatus `json:"status"`
			}
			slots := make([]adSlotEntry, 0, len(AdKinds))
			for _, kind := range AdKinds {
				fs, fErr := s.be.Feed(ctx, kind, FeedRequest{Action: "status"})
				if fErr != nil {
					continue
				}
				if !fs.Online && fs.Count == 0 && fs.Bytes == 0 && fs.URL == "" && fs.Preset == "" && fs.Error == "" {
					continue
				}
				fs.URL = maskSubscriptionURL(fs.URL)
				slots = append(slots, adSlotEntry{Slot: kind, Status: fs})
			}
			st := s.be.Adblock()
			meta := s.be.AdFeedMeta()
			out := map[string]any{
				"adblock": st,
				"meta":    meta,
				"slots":   slots,
			}
			if args.IncludeManual == nil || *args.IncludeManual {
				w, b := s.be.ManualRules()
				out["whitelist"] = w
				out["blacklist"] = b
			}
			if args.IncludePresets {
				out["presets"] = AdPresets()
				if len(meta.Bundles) > 0 {
					out["bundles"] = meta.Bundles
				} else {
					out["bundles"] = AdBundles()
				}
			}
			return mcp.JSONResult(out, fmt.Sprintf("enabled=%v slots=%d merged=%d", st.Enabled, len(slots), meta.MergedRules)), nil
		},
	})

	// 18. config_backups_list
	srv.RegisterTool(mcp.ToolDef{
		Name:        "config_backups_list",
		Title:       "List Router Config Snapshots",
		Description: "List built-in router configuration snapshots stored on flash, including pin status, baseline flag (has_baseline), and adaptive hardware-tier storage budget.",
		InputSchema: `{
  "properties": {},
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, _ json.RawMessage) (mcp.ToolResult, error) {
			be, ok := s.be.(snapshotBackend)
			if !ok {
				return mcp.ErrorResult("当前环境不支持配置快照"), nil
			}
			list, err := be.ListSnapshots()
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if list.Snapshots == nil {
				list.Snapshots = []ConfigSnapshot{}
			}
			return mcp.JSONResult(list, fmt.Sprintf("%d/%d snapshots (%d/%d bytes, baseline=%v)", list.Count, list.MaxCount, list.TotalBytes, list.MaxBytes, list.HasBaseline)), nil
		},
	})

	// 19. stock_wifi_status (Level 1 read-only stock Wi-Fi telemetry)
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_wifi_status",
		Title:       "Stock Wi-Fi Radio & Station Telemetry",
		Description: "Read-only stock Wi-Fi radio and associated client telemetry (2.4G/5G channel, width, txpower, legal channel list, MLO flag, per-client RSSI/SNR/MCS/TX-RX rate/retries). Prefer summary_only=true for triage without client identifiers. Never exposes Wi-Fi passwords or PMK hashes.",
		InputSchema: `{
  "properties": {
    "summary_only": {
      "description": "Only return per-band quality samples without client identifiers or radio details.",
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly: true, Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			var args struct {
				Option bool `json:"summary_only"`
			}
			if len(raw) > 0 && json.Unmarshal(raw, &args) != nil {
				return mcp.ErrorResult("Invalid summary_only"), nil
			}
			rep, err := s.be.InspectStockWiFi(ctx)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.Option {
				q := rep.Quality()
				return mcp.JSONResult(map[string]any{"collected_at": rep.CollectedAt, "band_quality": q}, fmt.Sprintf("bands=%d", len(q))), nil
			}
			return mcp.JSONResult(rep, fmt.Sprintf("vendor=%s radios=%d stations=%d", rep.Vendor, len(rep.Radios), len(rep.Stations))), nil
		},
	})

	// 20. stock_hardware_perf (Level 1 read-only stock hardware/FFE/thermal telemetry)
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_hardware_perf",
		Title:       "Stock Hardware Acceleration & Thermal Telemetry",
		Description: "Read-only hardware snapshot including Ethernet carrier, driver-reported speed/duplex, cumulative error/drop counters, IPv4 main-table default route presence, conntrack usage, memory/slab, FFE hardware offload flow counts/overflow/slowpath, per-CPU NET_RX softirq distribution, top IRQs, RPS masks, SoC & Wi-Fi chip temperatures, and NAND/MTD bad block count. Use include_network=true for local DHCP/IPv6/clock evidence, or include_processes/include_routes for safe proc/iproute2 inspection.",
		InputSchema: `{
  "properties": {
    "include_network": {
      "description": "Include IPv6, station carrier, DHCP range observations and ZTEPlus clock state. No active probes.",
      "type": "boolean"
    },
    "include_processes": {
      "description": "Include top processes by RSS and CPU ticks (reads /proc/\u003cpid\u003e/{stat,status} only; never cmdline/environ).",
      "type": "boolean"
    },
    "include_routes": {
      "description": "Include bounded IPv4/IPv6 routes, IPv4 policy rules, table 90, and non-link-local IPv6 neighbors.",
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly: true, Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			var args struct {
				Option           bool `json:"include_network"`
				IncludeProcesses bool `json:"include_processes"`
				IncludeRoutes    bool `json:"include_routes"`
			}
			if len(raw) > 0 && json.Unmarshal(raw, &args) != nil {
				return mcp.ErrorResult("Invalid arguments"), nil
			}
			rep, err := s.be.InspectStockHardwarePerf(ctx)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.Option {
				n, err := s.be.InspectStockNetwork(ctx)
				if err != nil {
					return mcp.ErrorResult("Network observations unavailable"), nil
				}
				rep.Network = &n
				rep.IPv4DefaultRoute = n.IPv4Default
			}
			summary := fmt.Sprintf("conntrack=%d/%d ffe=%d/%d thermals=%d", rep.ConntrackCount, rep.ConntrackMax, rep.FFE.Current, rep.FFE.MaxFlows, len(rep.Thermals))
			if !args.IncludeProcesses && !args.IncludeRoutes {
				return mcp.JSONResult(rep, summary), nil
			}
			wrapped := struct {
				stocktune.HardwarePerfReport
				Processes      *netcap.ProcessTopReport     `json:"processes,omitempty"`
				NetworkInspect *netcap.NetworkInspectReport `json:"network_inspect,omitempty"`
				InspectErrors  map[string]string            `json:"inspect_errors,omitempty"`
			}{HardwarePerfReport: rep}
			addErr := func(k, msg string) {
				if wrapped.InspectErrors == nil {
					wrapped.InspectErrors = map[string]string{}
				}
				wrapped.InspectErrors[k] = msg
			}
			if args.IncludeProcesses {
				if pb, ok := s.be.(processTopBackend); ok {
					if pr, perr := pb.ProcessTop(netcap.ProcessTopOpts{}); perr == nil {
						wrapped.Processes = &pr
					} else {
						addErr("processes", perr.Error())
					}
				} else {
					addErr("processes", "process inspection unavailable")
				}
			}
			if args.IncludeRoutes {
				if nb, ok := s.be.(networkInspectBackend); ok {
					if nr, nerr := nb.NetworkInspect(ctx); nerr == nil {
						wrapped.NetworkInspect = &nr
					} else {
						addErr("routes", nerr.Error())
					}
				} else {
					addErr("routes", "network inspect unavailable")
				}
			}
			return mcp.JSONResult(wrapped, summary), nil
		},
	})

	// 21. stock_csp_inspect (Level 1 read-only whitelisted CSP table inspection)
	allowedCSPList := strings.Join(stocktune.AllowedCSPTables, ", ")
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_csp_inspect",
		Title:       "Inspect Whitelisted Stock CSP Table",
		Description: "Read-only inspection of a strictly whitelisted stock ZTE CSP database table (" + allowedCSPList + "). WanDetectStatus, WANCIP and WANCPPP expose only per-table allowlisted status fields for WAN, bridge and Internet LED diagnostics. Other tables retain legacy redaction. Credential tables are blocked.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"table"},
			"properties": map[string]any{
				"table": map[string]any{
					"type":        "string",
					"enum":        stocktune.AllowedCSPTables,
					"description": "Read-only CSP table name, subject to device support (" + allowedCSPList + ")",
				},
			},
		},
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Table string `json:"table"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			rep, err := s.be.InspectStockCSP(ctx, args.Table)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if stocktune.IsProjectedCSPTable(rep.Table) {
				return mcp.JSONResult(rep, fmt.Sprintf("table=%s rows=%d projection=allowlist", rep.Table, rep.RowCount)), nil
			}
			return mcp.JSONResult(rep, fmt.Sprintf("table=%s rows=%d redacted=%d", rep.Table, rep.RowCount, len(rep.RedactedFields))), nil
		},
	})

	// 19. stock_web_status (requires verified stock :80 credential via allow_stock_web; read-only)
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_web_status",
		Title:       "Stock Web Admin Settings (Read-Only)",
		Description: "Read whitelisted ZTE stock :80 web settings on demand (logs in and immediately logs out): NAT mode (fullcone/port_restricted), firewall level & anti-DoS, scheduled smart reboot, EasyMesh roaming RSSI thresholds, DMZ host, per-MAC stock bandwidth limits, and USB Samba sharing status. Never reads or returns passwords.",
		InputSchema: `{
  "properties": {
    "sections": {
      "description": "Optional subset of sections to read (default: all 7 sections).",
      "items": {
        "enum": [
          "nat_mode",
          "firewall",
          "smart_reboot",
          "mesh_roam",
          "dmz",
          "mac_rate_limits",
          "samba"
        ],
        "type": "string"
      },
      "type": "array"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		StockWeb:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			sw, ok := s.be.(stockWebBackend)
			if !ok {
				return mcp.ErrorResult("当前平台不支持原厂网页接口"), nil
			}
			args, err := mcp.DecodeArgs[struct {
				Sections []string `json:"sections"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			snap, err := sw.ReadStockWeb(ctx, args.Sections)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(snap, fmt.Sprintf("sections=%d", len(snap.Sections))), nil
		},
	})
}

// ---- Write Tools (22..38, including Level-3 Stock Tuning 33..38) ----

func (s *Server) registerWriteTools(srv *mcp.Server) {
	// 16. dns_update
	srv.RegisterTool(mcp.ToolDef{
		Name:        "dns_update",
		Title:       "Update DNS Configuration",
		Description: "Update DNS optimiser settings, upstreams, LAN custom hosts (replace or safely merge via add_hosts/remove_hosts), anti-DoT/QUIC reject flags, auto-probe schedule, and optionally clear DNS cache.",
		InputSchema: `{
  "properties": {
    "add_hosts": {
      "items": {
        "properties": {
          "domain": {
            "type": "string"
          },
          "enabled": {
            "type": "boolean"
          },
          "ip": {
            "type": "string"
          },
          "note": {
            "type": "string"
          }
        },
        "required": [
          "domain",
          "ip"
        ],
        "type": "object"
      },
      "type": "array"
    },
    "anti_dot": {
      "type": "boolean"
    },
    "anti_pollution": {
      "type": "boolean"
    },
    "auto_apply": {
      "type": "boolean"
    },
    "auto_probe_hours": {
      "maximum": 168,
      "minimum": 0,
      "type": "integer"
    },
    "cache_enabled": {
      "type": "boolean"
    },
    "cache_size": {
      "maximum": 32768,
      "minimum": 256,
      "type": "integer"
    },
    "clear_cache": {
      "type": "boolean"
    },
    "hosts": {
      "description": "Full replacement list for dns.hosts (mutually exclusive with add_hosts/remove_hosts)",
      "items": {
        "type": "object"
      },
      "type": "array"
    },
    "max_ttl": {
      "maximum": 86400,
      "minimum": 30,
      "type": "integer"
    },
    "min_ttl": {
      "maximum": 300,
      "minimum": 0,
      "type": "integer"
    },
    "quic_reject": {
      "type": "boolean"
    },
    "remove_hosts": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "stock_fallback": {
      "type": "boolean"
    },
    "strategy": {
      "enum": [
        "fastest",
        "race",
        "failover"
      ],
      "type": "string"
    },
    "upstreams": {
      "items": {
        "type": "object"
      },
      "type": "array"
    }
  },
  "type": "object"
}`,
		ReadOnly:   false,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			type hostInput struct {
				Domain  string `json:"domain"`
				IP      string `json:"ip"`
				Enabled *bool  `json:"enabled,omitempty"`
				Note    string `json:"note,omitempty"`
			}
			args, err := mcp.DecodeArgs[struct {
				Strategy       *string            `json:"strategy"`
				Upstreams      *[]DNSUpstreamView `json:"upstreams"`
				Hosts          *[]DNSHostView     `json:"hosts"`
				AddHosts       []hostInput        `json:"add_hosts"`
				RemoveHosts    []string           `json:"remove_hosts"`
				StockFallback  *bool              `json:"stock_fallback"`
				CacheEnabled   *bool              `json:"cache_enabled"`
				CacheSize      *int               `json:"cache_size"`
				MinTTL         *int               `json:"min_ttl"`
				MaxTTL         *int               `json:"max_ttl"`
				AntiPollution  *bool              `json:"anti_pollution"`
				AntiDOT        *bool              `json:"anti_dot"`
				QuicReject     *bool              `json:"quic_reject"`
				AutoProbeHours *int               `json:"auto_probe_hours"`
				AutoApply      *bool              `json:"auto_apply"`
				ClearCache     bool               `json:"clear_cache"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.Hosts != nil && (len(args.AddHosts) > 0 || len(args.RemoveHosts) > 0) {
				return mcp.ErrorResult("不能同时传入 hosts 与 add_hosts/remove_hosts"), nil
			}
			patch := DNSPatch{
				Strategy:       args.Strategy,
				Upstreams:      args.Upstreams,
				Hosts:          args.Hosts,
				StockFallback:  args.StockFallback,
				CacheEnabled:   args.CacheEnabled,
				CacheSize:      args.CacheSize,
				MinTTL:         args.MinTTL,
				MaxTTL:         args.MaxTTL,
				AntiPollution:  args.AntiPollution,
				AntiDOT:        args.AntiDOT,
				QuicReject:     args.QuicReject,
				AutoProbeHours: args.AutoProbeHours,
				AutoApply:      args.AutoApply,
			}
			if len(args.AddHosts) > 0 || len(args.RemoveHosts) > 0 {
				cur := s.be.DNS().Config.Hosts
				removeSet := map[string]bool{}
				for _, d := range args.RemoveHosts {
					if norm, nErr := config.NormalizeHostDomain(strings.TrimSpace(d)); nErr == nil {
						removeSet[norm] = true
					} else {
						removeSet[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))] = true
					}
				}
				merged := make([]DNSHostView, 0, len(cur)+len(args.AddHosts))
				idxByDomain := map[string]int{}
				for _, h := range cur {
					key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.Domain), "."))
					if removeSet[key] {
						continue
					}
					idxByDomain[key] = len(merged)
					merged = append(merged, h)
				}
				for _, add := range args.AddHosts {
					norm, nErr := config.NormalizeHostDomain(strings.TrimSpace(add.Domain))
					if nErr != nil {
						return mcp.ErrorResult(nErr.Error()), nil
					}
					en := true
					if add.Enabled != nil {
						en = *add.Enabled
					}
					entry := DNSHostView{Domain: norm, IP: strings.TrimSpace(add.IP), Enabled: en, Note: strings.TrimSpace(add.Note)}
					if pos, exists := idxByDomain[norm]; exists {
						merged[pos] = entry
					} else {
						idxByDomain[norm] = len(merged)
						merged = append(merged, entry)
					}
				}
				patch.Hosts = &merged
			}
			hasPatch := patch.Strategy != nil || patch.Upstreams != nil || patch.Hosts != nil ||
				patch.StockFallback != nil || patch.CacheEnabled != nil || patch.CacheSize != nil ||
				patch.MinTTL != nil || patch.MaxTTL != nil || patch.AntiPollution != nil ||
				patch.AntiDOT != nil || patch.QuicReject != nil || patch.AutoProbeHours != nil || patch.AutoApply != nil
			if !hasPatch && !args.ClearCache {
				return mcp.ErrorResult("请至少提供一个需要修改的 DNS 字段或 clear_cache=true"), nil
			}
			var parts []string
			if hasPatch {
				if err := s.be.UpdateDNS(ctx, patch); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				parts = append(parts, "updated dns config")
			}
			out := map[string]any{}
			if args.ClearCache {
				cleared := s.be.ClearDNSCache()
				out["cache_cleared"] = cleared
				parts = append(parts, fmt.Sprintf("cleared %d cache entries", cleared))
			}
			out["dns"] = s.be.DNS()
			return mcp.JSONResult(out, strings.Join(parts, ", ")), nil
		},
	})

	// 17. adblock_control
	srv.RegisterTool(mcp.ToolDef{
		Name:        "adblock_control",
		Title:       "Control DNS Adblock",
		Description: "Enable/disable/pause/resume adblock, edit whitelist/blacklist domains, apply curated bundles, install/enable/disable/remove individual preset or custom HTTPS adblock lists (adblock..adblock16), undo last list change, refresh online lists, set refresh schedule, or clear logs.",
		InputSchema: `{
  "properties": {
    "action": {
      "enum": [
        "enable",
        "disable",
        "pause",
        "resume",
        "whitelist_add",
        "whitelist_remove",
        "blacklist_add",
        "blacklist_remove",
        "apply_bundle",
        "install_preset",
        "install_presets",
        "install_url",
        "enable_slot",
        "disable_slot",
        "remove_slot",
        "undo",
        "refresh_all",
        "set_schedule",
        "clear_logs"
      ],
      "type": "string"
    },
    "auto_refresh": {
      "type": "boolean"
    },
    "bundle": {
      "enum": [
        "ultralight",
        "minimal",
        "balanced",
        "strong"
      ],
      "type": "string"
    },
    "domain": {
      "type": "string"
    },
    "domains": {
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "minutes": {
      "maximum": 1440,
      "minimum": 1,
      "type": "integer"
    },
    "preset": {
      "description": "Single built-in preset ID for install_preset (discover via adblock_status include_presets=true)",
      "type": "string"
    },
    "presets": {
      "description": "Built-in preset IDs for install_presets",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "refresh_hours": {
      "maximum": 168,
      "minimum": 1,
      "type": "integer"
    },
    "slot": {
      "description": "Adblock list slot (adblock, adblock2..adblock16); optional for install_preset/install_url (auto-picks free slot)",
      "type": "string"
    },
    "url": {
      "description": "Public HTTPS rule list URL for install_url",
      "type": "string"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly: false,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Action  string   `json:"action"`
				Slot    string   `json:"slot"`
				Preset  string   `json:"preset"`
				Presets []string `json:"presets"`
				URL     string   `json:"url"`
				domainRequest
				Minutes      int    `json:"minutes"`
				Bundle       string `json:"bundle"`
				AutoRefresh  *bool  `json:"auto_refresh"`
				RefreshHours int    `json:"refresh_hours"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			resolveAdSlot := func(requested, presetID string) (string, error) {
				slot := strings.TrimSpace(requested)
				if slot != "" {
					if !slices.Contains(AdKinds, slot) {
						return "", fmt.Errorf("无效的 DNS 过滤槽位 %q（允许 adblock..adblock16）", slot)
					}
					return slot, nil
				}
				var firstEmpty string
				for _, kind := range AdKinds {
					fs, fErr := s.be.Feed(ctx, kind, FeedRequest{Action: "status"})
					if fErr != nil {
						continue
					}
					if presetID != "" && fs.Preset == presetID {
						return kind, nil
					}
					if firstEmpty == "" && !fs.Online && fs.Count == 0 && fs.Bytes == 0 && fs.URL == "" && fs.Preset == "" {
						firstEmpty = kind
					}
				}
				if firstEmpty != "" {
					return firstEmpty, nil
				}
				return "", errors.New("16 个 DNS 过滤规则槽位已满，请先使用 remove_slot 移除不需要的列表或指定覆盖的 slot")
			}
			action := strings.TrimSpace(args.Action)
			manual := map[string]func(...string) error{
				"whitelist_add":    s.be.AddWhitelist,
				"whitelist_remove": s.be.RemoveWhitelist,
				"blacklist_add":    s.be.AddBlacklist,
				"blacklist_remove": s.be.RemoveBlacklist,
			}
			if edit := manual[action]; edit != nil {
				if err := edit(args.names()...); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				w, b := s.be.ManualRules()
				return mcp.JSONResult(map[string]any{"whitelist": w, "blacklist": b, "adblock": s.be.Adblock()},
					fmt.Sprintf("%s (whitelist=%d blacklist=%d)", action, len(w), len(b))), nil
			}
			switch action {
			case "enable":
				st, err := s.be.SetAdblockEnabled(ctx, true)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(st, "adblock enabled"), nil
			case "disable":
				st, err := s.be.SetAdblockEnabled(ctx, false)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(st, "adblock disabled"), nil
			case "pause":
				mins := args.Minutes
				if mins == 0 {
					mins = 5
				}
				if mins < 1 || mins > 1440 {
					return mcp.ErrorResult("minutes must be 1..1440"), nil
				}
				until, err := s.be.PauseAdblock(mins)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{
					"paused": true, "paused_until": until.UTC().Format(time.RFC3339), "adblock": s.be.Adblock(),
				}, fmt.Sprintf("paused adblock for %dm", mins)), nil
			case "resume":
				if err := s.be.ResumeAdblock(); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"paused": false, "adblock": s.be.Adblock()}, "resumed adblock"), nil
			case "apply_bundle":
				bundleID := strings.TrimSpace(args.Bundle)
				chosen, ok := AdBundleByID(bundleID)
				if !ok {
					return mcp.ErrorResult("unknown bundle; expected ultralight, minimal, balanced, or strong"), nil
				}
				fs, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "install_batch", Presets: chosen.PresetIDs})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"bundle": chosen.ID, "feed": fs, "meta": s.be.AdFeedMeta()}, "applied adblock bundle "+chosen.ID), nil
			case "install_preset":
				presetID := strings.TrimSpace(args.Preset)
				if presetID == "" {
					return mcp.ErrorResult("preset is required for install_preset"), nil
				}
				slot, sErr := resolveAdSlot(args.Slot, presetID)
				if sErr != nil {
					return mcp.ErrorResult(sErr.Error()), nil
				}
				fs, err := s.be.Feed(ctx, slot, FeedRequest{Action: "install", Preset: presetID, Hours: args.RefreshHours})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				fs.URL = maskSubscriptionURL(fs.URL)
				return mcp.JSONResult(map[string]any{"slot": slot, "preset": presetID, "feed": fs, "meta": s.be.AdFeedMeta()}, fmt.Sprintf("installed preset %s in %s", presetID, slot)), nil
			case "install_presets":
				if len(args.Presets) == 0 {
					return mcp.ErrorResult("presets array is required for install_presets"), nil
				}
				fs, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "install_batch", Presets: args.Presets})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"presets": args.Presets, "feed": fs, "meta": s.be.AdFeedMeta()}, fmt.Sprintf("installed %d adblock presets", len(args.Presets))), nil
			case "install_url":
				rawURL := strings.TrimSpace(args.URL)
				if rawURL == "" {
					return mcp.ErrorResult("url is required for install_url"), nil
				}
				slot, sErr := resolveAdSlot(args.Slot, "")
				if sErr != nil {
					return mcp.ErrorResult(sErr.Error()), nil
				}
				fs, err := s.be.Feed(ctx, slot, FeedRequest{Action: "install", URL: rawURL, Hours: args.RefreshHours})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				fs.URL = maskSubscriptionURL(fs.URL)
				return mcp.JSONResult(map[string]any{"slot": slot, "feed": fs, "meta": s.be.AdFeedMeta()}, "installed custom adblock list in "+slot), nil
			case "enable_slot", "disable_slot", "remove_slot":
				slot := strings.TrimSpace(args.Slot)
				if !slices.Contains(AdKinds, slot) {
					return mcp.ErrorResult("slot is required and must be adblock..adblock16"), nil
				}
				feedAct := strings.TrimSuffix(strings.TrimSpace(args.Action), "_slot")
				fs, err := s.be.Feed(ctx, slot, FeedRequest{Action: feedAct})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				fs.URL = maskSubscriptionURL(fs.URL)
				return mcp.JSONResult(map[string]any{"slot": slot, "feed": fs, "meta": s.be.AdFeedMeta()}, fmt.Sprintf("%s %s", args.Action, slot)), nil
			case "undo":
				fs, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "undo"})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				fs.URL = maskSubscriptionURL(fs.URL)
				return mcp.JSONResult(map[string]any{"feed": fs, "meta": s.be.AdFeedMeta()}, "reverted last adblock list change"), nil
			case "refresh_all":
				fs, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "refresh_all"})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"feed": fs, "meta": s.be.AdFeedMeta()}, "refreshed all adblock lists"), nil
			case "set_schedule":
				fs, err := s.be.Feed(ctx, "adblock", FeedRequest{Action: "settings", AutoRefresh: args.AutoRefresh, Hours: args.RefreshHours})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"feed": fs, "meta": s.be.AdFeedMeta()}, "updated adblock schedule"), nil
			case "clear_logs":
				if clearer, ok := s.be.(interface{ ClearAdblockLogs() }); ok {
					clearer.ClearAdblockLogs()
				}
				return mcp.JSONResult(map[string]any{"ok": true}, "cleared adblock logs"), nil
			default:
				return mcp.ErrorResult("unknown adblock action: " + args.Action), nil
			}
		},
	})

	// 23. device_update
	srv.RegisterTool(mcp.ToolDef{
		Name:        "device_update",
		Title:       "Update LAN Device Policy",
		Description: "Update one LAN device's alias, role (adblock_only/direct_clean), adblock_bypass, uu_coexist, smart_home, known flag, or internet_paused state (accepts mac or ip; prevents pausing caller IP).",
		InputSchema: `{
  "properties": {
    "adblock_bypass": {
      "type": "boolean"
    },
    "alias": {
      "type": "string"
    },
    "icon": {
      "description": "Optional icon key (empty for auto, or phone/laptop/tablet/tv/gamepad/nas/speaker/watch/camera/light/printer/smarthome/iot/router/wired/wifi)",
      "type": "string"
    },
    "internet_paused": {
      "type": "boolean"
    },
    "ip": {
      "description": "Alternative to mac; resolved against current LAN devices",
      "type": "string"
    },
    "known": {
      "type": "boolean"
    },
    "mac": {
      "type": "string"
    },
    "pause_minutes": {
      "maximum": 1440,
      "minimum": 1,
      "type": "integer"
    },
    "role": {
      "enum": [
        "adblock_only",
        "direct_clean"
      ],
      "type": "string"
    },
    "smart_home": {
      "type": "boolean"
    },
    "uu_coexist": {
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly:   false,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[deviceUpdateInput](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			mac, targetDev, err := s.resolveDeviceMAC(args.MAC, args.IP)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.Paused != nil && *args.Paused {
				callerIP := net.ParseIP(mcp.ClientIPFromContext(ctx))
				if callerIP != nil && targetDev != nil && callerIP.Equal(net.ParseIP(targetDev.IP)) {
					return mcp.ErrorResult("请使用另一台设备管理当前终端的上网权限"), nil
				}
			}
			dev, err := s.be.UpdateDevice(mac, args.toPatch())
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if args.Paused != nil && (dev.AccessV4 != "applied" || dev.AccessV6 != "applied") {
				return mcp.JSONResult(dev, "device policy saved; verify access_ipv4 and access_ipv6 before assuming enforcement"), nil
			}
			return mcp.JSONResult(dev, fmt.Sprintf("updated device %s (role=%s)", dev.MAC, dev.Role)), nil
		},
	})

	// 24. utilities_manage
	srv.RegisterTool(mcp.ToolDef{
		Name:        "utilities_manage",
		Title:       "Manage SideStore, WOL, IPv6 & Clock",
		Description: "Toggle SideStore LAN reflector, add/delete/wake WOL targets, add/update/delete IPv6 suffix allow rules, or trigger forward-only clock sync.",
		InputSchema: `{
  "properties": {
    "action": {
      "enum": [
        "sidestore_set",
        "wol_add",
        "wol_delete",
        "wol_wake",
        "ipv6_add",
        "ipv6_update",
        "ipv6_delete",
        "clock_sync"
      ],
      "type": "string"
    },
    "broadcast": {
      "type": "string"
    },
    "enabled": {
      "type": "boolean"
    },
    "id": {
      "type": "string"
    },
    "mac": {
      "type": "string"
    },
    "name": {
      "type": "string"
    },
    "port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "ports": {
      "items": {
        "type": "integer"
      },
      "type": "array"
    },
    "proto": {
      "enum": [
        "tcp",
        "udp",
        "both"
      ],
      "type": "string"
    },
    "suffix": {
      "type": "string"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly: false,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Action    string  `json:"action"`
				Enabled   *bool   `json:"enabled"`
				ID        string  `json:"id"`
				Name      *string `json:"name"`
				MAC       string  `json:"mac"`
				Broadcast string  `json:"broadcast"`
				Port      int     `json:"port"`
				Suffix    *string `json:"suffix"`
				Ports     *[]int  `json:"ports"`
				Proto     *string `json:"proto"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			switch strings.TrimSpace(args.Action) {
			case "sidestore_set":
				if args.Enabled == nil {
					return mcp.ErrorResult("enabled is required for sidestore_set"), nil
				}
				st, err := s.be.SetSideStore(ctx, *args.Enabled)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(st, fmt.Sprintf("sidestore enabled=%v", *args.Enabled)), nil
			case "wol_add":
				got, err := s.be.AddWOL(config.WOLDevice{
					ID: strings.TrimSpace(args.ID), Name: derefString(args.Name),
					MAC: strings.TrimSpace(args.MAC), Broadcast: strings.TrimSpace(args.Broadcast), Port: args.Port,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(got, "added WOL "+got.ID), nil
			case "wol_delete":
				if err := s.be.DeleteWOL(strings.TrimSpace(args.ID)); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"ok": true, "id": args.ID}, "deleted WOL "+args.ID), nil
			case "wol_wake":
				if err := s.be.WakeWOL(ctx, strings.TrimSpace(args.ID)); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"ok": true, "id": args.ID}, "woke WOL "+args.ID), nil
			case "ipv6_add":
				en := true
				if args.Enabled != nil {
					en = *args.Enabled
				}
				var ports []int
				if args.Ports != nil {
					ports = slices.Clone(*args.Ports)
				}
				got, err := s.be.AddIPv6Rule(ctx, config.IPv6Rule{
					ID: strings.TrimSpace(args.ID), Name: derefString(args.Name),
					Suffix: derefString(args.Suffix), Ports: ports, Proto: derefString(args.Proto), Enabled: en,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(got, "added IPv6 rule "+got.ID), nil
			case "ipv6_update":
				id := strings.TrimSpace(args.ID)
				if id == "" {
					return mcp.ErrorResult("id is required for ipv6_update"), nil
				}
				got, err := s.be.UpdateIPv6Rule(ctx, id, IPv6RulePatch{
					Name: args.Name, Suffix: args.Suffix, Ports: args.Ports, Proto: args.Proto, Enabled: args.Enabled,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(got, "updated IPv6 rule "+got.ID), nil
			case "ipv6_delete":
				id := strings.TrimSpace(args.ID)
				if err := s.be.DeleteIPv6Rule(ctx, id); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"ok": true, "id": id}, "deleted IPv6 rule "+id), nil
			case "clock_sync":
				st, err := s.be.SyncClock(ctx)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(st, "synced router clock"), nil
			default:
				return mcp.ErrorResult("unknown utilities_manage action: " + args.Action), nil
			}
		},
	})

	// 28. config_push
	srv.RegisterTool(mcp.ToolDef{
		Name:        "config_push",
		Title:       "Declarative Config Preview & Push",
		Description: "Validate and preview (dry_run=true by default!) or apply declarative multi-section configuration updates across dns, adblock, devices, ipv6_rules, wol_devices, and sidestore. Automatically creates a rolling 'auto-before-push' protection snapshot before applying changes when dry_run=false (auto_backup=true by default). Never touches admin auth, AI/HA tokens, or self-update.",
		InputSchema: `{
  "properties": {
    "adblock": {
      "type": "object"
    },
    "auto_backup": {
      "description": "Create rolling 'auto-before-push' snapshot before applying changes when dry_run=false (DEFAULT true)",
      "type": "boolean"
    },
    "devices": {
      "items": {
        "type": "object"
      },
      "type": "array"
    },
    "dns": {
      "type": "object"
    },
    "dry_run": {
      "description": "Preview diff \u0026 validation without writing (DEFAULT true)",
      "type": "boolean"
    },
    "ipv6_rules": {
      "items": {
        "type": "object"
      },
      "type": "array"
    },
    "merge": {
      "description": "Merge collections instead of replacing (default true)",
      "type": "boolean"
    },
    "sidestore": {
      "properties": {
        "enabled": {
          "type": "boolean"
        }
      },
      "type": "object"
    },
    "wol_devices": {
      "items": {
        "type": "object"
      },
      "type": "array"
    }
  },
  "type": "object"
}`,
		ReadOnly: false,
		Handler:  s.handleConfigPushTool,
	})

	// 29. config_backup
	srv.RegisterTool(mcp.ToolDef{
		Name:        "config_backup",
		Title:       "Manage & Restore Router Config Snapshots",
		Description: "Create, preview diff, hot-restore (in-process without dropping MCP), pin/unpin (lock against eviction), or delete built-in router configuration snapshots (bounded by hardware-tier flash budget).",
		InputSchema: `{
  "properties": {
    "action": {
      "description": "Snapshot operation",
      "enum": [
        "create",
        "preview",
        "restore",
        "pin",
        "delete"
      ],
      "type": "string"
    },
    "force": {
      "description": "Force deleting a pinned snapshot (default false)",
      "type": "boolean"
    },
    "id": {
      "description": "Snapshot ID (required for preview, restore, pin, delete)",
      "type": "string"
    },
    "name": {
      "description": "Snapshot name for create (e.g. 'baseline')",
      "type": "string"
    },
    "note": {
      "description": "Optional note for create",
      "type": "string"
    },
    "pin": {
      "description": "Lock/pin snapshot (alias for pinned)",
      "type": "boolean"
    },
    "pinned": {
      "description": "Lock/pin snapshot to protect from auto-eviction and accidental deletion",
      "type": "boolean"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly: false,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			be, ok := s.be.(snapshotBackend)
			if !ok {
				return mcp.ErrorResult("当前环境不支持配置快照"), nil
			}
			args, err := mcp.DecodeArgs[struct {
				Action string `json:"action"`
				ID     string `json:"id"`
				Name   string `json:"name"`
				Note   string `json:"note"`
				Pin    *bool  `json:"pin"`
				Pinned *bool  `json:"pinned"`
				Force  bool   `json:"force"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			resolvePin := func(def bool) bool {
				if args.Pinned != nil {
					return *args.Pinned
				}
				if args.Pin != nil {
					return *args.Pin
				}
				return def
			}
			id := strings.TrimSpace(args.ID)
			switch strings.ToLower(strings.TrimSpace(args.Action)) {
			case "create":
				pinned := resolvePin(false)
				snap, err := be.CreateSnapshot(ctx, SnapshotCreateRequest{
					Name:   strings.TrimSpace(args.Name),
					Note:   strings.TrimSpace(args.Note),
					Source: "ai",
					Pinned: pinned,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(snap, fmt.Sprintf("created snapshot %s (%s, pinned=%v)", snap.ID, snap.Name, snap.Pinned)), nil
			case "preview":
				if id == "" {
					return mcp.ErrorResult("id is required for preview"), nil
				}
				res, err := be.PreviewSnapshot(ctx, id, mcp.ClientIPFromContext(ctx))
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				if res.Changes == nil {
					res.Changes = []string{}
				}
				return mcp.ToolResult{
					Data:    res,
					Summary: fmt.Sprintf("dry_run: preview snapshot %s (%d changes)", res.Snapshot.ID, len(res.Changes)),
					DryRun:  true,
				}, nil
			case "restore":
				if id == "" {
					return mcp.ErrorResult("id is required for restore"), nil
				}
				res, err := be.RestoreSnapshot(context.WithValue(ctx, aiRestoreKey{}, true), id, mcp.ClientIPFromContext(ctx))
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				if res.Changes == nil {
					res.Changes = []string{}
				}
				if len(res.Warnings) > 0 {
					return mcp.JSONResult(res, fmt.Sprintf("snapshot settings written with %d warnings; verify runtime state", len(res.Warnings))), nil
				}
				return mcp.JSONResult(res, fmt.Sprintf("restored snapshot %s (%d changes, restarted=%v)", res.Snapshot.ID, len(res.Changes), res.Restarted)), nil
			case "pin":
				if id == "" {
					return mcp.ErrorResult("id is required for pin"), nil
				}
				pinned := resolvePin(true)
				snap, err := be.PinSnapshot(id, pinned)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(snap, fmt.Sprintf("pin=%v snapshot %s", snap.Pinned, snap.ID)), nil
			case "delete":
				if id == "" {
					return mcp.ErrorResult("id is required for delete"), nil
				}
				if err := be.DeleteSnapshot(id, args.Force); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"ok": true, "id": id, "deleted": true}, "deleted snapshot "+id), nil
			default:
				return mcp.ErrorResult("unknown config_backup action: " + args.Action), nil
			}
		},
	})

	// ---- Level-3 Stock System Tuning Tools (33..38; requires explicit admin opt-in) ----

	// 33. stock_runtime_tune
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_runtime_tune",
		Title:       "Tune Stock Kernel Network Runtime",
		Description: "Level-3 stock tuning: adjust in-memory kernel network parameters (nf_conntrack_max, tcp_timeout_established, udp_timeout, per-interface rps_cpus) with automatic rollback protection. Reboot always restores defaults. dry_run defaults to true; pass dry_run=false to apply, then confirm via stock_tuning_control.",
		InputSchema: `{
  "properties": {
    "dry_run": {
      "description": "Preview diff only (default true)",
      "type": "boolean"
    },
    "nf_conntrack_max": {
      "description": "Conntrack table limit (safe ceiling is 40000 standard / 90000 pro / 120000 ultra)",
      "maximum": 120000,
      "minimum": 16384,
      "type": "integer"
    },
    "reset": {
      "description": "Reset runtime parameters to previously recorded baseline",
      "type": "boolean"
    },
    "rps_cpus": {
      "additionalProperties": {
        "type": "string"
      },
      "description": "Map of interface name (e.g. br0, eth0, wlan0) to hex CPU bitmask (e.g. '3' for dual-core). On dual-core routers, avoid pairing RPS+RFS with single-core CPU1-pinned workloads; prefer pure RPS (rps_cpus='3', rps_flow_cnt=0) with dual-core 0-1 affinity.",
      "type": "object"
    },
    "tcp_timeout_established": {
      "maximum": 86400,
      "minimum": 600,
      "type": "integer"
    },
    "udp_timeout": {
      "maximum": 180,
      "minimum": 30,
      "type": "integer"
    }
  },
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				DryRun           *bool             `json:"dry_run"`
				Reset            bool              `json:"reset"`
				ConntrackMax     *int              `json:"nf_conntrack_max"`
				TCPTimeoutEstSec *int              `json:"tcp_timeout_established"`
				UDPTimeoutSec    *int              `json:"udp_timeout"`
				RPSCPUs          map[string]string `json:"rps_cpus"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			dryRun := args.DryRun == nil || *args.DryRun
			res, err := s.be.StockRuntimeTune(ctx, stocktune.RuntimeTuneRequest{
				DryRun:           dryRun,
				Reset:            args.Reset,
				ConntrackMax:     args.ConntrackMax,
				TCPTimeoutEstSec: args.TCPTimeoutEstSec,
				UDPTimeoutSec:    args.UDPTimeoutSec,
				RPSCPUs:          args.RPSCPUs,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := res.Summary
			if dryRun {
				summary = "dry_run: " + summary
			}
			return mcp.ToolResult{Data: res, Summary: summary, DryRun: dryRun}, nil
		},
	})

	// 34. stock_wifi_tune
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_wifi_tune",
		Title:       "Tune Stock Wi-Fi Radio Parameters",
		Description: "Level-3 stock tuning: adjust 2.4G or 5G legal channel, bandwidth, or TX power mode (high/standard/eco) with two-stage readiness-aware auto-rollback (waits for radio/DFS UP before starting confirmation countdown; never persists to flash before confirm). Never modifies SSID/PSK or disables radios. dry_run defaults to true.",
		InputSchema: `{
  "properties": {
    "band": {
      "enum": [
        "2.4g",
        "5g"
      ],
      "type": "string"
    },
    "bandwidth": {
      "enum": [
        "auto",
        "20MHz",
        "40MHz",
        "80MHz",
        "160MHz"
      ],
      "type": "string"
    },
    "channel": {
      "description": "0 for Auto, or a legal channel from stock_wifi_status",
      "type": "integer"
    },
    "dry_run": {
      "description": "Preview diff only (default true)",
      "type": "boolean"
    },
    "tx_power_mode": {
      "enum": [
        "high",
        "standard",
        "eco"
      ],
      "type": "string"
    }
  },
  "required": [
    "band"
  ],
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				DryRun      *bool   `json:"dry_run"`
				Band        string  `json:"band"`
				Channel     *int    `json:"channel"`
				Bandwidth   *string `json:"bandwidth"`
				TxPowerMode *string `json:"tx_power_mode"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			dryRun := args.DryRun == nil || *args.DryRun
			res, err := s.be.StockWiFiTune(ctx, stocktune.WiFiTuneRequest{
				DryRun:      dryRun,
				Band:        args.Band,
				Channel:     args.Channel,
				Bandwidth:   args.Bandwidth,
				TxPowerMode: args.TxPowerMode,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := res.Summary
			if dryRun {
				summary = "dry_run: " + summary
			}
			return mcp.ToolResult{Data: res, Summary: summary, DryRun: dryRun}, nil
		},
	})

	// 35. stock_dhcp_leases
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_dhcp_leases",
		Title:       "Manage Stock Static DHCP Leases",
		Description: "Level-3 stock tuning: list, upsert, or delete LAN MAC-to-IP static DHCP reservations in DHCP4sStaticAddr (validates LAN subnet, forbids router gateway IP and conflicts, applies with auto-rollback). For upsert/delete, dry_run defaults to true.",
		InputSchema: `{
  "properties": {
    "action": {
      "enum": [
        "list",
        "upsert",
        "delete"
      ],
      "type": "string"
    },
    "dry_run": {
      "description": "Preview diff only for upsert/delete (default true)",
      "type": "boolean"
    },
    "ip": {
      "description": "Static LAN IPv4 address (required for upsert)",
      "type": "string"
    },
    "mac": {
      "description": "Client MAC address",
      "type": "string"
    },
    "name": {
      "description": "Optional device alias",
      "type": "string"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				DryRun *bool  `json:"dry_run"`
				Action string `json:"action"`
				Name   string `json:"name"`
				MAC    string `json:"mac"`
				IP     string `json:"ip"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			dryRun := action != "list" && (args.DryRun == nil || *args.DryRun)
			res, err := s.be.StockDHCPLeases(ctx, stocktune.DHCPLeaseRequest{
				DryRun: dryRun,
				Action: action,
				Name:   args.Name,
				MAC:    args.MAC,
				IP:     args.IP,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := res.Summary
			isDry := dryRun || action == "list"
			if dryRun {
				summary = "dry_run: " + summary
			}
			return mcp.ToolResult{Data: res, Summary: summary, DryRun: isDry}, nil
		},
	})

	// 36. stock_port_forward
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_port_forward",
		Title:       "Manage Stock Port Forwarding & UPnP",
		Description: "Level-3 stock tuning: list, upsert, or delete NatPtMapping/FWPM port-forwarding rules or toggle UPnP (UPnPCfg). Permanently blocks forwarding reserved management and local service ports (22, 23, 53, 80, 443, 7890, 7892, 8085, 8086, 9090, 9099) or targeting the router gateway IP. For mutations, dry_run defaults to true.",
		InputSchema: `{
  "properties": {
    "action": {
      "enum": [
        "list",
        "upsert",
        "delete",
        "set_upnp"
      ],
      "type": "string"
    },
    "dry_run": {
      "description": "Preview diff only for mutations (default true)",
      "type": "boolean"
    },
    "enabled": {
      "type": "boolean"
    },
    "external_end_port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "external_port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "internal_end_port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "internal_ip": {
      "type": "string"
    },
    "internal_port": {
      "maximum": 65535,
      "minimum": 1,
      "type": "integer"
    },
    "name": {
      "type": "string"
    },
    "protocol": {
      "enum": [
        "TCP",
        "UDP",
        "BOTH"
      ],
      "type": "string"
    },
    "upnp_enabled": {
      "type": "boolean"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				DryRun       *bool  `json:"dry_run"`
				Action       string `json:"action"`
				Name         string `json:"name"`
				Protocol     string `json:"protocol"`
				ExternalPort int    `json:"external_port"`
				ExternalEnd  int    `json:"external_end_port"`
				InternalIP   string `json:"internal_ip"`
				InternalPort int    `json:"internal_port"`
				InternalEnd  int    `json:"internal_end_port"`
				Enabled      *bool  `json:"enabled"`
				UPnPEnabled  *bool  `json:"upnp_enabled"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			dryRun := action != "list" && (args.DryRun == nil || *args.DryRun)
			res, err := s.be.StockPortForward(ctx, stocktune.PortForwardRequest{
				DryRun:       dryRun,
				Action:       action,
				Name:         args.Name,
				Protocol:     args.Protocol,
				ExternalPort: args.ExternalPort,
				ExternalEnd:  args.ExternalEnd,
				InternalIP:   args.InternalIP,
				InternalPort: args.InternalPort,
				InternalEnd:  args.InternalEnd,
				Enabled:      args.Enabled,
				UPnPEnabled:  args.UPnPEnabled,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := res.Summary
			isDry := dryRun || action == "list"
			if dryRun {
				summary = "dry_run: " + summary
			}
			return mcp.ToolResult{Data: res, Summary: summary, DryRun: isDry}, nil
		},
	})

	// 37. stock_system_prefs
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_system_prefs",
		Title:       "Tune Stock LED & Dynamic QoS Preferences",
		Description: "Level-3 stock tuning: toggle front-panel LED (LEDCfg) and stock dynamic QoS bandwidth settings (dynQoS) with auto-rollback protection. dry_run defaults to true.",
		InputSchema: `{
  "properties": {
    "dry_run": {
      "description": "Preview diff only (default true)",
      "type": "boolean"
    },
    "dyn_qos_down_mbps": {
      "maximum": 10000,
      "minimum": 10,
      "type": "integer"
    },
    "dyn_qos_enabled": {
      "type": "boolean"
    },
    "dyn_qos_up_mbps": {
      "maximum": 10000,
      "minimum": 10,
      "type": "integer"
    },
    "led_enabled": {
      "type": "boolean"
    }
  },
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				DryRun         *bool `json:"dry_run"`
				LEDEnabled     *bool `json:"led_enabled"`
				DynQoSEnabled  *bool `json:"dyn_qos_enabled"`
				DynQoSUpMbps   *int  `json:"dyn_qos_up_mbps"`
				DynQoSDownMbps *int  `json:"dyn_qos_down_mbps"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			dryRun := args.DryRun == nil || *args.DryRun
			res, err := s.be.StockSystemPrefs(ctx, stocktune.SystemPrefsRequest{
				DryRun:         dryRun,
				LEDEnabled:     args.LEDEnabled,
				DynQoSEnabled:  args.DynQoSEnabled,
				DynQoSUpMbps:   args.DynQoSUpMbps,
				DynQoSDownMbps: args.DynQoSDownMbps,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			summary := res.Summary
			if dryRun {
				summary = "dry_run: " + summary
			}
			return mcp.ToolResult{Data: res, Summary: summary, DryRun: dryRun}, nil
		},
	})

	// 38. stock_tuning_control
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_tuning_control",
		Title:       "Control Stock Tuning Transaction & Rollback",
		Description: "Level-3 stock tuning lifecycle control: check pending transaction & optional attestation telemetry ('status'), confirm and persist the pending transaction ('confirm'), cancel and revert the pending transaction immediately ('cancel'), or restore every modified stock key back to its original pre-tuning factory baseline ('rollback_all').",
		InputSchema: `{
  "properties": {
    "action": {
      "enum": [
        "status",
        "confirm",
        "cancel",
        "rollback_all"
      ],
      "type": "string"
    },
    "transaction_id": {
      "description": "Alias for tx_id",
      "type": "string"
    },
    "tx_id": {
      "description": "Transaction ID for confirm/cancel (preferred)",
      "type": "string"
    }
  },
  "required": [
    "action"
  ],
  "type": "object"
}`,
		ReadOnly:    false,
		StockTuning: true,
		Destructive: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Action        string `json:"action"`
				TxID          string `json:"tx_id"`
				TransactionID string `json:"transaction_id"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			txID := strings.TrimSpace(args.TxID)
			altID := strings.TrimSpace(args.TransactionID)
			if txID != "" && altID != "" && txID != altID {
				return mcp.ErrorResult("tx_id and transaction_id disagree"), nil
			}
			if txID == "" {
				txID = altID
			}
			switch strings.ToLower(strings.TrimSpace(args.Action)) {
			case "status":
				st := s.be.StockTuningStatus()
				return mcp.ToolResult{Data: st, Summary: fmt.Sprintf("valid=%v baseline=%d pending=%v", st.Attestation.Valid, st.BaselineCount, st.Pending != nil), DryRun: true}, nil
			case "confirm":
				res, err := s.be.StockTuningConfirm(ctx, txID)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(res, res.Summary), nil
			case "cancel":
				res, err := s.be.StockTuningCancel(ctx, txID)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(res, res.Summary), nil
			case "rollback_all":
				res, err := s.be.StockTuningRollbackAll(ctx)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(res, res.Summary), nil
			default:
				return mcp.ErrorResult("unknown stock_tuning_control action: " + args.Action), nil
			}
		},
	})

	// 32. stock_web_manage (requires allow_write + verified stock :80 credential via allow_stock_web)
	srv.RegisterTool(mcp.ToolDef{
		Name:        "stock_web_manage",
		Title:       "Manage Stock Web Admin Settings",
		Description: "Preview (dry_run=true by default) or apply whitelisted ZTE stock :80 web settings on demand (logs in and immediately logs out): nat_mode (fullcone/port_restricted), firewall (anti_attack/levels), smart_reboot (enable/days/time), mesh_roam (rssi_24g/rssi_5g/signal_converse/vbss), dmz (enable/ip), mac_rate_limit (set/delete per-MAC Mbps cap + optional enable_qos), and samba (enable/auto_run toggle only). Never modifies passwords, Wi-Fi SSID/PSK, WAN/PPPoE credentials, or factory reset.",
		InputSchema: `{
  "properties": {
    "action": {
      "description": "mac_rate_limit action",
      "enum": [
        "set",
        "delete"
      ],
      "type": "string"
    },
    "anti_attack": {
      "description": "firewall: enable anti-DoS / anti-attack protection",
      "type": "boolean"
    },
    "auto_run": {
      "description": "samba: auto-start toggle",
      "type": "boolean"
    },
    "days": {
      "description": "smart_reboot weekdays: sun, mon, tue, wed, thu, fri, sat, or daily",
      "items": {
        "type": "string"
      },
      "type": "array"
    },
    "down_mbps": {
      "description": "mac_rate_limit max download speed in Mbps",
      "maximum": 10000,
      "minimum": 0.1,
      "type": "number"
    },
    "dry_run": {
      "description": "Preview exact diff without modifying the router (default true).",
      "type": "boolean"
    },
    "enable": {
      "description": "Enable/disable switch for smart_reboot, dmz, or samba",
      "type": "boolean"
    },
    "enable_qos": {
      "description": "mac_rate_limit: optionally toggle stock dynamic QoS master switch",
      "type": "boolean"
    },
    "ip": {
      "description": "dmz: target private LAN IPv4 host address",
      "type": "string"
    },
    "ipv4_enable": {
      "description": "firewall: IPv4 firewall switch (dual-stack firmwares)",
      "type": "boolean"
    },
    "ipv4_level": {
      "enum": [
        "High",
        "Middle",
        "Low"
      ],
      "type": "string"
    },
    "ipv6_enable": {
      "description": "firewall: IPv6 firewall switch (dual-stack firmwares)",
      "type": "boolean"
    },
    "ipv6_level": {
      "enum": [
        "High",
        "Middle",
        "Low"
      ],
      "type": "string"
    },
    "level": {
      "enum": [
        "High",
        "Middle",
        "Low"
      ],
      "type": "string"
    },
    "mac": {
      "description": "mac_rate_limit client MAC address (AA:BB:CC:DD:EE:FF)",
      "type": "string"
    },
    "nat_mode": {
      "enum": [
        "fullcone",
        "port_restricted"
      ],
      "type": "string"
    },
    "rssi_24g": {
      "description": "mesh_roam 2.4GHz RSSI threshold in dBm",
      "maximum": -40,
      "minimum": -90,
      "type": "integer"
    },
    "rssi_5g": {
      "description": "mesh_roam 5GHz RSSI threshold in dBm",
      "maximum": -40,
      "minimum": -90,
      "type": "integer"
    },
    "signal_converse": {
      "description": "mesh_roam weak-signal BTM/roam steering toggle (when supported by firmware)",
      "type": "boolean"
    },
    "target": {
      "enum": [
        "nat_mode",
        "firewall",
        "smart_reboot",
        "mesh_roam",
        "dmz",
        "mac_rate_limit",
        "samba"
      ],
      "type": "string"
    },
    "time": {
      "description": "smart_reboot time in HH:MM (24h, e.g. 04:00)",
      "type": "string"
    },
    "up_mbps": {
      "description": "mac_rate_limit max upload speed in Mbps",
      "maximum": 10000,
      "minimum": 0.1,
      "type": "number"
    },
    "vbss": {
      "description": "mesh_roam VBSS toggle (when supported by firmware)",
      "type": "boolean"
    }
  },
  "required": [
    "target"
  ],
  "type": "object"
}`,
		ReadOnly:   false,
		StockWeb:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			sw, ok := s.be.(stockWebBackend)
			if !ok {
				return mcp.ErrorResult("当前平台不支持原厂网页接口"), nil
			}
			args, err := mcp.DecodeArgs[struct {
				Target         string   `json:"target"`
				DryRun         *bool    `json:"dry_run"`
				NATMode        string   `json:"nat_mode"`
				AntiAttack     *bool    `json:"anti_attack"`
				IPv4Enable     *bool    `json:"ipv4_enable"`
				IPv6Enable     *bool    `json:"ipv6_enable"`
				IPv4Level      string   `json:"ipv4_level"`
				IPv6Level      string   `json:"ipv6_level"`
				Level          string   `json:"level"`
				Enable         *bool    `json:"enable"`
				Days           []string `json:"days"`
				Time           string   `json:"time"`
				RSSI24G        *int     `json:"rssi_24g"`
				RSSI5G         *int     `json:"rssi_5g"`
				SignalConverse *bool    `json:"signal_converse"`
				VBSS           *bool    `json:"vbss"`
				IP             string   `json:"ip"`
				Action         string   `json:"action"`
				MAC            string   `json:"mac"`
				DownMbps       *float64 `json:"down_mbps"`
				UpMbps         *float64 `json:"up_mbps"`
				EnableQoS      *bool    `json:"enable_qos"`
				AutoRun        *bool    `json:"auto_run"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			dryRun := true
			if args.DryRun != nil {
				dryRun = *args.DryRun
			}
			res, err := sw.ManageStockWeb(ctx, stockweb.ManageRequest{
				Target:         args.Target,
				DryRun:         dryRun,
				NATMode:        args.NATMode,
				AntiAttack:     args.AntiAttack,
				IPv4Enable:     args.IPv4Enable,
				IPv6Enable:     args.IPv6Enable,
				IPv4Level:      args.IPv4Level,
				IPv6Level:      args.IPv6Level,
				Level:          args.Level,
				Enable:         args.Enable,
				Days:           args.Days,
				Time:           args.Time,
				RSSI24G:        args.RSSI24G,
				RSSI5G:         args.RSSI5G,
				SignalConverse: args.SignalConverse,
				VBSS:           args.VBSS,
				DMZIP:          args.IP,
				Action:         args.Action,
				MAC:            args.MAC,
				DownMbps:       args.DownMbps,
				UpMbps:         args.UpMbps,
				EnableQoS:      args.EnableQoS,
				AutoRun:        args.AutoRun,
			})
			if err != nil {
				tr := mcp.ErrorResult(err.Error())
				if res.PartialFailure {
					tr.Summary = res.Summary
					tr.NoMutation = false
				}
				return tr, nil
			}
			tr := mcp.JSONResult(res, res.Summary)
			tr.DryRun = res.DryRun
			tr.NoMutation = res.DryRun || res.NoChange
			return tr, nil
		},
	})
}

// ---- MCP Resources (3) ----

func (s *Server) registerResources(srv *mcp.Server) {
	srv.RegisterResource(mcp.ResourceDef{
		URI:         "zteplus://status",
		Name:        "status",
		Title:       "ZTEPlus Live Status",
		Description: "Live ZTEPlus router status snapshot (WAN, DNS/adblock, devices, storage, alerts, clock).",
		MimeType:    "application/json",
		Handler: func(ctx context.Context) (string, error) {
			st := s.be.Status()
			st.UptimeS = int64(time.Since(s.started).Seconds())
			st.UpdatePending = s.be.UpdatePending()
			b, err := json.MarshalIndent(st, "", "  ")
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		URI:         "zteplus://config",
		Name:        "config",
		Title:       "ZTEPlus Secret-Free Configuration",
		Description: "Declarative secret-free snapshot of DNS/hosts, Adblock, Devices, WOL, IPv6, and SideStore.",
		MimeType:    "application/json",
		Handler: func(ctx context.Context) (string, error) {
			b, err := json.MarshalIndent(s.buildSecretFreeConfig(ctx), "", "  ")
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		URI:         "zteplus://guide",
		Name:        "guide",
		Title:       "ZTEPlus Router Debugging & Tuning Playbook",
		Description: "Built-in architecture overview, multi-model ZTE router hardware constraints, packet/DNS pipeline, troubleshooting workflow, and safe-tuning guidelines.",
		MimeType:    "text/markdown",
		Handler: func(ctx context.Context) (string, error) {
			return aiBuiltinGuide, nil
		},
	})
}

// ---- MCP Prompts (3) ----

func (s *Server) registerPrompts(srv *mcp.Server) {
	srv.RegisterPrompt(mcp.PromptDef{
		Name:        "diagnose-site",
		Title:       "Diagnose Site Connectivity",
		Description: "Step-by-step diagnosis for why a domain fails to load, resolves incorrectly, or routes slowly on ZTEPlus.",
		Arguments: []mcp.PromptArgument{
			{Name: "domain", Description: "Target domain name (e.g. example.com)", Required: true},
			{Name: "client_ip", Description: "Optional LAN client IP (e.g. 192.168.5.11)", Required: false},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			domain := strings.TrimSpace(args["domain"])
			if domain == "" {
				return mcp.GetPromptResult{}, errors.New("domain argument is required")
			}
			clientFilter := ""
			if ip := strings.TrimSpace(args["client_ip"]); ip != "" {
				clientFilter = fmt.Sprintf(" for LAN client %s", ip)
			}
			text := fmt.Sprintf(`Diagnose why %q is failing or slow%s on this ZTEPlus router.

Follow this diagnostic sequence using the MCP tools:
1. Call adblock_lookup(domain=%q) to check if adblock or a LAN dns.hosts entry intercepted it.
2. Call dns_logs(domain=%q, client=%q) to inspect winning upstream, rcode, and returned IP(s) (real IP vs NXDOMAIN/SERVFAIL).
3. Call net_probe(target=%q, mode="direct", http_head=true) to compare DNS resolvers and direct TCP/TLS/HTTP reachability.
4. Call router_iptables_stats() to check ZTEPLUS DNS and firewall counters.
5. If packets are dropping or timing out, call router_iptables_stats(include_conntrack=true, client_ip=%q) and optionally a short 5s net_capture(iface="br0", domain_contains=%q, client_ip=%q). Remember the stock FFE/NPU offload caveat for established direct flows.
6. Present root cause + minimal recommended fix. Before modifying config, preview changes cleanly.`,
				domain, clientFilter, domain, domain, strings.TrimSpace(args["client_ip"]),
				domain, strings.TrimSpace(args["client_ip"]), domain, strings.TrimSpace(args["client_ip"]))
			return mcp.GetPromptResult{
				Description: "Diagnose site connectivity for " + domain,
				Messages: []mcp.PromptMessage{{
					Role:    "user",
					Content: mcp.ContentItem{Type: "text", Text: text},
				}},
			}, nil
		},
	})

	srv.RegisterPrompt(mcp.PromptDef{
		Name:        "optimize-network",
		Title:       "Optimize Router Network",
		Description: "Audit DNS latency, adblock rules, DNS/adblock rulesets, and device policies for a specific optimization goal.",
		Arguments: []mcp.PromptArgument{
			{Name: "goal", Description: "Optimization focus: general | latency | adblock | gaming | streaming", Required: false},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			goal := strings.ToLower(strings.TrimSpace(args["goal"]))
			if goal == "" {
				goal = "general"
			}
			text := fmt.Sprintf(`Audit and optimize this ZTEPlus router with focus: %q.

1. Read zteplus://guide and zteplus://config, then call config_backups_list(), router_status(include_vendors=true), router_doctor(), dns_status(), adblock_status(), and devices_list().
2. If config_backups_list() reports has_baseline=false, create a pinned baseline snapshot first via config_backup(action="create", name="baseline", pin=true) before applying any tuning changes.
3. Run dns_probe() to benchmark domestic encrypted (DoH/DoT) and UDP DNS resolvers from this router.
4. Respect router hardware-tier redlines (check live RAM / tier / limits in router_status & stock_hardware_perf, preserve >= 2.5 MiB /Plugin flash floor, keep game consoles/UU on direct_clean when gaming, prefer compact open-source privacy/malware DNS blocklist presets).
5. Summarize concrete bottlenecks found and propose a minimal config change set.
6. Preview changes with config_push(dry_run=true) first; apply with config_push(dry_run=false) (auto_backup=true creates a rolling auto-before-push safety snapshot) only after verifying the diff, then re-run router_doctor().`, goal)
			return mcp.GetPromptResult{
				Description: "Optimize network for goal: " + goal,
				Messages: []mcp.PromptMessage{{
					Role:    "user",
					Content: mcp.ContentItem{Type: "text", Text: text},
				}},
			}, nil
		},
	})

	srv.RegisterPrompt(mcp.PromptDef{
		Name:        "diagnose-plugin",
		Title:       "Diagnose Router Plugin",
		Description: "Step-by-step diagnosis for an installed ZTEPlus .rpkg plugin's startup failures, DNS fallback, REDIRECT hooks, memory/cgroup pressure, and flash headroom.",
		Arguments: []mcp.PromptArgument{
			{Name: "plugin_id", Description: "Optional plugin slug ID (e.g. lan-speed)", Required: false},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			pluginID := strings.TrimSpace(args["plugin_id"])
			target := "the installed plugin(s)"
			toolHint := "plugin_status_<id>"
			if pluginID != "" {
				target = fmt.Sprintf("plugin %q", pluginID)
				toolHint = "plugin_status_" + strings.ReplaceAll(pluginID, "-", "_")
			}
			text := fmt.Sprintf(`Diagnose %s on this ZTEPlus router without requesting raw configuration files, backup recipes, or secrets.

Follow this read-only diagnostic sequence:
1. Call router_status(include_plugins=true) to inspect state, running, storage_location ("internal"/"usb"), health_state, sanitized runtime_summary, missing_dependency, depended_by, schedule/last_run_at/last_run_ok/next_run_at, active_admin_port/active_dns_port/active_redirect_tcp/active_redirect_udp, process_rss_bytes, cgroup_active, cpu_affinity, crash_count, last_error, dns_active/dns_answered/dns_fallback, redirect_active/redirect_chain, ipv6_nat, usb_storage (Beta), and pending_plugin_recipes_count (integer count only).
2. If state is waiting_usb or usb_detached, check usb_storage (mount_point, bound, read_only, no_exec, free_bytes) before assuming a plugin crash. If missing_dependency is non-empty, note the missing or incompatible shared runtime (e.g. zteplus-box).
3. Check tools/list to see whether %s is authorized. If authorized, call it with include_logs=true to inspect host-observed state, health_state, and sanitized runtime_summary alongside up to the last 30 lines (<= 4 KiB) of secret-redacted in-memory stdout/stderr logs (even when the plugin is stopped, backing off, failed, waiting_usb, or usb_detached).
4. Call router_doctor(), dns_status(), and stock_hardware_perf() to check RAM availability, /Plugin flash headroom (>= 2.5 MiB required), DNS fallback health, and CPU0 NET_RX pressure.
5. Summarize the likely root cause clearly, distinguishing host-observed facts from uncertainty. Never ask the user to paste raw config secrets, tokens, or credentials, and remember backup restores never auto-download plugins.
6. Recommend concrete, reversible next steps (for example setting cpu_affinity to "non_cpu0", reconnecting/rebinding USB storage, installing a missing shared runtime, checking service bind-address/port conflicts, lowering memory usage, or disabling/rolling back the plugin via the Web console or ZTEPlus-Tool).`, target, toolHint)
			desc := "Diagnose installed router plugins"
			if pluginID != "" {
				desc = "Diagnose router plugin " + pluginID
			}
			return mcp.GetPromptResult{
				Description: desc,
				Messages: []mcp.PromptMessage{{
					Role:    "user",
					Content: mcp.ContentItem{Type: "text", Text: text},
				}},
			}, nil
		},
	})
}

// ---- Shared Helpers & Declarative config_push ----

type deviceUpdateInput struct {
	MAC           string      `json:"mac"`
	IP            string      `json:"ip"`
	Alias         *string     `json:"alias"`
	Icon          *string     `json:"icon"`
	Role          *model.Role `json:"role"`
	Route         *string     `json:"route"`
	AdblockBypass *bool       `json:"adblock_bypass"`
	UUCoexist     *bool       `json:"uu_coexist"`
	SmartHome     *bool       `json:"smart_home"`
	Known         *bool       `json:"known"`
	Paused        *bool       `json:"internet_paused"`
	PauseMinutes  int         `json:"pause_minutes"`
}

func (in deviceUpdateInput) toPatch() DevicePatch {
	return DevicePatch{
		Route:         in.Route,
		Alias:         in.Alias,
		Icon:          in.Icon,
		Role:          in.Role,
		AdblockBypass: in.AdblockBypass,
		Known:         in.Known,
		UUCoexist:     in.UUCoexist,
		SmartHome:     in.SmartHome,
		Paused:        in.Paused,
		PauseMinutes:  in.PauseMinutes,
	}
}

func (s *Server) resolveDeviceMAC(mac, ip string) (string, *model.Device, error) {
	mac = strings.TrimSpace(mac)
	ip = strings.TrimSpace(ip)
	devs := s.be.Devices()
	if mac != "" {
		norm, err := util.NormalizeMAC(mac)
		if err != nil {
			return "", nil, err
		}
		for i := range devs {
			if devs[i].MAC == norm {
				cp := devs[i]
				return norm, &cp, nil
			}
		}
		return norm, nil, nil
	}
	if ip != "" {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return "", nil, fmt.Errorf("invalid ip %q", ip)
		}
		for i := range devs {
			if devIP := net.ParseIP(devs[i].IP); devIP != nil && parsed.Equal(devIP) {
				cp := devs[i]
				return cp.MAC, &cp, nil
			}
		}
		return "", nil, fmt.Errorf("未找到 IP 为 %s 的设备", ip)
	}
	return "", nil, errors.New("请提供 mac 或 ip")
}

func (s *Server) buildSecretFreeConfig(ctx context.Context) map[string]any {
	st := s.be.Status()
	dns := s.be.DNS()
	white, black := s.be.ManualRules()
	adMeta := s.be.AdFeedMeta()

	var adPresetsActive []string
	for _, kind := range AdKinds {
		if fs, err := s.be.Feed(ctx, kind, FeedRequest{Action: "status"}); err == nil && fs.Preset != "" && !fs.Disabled {
			adPresetsActive = append(adPresetsActive, fs.Preset)
		}
	}

	devs := s.be.Devices()
	devList := make([]map[string]any, 0, len(devs))
	for _, d := range devs {
		if d.Internal {
			continue
		}
		devList = append(devList, map[string]any{
			"mac": d.MAC, "ip": d.IP, "hostname": d.Hostname, "alias": d.Alias, "icon": d.Icon,
			"role": d.Role, "adblock_bypass": d.AdblockBypass,
			"uu_coexist": d.UUCoexist, "smart_home": d.SmartHome, "known": d.Known,
			"internet_paused": d.Paused,
		})
	}

	return map[string]any{
		"version": model.Version,
		"model":   st.Model,
		"dns":     dns.Config,
		"adblock": map[string]any{
			"enabled":        st.Adblock.Enabled,
			"block_mode":     st.Adblock.BlockMode,
			"auto_refresh":   adMeta.AutoRefresh,
			"refresh_hours":  adMeta.RefreshHours,
			"whitelist":      white,
			"blacklist":      black,
			"active_presets": adPresetsActive,
		},
		"devices":     devList,
		"wol_devices": s.be.WOLDevices(),
		"ipv6_rules":  s.be.IPv6Rules(),
		"sidestore":   map[string]any{"enabled": s.be.SideStore().Enabled},
	}
}

// A move to the other list removes the old entry in the same backend
// transaction. Include that removal in the preview, but don't write it twice.
type manualRuleStep struct {
	section string
	names   []string
	apply   func(...string) error
}

func (s *Server) planManualRules(white, black *[]string, merge bool) ([]manualRuleStep, []string, error) {
	normalize := func(raw *[]string) ([]string, error) {
		if raw == nil || len(*raw) == 0 {
			return nil, nil
		}
		return dnsguard.NormalizeDomains(*raw)
	}
	w, err := normalize(white)
	if err != nil {
		return nil, nil, fmt.Errorf("adblock.whitelist: %w", err)
	}
	b, err := normalize(black)
	if err != nil {
		return nil, nil, fmt.Errorf("adblock.blacklist: %w", err)
	}
	target := make(map[string]string, len(w)+len(b))
	for _, name := range w {
		target[name] = "adblock.whitelist"
	}
	for _, name := range b {
		if target[name] != "" {
			return nil, nil, errors.New("adblock: the same domain cannot be requested in both whitelist and blacklist")
		}
		target[name] = "adblock.blacklist"
	}

	var steps []manualRuleStep
	var changes []string
	curWhite, curBlack := s.be.ManualRules()
	for _, list := range []struct {
		section         string
		current, wanted []string
		replace         bool
		add, remove     func(...string) error
	}{
		{"adblock.whitelist", curWhite, w, !merge && white != nil, s.be.AddWhitelist, s.be.RemoveWhitelist},
		{"adblock.blacklist", curBlack, b, !merge && black != nil, s.be.AddBlacklist, s.be.RemoveBlacklist},
	} {
		present := make(map[string]bool, len(list.current))
		var additions, removals []string
		moved := 0
		for _, name := range list.current {
			present[name] = true
			if dst := target[name]; dst != "" && dst != list.section {
				moved++
			} else if dst == "" && list.replace {
				removals = append(removals, name)
			}
		}
		for _, name := range list.wanted {
			if !present[name] {
				additions = append(additions, name)
			}
		}
		if len(additions) > 0 {
			steps = append(steps, manualRuleStep{list.section, additions, list.add})
		}
		if len(removals) > 0 {
			steps = append(steps, manualRuleStep{list.section, removals, list.remove})
		}
		if len(additions)+len(removals)+moved > 0 {
			changes = append(changes, fmt.Sprintf("%s: +%d -%d", list.section, len(additions), len(removals)+moved))
		}
	}
	return steps, changes, nil
}

type configPushArgs struct {
	DryRun     *bool `json:"dry_run"`
	Merge      *bool `json:"merge"`
	AutoBackup *bool `json:"auto_backup"`

	DNS *DNSPatch `json:"dns"`

	Adblock *struct {
		Enabled      *bool     `json:"enabled"`
		Whitelist    *[]string `json:"whitelist"`
		Blacklist    *[]string `json:"blacklist"`
		AutoRefresh  *bool     `json:"auto_refresh"`
		RefreshHours int       `json:"refresh_hours"`
	} `json:"adblock"`
	Devices    []deviceUpdateInput `json:"devices"`
	IPv6Rules  []config.IPv6Rule   `json:"ipv6_rules"`
	WOLDevices []config.WOLDevice  `json:"wol_devices"`
	SideStore  *struct {
		Enabled *bool `json:"enabled"`
	} `json:"sidestore"`
}

func (s *Server) handleConfigPushTool(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
	args, err := mcp.DecodeArgs[configPushArgs](raw)
	if err != nil {
		return mcp.ErrorResult(err.Error()), nil
	}
	dryRun := true
	if args.DryRun != nil {
		dryRun = *args.DryRun
	}
	merge := true
	if args.Merge != nil {
		merge = *args.Merge
	}

	var (
		changes          []string
		warnings         []string
		validationErrors []string
		sections         []string
	)

	// 1. Validate DNS section upfront
	var plannedDNSPatch *DNSPatch
	if args.DNS != nil {
		sections = append(sections, "dns")
		curDNSStatus := s.be.DNS()
		curDNS := curDNSStatus.Config
		before := dnsViewToConfig(curDNS)
		candidate := before
		p := *args.DNS
		if p.Hosts != nil {
			var finalHosts []DNSHostView
			if merge {
				finalHosts = slices.Clone(curDNS.Hosts)
				byDom := map[string]int{}
				for i, h := range finalHosts {
					byDom[strings.ToLower(strings.TrimSuffix(h.Domain, "."))] = i
				}
				for _, h := range *p.Hosts {
					key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.Domain), "."))
					if idx, ok := byDom[key]; ok {
						finalHosts[idx] = h
					} else {
						byDom[key] = len(finalHosts)
						finalHosts = append(finalHosts, h)
					}
				}
			} else {
				finalHosts = slices.Clone(*p.Hosts)
			}
			p.Hosts = &finalHosts
		}
		p.ApplySettings(&candidate)
		if vErr := candidate.Validate(); vErr != nil {
			validationErrors = append(validationErrors, "dns: "+vErr.Error())
		} else if ceiling := curDNSStatus.CacheCeiling; ceiling > 0 && candidate.CacheSize > ceiling && p.CacheSize != nil && *p.CacheSize != curDNS.CacheSize {
			validationErrors = append(validationErrors, fmt.Sprintf("dns: 当前设备 DNS 缓存条数上限为 %d", ceiling))
		} else if diff := describeDNSDiff(before, candidate, curDNS, p); diff != "" {
			plannedDNSPatch = &p
			changes = append(changes, diff)
		}
	}

	// 2. Validate Adblock section upfront
	var manualSteps []manualRuleStep
	if args.Adblock != nil {
		sections = append(sections, "adblock")
		curAd := s.be.Adblock()
		if args.Adblock.Enabled != nil && *args.Adblock.Enabled != curAd.Enabled {
			changes = append(changes, fmt.Sprintf("adblock.enabled: %v -> %v", curAd.Enabled, *args.Adblock.Enabled))
		}
		if args.Adblock.RefreshHours != 0 && (args.Adblock.RefreshHours < 1 || args.Adblock.RefreshHours > 168) {
			validationErrors = append(validationErrors, "adblock.refresh_hours: must be 1..168")
		} else if args.Adblock.AutoRefresh != nil || args.Adblock.RefreshHours != 0 {
			changes = append(changes, "adblock.schedule updated")
		}
		steps, diff, err := s.planManualRules(args.Adblock.Whitelist, args.Adblock.Blacklist, merge)
		if err != nil {
			validationErrors = append(validationErrors, err.Error())
		} else {
			manualSteps = steps
			changes = append(changes, diff...)
		}
	}

	// 4. Validate Devices section upfront
	type resolvedDeviceChange struct {
		mac   string
		patch DevicePatch
	}
	var plannedDevices []resolvedDeviceChange
	if len(args.Devices) > 0 {
		sections = append(sections, "devices")
		callerIP := net.ParseIP(mcp.ClientIPFromContext(ctx))
		for i, d := range args.Devices {
			mac, targetDev, rErr := s.resolveDeviceMAC(d.MAC, d.IP)
			if rErr != nil {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d]: %v", i, rErr))
				continue
			}
			if d.Role != nil && !d.Role.Valid() {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d] (%s): invalid role %q", i, mac, *d.Role))
				continue
			}
			if d.Alias != nil && len(strings.TrimSpace(*d.Alias)) > 64 {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d] (%s): alias too long", i, mac))
				continue
			}
			if d.Icon != nil && !config.ValidDeviceIcon(strings.ToLower(strings.TrimSpace(*d.Icon))) {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d] (%s): invalid icon %q", i, mac, *d.Icon))
				continue
			}
			if d.PauseMinutes != 0 {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d] (%s): pause_minutes 临时暂停为非持久化运行态，不支持在 config_push 中批量下发，请改用单步 device_update", i, mac))
				continue
			}
			if d.Paused != nil && *d.Paused && callerIP != nil && targetDev != nil && callerIP.Equal(net.ParseIP(targetDev.IP)) {
				validationErrors = append(validationErrors, fmt.Sprintf("devices[%d] (%s): 请使用另一台设备管理当前终端的上网权限", i, mac))
				continue
			}
			plannedDevices = append(plannedDevices, resolvedDeviceChange{mac: mac, patch: d.toPatch()})
			changes = append(changes, fmt.Sprintf("device %s updated", mac))
		}
	}

	// 5. Validate IPv6 rules upfront
	var plannedIPv6 []config.IPv6Rule
	if len(args.IPv6Rules) > 0 {
		sections = append(sections, "ipv6_rules")
		for i, r := range args.IPv6Rules {
			check := r
			if strings.TrimSpace(check.ID) == "" {
				check.ID = fmt.Sprintf("push-v6-%d", i+1)
			}
			norm, vErr := stewards.ValidateIPv6Rule(check)
			if vErr != nil {
				validationErrors = append(validationErrors, fmt.Sprintf("ipv6_rules[%d]: %v", i, vErr))
				continue
			}
			if strings.TrimSpace(r.ID) == "" {
				norm.ID = ""
			}
			plannedIPv6 = append(plannedIPv6, norm)
			changes = append(changes, fmt.Sprintf("ipv6_rule %s (%s)", firstNonEmptyStr(norm.ID, norm.Name), norm.Suffix))
		}
	}

	// 6. Validate WOL devices upfront
	var plannedWOL []config.WOLDevice
	if len(args.WOLDevices) > 0 {
		sections = append(sections, "wol_devices")
		for i, w := range args.WOLDevices {
			norm, vErr := stewards.ValidateWOLDevice(w)
			if vErr != nil {
				validationErrors = append(validationErrors, fmt.Sprintf("wol_devices[%d]: %v", i, vErr))
				continue
			}
			plannedWOL = append(plannedWOL, norm)
			changes = append(changes, fmt.Sprintf("wol %s (%s)", firstNonEmptyStr(norm.ID, norm.Name), norm.MAC))
		}
	}

	// 7. Validate SideStore upfront
	if args.SideStore != nil {
		sections = append(sections, "sidestore")
		if args.SideStore.Enabled == nil {
			validationErrors = append(validationErrors, "sidestore.enabled is required")
		} else {
			cur := s.be.SideStore().Enabled
			if *args.SideStore.Enabled != cur {
				changes = append(changes, fmt.Sprintf("sidestore.enabled: %v -> %v", cur, *args.SideStore.Enabled))
			}
		}
	}

	if len(sections) == 0 {
		warnings = append(warnings, "未提供任何配置块（支持 dns, adblock, devices, ipv6_rules, wol_devices, sidestore）")
	}
	if dryRun {
		warnings = append(warnings, "dry_run=true：本次仅预览变更，未写入任何配置；确认无误后请设置 dry_run=false 执行")
	}
	if changes == nil {
		changes = []string{}
	}
	if warnings == nil {
		warnings = []string{}
	}
	if validationErrors == nil {
		validationErrors = []string{}
	}

	valid := len(validationErrors) == 0
	if dryRun {
		return mcp.ToolResult{
			Data: map[string]any{
				"dry_run":           true,
				"valid":             valid,
				"sections":          sections,
				"changes":           changes,
				"warnings":          warnings,
				"validation_errors": validationErrors,
			},
			Summary: fmt.Sprintf("dry_run: %d changes, valid=%v", len(changes), valid),
			DryRun:  true,
		}, nil
	}

	if !valid {
		return mcp.ToolResult{
			Data: map[string]any{
				"dry_run":           false,
				"valid":             false,
				"applied":           false,
				"changes":           changes,
				"warnings":          warnings,
				"validation_errors": validationErrors,
			},
			IsError: true,
			Summary: fmt.Sprintf("config_push rejected (%d validation errors)", len(validationErrors)),
		}, nil
	}

	// Replaying an unchanged plan must not rotate the previous recovery point.
	if len(changes) == 0 {
		return mcp.ToolResult{
			Data: map[string]any{
				"dry_run":           false,
				"valid":             true,
				"applied":           false,
				"applied_sections":  []string{},
				"changes":           changes,
				"warnings":          warnings,
				"validation_errors": validationErrors,
			},
			Summary:    "no configuration changes",
			NoMutation: true,
		}, nil
	}

	// Create rolling auto-before-push snapshot before applying live changes (default true).
	// Fail closed: if creating the protection snapshot fails, abort immediately without
	// mutating any live configuration.
	autoBackup := true
	if args.AutoBackup != nil {
		autoBackup = *args.AutoBackup
	}
	var backupSnapshotID string
	snapBE, hasSnapBE := s.be.(snapshotBackend)
	if autoBackup && hasSnapBE {
		snap, bErr := snapBE.CreateSnapshot(ctx, SnapshotCreateRequest{
			Name:   "auto-before-push",
			Source: "auto",
			Note:   "config_push 自动保护快照",
		})
		if bErr != nil {
			errMsg := "自动创建保护快照失败，已中止下发（未修改任何配置）: " + bErr.Error()
			return mcp.ToolResult{
				Data: map[string]any{
					"dry_run":           false,
					"valid":             true,
					"applied":           false,
					"applied_steps":     []string{},
					"failed_step":       "auto_backup",
					"error":             errMsg,
					"backup_error":      bErr.Error(),
					"warnings":          warnings,
					"validation_errors": validationErrors,
				},
				IsError: true,
				Summary: errMsg,
			}, nil
		}
		backupSnapshotID = snap.ID
	}

	// Apply validated changes via backend methods.
	var applied []string
	appliedSteps := []string{}
	markStep := func(step string) {
		if len(appliedSteps) == 0 || appliedSteps[len(appliedSteps)-1] != step {
			appliedSteps = append(appliedSteps, step)
		}
	}
	fail := func(step string, cause error) mcp.ToolResult {
		data := map[string]any{
			"dry_run":           false,
			"valid":             true,
			"applied":           false,
			"applied_steps":     appliedSteps,
			"failed_step":       step,
			"error":             cause.Error(),
			"warnings":          warnings,
			"validation_errors": validationErrors,
		}
		if backupSnapshotID != "" {
			data["backup_snapshot_id"] = backupSnapshotID
		}
		summary := fmt.Sprintf("failed at %s: %v", step, cause)
		if len(appliedSteps) > 0 {
			if backupSnapshotID != "" && hasSnapBE {
				rbCtx := ctx
				var rbCancel context.CancelFunc
				if rbCtx.Err() != nil {
					rbCtx, rbCancel = context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
					defer rbCancel()
				}
				rbRes, rbErr := snapBE.RestoreSnapshot(context.WithValue(rbCtx, aiRestoreKey{}, true), backupSnapshotID, mcp.ClientIPFromContext(ctx))
				if rbErr != nil {
					data["rolled_back"] = false
					data["rolled_back_cleanly"] = false
					data["rollback_error"] = rbErr.Error()
					summary = fmt.Sprintf("failed at %s (%v); automatic rollback failed: %v", step, cause, rbErr)
				} else if len(rbRes.Warnings) > 0 {
					data["rolled_back"] = true
					data["rolled_back_cleanly"] = false
					data["rollback_warnings"] = rbRes.Warnings
					summary = fmt.Sprintf("failed at %s (%v); automatically rolled back to %s with %d warning(s)", step, cause, backupSnapshotID, len(rbRes.Warnings))
				} else {
					data["rolled_back"] = true
					data["rolled_back_cleanly"] = true
					summary = fmt.Sprintf("failed at %s (%v); automatically rolled back to %s", step, cause, backupSnapshotID)
				}
			} else {
				data["rolled_back"] = false
				data["rolled_back_cleanly"] = false
				if !autoBackup {
					data["rollback_error"] = "auto_backup disabled; no snapshot available for automatic rollback"
				} else {
					data["rollback_error"] = "snapshot backend unavailable; no snapshot available for automatic rollback"
				}
			}
		}
		return mcp.ToolResult{
			Data:    data,
			IsError: true,
			Summary: summary,
		}
	}

	if plannedDNSPatch != nil {
		if err := s.be.UpdateDNS(ctx, *plannedDNSPatch); err != nil {
			return fail("dns", err), nil
		}
		markStep("dns")
		applied = append(applied, "dns")
	}
	if args.Adblock != nil {
		if args.Adblock.Enabled != nil {
			if _, err := s.be.SetAdblockEnabled(ctx, *args.Adblock.Enabled); err != nil {
				return fail("adblock.enabled", err), nil
			}
			markStep("adblock.enabled")
		}
		if args.Adblock.AutoRefresh != nil || args.Adblock.RefreshHours != 0 {
			if _, err := s.be.Feed(ctx, "adblock", FeedRequest{
				Action: "settings", AutoRefresh: args.Adblock.AutoRefresh, Hours: args.Adblock.RefreshHours,
			}); err != nil {
				return fail("adblock.schedule", err), nil
			}
			markStep("adblock.schedule")
		}
		for _, step := range manualSteps {
			if err := step.apply(step.names...); err != nil {
				return fail(step.section, err), nil
			}
			markStep(step.section)
		}
		applied = append(applied, "adblock")
	}
	if len(plannedDevices) > 0 {
		for _, item := range plannedDevices {
			if _, err := s.be.UpdateDevice(item.mac, item.patch); err != nil {
				return fail("devices:"+item.mac, err), nil
			}
			markStep("devices:" + item.mac)
		}
		applied = append(applied, "devices")
	}
	if len(plannedIPv6) > 0 {
		existing := map[string]bool{}
		for _, cur := range s.be.IPv6Rules() {
			existing[cur.ID] = true
		}
		for _, r := range plannedIPv6 {
			if r.ID != "" && existing[r.ID] {
				name, suffix, proto, en := r.Name, r.Suffix, r.Proto, r.Enabled
				ports := slices.Clone(r.Ports)
				if _, err := s.be.UpdateIPv6Rule(ctx, r.ID, IPv6RulePatch{
					Name: &name, Suffix: &suffix, Ports: &ports, Proto: &proto, Enabled: &en,
				}); err != nil {
					return fail("ipv6_rules:"+r.ID, err), nil
				}
				markStep("ipv6_rules:" + r.ID)
			} else {
				if _, err := s.be.AddIPv6Rule(ctx, r); err != nil {
					return fail("ipv6_rules", err), nil
				}
				markStep("ipv6_rules")
			}
		}
		applied = append(applied, "ipv6_rules")
	}
	if len(plannedWOL) > 0 {
		existing := map[string]bool{}
		for _, cur := range s.be.WOLDevices() {
			existing[cur.ID] = true
		}
		for _, w := range plannedWOL {
			id := w.ID
			if id == "" {
				id = w.MAC
			}
			if existing[id] {
				if err := s.be.DeleteWOL(id); err != nil {
					return fail("wol_devices:"+id, err), nil
				}
				markStep("wol_devices:" + id)
			}
			if _, err := s.be.AddWOL(w); err != nil {
				return fail("wol_devices:"+id, err), nil
			}
			markStep("wol_devices:" + id)
		}
		applied = append(applied, "wol_devices")
	}
	if args.SideStore != nil && args.SideStore.Enabled != nil {
		if _, err := s.be.SetSideStore(ctx, *args.SideStore.Enabled); err != nil {
			return fail("sidestore", err), nil
		}
		markStep("sidestore")
		applied = append(applied, "sidestore")
	}

	outData := map[string]any{
		"dry_run":           false,
		"valid":             true,
		"applied":           true,
		"applied_sections":  applied,
		"changes":           changes,
		"warnings":          warnings,
		"validation_errors": validationErrors,
	}
	if backupSnapshotID != "" {
		outData["backup_snapshot_id"] = backupSnapshotID
	}
	return mcp.JSONResult(outData, fmt.Sprintf("applied %d changes (%s)", len(changes), strings.Join(applied, ","))), nil
}

func dnsViewToConfig(v DNSView) config.DNSConfig {
	out := config.DNSConfig{
		Strategy:       v.Strategy,
		StockFallback:  v.StockFallback,
		CacheEnabled:   v.CacheEnabled,
		CacheSize:      v.CacheSize,
		MinTTL:         v.MinTTL,
		MaxTTL:         v.MaxTTL,
		AntiPollution:  v.AntiPollution,
		AutoProbeHours: v.AutoProbeHours,
		AutoApply:      v.AutoApply,
		DualWANMode:    v.DualWANMode,
		Upstreams:      dnsUpstreamConfigs(v.Upstreams),
		WAN2Upstreams:  dnsUpstreamConfigs(v.WAN2Upstreams),
	}
	for _, h := range v.Hosts {
		out.Hosts = append(out.Hosts, config.DNSHost{
			Domain: h.Domain, IP: h.IP, Enabled: h.Enabled, Note: h.Note,
		})
	}
	return out
}

// Compare the validated settings, including defaults applied by DNSConfig.Validate.
// Collection contents can include private addresses, so report counts only.
func describeDNSDiff(before, after config.DNSConfig, view DNSView, patch DNSPatch) string {
	var parts []string
	scalar := func(key string, from, to any) {
		if from != to {
			parts = append(parts, fmt.Sprintf("%s=%v->%v", key, from, to))
		}
	}
	scalar("strategy", before.Strategy, after.Strategy)
	scalar("stock_fallback", before.StockFallback, after.StockFallback)
	scalar("cache_enabled", before.CacheEnabled, after.CacheEnabled)
	scalar("cache_size", before.CacheSize, after.CacheSize)
	scalar("min_ttl", before.MinTTL, after.MinTTL)
	scalar("max_ttl", before.MaxTTL, after.MaxTTL)
	scalar("anti_pollution", before.AntiPollution, after.AntiPollution)
	scalar("auto_probe_hours", before.AutoProbeHours, after.AutoProbeHours)
	scalar("auto_apply", before.AutoApply, after.AutoApply)
	if patch.AntiDOT != nil {
		scalar("anti_dot", view.AntiDOT, *patch.AntiDOT)
	}
	if patch.QuicReject != nil {
		scalar("quic_reject", view.QuicReject, *patch.QuicReject)
	}
	if !slices.Equal(before.Upstreams, after.Upstreams) {
		parts = append(parts, fmt.Sprintf("upstreams=%d", len(after.Upstreams)))
	}
	if !slices.Equal(before.Hosts, after.Hosts) {
		parts = append(parts, fmt.Sprintf("hosts=%d", len(after.Hosts)))
	}
	scalar("dual_wan_mode", before.EffectiveDualWANMode(), after.EffectiveDualWANMode())
	if !slices.Equal(before.WAN2Upstreams, after.WAN2Upstreams) {
		parts = append(parts, fmt.Sprintf("wan2_upstreams=%d", len(after.WAN2Upstreams)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "dns: " + strings.Join(parts, ", ")
}

func (s *Server) captureExcludePorts() []int {
	seen := map[int]bool{}
	var ports []int
	addPort := func(raw string) {
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil {
				raw = u.Host
			}
		}
		_, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			return
		}
		if n, err := strconv.Atoi(portStr); err == nil && n > 0 && n <= 65535 && !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	addPort(s.ListenAddr())
	addPort(s.cfg.Listen)
	if len(ports) == 0 {
		ports = []int{9099}
	}
	return ports
}

func maskSubscriptionURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted-url]"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func clampInt(v, def, minV, maxV int) int {
	if v == 0 {
		return def
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func enrichPluginReadView(in rpkghost.Inventory) map[string]any {
	view := pluginReadView(in)
	items, ok := view["items"].([]map[string]any)
	if !ok || len(items) != len(in.Items) {
		return view
	}
	for i, item := range in.Items {
		row := items[i]
		loc := strings.TrimSpace(item.StorageLocation)
		if loc == "" {
			loc = rpkghost.StorageInternal
		}
		row["storage_location"] = loc
		if item.HealthState != "" {
			row["health_state"] = item.HealthState
		}
		if item.MCPEnabled {
			if sum := rpkghost.SanitizeMCPSummary(item.RuntimeSummary); sum != nil {
				row["runtime_summary"] = sum
			}
		}
		if item.MissingDependency != "" {
			row["missing_dependency"] = item.MissingDependency
		}
		if len(item.DependedBy) > 0 {
			row["depended_by"] = slices.Clone(item.DependedBy)
		}
		if item.Manifest.Schedule != "" {
			row["schedule"] = item.Manifest.Schedule
		}
		if item.LastRunAt != "" {
			row["last_run_at"] = item.LastRunAt
		}
		if item.LastRunOK != nil {
			row["last_run_ok"] = *item.LastRunOK
		}
		if item.NextRunAt != "" {
			row["next_run_at"] = item.NextRunAt
		}
		if item.ActiveAdminPort > 0 {
			row["active_admin_port"] = item.ActiveAdminPort
		}
		if item.ActiveDNSPort > 0 {
			row["active_dns_port"] = item.ActiveDNSPort
		}
		if item.ActiveRedirectTCP > 0 {
			row["active_redirect_tcp"] = item.ActiveRedirectTCP
		}
		if item.ActiveRedirectUDP > 0 {
			row["active_redirect_udp"] = item.ActiveRedirectUDP
		}
	}
	return view
}

func countRecipeItems(v any) int {
	if v == nil {
		return 0
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		return rv.Len()
	}
	return 0
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
