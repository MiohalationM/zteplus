package server

import (
	"zteplus/internal/rpkghost"
)

// pluginReadView projects a minimal, secret-free plugin summary for read-only MCP inspection.
func pluginReadView(in rpkghost.Inventory) map[string]any {
	items := make([]map[string]any, 0, len(in.Items))
	for _, item := range in.Items {
		items = append(items, map[string]any{
			"id":                 item.ID,
			"name":               item.Manifest.Name,
			"version":            item.Manifest.Version,
			"arch":               item.Manifest.Arch,
			"kind":               item.Manifest.Kind,
			"signature_status":   item.SignatureStatus,
			"privileged":         item.Manifest.Privileged,
			"state":              item.State,
			"running":            item.Running,
			"autostart":          item.Autostart,
			"process_rss_bytes":  item.RSSBytes,
			"cgroup_active":      item.CgroupActive,
			"cpu_affinity":       item.Manifest.CPUAffinity,
			"crash_count":        item.CrashCount,
			"last_error":         rpkghost.SanitizeMCPError(item.LastError),
			"dns_active":         item.NetworkStatus.DNSActive,
			"dns_answered":       item.NetworkStatus.DNSAnswered,
			"dns_fallback":       item.NetworkStatus.DNSFallback,
			"redirect_active":    item.NetworkStatus.RedirectActive,
			"redirect_chain":     item.NetworkStatus.RedirectChain,
			"ipv6_nat":           item.NetworkStatus.IPv6NAT,
			"rollback_available": item.RollbackAvailable,
		})
	}
	return map[string]any{
		"items":       items,
		"available":   in.Available,
		"quarantined": in.Quarantined,
		"read_only":   true,
	}
}
