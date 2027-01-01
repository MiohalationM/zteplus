// Package stewards contains the five built-in Tier-0 stewards plus the
// security, IPv6 and WOL helpers that ship inside the single zteplus binary.
package stewards

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/util"
)

// DeviceRegistry discovers LAN devices from /proc/net/arp + DHCP leases +
// router sendcmd tables and merges persisted per-MAC policy overrides.
type DeviceRegistry struct {
	mu         sync.Mutex
	arpPath    string
	leasesPath string
	lanBridge  string
	wanPort    string
	lanPrefix  netip.Prefix
	cmd        CommandRunner
	now        func() time.Time
	overrides  map[string]config.DeviceOverride
	devices    map[string]*model.Device
	stockIPv6  map[string]string
	arpOnly    map[string]bool // ARP-only discovery candidates without explicit AccessDev online evidence
	staleARP   map[string]bool // suppressed ARP-only candidates, still eligible for live sampling

	switchStats *SwitchStats
	roles       portRoles         // snapshot corresponding to the last discovery
	portSilk    map[string]string // ethN -> DevInfo.DeviceSummary silkscreen
}

// NewDeviceRegistry creates a registry.  Paths may be empty to disable a source.
func NewDeviceRegistry(arpPath, leasesPath string, overrides map[string]config.DeviceOverride, now func() time.Time) *DeviceRegistry {
	if now == nil {
		now = time.Now
	}
	r := &DeviceRegistry{
		arpPath: arpPath, leasesPath: leasesPath, now: now,
		roles:     defaultPortRoles,
		overrides: map[string]config.DeviceOverride{},
		devices:   map[string]*model.Device{},
	}
	for k, v := range overrides {
		mac, err := util.NormalizeMAC(k)
		if err != nil {
			continue
		}
		r.overrides[mac] = v
		// Keep paused and labelled devices editable after a reboot, even while offline.
		if v.Paused || v.SmartHome {
			r.devices[mac] = &model.Device{MAC: mac, Alias: v.Alias, Icon: v.Icon, Known: v.Known, Role: v.Role,
				AdblockBypass: v.AdblockBypass, IgnoreHighUpload: v.IgnoreHighUpload, UUCoexist: v.UUCoexist, SmartHome: v.SmartHome, Paused: v.Paused}
		}
	}
	return r
}

// SetLANBridge restricts ARP discovery to the configured LAN bridge on
// non-br0 platforms (such as OpenWrt "br-lan") so WAN VLANs and VPN tunnels
// never leak into the LAN device list.
func (r *DeviceRegistry) SetLANBridge(iface string) {
	r.mu.Lock()
	r.lanBridge = strings.TrimSpace(iface)
	r.mu.Unlock()
}

// SetWANPort overrides which physical port counts as WAN for ARP filtering.
// Keep it in sync with SwitchStats.SetWANPort so a remapped WAN port does not
// leak uplink ARP entries while the former WAN port keeps its LAN devices.
func (r *DeviceRegistry) SetWANPort(name string) {
	r.mu.Lock()
	r.wanPort = strings.TrimSpace(name)
	r.mu.Unlock()
}

// SetSwitchStats shares the physical LAN membership used by the traffic meter.
func (r *DeviceRegistry) SetSwitchStats(s *SwitchStats) {
	r.mu.Lock()
	r.switchStats = s
	r.mu.Unlock()
}

// SetPortSilk stores the stock chassis silkscreen names parsed from
// DevInfo.DeviceSummary (ethN -> silkscreen). Used only as a display label.
func (r *DeviceRegistry) SetPortSilk(silk map[string]string) {
	var cloned map[string]string
	if len(silk) > 0 {
		cloned = make(map[string]string, len(silk))
		for k, v := range silk {
			cloned[k] = v
		}
	}
	r.mu.Lock()
	r.portSilk = cloned
	r.mu.Unlock()
}

// SetLANCIDR restricts /tmp/dhcp.leases discovery to the configured LAN subnet
// when paired with a non-br0 bridge, preventing sibling VLAN bridges (such as
// guest or IoT bridges sharing dnsmasq) from leaking into the main LAN.
func (r *DeviceRegistry) SetLANCIDR(cidr string) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	r.mu.Lock()
	if err == nil {
		r.lanPrefix = pfx.Masked()
	} else {
		r.lanPrefix = netip.Prefix{}
	}
	r.mu.Unlock()
}

// SetCommandRunner installs an optional sendcmd runner for ZTE 4B8 DHCPSHostInfo
// and AccessDev lookups.
func (r *DeviceRegistry) SetCommandRunner(c CommandRunner) {
	r.mu.Lock()
	r.cmd = c
	r.mu.Unlock()
}

type dhcpInfo struct {
	dev         model.Device
	vendorClass string
	isContainer bool
	active      bool
	reported    bool
}

// Refresh rescans ARP, DHCP leases, and (when available) router sendcmd tables,
// returning the merged device list.
func (r *DeviceRegistry) Refresh() []model.Device {
	r.mu.Lock()
	cmd := r.cmd
	arpPath := r.arpPath
	leasesPath := r.leasesPath
	lanBridge := r.lanBridge
	wanPort := r.wanPort
	sw := r.switchStats
	lanPrefix := r.lanPrefix
	silk := r.portSilk
	r.mu.Unlock()

	roles := sw.rolesOrDefault(wanPort)
	if len(silk) > 0 {
		roles.silk = silk
	}
	arp := map[string]model.Device{}
	if arpPath != "" {
		if b, err := os.ReadFile(arpPath); err == nil {
			for _, d := range parseARPForPorts(b, lanBridge, roles) {
				arp[d.MAC] = d
			}
		}
	}
	leases := map[string]dhcpInfo{}
	strictBridge := lanBridge != "" && lanBridge != "br0"
	if leasesPath != "" {
		if b, err := os.ReadFile(leasesPath); err == nil {
			for _, d := range ParseDHCPLeases(b) {
				if strictBridge && lanPrefix.IsValid() {
					ip, err := netip.ParseAddr(d.IP)
					if err != nil || !lanPrefix.Contains(ip.Unmap()) {
						continue
					}
				}
				leases[d.MAC] = dhcpInfo{dev: d}
			}
		}
	}
	containers := map[string]string{}
	if cmd != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if out, _, err := cmd.Run(ctx, sendcmdBin, "1", "DB", "p", "DHCPSHostInfo"); err == nil {
			for _, rec := range ParseDHCPSHostInfo(out) {
				_, inARP := arp[rec.dev.MAC]
				_, inLeases := leases[rec.dev.MAC]
				if !allowStrictLANRecord(rec, inARP, inLeases, lanBridge, lanPrefix, strictBridge) {
					continue
				}
				cur := leases[rec.dev.MAC]
				if cur.dev.MAC == "" {
					cur.dev.MAC = rec.dev.MAC
				}
				if rec.dev.IP != "" && cur.dev.IP == "" {
					cur.dev.IP = rec.dev.IP
				}
				if rec.dev.Hostname != "" && cur.dev.Hostname == "" {
					cur.dev.Hostname = rec.dev.Hostname
				}
				if rec.dev.Interface != "" && cur.dev.Interface == "" {
					cur.dev.Interface = rec.dev.Interface
				}
				if rec.vendorClass != "" && cur.vendorClass == "" {
					cur.vendorClass = rec.vendorClass
				}
				leases[rec.dev.MAC] = cur
			}
		}
		if out, _, err := cmd.Run(ctx, sendcmdBin, "1", "DB", "p", "AccessDev"); err == nil {
			for _, rec := range ParseAccessDev(out) {
				if rec.isContainer {
					if rec.dev.Interface != "" {
						containers[rec.dev.MAC] = rec.dev.Interface
					}
					continue
				}
				_, inARP := arp[rec.dev.MAC]
				_, inLeases := leases[rec.dev.MAC]
				if !allowStrictLANRecord(rec, inARP, inLeases, lanBridge, lanPrefix, strictBridge) {
					continue
				}
				if !rec.active && !inARP && !inLeases {
					// Ignore dormant historical AccessDev records not seen in ARP or DHCP.
					continue
				}
				cur := leases[rec.dev.MAC]
				if cur.dev.MAC == "" {
					cur.dev.MAC = rec.dev.MAC
				}
				if rec.dev.IP != "" && cur.dev.IP == "" {
					cur.dev.IP = rec.dev.IP
				}
				if rec.dev.Hostname != "" && cur.dev.Hostname == "" {
					cur.dev.Hostname = rec.dev.Hostname
				}
				if rec.dev.StockAlias != "" {
					cur.dev.StockAlias = rec.dev.StockAlias
				}
				if rec.dev.Interface != "" {
					cur.dev.Interface = rec.dev.Interface
				}
				if rec.vendorClass != "" {
					cur.vendorClass = rec.vendorClass
				}
				cur.reported = true
				cur.active = cur.active || rec.active
				if rec.active && rec.dev.IP != "" {
					cur.dev.IP = rec.dev.IP
				}
				leases[rec.dev.MAC] = cur
			}
		}
		cancel()
	}

	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles = roles
	for mac, d := range arp {
		meta := leases[mac]
		if iface, ok := containers[mac]; ok {
			meta.isContainer = true
			if meta.dev.Interface == "" {
				meta.dev.Interface = iface
			}
			if meta.dev.Hostname == "" {
				meta.dev.Hostname = "LXC (" + iface + ")"
			}
		}
		r.mergeLocked(mac, d, meta, !meta.reported || meta.active, now)
	}
	for mac, meta := range leases {
		if _, seen := arp[mac]; !seen {
			r.mergeLocked(mac, model.Device{}, meta, meta.active, now)
		}
	}
	// Keep previously seen devices that are temporarily offline, but bound the
	// registry: an uncustomised guest that has been gone for a week is noise
	// and would otherwise accumulate forever on a long-lived router.
	for mac, old := range r.devices {
		if _, present := arp[mac]; present {
			continue
		}
		if _, present := leases[mac]; present {
			continue
		}
		old.Online = false
		delete(r.staleARP, mac)
		delete(r.arpOnly, mac)
		if now.Sub(old.LastSeen) > deviceRetention && !customised(*old) {
			delete(r.devices, mac)
		}
	}
	return r.listLocked()
}

// deviceRetention is how long an offline, unconfigured client is remembered.
const deviceRetention = 7 * 24 * time.Hour

// customised reports whether the user (or a feature) attached any policy to a
// device.  Such entries are never pruned: the user expects them back.
func customised(d model.Device) bool {
	return (d.Role != "" && d.Role != model.RoleAdblockOnly && d.Role != model.RoleSmart) ||
		d.Alias != "" || d.Icon != "" || d.AdblockBypass ||
		d.IgnoreHighUpload || d.Known || d.UUCoexist || d.SmartHome || d.PauseUntil != 0 || d.Paused
}

func (r *DeviceRegistry) mergeLocked(mac string, arp model.Device, meta dhcpInfo, online bool, now time.Time) {
	lease := meta.dev
	dev := r.devices[mac]
	if dev == nil {
		dev = &model.Device{MAC: mac, Role: model.RoleAdblockOnly, LastSeen: now}
		r.devices[mac] = dev
	}
	if lease.IP != "" {
		dev.IP = lease.IP
	}
	if arp.IP != "" {
		dev.IP = arp.IP
	}
	dev.Internal = meta.isContainer
	if lease.Hostname != "" {
		dev.Hostname = lease.Hostname
	}
	if lease.StockAlias != "" {
		dev.StockAlias = lease.StockAlias
	} else if meta.reported {
		dev.StockAlias = ""
	}
	if lease.Interface != "" {
		dev.Interface = lease.Interface
	} else if arp.Interface != "" && (dev.Interface == "" || r.roles.inBridge(arp.Interface)) {
		dev.Interface = arp.Interface
	}
	if meta.isContainer && dev.Hostname == "" && dev.Interface != "" {
		dev.Hostname = "LXC (" + dev.Interface + ")"
	}
	if v := InferVendor(mac, dev.Hostname, meta.vendorClass, dev.Interface); v != "" {
		dev.Vendor = v
	}

	ov := r.overrides[mac]
	dev.Role = ov.Role
	if dev.Role == "" {
		dev.Role = model.RoleAdblockOnly
	}
	dev.Alias = ov.Alias
	dev.Icon = ov.Icon
	dev.AdblockBypass = ov.AdblockBypass
	dev.IgnoreHighUpload = ov.IgnoreHighUpload
	dev.Known = ov.Known
	dev.UUCoexist = ov.UUCoexist
	dev.SmartHome, dev.Paused = ov.SmartHome, ov.Paused
	if online && !meta.reported && !meta.active {
		if r.arpOnly == nil {
			r.arpOnly = make(map[string]bool)
		}
		r.arpOnly[mac] = true
	} else {
		delete(r.arpOnly, mac)
		delete(r.staleARP, mac)
	}
	dev.Online = online && !r.staleARP[mac]
	if dev.Online {
		dev.LastSeen = now
	}
}

func cloneDevice(d model.Device) model.Device {
	d.IPv6Addrs = slices.Clone(d.IPv6Addrs)
	return d
}

func (r *DeviceRegistry) listLocked() []model.Device {
	out := make([]model.Device, 0, len(r.devices))
	for _, d := range r.devices {
		out = append(out, cloneDevice(*d))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

// List returns a sorted snapshot.
func (r *DeviceRegistry) List() []model.Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listLocked()
}

// Get returns one device.
func (r *DeviceRegistry) Get(mac string) (model.Device, bool) {
	n, err := util.NormalizeMAC(mac)
	if err != nil {
		return model.Device{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[n]
	if !ok {
		return model.Device{}, false
	}
	return cloneDevice(*d), true
}

// Update writes a policy override and returns the new state.  The caller
// persists the override in config.
func (r *DeviceRegistry) Update(mac string, patch config.DeviceOverride) (config.DeviceOverride, model.Device, error) {
	n, err := util.NormalizeMAC(mac)
	if err != nil {
		return config.DeviceOverride{}, model.Device{}, err
	}
	if !patch.Role.Valid() {
		return config.DeviceOverride{}, model.Device{}, fmt.Errorf("stewards: invalid role %q", patch.Role)
	}
	r.mu.Lock()
	r.overrides[n] = patch
	dev := r.devices[n]
	if dev == nil {
		dev = &model.Device{MAC: n, LastSeen: r.now()}
		r.devices[n] = dev
	}
	dev.Alias = patch.Alias
	dev.Icon = patch.Icon
	dev.Role = patch.Role
	dev.AdblockBypass = patch.AdblockBypass
	dev.IgnoreHighUpload = patch.IgnoreHighUpload
	dev.Known = patch.Known
	dev.UUCoexist = patch.UUCoexist
	dev.SmartHome, dev.Paused = patch.SmartHome, patch.Paused
	out := cloneDevice(*dev)
	r.mu.Unlock()
	return patch, out, nil
}

// Overrides returns a copy for persistence.
func (r *DeviceRegistry) Overrides() map[string]config.DeviceOverride {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]config.DeviceOverride, len(r.overrides))
	for k, v := range r.overrides {
		out[k] = v
	}
	return out
}

// ReplaceOverrides atomically replaces all persisted per-MAC policy overrides
// and updates the live device map in place (used for hot snapshot restores).
func (r *DeviceRegistry) ReplaceOverrides(overrides map[string]config.DeviceOverride) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[string]config.DeviceOverride, len(overrides))
	for mac, ov := range overrides {
		if n, err := util.NormalizeMAC(mac); err == nil {
			next[n] = ov
		}
	}
	r.overrides = next
	for mac, dev := range r.devices {
		if ov, ok := next[mac]; ok {
			dev.Alias = ov.Alias
			dev.Icon = ov.Icon
			dev.Role = ov.Role
			if dev.Role == "" {
				dev.Role = model.RoleAdblockOnly
			}
			dev.AdblockBypass = ov.AdblockBypass
			dev.Known = ov.Known
			dev.UUCoexist = ov.UUCoexist
			dev.SmartHome, dev.Paused = ov.SmartHome, ov.Paused
		} else {
			dev.Alias = ""
			dev.Icon = ""
			dev.Role = model.RoleAdblockOnly
			dev.AdblockBypass = false
			dev.Known = false
			dev.UUCoexist = false
			dev.SmartHome, dev.Paused = false, false
			if !dev.Online {
				delete(r.staleARP, mac)
				delete(r.arpOnly, mac)
				delete(r.devices, mac)
			}
		}
	}
	for mac, ov := range next {
		if _, exists := r.devices[mac]; !exists {
			role := ov.Role
			if role == "" {
				role = model.RoleAdblockOnly
			}
			r.devices[mac] = &model.Device{
				MAC:           mac,
				Alias:         ov.Alias,
				Icon:          ov.Icon,
				Role:          role,
				AdblockBypass: ov.AdblockBypass,
				Known:         ov.Known,
				UUCoexist:     ov.UUCoexist,
				SmartHome:     ov.SmartHome,
				Paused:        ov.Paused,
			}
		}
	}
}

func allowStrictLANRecord(rec dhcpInfo, inARP, inLeases bool, lanBridge string, lanPrefix netip.Prefix, strictBridge bool) bool {
	if !strictBridge {
		return true
	}
	lowIface := strings.ToLower(strings.TrimSpace(rec.dev.Interface))
	if strings.HasPrefix(lowIface, "br-") && rec.dev.Interface != lanBridge {
		return false
	}
	if lanPrefix.IsValid() {
		if rec.dev.IP != "" {
			ip, err := netip.ParseAddr(rec.dev.IP)
			if err != nil || !lanPrefix.Contains(ip.Unmap()) {
				return false
			}
			return true
		}
		return inARP || inLeases
	}
	return true
}

func isWirelessDeviceIface(iface string) bool {
	if strings.HasPrefix(iface, "wlan") || strings.HasPrefix(iface, "ath") || strings.HasPrefix(iface, "ra") || strings.HasPrefix(iface, "rai") {
		return true
	}
	if strings.HasPrefix(iface, "wl") && len(iface) > 2 {
		for _, ch := range iface[2:] {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// SetStockIPv6 records stock LaninfoDev IPv6 addresses separately from neighbor-
// derived IPv6Addrs so rotated neighbor addresses clear cleanly without
// lingering in d.IPv6. Passing nil preserves existing stock IPv6 entries.
func (r *DeviceRegistry) SetStockIPv6(stock map[string]string) {
	if stock == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[string]string, len(stock))
	for mac, raw := range stock {
		norm, err := util.NormalizeMAC(mac)
		if err != nil {
			continue
		}
		if c, ok := canonicalGlobalOrULAIPv6(raw); ok {
			next[norm] = c
		}
	}
	r.stockIPv6 = next
}

// SetIPv6Neighbors replaces each device's IPv6Addrs from a successful
// ParseIPv6Neigh snapshot. Passing nil preserves existing addresses so transient
// command failures do not wipe known neighbor mappings.
func (r *DeviceRegistry) SetIPv6Neighbors(neigh map[string][]string) {
	if neigh == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for mac, d := range r.devices {
		if d.Internal {
			continue
		}
		stock := r.stockIPv6[mac]
		if addrs := neigh[mac]; len(addrs) > 0 {
			merged := mergeUniqueIPv6(addrs)
			d.IPv6Addrs = merged
			if stock != "" {
				d.IPv6 = stock
			} else if len(merged) > 0 {
				d.IPv6 = merged[0]
			} else {
				d.IPv6 = ""
			}
		} else {
			d.IPv6Addrs = nil
			d.IPv6 = stock
		}
	}
}

// SetTraffic applies net-monitor estimates to the device snapshot.
func (r *DeviceRegistry) SetTraffic(devices []model.Device) {
	r.SetTrafficWithLinks(devices, nil)
}

// PrepareTrafficSample restores suppressed candidates in the private slice. A
// reconnect can then be detected without exposing stale entries on Refresh.
func (r *DeviceRegistry) PrepareTrafficSample(devices []model.Device) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range devices {
		if r.staleARP[devices[i].MAC] {
			devices[i].Online = true
		}
	}
}

// SetTrafficWithLinks publishes rates and the corresponding online state together.
func (r *DeviceRegistry) SetTrafficWithLinks(devices []model.Device, links map[string]DeviceLinkMeta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range devices {
		if d, ok := r.devices[e.MAC]; ok {
			// Complete ARP entries without explicit AccessDev online evidence
			// can outlive a disconnected client.
			if r.arpOnly[e.MAC] && (d.Online || r.staleARP[e.MAC]) {
				meta, known := links[e.MAC]
				stale := known && !meta.Active && e.RateSource != "wifi" && e.Signal == 0 && e.WiFiMode == "" && e.RxBps == 0 && e.TxBps == 0
				if stale {
					if r.staleARP == nil {
						r.staleARP = make(map[string]bool)
					}
					r.staleARP[e.MAC] = true
				} else {
					delete(r.staleARP, e.MAC)
				}
				d.Online = !stale
			}
			devices[i].Online = d.Online
			if e.Interface != "" && (d.Interface == "" || d.Interface == "br0" || d.Interface == "br-lan" || strings.HasPrefix(d.Interface, "br-") || isWirelessDeviceIface(e.Interface)) {
				d.Interface = e.Interface
			}
			if e.IPv6 != "" {
				d.IPv6 = e.IPv6
			}
			if len(e.IPv6Addrs) > 0 {
				d.IPv6Addrs = mergeUniqueIPv6(e.IPv6Addrs)
			}
			d.ConnCount = e.ConnCount
			d.RateSource, d.RxBps, d.TxBps = e.RateSource, e.RxBps, e.TxBps
			d.Signal, d.LinkMbps, d.WiFiMode = e.Signal, e.LinkMbps, e.WiFiMode
			d.RxBpsEst = e.RxBpsEst
			d.TxBpsEst = e.TxBpsEst
			d.RxBytesEst = e.RxBytesEst
			d.TxBytesEst = e.TxBytesEst
		}
	}
}

func canonicalGlobalOrULAIPv6(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexByte(s, ':') < 0 {
		return "", false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", false
	}
	if addr.Is4() || addr.Is4In6() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
		return "", false
	}
	return addr.String(), true
}

func mergeUniqueIPv6(existing []string, extra ...string) []string {
	if len(existing) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(extra))
	out := make([]string, 0, len(existing)+len(extra))
	add := func(raw string) {
		c, ok := canonicalGlobalOrULAIPv6(raw)
		if !ok {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	for _, s := range existing {
		add(s)
	}
	for _, s := range extra {
		add(s)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// ParseIPv6Neigh parses `ip -6 neigh` output into deduplicated, sorted global
// unicast and ULA IPv6 addresses per normalized unicast MAC. Link-local (fe80::),
// multicast, loopback, unspecified, IPv4-mapped, FAILED, and INCOMPLETE rows
// are skipped. Returns nil when no usable entries are found.
func ParseIPv6Neigh(raw []byte) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	grouped := make(map[string]map[string]struct{})
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		state := strings.ToUpper(f[len(f)-1])
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		ip, ok := canonicalGlobalOrULAIPv6(f[0])
		if !ok {
			continue
		}
		macRaw := ""
		for i := 1; i+1 < len(f); i++ {
			if strings.EqualFold(f[i], "lladdr") {
				macRaw = f[i+1]
				break
			}
		}
		if macRaw == "" {
			continue
		}
		mac, err := util.NormalizeMAC(macRaw)
		if err != nil {
			continue
		}
		set := grouped[mac]
		if set == nil {
			set = make(map[string]struct{}, 2)
			grouped[mac] = set
		}
		set[ip] = struct{}{}
	}
	if len(grouped) == 0 {
		return nil
	}
	out := make(map[string][]string, len(grouped))
	for mac, set := range grouped {
		addrs := make([]string, 0, len(set))
		for ip := range set {
			addrs = append(addrs, ip)
		}
		sort.Strings(addrs)
		out[mac] = addrs
	}
	return out
}

// ApplyIPv6Neighbors merges parsed `ip -6 neigh` global/ULA addresses into
// devices in place, deduplicating and sorting per device. Primary IPv6 is only
// filled when currently empty.
func ApplyIPv6Neighbors(devices []model.Device, neigh map[string][]string) {
	if len(devices) == 0 || len(neigh) == 0 {
		return
	}
	for i := range devices {
		d := &devices[i]
		if d.Internal {
			continue
		}
		mac := d.MAC
		if norm, err := util.NormalizeMAC(mac); err == nil {
			mac = norm
		}
		addrs := neigh[mac]
		if len(addrs) == 0 {
			continue
		}
		merged := mergeUniqueIPv6(d.IPv6Addrs, append([]string{d.IPv6}, addrs...)...)
		if len(merged) == 0 {
			continue
		}
		d.IPv6Addrs = merged
		if d.IPv6 == "" {
			d.IPv6 = merged[0]
		}
	}
}

// ApplyDeviceLinkMeta enriches a device slice in-place with stock LaninfoDev /
// EasyMesh link topology metadata and sensible local-interface fallbacks.
func ApplyDeviceLinkMeta(devices []model.Device, links map[string]DeviceLinkMeta) {
	defaultPortRoles.applyDeviceLinkMeta(devices, links)
}

// ApplyDeviceLinkMeta uses the same port snapshot as ARP discovery, including
// when a cached device list is served without another filesystem probe.
func (r *DeviceRegistry) ApplyDeviceLinkMeta(devices []model.Device, links map[string]DeviceLinkMeta) {
	r.mu.Lock()
	roles := r.roles
	silk := r.portSilk
	r.mu.Unlock()
	if len(silk) > 0 {
		roles.silk = silk
	}
	roles.applyDeviceLinkMeta(devices, links)
}

func (p portRoles) applyDeviceLinkMeta(devices []model.Device, links map[string]DeviceLinkMeta) {
	for i := range devices {
		d := &devices[i]
		if d.Internal {
			continue
		}
		liveWiFi := d.Online && (isWirelessDeviceIface(d.Interface) || d.RateSource == "wifi" || d.Signal < 0 || d.WiFiMode != "")
		if meta, ok := links[d.MAC]; ok {
			staleWiredConflict := liveWiFi && !meta.Active && (meta.ConnectionType == "wired" || meta.PortLabel != "" || meta.MeshParent != "" || meta.MeshParentMAC != "")
			if staleWiredConflict {
				d.ConnectionType = "wifi"
				d.PortLabel = ""
				d.WiFiBand = ""
				d.MeshParent = ""
				d.MeshParentMAC = ""
			} else {
				if meta.ConnectionType != "" {
					d.ConnectionType = meta.ConnectionType
				}
				d.PortLabel = meta.PortLabel
				d.WiFiBand = meta.WiFiBand
				d.MeshParent = meta.MeshParent
				d.MeshParentMAC = meta.MeshParentMAC
			}
			d.BehindMesh = !staleWiredConflict && (meta.BehindMesh || meta.MeshParent != "" || meta.MeshParentMAC != "")
			d.IsMeshNode = meta.IsMeshNode
			d.MeshName = meta.MeshName
			if meta.StockAlias != "" {
				d.StockAlias = meta.StockAlias
			}
			if meta.IPv6 != "" {
				d.IPv6 = meta.IPv6
				if len(d.IPv6Addrs) > 0 {
					d.IPv6Addrs = mergeUniqueIPv6(d.IPv6Addrs, meta.IPv6)
				}
			}
			if d.Online && !staleWiredConflict {
				if meta.UptimeSeconds > 0 {
					d.UptimeSeconds = meta.UptimeSeconds
				}
				if d.LinkMbps == 0 && meta.LinkMbps > 0 {
					d.LinkMbps = meta.LinkMbps
				}
				if meta.ConnectionType == "wifi" {
					if d.Signal == 0 && meta.SignalDBm < 0 {
						d.Signal = meta.SignalDBm
					}
					if d.WiFiMode == "" && meta.WiFiMode != "" {
						d.WiFiMode = meta.WiFiMode
					}
				}
			}
		}
		if d.ConnectionType == "" {
			switch {
			case isWirelessDeviceIface(d.Interface) || d.RateSource == "wifi" || d.Signal < 0 || d.WiFiMode != "":
				d.ConnectionType = "wifi"
			case p.isLANPort(d.Interface):
				d.ConnectionType = "wired"
				if d.PortLabel == "" && d.MeshParent == "" && d.MeshParentMAC == "" && !d.BehindMesh && d.Interface != "eth0" {
					d.PortLabel = "LAN" + d.Interface[3:]
				}
			}
		}
		if d.ConnectionType == "wired" && !d.BehindMesh && p.isLANPort(d.Interface) {
			switch {
			case p.bridged && d.Interface == "eth4": // SR7420 SFP+ socket
				d.PortLabel = "SFP+"
			case d.Interface == "eth0":
				// eth0 was the factory WAN socket. When blind-mate remapping
				// turns it into a LAN port, show the stock chassis silkscreen
				// from DevInfo.DeviceSummary (e.g. "W-2.5-WAN" / "E-2.5-LAN1");
				// if firmware exposes none, keep "eth0" rather than guess LANx.
				if d.PortLabel == "" {
					if silk := p.silkName("eth0"); silk != "" {
						d.PortLabel = silk
					} else {
						d.PortLabel = "eth0"
					}
				}
			}
		}
	}
}

// Summary returns headline counters.
func (r *DeviceRegistry) Summary() model.DeviceSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	var sum model.DeviceSummary
	for _, d := range r.devices {
		if d.Internal {
			continue
		}
		sum.Total++
		if d.Online {
			sum.Online++
		}
	}
	return sum
}

// Exclude all unbridged uplinks in live mode, including secondary WANs.
func (p *portRoles) isWANARPInterface(iface string) bool {
	if iface == "" {
		return false
	}
	if n, ok := ethIndex(iface); ok {
		return p.lan&(1<<n) == 0
	}
	if iface == p.wan || iface == "lo" || iface == "sw" || iface == "idm" {
		return true
	}
	for _, prefix := range []string{"nbif", "ppp", "nas", "wwan", "rmnet", "pon", "oam"} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

// ParseARP parses /proc/net/arp, returning only complete, valid unicast MACs
// on LAN interfaces (filtering out WAN/uplink ARP entries such as nbif0/eth0).
func ParseARP(b []byte) []model.Device {
	return ParseARPForBridge(b, "")
}

// ParseARPForBridge parses /proc/net/arp. When lanBridge is set to a non-br0
// bridge (e.g. "br-lan"), only entries on that bridge are accepted; otherwise
// legacy ZTE br0/wlan* filtering applies.
func ParseARPForBridge(b []byte, lanBridge string) []model.Device {
	return ParseARPForBridgeWAN(b, lanBridge, "")
}

// ParseARPForBridgeWAN is ParseARPForBridge with an explicit WAN physical port
// override. An empty wanPort keeps the legacy eth0 filtering.
func ParseARPForBridgeWAN(b []byte, lanBridge, wanPort string) []model.Device {
	return parseARPForPorts(b, lanBridge, rolesForWAN(strings.TrimSpace(wanPort)))
}

func parseARPForPorts(b []byte, lanBridge string, roles portRoles) []model.Device {
	lanBridge = strings.TrimSpace(lanBridge)
	strictBridge := lanBridge != "" && lanBridge != "br0"
	var out []model.Device
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		// IP HW-type Flags HW-address Mask Device
		flags, err := strconv.ParseUint(f[2], 0, 32)
		if err != nil || flags&2 == 0 {
			continue // incomplete
		}
		if strictBridge {
			if f[5] != lanBridge {
				continue
			}
		} else if roles.isWANARPInterface(f[5]) {
			continue
		}
		mac, err := util.NormalizeMAC(f[3])
		if err != nil {
			continue
		}
		if net.ParseIP(f[0]) == nil {
			continue
		}
		out = append(out, model.Device{MAC: mac, IP: f[0], Interface: f[5], Online: true})
	}
	return out
}

var sendcmdTagRE = regexp.MustCompile(`(?i:</?Row\b)|<DM\s+[^>]+>`)

func parseSendcmdRows(b []byte) []map[string]string {
	var rows []map[string]string
	var cur map[string]string
	flush := func() {
		if len(cur) > 0 {
			rows = append(rows, cur)
		}
		cur = nil
	}
	for _, elem := range sendcmdTagRE.FindAllString(string(b), -1) {
		if !strings.HasPrefix(elem, "<DM") {
			flush()
			continue
		}
		nm := dmNameRE.FindStringSubmatch(elem)
		vm := dmValRE.FindStringSubmatch(elem)
		if len(nm) >= 2 && len(vm) >= 3 {
			if cur == nil {
				cur = map[string]string{}
			}
			cur[nm[1]] = vm[2]
		}
	}
	flush()
	return rows
}

func cleanHostname(h string) string {
	h = strings.TrimSpace(h)
	if h == "" || h == "*" || strings.EqualFold(h, "unknown") {
		return ""
	}
	return h
}

// ParseDHCPSHostInfo parses `sendcmd 1 DB p DHCPSHostInfo` XML rows into device leases.
func ParseDHCPSHostInfo(b []byte) []dhcpInfo {
	var out []dhcpInfo
	for _, row := range parseSendcmdRows(b) {
		mac, err := util.NormalizeMAC(row["MacAddr"])
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(row["IpAddr"])
		if net.ParseIP(ip) == nil {
			ip = ""
		}
		out = append(out, dhcpInfo{
			dev: model.Device{
				MAC:       mac,
				IP:        ip,
				Hostname:  cleanHostname(row["HostName"]),
				Interface: strings.TrimSpace(row["PhyPort"]),
			},
			vendorClass: strings.TrimSpace(row["VendorClassID"]),
		})
	}
	return out
}

// ParseAccessDev parses `sendcmd 1 DB p AccessDev` XML rows, tagging LXC veth/vcli
// interfaces as router-internal containers.
func ParseAccessDev(b []byte) []dhcpInfo {
	var out []dhcpInfo
	for _, row := range parseSendcmdRows(b) {
		mac, err := util.NormalizeMAC(row["MACAddress"])
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(row["IPAddress"])
		if net.ParseIP(ip) == nil {
			ip = ""
		}
		iface := strings.TrimSpace(row["Interface"])
		lowIface := strings.ToLower(iface)
		isContainer := strings.HasPrefix(lowIface, "veth") || strings.HasPrefix(lowIface, "vcli")
		host := cleanHostname(row["HostName"])
		out = append(out, dhcpInfo{
			dev: model.Device{
				MAC:        mac,
				IP:         ip,
				Hostname:   host,
				StockAlias: cleanStockAlias(row["AliasName"], "", host, mac, ip),
				Interface:  iface,
			},
			vendorClass: strings.TrimSpace(row["VendorClassID"]),
			isContainer: isContainer,
			active:      strings.TrimSpace(row["Active"]) == "1",
		})
	}
	return out
}

// verifiedOUI maps verified lowercase 3-octet IEEE OUI prefixes to vendor names.
var verifiedOUI = map[string]string{
	"cc:28:aa": "ASUSTek",
	"e4:fe:43": "Xiaomi",
	"68:ab:bc": "Xiaomi",
	"74:0e:a4": "Apple",
}

func isRandomizedMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b0, err := strconv.ParseUint(mac[:2], 16, 8)
	if err != nil {
		return false
	}
	// Bit 1 (0x02) = locally administered; Bit 0 (0x01) = unicast (0).
	return (b0&0x02) != 0 && (b0&0x01) == 0
}

// InferVendor infers a device manufacturer from verified IEEE OUIs, DHCP VendorClassID,
// hostname conventions, interface type, and locally-administered random MAC bits.
func InferVendor(mac, hostname, vendorClass, iface string) string {
	lowIface := strings.ToLower(strings.TrimSpace(iface))
	if strings.HasPrefix(lowIface, "veth") || strings.HasPrefix(lowIface, "vcli") {
		return "路由器容器 (LXC)"
	}

	normMAC := strings.ToLower(strings.TrimSpace(mac))
	randomized := isRandomizedMAC(normMAC)
	if !randomized && len(normMAC) >= 8 {
		if v, ok := verifiedOUI[normMAC[:8]]; ok {
			return v
		}
	}

	brand := inferBrandFromText(hostname, vendorClass)
	if brand != "" {
		if randomized {
			return brand + " (随机 MAC)"
		}
		return brand
	}
	if randomized {
		return "随机 MAC 设备"
	}
	return ""
}

func inferBrandFromText(hostname, vendorClass string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	vc := strings.ToLower(strings.TrimSpace(vendorClass))
	both := h + " " + vc

	switch {
	case strings.Contains(h, "lumi-") || strings.Contains(h, "lumi_") || strings.Contains(both, "aqara"):
		return "Aqara / 绿米"
	case strings.Contains(both, "iphone") || strings.Contains(both, "ipad") || strings.Contains(both, "ipod") ||
		strings.Contains(both, "macbook") || strings.Contains(both, "imac") || strings.Contains(both, "appletv") ||
		strings.Contains(both, "airpods") || strings.Contains(both, "homepod") || strings.Contains(vc, "apple") ||
		h == "watch" || strings.HasPrefix(h, "watch-") || strings.HasPrefix(h, "watch_") || strings.Contains(h, "applewatch") ||
		strings.Contains(h, "miode"):
		return "Apple"
	case strings.Contains(both, "chuangmi") || strings.Contains(both, "zhimi") || strings.Contains(both, "yeelink") ||
		strings.Contains(both, "roborock") || strings.Contains(both, "dreame") || strings.Contains(both, "viomi") ||
		strings.Contains(both, "xiaomi") || strings.Contains(both, "redmi") || strings.Contains(both, "mijia") ||
		strings.Contains(h, "_mibt") || strings.Contains(h, "-mibt") || strings.Contains(h, "_miap") ||
		strings.Contains(h, "mitv") || strings.Contains(h, "mibox"):
		return "Xiaomi / 米家"
	case strings.Contains(both, "huawei") || strings.Contains(both, "honor") || strings.Contains(h, "matebook") || strings.Contains(h, "matepad"):
		return "Huawei / Honor"
	case strings.Contains(both, "oppo") || strings.Contains(both, "oneplus") || strings.Contains(both, "realme"):
		return "OPPO"
	case strings.Contains(both, "vivo") || strings.Contains(both, "iqoo"):
		return "vivo"
	case strings.Contains(both, "samsung") || strings.Contains(both, "galaxy"):
		return "Samsung"
	case strings.Contains(both, "pixel"):
		return "Google"
	case strings.Contains(vc, "msft") || strings.Contains(both, "windows") ||
		strings.HasPrefix(h, "desktop-") || strings.HasPrefix(h, "laptop-") || strings.Contains(h, "surface"):
		return "Windows PC"
	case strings.Contains(both, "ps3") || strings.Contains(both, "ps4") || strings.Contains(both, "ps5") || strings.Contains(both, "playstation"):
		return "Sony PlayStation"
	case strings.Contains(both, "nintendo") || h == "switch":
		return "Nintendo"
	case strings.Contains(both, "xbox"):
		return "Xbox"
	case strings.Contains(both, "synology") || strings.Contains(h, "diskstation"):
		return "Synology"
	case strings.Contains(both, "qnap"):
		return "QNAP"
	case strings.Contains(both, "espressif") || strings.HasPrefix(h, "esp_") || strings.Contains(h, "tasmota"):
		return "Espressif IoT"
	case strings.Contains(both, "tuya") || strings.Contains(both, "smartlife"):
		return "Tuya IoT"
	case strings.Contains(both, "android") || strings.Contains(vc, "dhcpcd"):
		return "Android"
	default:
		return ""
	}
}

// ParseDHCPLeases parses dnsmasq lease lines: expiry mac ip hostname clientid.
func ParseDHCPLeases(b []byte) []model.Device {
	var out []model.Device
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		mac, err := util.NormalizeMAC(f[1])
		if err != nil {
			continue
		}
		if net.ParseIP(f[2]) == nil {
			continue
		}
		host := ""
		if len(f) >= 4 && f[3] != "*" {
			host = f[3]
		}
		out = append(out, model.Device{MAC: mac, IP: f[2], Hostname: host, Online: true})
	}
	return out
}

// TruncateDeviceAlias truncates s to at most 64 UTF-8 bytes without splitting
// multi-byte runes, matching ValidateDevicePatch.
func TruncateDeviceAlias(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 64 {
		return s
	}
	n := 0
	for i := range s {
		if i > 64 {
			break
		}
		n = i
	}
	return strings.TrimSpace(s[:n])
}

// ValidateDevicePatch is shared by the HTTP layer.
func ValidateDevicePatch(p config.DeviceOverride) error {
	if !p.Role.Valid() {
		return errors.New("invalid role")
	}
	if len(p.Alias) > 64 {
		return errors.New("alias too long")
	}
	if !config.ValidDeviceIcon(p.Icon) {
		return errors.New("invalid device icon")
	}
	return nil
}
