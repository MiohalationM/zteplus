package devmock

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

type devSnapshotPayload struct {
	Created          time.Time                        `json:"Created"`
	Mode             model.Mode                       `json:"ProxyMode"`
	Daily            bool                             `json:"Daily"`
	Automatic        bool                             `json:"Automatic"`
	Sites            config.SiteRules                 `json:"Sites"`
	Policy           config.OutletPolicy              `json:"Policy"`
	Chains           [4]config.Chain                  `json:"Chains"`
	DNS              config.DNSConfig                 `json:"DNS"`
	AdblockEnabled   bool                             `json:"AdblockEnabled"`
	Whitelist        []string                         `json:"Allow"`
	Blacklist        []string                         `json:"Block"`
	WOL              []config.WOLDevice               `json:"WOL"`
	IPv6             []config.IPv6Rule                `json:"IPv6"`
	SideStoreEnabled bool                             `json:"SideStoreEnabled"`
	Devices          map[string]config.DeviceOverride `json:"Devices"`
}

type devSnapshot struct {
	meta    server.ConfigSnapshot
	payload devSnapshotPayload
}

func (b *Backend) captureMockPayloadLocked() devSnapshotPayload {
	wl := make([]string, 0, len(b.whitelist))
	for d := range b.whitelist {
		wl = append(wl, d)
	}
	slices.Sort(wl)
	bl := make([]string, 0, len(b.blacklist))
	for d := range b.blacklist {
		bl = append(bl, d)
	}
	slices.Sort(bl)
	devs := make(map[string]config.DeviceOverride, len(b.devices))
	for mac, d := range b.devices {
		devs[mac] = config.DeviceOverride{
			Route:         d.Route,
			RouteSlot:     d.RouteSlot,
			Alias:         d.Alias,
			Role:          d.Role,
			AdblockBypass: d.AdblockBypass,
			Known:         d.Known,
			UUCoexist:     d.UUCoexist,
			SmartHome:     d.SmartHome,
			Paused:        d.Paused,
		}
	}
	dnsCopy := b.cfg.DNS
	dnsCopy.Upstreams = slices.Clone(b.cfg.DNS.Upstreams)
	dnsCopy.Hosts = slices.Clone(b.cfg.DNS.Hosts)
	ipv6Copy := make([]config.IPv6Rule, len(b.ipv6))
	for i, r := range b.ipv6 {
		r.Ports = slices.Clone(r.Ports)
		ipv6Copy[i] = r
	}
	pol := b.cfg.Proxy.Policy
	pol.Nodes = maps.Clone(pol.Nodes)
	return devSnapshotPayload{
		Created:          b.now().UTC(),
		Mode:             b.mode,
		Daily:            b.cfg.Proxy.Daily,
		Automatic:        b.cfg.Proxy.Automatic,
		Sites:            b.cfg.Proxy.Sites,
		Policy:           pol,
		Chains:           b.cfg.Proxy.Chains,
		DNS:              dnsCopy,
		AdblockEnabled:   b.cfg.Adblock.Enabled,
		Whitelist:        wl,
		Blacklist:        bl,
		WOL:              slices.Clone(b.wol),
		IPv6:             ipv6Copy,
		SideStoreEnabled: b.sideStoreEnabled,
		Devices:          devs,
	}
}

func mockSnapshotBaseline(s server.ConfigSnapshot) bool {
	if s.Pinned {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(s.Name))
	return strings.Contains(lower, "baseline") || strings.Contains(s.Name, "基线")
}

// ListSnapshots implements server.snapshotBackend.
func (b *Backend) ListSnapshots() (server.SnapshotListResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := make([]server.ConfigSnapshot, 0, len(b.snapshots))
	var totalBytes int64
	hasBaseline := false
	for _, s := range b.snapshots {
		list = append(list, s.meta)
		totalBytes += s.meta.SizeBytes
		if mockSnapshotBaseline(s.meta) {
			hasBaseline = true
		}
	}
	return server.SnapshotListResult{
		Snapshots:   list,
		Count:       len(list),
		MaxCount:    server.MaxSnapshots,
		TotalBytes:  totalBytes,
		MaxBytes:    server.MaxSnapshotsBytes,
		HasBaseline: hasBaseline,
	}, nil
}

// CreateSnapshot implements server.snapshotBackend.
func (b *Backend) CreateSnapshot(ctx context.Context, req server.SnapshotCreateRequest) (server.ConfigSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return server.ConfigSnapshot{}, err
	}
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source != "ai" && source != "auto" {
		source = "manual"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		if source == "auto" {
			name = "auto-before-push"
		} else if source == "ai" {
			name = "AI 快照"
		} else {
			name = "手动快照"
		}
	}
	if len([]rune(name)) > 48 || strings.ContainsFunc(name, unicode.IsControl) {
		return server.ConfigSnapshot{}, errors.New("快照名称长度不能超过 48 个字符且不能含控制字符")
	}
	note := strings.TrimSpace(req.Note)
	if len([]rune(note)) > 160 || strings.ContainsFunc(note, unicode.IsControl) {
		return server.ConfigSnapshot{}, errors.New("快照备注长度不能超过 160 个字符且不能含控制字符")
	}
	pinned := req.Pinned
	if req.Pin != nil && !pinned {
		pinned = *req.Pin
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	payload := b.captureMockPayloadLocked()
	raw, err := json.Marshal(payload)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(raw)
	_ = gw.Close()
	gz := buf.Bytes()
	gzSize := int64(len(gz))
	if gzSize > server.MaxSnapshotsBytes {
		return server.ConfigSnapshot{}, errors.New("单个配置快照超过 512 KiB 上限")
	}

	rolling := source == "auto" && (name == "auto-before-push" || strings.HasPrefix(name, "auto-"))
	kept := make([]devSnapshot, 0, len(b.snapshots)+1)
	var keptBytes int64
	for _, s := range b.snapshots {
		if rolling && !s.meta.Pinned && s.meta.Source == "auto" && s.meta.Name == name {
			continue
		}
		kept = append(kept, s)
		keptBytes += s.meta.SizeBytes
	}
	for len(kept)+1 > server.MaxSnapshots || keptBytes+gzSize > server.MaxSnapshotsBytes {
		evictIdx := -1
		for i := len(kept) - 1; i >= 0; i-- {
			if !kept[i].meta.Pinned {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			return server.ConfigSnapshot{}, errors.New("快照数量或空间已达上限，且现有快照均已锁定，请先解锁或删除旧快照")
		}
		keptBytes -= kept[evictIdx].meta.SizeBytes
		kept = append(kept[:evictIdx], kept[evictIdx+1:]...)
	}

	now := b.now().UTC()
	if !now.After(b.lastSnapTime) {
		now = b.lastSnapTime.Add(time.Millisecond)
	}
	b.lastSnapTime = now
	tok, err := util.RandomToken(4)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	id := fmt.Sprintf("snap-%s-%s", now.Format("20060102-150405"), tok)
	proxyEn := payload.Mode != model.ModeBypass
	dnsEn := len(payload.DNS.EnabledUpstreams()) > 0 || len(payload.DNS.Hosts) > 0
	adEn := payload.AdblockEnabled
	ssEn := payload.SideStoreEnabled
	routing := string(payload.Sites.Routing)
	if routing == "" {
		routing = "smart"
	}
	meta := server.ConfigSnapshot{
		ID:               id,
		Name:             name,
		Note:             note,
		Source:           source,
		Pinned:           pinned,
		CreatedAt:        now.Format(time.RFC3339Nano),
		SizeBytes:        gzSize,
		SHA256:           util.SHA256Hex(gz),
		Version:          model.Version,
		Routing:          routing,
		ProxyMode:        string(payload.Mode),
		ProxyEnabled:     &proxyEn,
		DNSEnabled:       &dnsEn,
		AdblockEnabled:   &adEn,
		SideStoreEnabled: &ssEn,
		Devices:          len(payload.Devices),
		Rules:            len(payload.Whitelist) + len(payload.Blacklist),
		WOL:              len(payload.WOL),
		IPv6Rules:        len(payload.IPv6),
	}
	b.snapshots = append([]devSnapshot{{meta: meta, payload: payload}}, kept...)
	return meta, nil
}

func mockDiffChanges(cur, target devSnapshotPayload) []string {
	changes := []string{}
	if cur.Mode != target.Mode {
		changes = append(changes, fmt.Sprintf("proxy.mode: %s -> %s", cur.Mode, target.Mode))
	}
	if cur.Sites != target.Sites {
		changes = append(changes, "proxy.sites: 站点分流规则变更")
	}
	if cur.AdblockEnabled != target.AdblockEnabled {
		changes = append(changes, fmt.Sprintf("adblock.enabled: %v -> %v", cur.AdblockEnabled, target.AdblockEnabled))
	}
	if !slices.Equal(cur.Whitelist, target.Whitelist) {
		changes = append(changes, fmt.Sprintf("adblock.whitelist: %d -> %d", len(cur.Whitelist), len(target.Whitelist)))
	}
	if !slices.Equal(cur.Blacklist, target.Blacklist) {
		changes = append(changes, fmt.Sprintf("adblock.blacklist: %d -> %d", len(cur.Blacklist), len(target.Blacklist)))
	}
	if !reflect.DeepEqual(cur.DNS, target.DNS) {
		changes = append(changes, fmt.Sprintf("dns: strategy=%s hosts=%d", target.DNS.Strategy, len(target.DNS.Hosts)))
	}
	if cur.SideStoreEnabled != target.SideStoreEnabled {
		changes = append(changes, fmt.Sprintf("sidestore.enabled: %v -> %v", cur.SideStoreEnabled, target.SideStoreEnabled))
	}
	if !reflect.DeepEqual(cur.IPv6, target.IPv6) {
		changes = append(changes, fmt.Sprintf("ipv6_rules: %d -> %d", len(cur.IPv6), len(target.IPv6)))
	}
	if !reflect.DeepEqual(cur.WOL, target.WOL) {
		changes = append(changes, fmt.Sprintf("wol_devices: %d -> %d", len(cur.WOL), len(target.WOL)))
	}
	if !reflect.DeepEqual(cur.Devices, target.Devices) {
		changes = append(changes, fmt.Sprintf("devices: %d -> %d", len(cur.Devices), len(target.Devices)))
	}
	return changes
}

func mockSummary(s devSnapshot) server.BackupResult {
	return server.BackupResult{
		Routing:          s.meta.Routing,
		Automatic:        s.payload.Daily && s.payload.Automatic,
		ProxyEnabled:     s.meta.ProxyEnabled,
		ProxyMode:        s.meta.ProxyMode,
		DNSEnabled:       s.meta.DNSEnabled,
		AdblockEnabled:   s.meta.AdblockEnabled,
		IPv6Rules:        s.meta.IPv6Rules,
		SideStoreEnabled: s.meta.SideStoreEnabled,
		Created:          s.meta.CreatedAt,
		Devices:          s.meta.Devices,
		Rules:            s.meta.Rules,
		WOL:              s.meta.WOL,
	}
}

// PreviewSnapshot implements server.snapshotBackend.
func (b *Backend) PreviewSnapshot(_ context.Context, id, _ string) (server.SnapshotPreviewResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.snapshots {
		if s.meta.ID == id {
			cur := b.captureMockPayloadLocked()
			return server.SnapshotPreviewResult{
				Snapshot: s.meta,
				Summary:  mockSummary(s),
				Changes:  mockDiffChanges(cur, s.payload),
				Valid:    true,
			}, nil
		}
	}
	return server.SnapshotPreviewResult{}, server.ErrSnapshotNotFound
}

// RestoreSnapshot implements server.snapshotBackend.
func (b *Backend) RestoreSnapshot(_ context.Context, id, _ string) (server.SnapshotRestoreResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.snapshots {
		if s.meta.ID != id {
			continue
		}
		cur := b.captureMockPayloadLocked()
		changes := mockDiffChanges(cur, s.payload)
		b.mode = s.payload.Mode
		b.coreRunning = s.payload.Mode != model.ModeBypass
		b.cfg.Proxy.Mode = s.payload.Mode
		b.cfg.Proxy.Daily = s.payload.Daily
		b.cfg.Proxy.Automatic = s.payload.Automatic
		b.cfg.Proxy.Sites = s.payload.Sites
		b.cfg.Proxy.Policy = s.payload.Policy
		b.cfg.Proxy.Policy.Nodes = maps.Clone(s.payload.Policy.Nodes)
		b.cfg.Proxy.Chains = s.payload.Chains
		b.cfg.DNS = s.payload.DNS
		b.cfg.DNS.Upstreams = slices.Clone(s.payload.DNS.Upstreams)
		b.cfg.DNS.Hosts = slices.Clone(s.payload.DNS.Hosts)
		b.cfg.Adblock.Enabled = s.payload.AdblockEnabled
		b.whitelist = make(map[string]bool, len(s.payload.Whitelist))
		for _, d := range s.payload.Whitelist {
			b.whitelist[d] = true
		}
		b.blacklist = make(map[string]bool, len(s.payload.Blacklist))
		for _, d := range s.payload.Blacklist {
			b.blacklist[d] = true
		}
		b.wol = slices.Clone(s.payload.WOL)
		b.ipv6 = make([]config.IPv6Rule, len(s.payload.IPv6))
		for i, r := range s.payload.IPv6 {
			r.Ports = slices.Clone(r.Ports)
			b.ipv6[i] = r
		}
		b.sideStoreEnabled = s.payload.SideStoreEnabled
		for mac, ov := range s.payload.Devices {
			if d, ok := b.devices[mac]; ok {
				d.Alias = ov.Alias
				d.Role = ov.Role
				d.Route = ov.Route
				d.RouteSlot = ov.RouteSlot
				d.AdblockBypass = ov.AdblockBypass
				d.Known = ov.Known
				d.UUCoexist = ov.UUCoexist
				d.SmartHome = ov.SmartHome
				d.Paused = ov.Paused
			}
		}
		return server.SnapshotRestoreResult{
			Snapshot:  s.meta,
			Summary:   mockSummary(s),
			Changes:   changes,
			Restored:  true,
			Restarted: false,
		}, nil
	}
	return server.SnapshotRestoreResult{}, server.ErrSnapshotNotFound
}

// PinSnapshot implements server.snapshotBackend.
func (b *Backend) PinSnapshot(id string, pinned bool) (server.ConfigSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.snapshots {
		if b.snapshots[i].meta.ID == id {
			b.snapshots[i].meta.Pinned = pinned
			return b.snapshots[i].meta, nil
		}
	}
	return server.ConfigSnapshot{}, server.ErrSnapshotNotFound
}

// DeleteSnapshot implements server.snapshotBackend.
func (b *Backend) DeleteSnapshot(id string, force bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, s := range b.snapshots {
		if s.meta.ID != id {
			continue
		}
		if s.meta.Pinned && !force {
			return errors.New("该快照已锁定，请先解锁或启用强制删除")
		}
		b.snapshots = append(b.snapshots[:i], b.snapshots[i+1:]...)
		return nil
	}
	return server.ErrSnapshotNotFound
}

// ExportSnapshot implements server.snapshotBackend.
func (b *Backend) ExportSnapshot(id, password string) (server.BackupResult, server.ConfigSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.snapshots {
		if s.meta.ID == id {
			res, err := (server.BackupRequest{Action: "export", Password: password}).Seal(s.payload)
			if err != nil {
				return server.BackupResult{}, server.ConfigSnapshot{}, err
			}
			return res, s.meta, nil
		}
	}
	return server.BackupResult{}, server.ConfigSnapshot{}, server.ErrSnapshotNotFound
}
