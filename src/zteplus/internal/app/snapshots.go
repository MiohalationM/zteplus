package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dataplane"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	// MaxSnapshots bounds the number of built-in router snapshots stored on flash.
	MaxSnapshots = server.MaxSnapshots
	// MaxSnapshotsBytes bounds the aggregate gzip payload size of all snapshots (512 KiB).
	MaxSnapshotsBytes = server.MaxSnapshotsBytes

	snapshotFlashHeadroom int64 = 65536
	snapshotMinFlashFloor int64 = config.DefaultFlashFloorBytes // 2.5 MiB JFFS2 GC floor
	snapshotMaxJSONBytes  int64 = 14 << 20
)

type snapshotIndex struct {
	Version   int                     `json:"version"`
	Snapshots []server.ConfigSnapshot `json:"snapshots"`
}

func (a *App) maxSnapshots() int {
	if n := a.hwLimits.MaxSnapshots; n > 0 {
		return n
	}
	return MaxSnapshots
}

func (a *App) maxSnapshotsBytes() int64 {
	if n := a.hwLimits.MaxSnapshotsBytes; n > 0 {
		return n
	}
	return MaxSnapshotsBytes
}

func (a *App) snapshotsDir() string {
	return filepath.Join(filepath.Dir(a.store.Path()), "snapshots")
}

func (a *App) snapshotIndexPath() string {
	return filepath.Join(a.snapshotsDir(), "index.json")
}

func (a *App) snapshotFilePath(id string) string {
	return filepath.Join(a.snapshotsDir(), id+".snap.gz")
}

func validSnapshotID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func sanitizeSnapshotName(raw, source string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		switch source {
		case "auto":
			name = "auto-before-push"
		case "ai":
			name = "AI 快照"
		default:
			name = "手动快照"
		}
	}
	if len([]rune(name)) > 48 || strings.ContainsFunc(name, unicode.IsControl) {
		return "", errors.New("快照名称长度不能超过 48 个字符且不能含控制字符")
	}
	return name, nil
}

func sanitizeSnapshotNote(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	if len([]rune(note)) > 160 || strings.ContainsFunc(note, unicode.IsControl) {
		return "", errors.New("快照备注长度不能超过 160 个字符且不能含控制字符")
	}
	return note, nil
}

func normalizeSnapshotSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ai":
		return "ai"
	case "auto":
		return "auto"
	default:
		return "manual"
	}
}

func isBaselineSnapshot(s server.ConfigSnapshot) bool {
	if s.Pinned {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(s.Name))
	return strings.Contains(lower, "baseline") || strings.Contains(s.Name, "基线")
}

func isRollingAutoSnapshot(source, name string) bool {
	return source == "auto" && (name == "auto-before-push" || strings.HasPrefix(name, "auto-"))
}

func (a *App) loadSnapshotIndexLocked() (snapshotIndex, error) {
	raw, err := os.ReadFile(a.snapshotIndexPath())
	if errors.Is(err, os.ErrNotExist) {
		return snapshotIndex{Version: 1, Snapshots: []server.ConfigSnapshot{}}, nil
	}
	if err != nil {
		return snapshotIndex{}, err
	}
	var idx snapshotIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return snapshotIndex{}, errors.New("快照索引已损坏")
	}
	if idx.Version == 0 {
		idx.Version = 1
	}
	// Prune entries whose backing .snap.gz file is missing.
	live := make([]server.ConfigSnapshot, 0, len(idx.Snapshots))
	for _, s := range idx.Snapshots {
		if !validSnapshotID(s.ID) {
			continue
		}
		if st, err := os.Stat(a.snapshotFilePath(s.ID)); err != nil || !st.Mode().IsRegular() {
			continue
		}
		live = append(live, s)
	}
	sortSnapshotsDesc(live)
	idx.Snapshots = live
	return idx, nil
}

func (a *App) saveSnapshotIndexLocked(idx snapshotIndex) error {
	if idx.Version == 0 {
		idx.Version = 1
	}
	if idx.Snapshots == nil {
		idx.Snapshots = []server.ConfigSnapshot{}
	}
	sortSnapshotsDesc(idx.Snapshots)
	data, err := util.EncodeJSON(idx)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.snapshotsDir(), 0o700); err != nil {
		return err
	}
	return util.AtomicWriteFile(a.snapshotIndexPath(), data, 0o600)
}

func sortSnapshotsDesc(list []server.ConfigSnapshot) {
	sort.SliceStable(list, func(i, j int) bool {
		ti, ei := time.Parse(time.RFC3339Nano, list[i].CreatedAt)
		tj, ej := time.Parse(time.RFC3339Nano, list[j].CreatedAt)
		if ei == nil && ej == nil && !ti.Equal(tj) {
			return ti.After(tj)
		}
		if list[i].CreatedAt != list[j].CreatedAt {
			return list[i].CreatedAt > list[j].CreatedAt
		}
		return list[i].ID > list[j].ID
	})
}

func gzipPortableSettings(p portableSettings) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (a *App) readSnapshotPayloadLocked(snap server.ConfigSnapshot) (portableSettings, error) {
	gz, err := os.ReadFile(a.snapshotFilePath(snap.ID))
	if errors.Is(err, os.ErrNotExist) {
		return portableSettings{}, server.ErrSnapshotNotFound
	}
	if err != nil {
		return portableSettings{}, err
	}
	if snap.SHA256 != "" && util.SHA256Hex(gz) != snap.SHA256 {
		return portableSettings{}, errors.New("快照文件校验失败，可能已损坏")
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return portableSettings{}, errors.New("快照解压失败，文件可能已损坏")
	}
	defer gr.Close()
	plain, err := io.ReadAll(io.LimitReader(gr, snapshotMaxJSONBytes+1))
	if err != nil {
		return portableSettings{}, errors.New("读取快照内容失败")
	}
	if int64(len(plain)) > snapshotMaxJSONBytes {
		return portableSettings{}, errors.New("快照内容超出安全大小上限")
	}
	var p portableSettings
	if err := json.Unmarshal(plain, &p); err != nil {
		return portableSettings{}, errors.New("快照格式已损坏，无法解析")
	}
	return p, nil
}

func buildSnapshotMeta(id, name, note, source string, pinned bool, now time.Time, gz []byte, p portableSettings) server.ConfigSnapshot {
	routing := string(p.Sites.Routing)
	if !p.Daily {
		routing = "legacy"
	} else if routing == "" {
		routing = "smart"
	}
	sources := 0
	for _, s := range p.Sources {
		if s.URL != "" || s.Text != "" {
			sources++
		}
	}
	lists := 0
	for _, l := range p.Lists {
		if l.URL != "" || len(l.Packed) > 0 {
			lists++
		}
	}
	chains := 0
	for _, c := range p.Chains {
		if c.Label != "" {
			chains++
		}
	}
	snap := server.ConfigSnapshot{
		ID:        id,
		Name:      name,
		Note:      note,
		Source:    source,
		Pinned:    pinned,
		CreatedAt: now.UTC().Format(time.RFC3339Nano),
		SizeBytes: int64(len(gz)),
		SHA256:    util.SHA256Hex(gz),
		Version:   model.Version,
		Routing:   routing,
		Devices:   len(p.Devices),
		Sources:   sources,
		Lists:     lists,
		Rules:     len(p.Allow) + len(p.Block),
		Chains:    chains,
		WOL:       len(p.WOL),
	}
	if p.ProxyMode != nil {
		snap.ProxyMode = string(*p.ProxyMode)
		en := *p.ProxyMode != model.ModeBypass
		snap.ProxyEnabled = &en
	} else if p.ProxyEnabled != nil {
		snap.ProxyEnabled = cloneBoolPtr(p.ProxyEnabled)
	}
	if p.DNS != nil {
		en := len(p.DNS.EnabledUpstreams()) > 0 || hasActiveLANHosts(config.Config{DNS: *p.DNS})
		snap.DNSEnabled = &en
	}
	if p.AdblockEnabled != nil {
		snap.AdblockEnabled = cloneBoolPtr(p.AdblockEnabled)
	}
	if p.IPv6 != nil {
		snap.IPv6Rules = len(*p.IPv6)
	}
	if p.SideStoreEnabled != nil {
		snap.SideStoreEnabled = cloneBoolPtr(p.SideStoreEnabled)
	}
	return snap
}

// ListSnapshots implements server.snapshotBackend.
func (a *App) ListSnapshots() (server.SnapshotListResult, error) {
	a.snapMu.Lock()
	defer a.snapMu.Unlock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return server.SnapshotListResult{}, err
	}
	var totalBytes int64
	hasBaseline := false
	for _, s := range idx.Snapshots {
		totalBytes += s.SizeBytes
		if isBaselineSnapshot(s) {
			hasBaseline = true
		}
	}
	return server.SnapshotListResult{
		Snapshots:   idx.Snapshots,
		Count:       len(idx.Snapshots),
		MaxCount:    a.maxSnapshots(),
		TotalBytes:  totalBytes,
		MaxBytes:    a.maxSnapshotsBytes(),
		HasBaseline: hasBaseline,
	}, nil
}

// CreateSnapshot implements server.snapshotBackend.
func (a *App) CreateSnapshot(ctx context.Context, req server.SnapshotCreateRequest) (server.ConfigSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return server.ConfigSnapshot{}, err
	}

	a.snapMu.Lock()
	defer a.snapMu.Unlock()

	a.feedMu.Lock()
	cfg := a.store.Get()
	portable, err := a.captureSettings(cfg)
	a.feedMu.Unlock()
	if err != nil {
		return server.ConfigSnapshot{}, err
	}

	return a.createSnapshotFromPortableLocked(cfg, portable, req, "")
}

// createSnapshotFromPortableLocked persists portable as a new snapshot while
// the caller already holds a.snapMu.  protectID (when non-empty) prevents the
// eviction loop from evicting the snapshot currently being restored.
func (a *App) createSnapshotFromPortableLocked(cfg config.Config, portable portableSettings, req server.SnapshotCreateRequest, protectID string) (server.ConfigSnapshot, error) {
	source := normalizeSnapshotSource(req.Source)
	name, err := sanitizeSnapshotName(req.Name, source)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	note, err := sanitizeSnapshotNote(req.Note)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	pinned := req.Pinned
	if req.Pin != nil && !pinned {
		pinned = *req.Pin
	}

	gz, err := gzipPortableSettings(portable)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	maxSnaps := a.maxSnapshots()
	maxSnapBytes := a.maxSnapshotsBytes()
	gzSize := int64(len(gz))
	if gzSize > maxSnapBytes {
		return server.ConfigSnapshot{}, fmt.Errorf("单个配置快照超过 %d KiB 上限，请精简本地过滤列表后重试", maxSnapBytes>>10)
	}

	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return server.ConfigSnapshot{}, err
	}

	// Build candidate list after separating any non-pinned rolling auto snapshot
	// with the same name so repeated config_push / restore replaces it cleanly in place.
	kept := make([]server.ConfigSnapshot, 0, len(idx.Snapshots)+1)
	var removeAfterCommit []string
	var keptBytes int64
	rolling := isRollingAutoSnapshot(source, name)
	for _, s := range idx.Snapshots {
		if rolling && !s.Pinned && s.Source == "auto" && s.Name == name {
			removeAfterCommit = append(removeAfterCommit, s.ID)
			continue
		}
		kept = append(kept, s)
		keptBytes += s.SizeBytes
	}

	// Enforce tier MaxSnapshots (5 standard / 10 pro) and MaxSnapshotsBytes by
	// evicting oldest NON-pinned, non-protected snapshots first. Never evict pinned snapshots.
	for len(kept)+1 > maxSnaps || keptBytes+gzSize > maxSnapBytes {
		evictIdx := -1
		for i, s := range kept {
			if s.Pinned || (protectID != "" && s.ID == protectID) {
				continue
			}
			if evictIdx == -1 {
				evictIdx = i
				continue
			}
			// kept is sorted newest-first, so later indices are older; compare
			// timestamps explicitly for safety.
			if snapshotOlder(s, kept[evictIdx]) {
				evictIdx = i
			}
		}
		if evictIdx < 0 {
			return server.ConfigSnapshot{}, errors.New("快照数量或空间已达上限，且现有快照均已锁定，请先解锁或删除旧快照")
		}
		removeAfterCommit = append(removeAfterCommit, kept[evictIdx].ID)
		keptBytes -= kept[evictIdx].SizeBytes
		kept = append(kept[:evictIdx], kept[evictIdx+1:]...)
	}

	// Verify BE5100 JFFS2 flash floor BEFORE writing any bytes.
	freeFn := a.freeFunc
	if freeFn == nil {
		freeFn = util.FreeSpace
	}
	dir := a.snapshotsDir()
	checkPath := dir
	if _, statErr := os.Stat(dir); statErr != nil {
		checkPath = filepath.Dir(a.store.Path())
	}
	floor := max(cfg.Plugins.FlashFloorBytes, snapshotMinFlashFloor)
	need := floor + gzSize + snapshotFlashHeadroom
	if free, freeErr := freeFn(checkPath); freeErr != nil || free < need {
		return server.ConfigSnapshot{}, errors.New("闪存可用空间不足，无法保存配置快照")
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return server.ConfigSnapshot{}, err
	}
	now := a.now().UTC()
	if !now.After(a.lastSnapTime) {
		now = a.lastSnapTime.Add(time.Millisecond)
	}
	a.lastSnapTime = now
	suffix, err := util.RandomToken(4)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	// Sanitize suffix to lowercase hex-like safe chars ([a-zA-Z0-9_-] already guaranteed by RawURLEncoding).
	id := fmt.Sprintf("snap-%s-%s", now.Format("20060102-150405"), suffix)
	snap := buildSnapshotMeta(id, name, note, source, pinned, now, gz, portable)
	snapPath := a.snapshotFilePath(id)
	if err := util.AtomicWriteFile(snapPath, gz, 0o600); err != nil {
		return server.ConfigSnapshot{}, err
	}

	idx.Snapshots = append(kept, snap)
	if err := a.saveSnapshotIndexLocked(idx); err != nil {
		_ = os.Remove(snapPath)
		return server.ConfigSnapshot{}, err
	}

	for _, oldID := range removeAfterCommit {
		_ = os.Remove(a.snapshotFilePath(oldID))
	}
	return snap, nil
}

func snapshotOlder(a, b server.ConfigSnapshot) bool {
	ta, ea := time.Parse(time.RFC3339Nano, a.CreatedAt)
	tb, eb := time.Parse(time.RFC3339Nano, b.CreatedAt)
	if ea == nil && eb == nil && !ta.Equal(tb) {
		return ta.Before(tb)
	}
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt < b.CreatedAt
	}
	return a.ID < b.ID
}

// PreviewSnapshot implements server.snapshotBackend.
func (a *App) PreviewSnapshot(ctx context.Context, id, clientIP string) (server.SnapshotPreviewResult, error) {
	id = strings.TrimSpace(id)
	if !validSnapshotID(id) {
		return server.SnapshotPreviewResult{}, errors.New("无效的快照 ID")
	}
	a.snapMu.Lock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		a.snapMu.Unlock()
		return server.SnapshotPreviewResult{}, err
	}
	snap, found := findSnapshot(idx.Snapshots, id)
	if !found {
		a.snapMu.Unlock()
		return server.SnapshotPreviewResult{}, server.ErrSnapshotNotFound
	}
	target, err := a.readSnapshotPayloadLocked(snap)
	a.snapMu.Unlock()
	if err != nil {
		return server.SnapshotPreviewResult{}, err
	}

	a.feedMu.Lock()
	a.modeMu.Lock()
	curCfg := a.store.Get()
	curPort, _ := a.captureSettings(curCfg)
	summary, checkErr := a.checkBackup(ctx, &target, clientIP)
	a.modeMu.Unlock()
	a.feedMu.Unlock()
	if checkErr != nil {
		return server.SnapshotPreviewResult{}, checkErr
	}
	changes := diffSnapshotChanges(curCfg, curPort, target)
	return server.SnapshotPreviewResult{
		Snapshot: snap,
		Summary:  summary,
		Changes:  changes,
		Valid:    true,
	}, nil
}

// RestoreSnapshot implements server.snapshotBackend.  It validates the
// snapshot, atomically commits config + feeds to flash, and hot-reloads all
// runtime subsystems in-process without restarting the daemon or breaking an
// active MCP HTTP connection.
func (a *App) RestoreSnapshot(ctx context.Context, id, clientIP string) (server.SnapshotRestoreResult, error) {
	if err := ctx.Err(); err != nil {
		return server.SnapshotRestoreResult{}, err
	}
	id = strings.TrimSpace(id)
	if !validSnapshotID(id) {
		return server.SnapshotRestoreResult{}, errors.New("无效的快照 ID")
	}

	a.snapMu.Lock()
	defer a.snapMu.Unlock()

	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return server.SnapshotRestoreResult{}, err
	}
	snap, found := findSnapshot(idx.Snapshots, id)
	if !found {
		return server.SnapshotRestoreResult{}, server.ErrSnapshotNotFound
	}
	target, err := a.readSnapshotPayloadLocked(snap)
	if err != nil {
		return server.SnapshotRestoreResult{}, err
	}

	var (
		beforeCfg          config.Config
		afterCfg           config.Config
		summary            server.BackupResult
		changes            []string
		warnings           []string
		needModeTransition bool
	)

	a.feedMu.Lock()
	if a.restorePending {
		a.feedMu.Unlock()
		return server.SnapshotRestoreResult{}, errors.New("正在恢复配置")
	}
	a.modeMu.Lock()

	beforeCfg = a.store.Get()
	beforePort, captureErr := a.captureSettings(beforeCfg)
	summary, err = a.checkBackup(ctx, &target, clientIP)
	if err != nil {
		a.modeMu.Unlock()
		a.feedMu.Unlock()
		return server.SnapshotRestoreResult{}, err
	}
	changes = diffSnapshotChanges(beforeCfg, beforePort, target)

	// Automatically save/update a rolling "auto-before-restore" protection
	// snapshot of the current live config BEFORE mutating flash via
	// commitRestoreHot.  When restoring "auto-before-restore" itself, the
	// target payload is already validated in memory so replacing the rolling
	// slot cleanly preserves the pre-restore state for reverse undo.
	if captureErr != nil {
		warnings = append(warnings, "恢复前自动保护快照捕获失败: "+captureErr.Error())
	} else {
		protectID := snap.ID
		if snap.Source == "auto" && snap.Name == "auto-before-restore" {
			protectID = ""
		}
		autoSnap, autoErr := a.createSnapshotFromPortableLocked(beforeCfg, beforePort, server.SnapshotCreateRequest{
			Name:   "auto-before-restore",
			Note:   "恢复快照前自动保护",
			Source: "auto",
		}, protectID)
		if autoErr != nil {
			warnings = append(warnings, "恢复前自动保护快照创建失败: "+autoErr.Error())
		} else {
			a.log.Printf("snapshots: created auto-before-restore (%s) before restoring %s", autoSnap.ID, snap.ID)
		}
	}

	if err = a.commitRestoreHot(&target); err != nil {
		a.modeMu.Unlock()
		a.feedMu.Unlock()
		return server.SnapshotRestoreResult{}, err
	}
	afterCfg = a.store.Get()

	// 1. Reload persisted proxy feeds & adblock packed lists into memory + runtime rules.
	a.restoreFeeds(afterCfg)

	// 2. Replace manual adblock whitelist/blacklist in dnsguard.
	a.manualMu.Lock()
	a.dns.SetManualRules(afterCfg.Adblock.Whitelist, afterCfg.Adblock.Blacklist)
	a.manualMu.Unlock()

	// 3. Hot-reload DNS optimiser resolver config + LAN hosts + auto-probe schedule.
	if err := a.applyDNS(afterCfg); err != nil {
		warnings = append(warnings, "DNS 配置热加载失败: "+err.Error())
	}
	a.syncDNSAutoProbeSchedule(afterCfg)

	// 4. Sync dataplane AntiDOT / QuicReject bypass guards if changed.
	if beforeCfg.Dataplane.AntiDOT != afterCfg.Dataplane.AntiDOT || beforeCfg.Dataplane.QuicReject != afterCfg.Dataplane.QuicReject {
		if guardSetter, ok := a.dp.(interface {
			SetBypassGuards(context.Context, bool, bool) error
		}); ok {
			if err := guardSetter.SetBypassGuards(ctx, afterCfg.Dataplane.AntiDOT, afterCfg.Dataplane.QuicReject); err != nil {
				warnings = append(warnings, "防绕过规则更新失败: "+err.Error())
			}
		}
	}

	// 5. Replace live device overrides in DeviceRegistry and sync paused-device
	// firewall rules BEFORE syncLocalDNSLocked/dp.Apply so clearing the last
	// paused device immediately releases ZTEPLUS_PAUSED instead of re-applying
	// stale m.paused state.
	a.devs.ReplaceOverrides(afterCfg.Devices)
	if !a.dpBlocked() {
		if p, ok := a.dp.(accessPlane); ok {
			now := time.Now()
			targetPaused := a.effectivePausedLocked(afterCfg, now)
			if err := p.SyncAccess(ctx, targetPaused); err != nil {
				a.accessDirty = true
				warnings = append(warnings, "设备上网暂停规则同步失败: "+err.Error())
			} else {
				a.accessDirty = false
				a.pruneExpiredTemporaryLocked(now)
			}
		}
	}

	// 6. Stage custom .mrs rulesets from flash to runtime dir.
	a.stageCustomRuleSets(afterCfg)

	// 7. Converge adblock filtering state, local :1054/:1055 DNS listeners, and dataplane policy.
	a.dns.SetFiltering(afterCfg.Adblock.Enabled)
	if afterCfg.Adblock.Enabled {
		a.dns.Resume()
	}
	if err := a.syncLocalDNSLocked(ctx, afterCfg); err != nil {
		warnings = append(warnings, "本地 DNS 与设备策略同步失败: "+err.Error())
	}

	// 8. Converge proxy mode / hot-reload core config in-process.
	switch afterCfg.Proxy.Mode {
	case model.ModeBypass:
		if beforeCfg.Proxy.Mode != model.ModeBypass || (a.drv != nil && a.drv.Alive()) {
			_ = a.sup.Bypass(ctx)
			_ = a.sup.Stop(ctx)
			a.speed.mu.Lock()
			if a.speed.cancel != nil {
				a.speed.cancel()
			}
			a.speed.mu.Unlock()
			a.outlet.reset()
			a.chains.reset()
			a.sup.SetActiveMode(string(model.ModeBypass))
			if err := a.syncLocalDNSLocked(ctx, afterCfg); err != nil {
				warnings = append(warnings, "直连模式 DNS 同步失败: "+err.Error())
			}
		}
	default:
		if a.drv != nil && a.drv.Alive() && !a.sup.SafeMode() {
			if beforeCfg.Proxy.Mode == afterCfg.Proxy.Mode {
				if err := a.reloadRestoredCoreLocked(ctx, afterCfg); err != nil {
					warnings = append(warnings, "代理核心配置热重载失败: "+err.Error())
				}
			} else {
				needModeTransition = true
			}
		} else if beforeCfg.Proxy.Mode != afterCfg.Proxy.Mode && a.live.Load() && !a.sup.SafeMode() {
			needModeTransition = true
		}
	}

	a.modeMu.Unlock()
	a.feedMu.Unlock()

	// 9. Handle live proxy mode transitions outside feedMu (respecting lock hierarchy).
	if needModeTransition {
		if err := a.applyRestoredProxyMode(ctx, afterCfg); err != nil {
			warnings = append(warnings, "代理模式热切换失败: "+err.Error())
		}
	}
	if beforeCfg.Proxy.Mode != afterCfg.Proxy.Mode {
		a.onProxyModeChanged(ctx, beforeCfg.Proxy.Mode, afterCfg.Proxy.Mode)
	}

	// 10. Hot-apply IPv6 allow rules if changed.
	if a.ip6 != nil && !ipv6RulesEqual(beforeCfg.IPv6, afterCfg.IPv6) {
		a.ip6Mu.Lock()
		ip6Err := a.ip6.Apply(ctx, afterCfg.IPv6)
		a.ip6Mu.Unlock()
		if ip6Err != nil {
			warnings = append(warnings, "IPv6 规则热加载失败: "+ip6Err.Error())
		}
	}

	// 11. Hot-toggle SideStore LAN reflector if changed.
	if a.sidestore != nil && beforeCfg.SideStore.Enabled != afterCfg.SideStore.Enabled {
		var ssErr error
		if afterCfg.SideStore.Enabled {
			if err := a.dpEngineBlockedErr(); err != nil {
				warnings = append(warnings, "SideStore 状态热切换已跳过: "+err.Error())
			} else {
				ssErr = a.sidestore.Start(ctx)
			}
		} else if !a.dpBlocked() {
			ssErr = a.sidestore.Stop(ctx)
		}
		if ssErr != nil {
			warnings = append(warnings, "SideStore 状态热切换失败: "+ssErr.Error())
		}
	}

	return server.SnapshotRestoreResult{
		Snapshot:  snap,
		Summary:   summary,
		Changes:   changes,
		Warnings:  warnings,
		Restored:  true,
		Restarted: false,
	}, nil
}

func (a *App) reloadRestoredCoreLocked(ctx context.Context, cfg config.Config) error {
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if err := a.validateCoreCandidate(ctx, raw); err != nil {
		return err
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		prev := a.sup.ActiveConfig()
		if err := a.drv.WriteConfig(raw); err != nil {
			return err
		}
		if err := a.drv.ReloadConfig(ctx, a.drv.ConfigPath()); err != nil {
			if len(prev) > 0 {
				_ = a.drv.WriteConfig(prev)
			}
			return err
		}
		a.sup.SyncActive(raw)
		a.restoreOutlet(ctx)
		return nil
	}
	return a.applyCoreConfigLocked(ctx, raw)
}

func (a *App) applyRestoredProxyMode(ctx context.Context, cfg config.Config) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.sup.SafeMode() {
		return errors.New("当前处于安全模式，跳过代理模式切换")
	}
	mode := cfg.Proxy.Mode
	if err := a.dpEngineBlockedErr(); err != nil && mode != model.ModeBypass {
		return err
	}
	switch mode {
	case model.ModeExplicit:
		raw, err := a.buildCoreConfig(cfg)
		if err != nil {
			return err
		}
		if err := a.drv.Prepare(ctx); err != nil {
			return err
		}
		a.drv.SetReadiness(core.Readiness{
			Mode: string(mode), BindAddress: cfg.Proxy.BindAddress,
			FakeDNSPort: cfg.Proxy.FakeDNSPort,
		})
		if err := a.drv.Validate(ctx, raw); err != nil {
			return err
		}
		if err := a.sup.Bypass(ctx); err != nil {
			return err
		}
		if err := a.sup.Stop(ctx); err != nil {
			return err
		}
		if err := a.dp.Apply(ctx, model.ModeExplicit, dataplane.Policy{}); err != nil {
			return err
		}
		a.sup.SetActiveMode(string(mode))
		if err := a.sup.Start(ctx, raw); err != nil {
			_ = a.dp.Bypass(ctx)
			return err
		}
		a.restoreOutlet(ctx)
		return a.syncLocalDNSLocked(ctx, cfg)
	case model.ModeHybrid, model.ModeTunOnly:
		raw, err := a.buildCoreConfig(cfg)
		if err != nil {
			return err
		}
		if err := a.drv.Prepare(ctx); err != nil {
			return err
		}
		a.drv.SetReadiness(core.Readiness{
			Mode: string(mode), BindAddress: cfg.Proxy.BindAddress,
			RedirPort: cfg.Proxy.RedirPort, FakeDNSPort: cfg.Proxy.FakeDNSPort,
			TunName: cfg.Proxy.TunName,
		})
		if err := a.drv.Validate(ctx, raw); err != nil {
			return err
		}
		_ = a.prepareLocalDNSListenersLocked(ctx, cfg, false)
		if err := a.sup.Bypass(ctx); err != nil {
			return err
		}
		if err := a.sup.Stop(ctx); err != nil {
			return err
		}
		a.sup.SetActiveMode(string(mode))
		a.attachMode = mode
		err = a.sup.Start(ctx, raw)
		a.attachMode = ""
		if err != nil {
			_ = a.dp.Bypass(ctx)
			return err
		}
		return a.syncLocalDNSLocked(ctx, cfg)
	default:
		return nil
	}
}

// PinSnapshot implements server.snapshotBackend.
func (a *App) PinSnapshot(id string, pinned bool) (server.ConfigSnapshot, error) {
	id = strings.TrimSpace(id)
	if !validSnapshotID(id) {
		return server.ConfigSnapshot{}, errors.New("无效的快照 ID")
	}
	a.snapMu.Lock()
	defer a.snapMu.Unlock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	pos := -1
	for i, s := range idx.Snapshots {
		if s.ID == id {
			pos = i
			break
		}
	}
	if pos < 0 {
		return server.ConfigSnapshot{}, server.ErrSnapshotNotFound
	}
	idx.Snapshots[pos].Pinned = pinned
	updated := idx.Snapshots[pos]
	if err := a.saveSnapshotIndexLocked(idx); err != nil {
		return server.ConfigSnapshot{}, err
	}
	return updated, nil
}

// DeleteSnapshot implements server.snapshotBackend.
func (a *App) DeleteSnapshot(id string, force bool) error {
	id = strings.TrimSpace(id)
	if !validSnapshotID(id) {
		return errors.New("无效的快照 ID")
	}
	a.snapMu.Lock()
	defer a.snapMu.Unlock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return err
	}
	pos := -1
	for i, s := range idx.Snapshots {
		if s.ID == id {
			pos = i
			break
		}
	}
	if pos < 0 {
		return server.ErrSnapshotNotFound
	}
	if idx.Snapshots[pos].Pinned && !force {
		return errors.New("该快照已锁定，请先解锁或启用强制删除")
	}
	idx.Snapshots = append(idx.Snapshots[:pos], idx.Snapshots[pos+1:]...)
	if err := a.saveSnapshotIndexLocked(idx); err != nil {
		return err
	}
	_ = os.Remove(a.snapshotFilePath(id))
	return nil
}

// ExportSnapshot implements server.snapshotBackend.
func (a *App) ExportSnapshot(id, password string) (server.BackupResult, server.ConfigSnapshot, error) {
	id = strings.TrimSpace(id)
	if !validSnapshotID(id) {
		return server.BackupResult{}, server.ConfigSnapshot{}, errors.New("无效的快照 ID")
	}
	a.snapMu.Lock()
	defer a.snapMu.Unlock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return server.BackupResult{}, server.ConfigSnapshot{}, err
	}
	snap, found := findSnapshot(idx.Snapshots, id)
	if !found {
		return server.BackupResult{}, server.ConfigSnapshot{}, server.ErrSnapshotNotFound
	}
	p, err := a.readSnapshotPayloadLocked(snap)
	if err != nil {
		return server.BackupResult{}, server.ConfigSnapshot{}, err
	}
	res, err := (server.BackupRequest{Action: "export", Password: password}).Seal(p)
	if err != nil {
		return server.BackupResult{}, server.ConfigSnapshot{}, err
	}
	return res, snap, nil
}

func findSnapshot(list []server.ConfigSnapshot, id string) (server.ConfigSnapshot, bool) {
	for _, s := range list {
		if s.ID == id {
			return s, true
		}
	}
	return server.ConfigSnapshot{}, false
}

func ipv6RulesEqual(a, b []config.IPv6Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Name != b[i].Name || a[i].Suffix != b[i].Suffix ||
			a[i].Proto != b[i].Proto || a[i].Enabled != b[i].Enabled || !slices.Equal(a[i].Ports, b[i].Ports) {
			return false
		}
	}
	return true
}

func diffSnapshotChanges(curCfg config.Config, curPort, target portableSettings) []string {
	afterCfg := curCfg.Clone()
	target.apply(&afterCfg)
	changes := []string{}

	if curCfg.Proxy.Mode != afterCfg.Proxy.Mode {
		changes = append(changes, fmt.Sprintf("proxy.mode: %s -> %s", curCfg.Proxy.Mode, afterCfg.Proxy.Mode))
	}
	if curCfg.Proxy.Daily != afterCfg.Proxy.Daily {
		changes = append(changes, fmt.Sprintf("proxy.daily: %v -> %v", curCfg.Proxy.Daily, afterCfg.Proxy.Daily))
	}
	if curCfg.Proxy.Automatic != afterCfg.Proxy.Automatic {
		changes = append(changes, fmt.Sprintf("proxy.automatic: %v -> %v", curCfg.Proxy.Automatic, afterCfg.Proxy.Automatic))
	}
	if curCfg.Proxy.Selected != afterCfg.Proxy.Selected {
		changes = append(changes, fmt.Sprintf("proxy.selected: %q -> %q", curCfg.Proxy.Selected, afterCfg.Proxy.Selected))
	}
	if curCfg.Proxy.Sites != afterCfg.Proxy.Sites {
		if curCfg.Proxy.Sites.Routing != afterCfg.Proxy.Sites.Routing {
			changes = append(changes, fmt.Sprintf("proxy.sites.routing: %s -> %s", routingLabel(curCfg.Proxy.Sites.Routing), routingLabel(afterCfg.Proxy.Sites.Routing)))
		} else {
			changes = append(changes, "proxy.sites: 站点分流规则变更")
		}
	}
	if !reflect.DeepEqual(curCfg.Proxy.Policy, afterCfg.Proxy.Policy) {
		changes = append(changes, fmt.Sprintf("proxy.policy: regions=%q strict=%v", afterCfg.Proxy.Policy.Regions, afterCfg.Proxy.Policy.Strict))
	}
	if curCfg.Proxy.Chains != afterCfg.Proxy.Chains {
		changes = append(changes, "proxy.chains: 代理链配置变更")
	}

	if curCfg.DNS.Strategy != afterCfg.DNS.Strategy {
		changes = append(changes, fmt.Sprintf("dns.strategy: %s -> %s", curCfg.DNS.Strategy, afterCfg.DNS.Strategy))
	}
	if !reflect.DeepEqual(curCfg.DNS.Upstreams, afterCfg.DNS.Upstreams) {
		changes = append(changes, fmt.Sprintf("dns.upstreams: %d -> %d", len(curCfg.DNS.Upstreams), len(afterCfg.DNS.Upstreams)))
	}
	if !reflect.DeepEqual(curCfg.DNS.Hosts, afterCfg.DNS.Hosts) {
		changes = append(changes, fmt.Sprintf("dns.hosts: %d -> %d", len(curCfg.DNS.Hosts), len(afterCfg.DNS.Hosts)))
	}
	if curCfg.DNS.AntiPollution != afterCfg.DNS.AntiPollution {
		changes = append(changes, fmt.Sprintf("dns.anti_pollution: %v -> %v", curCfg.DNS.AntiPollution, afterCfg.DNS.AntiPollution))
	}
	if curCfg.DNS.StockFallback != afterCfg.DNS.StockFallback || curCfg.DNS.CacheEnabled != afterCfg.DNS.CacheEnabled ||
		curCfg.DNS.CacheSize != afterCfg.DNS.CacheSize || curCfg.DNS.MinTTL != afterCfg.DNS.MinTTL ||
		curCfg.DNS.MaxTTL != afterCfg.DNS.MaxTTL || curCfg.DNS.AutoProbeHours != afterCfg.DNS.AutoProbeHours ||
		curCfg.DNS.AutoApply != afterCfg.DNS.AutoApply {
		changes = append(changes, "dns.options: 缓存/自动优选参数变更")
	}
	if curCfg.Dataplane.AntiDOT != afterCfg.Dataplane.AntiDOT {
		changes = append(changes, fmt.Sprintf("dataplane.anti_dot: %v -> %v", curCfg.Dataplane.AntiDOT, afterCfg.Dataplane.AntiDOT))
	}
	if curCfg.Dataplane.QuicReject != afterCfg.Dataplane.QuicReject {
		changes = append(changes, fmt.Sprintf("dataplane.quic_reject: %v -> %v", curCfg.Dataplane.QuicReject, afterCfg.Dataplane.QuicReject))
	}

	if curCfg.Adblock.Enabled != afterCfg.Adblock.Enabled {
		changes = append(changes, fmt.Sprintf("adblock.enabled: %v -> %v", curCfg.Adblock.Enabled, afterCfg.Adblock.Enabled))
	}
	if curCfg.Adblock.EffectiveRefreshHours() != afterCfg.Adblock.EffectiveRefreshHours() ||
		curCfg.Adblock.AutoRefreshEnabled() != afterCfg.Adblock.AutoRefreshEnabled() {
		changes = append(changes, fmt.Sprintf("adblock.refresh: auto=%v hours=%d", afterCfg.Adblock.AutoRefreshEnabled(), afterCfg.Adblock.EffectiveRefreshHours()))
	}
	if !stringSetEqual(curCfg.Adblock.Whitelist, afterCfg.Adblock.Whitelist) {
		changes = append(changes, fmt.Sprintf("adblock.whitelist: %d -> %d", len(curCfg.Adblock.Whitelist), len(afterCfg.Adblock.Whitelist)))
	}
	if !stringSetEqual(curCfg.Adblock.Blacklist, afterCfg.Adblock.Blacklist) {
		changes = append(changes, fmt.Sprintf("adblock.blacklist: %d -> %d", len(curCfg.Adblock.Blacklist), len(afterCfg.Adblock.Blacklist)))
	}
	if countActiveLists(curPort.Lists) != countActiveLists(target.Lists) || !adListsMetaEqual(curPort.Lists, target.Lists) {
		changes = append(changes, fmt.Sprintf("adblock.lists: %d -> %d", countActiveLists(curPort.Lists), countActiveLists(target.Lists)))
	}
	if !reflect.DeepEqual(curCfg.Core.CustomRuleSets, afterCfg.Core.CustomRuleSets) {
		changes = append(changes, fmt.Sprintf("rulesets.custom: %d -> %d", len(curCfg.Core.CustomRuleSets), len(afterCfg.Core.CustomRuleSets)))
	}
	if curCfg.Core.ChinaIPPresetID != afterCfg.Core.ChinaIPPresetID ||
		curCfg.Core.ChinaDomainPresetID != afterCfg.Core.ChinaDomainPresetID ||
		curCfg.Core.GFWPresetID != afterCfg.Core.GFWPresetID ||
		curCfg.Core.ChinaIPAutoUpdateEnabled() != afterCfg.Core.ChinaIPAutoUpdateEnabled() ||
		curCfg.Core.ChinaDomainAutoUpdateEnabled() != afterCfg.Core.ChinaDomainAutoUpdateEnabled() ||
		curCfg.Core.GFWAutoUpdateEnabled() != afterCfg.Core.GFWAutoUpdateEnabled() {
		changes = append(changes, "rulesets.builtin: 内置规则库更新配置变更")
	}

	if !reflect.DeepEqual(curCfg.Devices, afterCfg.Devices) {
		changes = append(changes, fmt.Sprintf("devices: %d -> %d", len(curCfg.Devices), len(afterCfg.Devices)))
	}
	if !reflect.DeepEqual(curCfg.WOL, afterCfg.WOL) {
		changes = append(changes, fmt.Sprintf("wol_devices: %d -> %d", len(curCfg.WOL), len(afterCfg.WOL)))
	}
	if !ipv6RulesEqual(curCfg.IPv6, afterCfg.IPv6) {
		changes = append(changes, fmt.Sprintf("ipv6_rules: %d -> %d", len(curCfg.IPv6), len(afterCfg.IPv6)))
	}
	if curCfg.SideStore.Enabled != afterCfg.SideStore.Enabled {
		changes = append(changes, fmt.Sprintf("sidestore.enabled: %v -> %v", curCfg.SideStore.Enabled, afterCfg.SideStore.Enabled))
	}
	if !sourcesEqual(curPort.Sources, target.Sources) {
		changes = append(changes, fmt.Sprintf("proxy.sources: %d -> %d", countActiveSources(curPort.Sources), countActiveSources(target.Sources)))
	}
	return changes
}

func routingLabel(r model.Routing) string {
	if r == "" {
		return "smart"
	}
	return string(r)
}

func stringSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := slices.Clone(a)
	bc := slices.Clone(b)
	slices.Sort(ac)
	slices.Sort(bc)
	return slices.Equal(ac, bc)
}

func countActiveLists(lists []snapshot) int {
	n := 0
	for _, s := range lists {
		if s.URL != "" || len(s.Packed) > 0 {
			n++
		}
	}
	return n
}

func adListsMetaEqual(a, b []snapshot) bool {
	na := normalizeAdLists(a)
	nb := normalizeAdLists(b)
	for i := range na {
		if na[i].URL != nb[i].URL || na[i].Status.Disabled != nb[i].Status.Disabled || !bytes.Equal(na[i].Packed, nb[i].Packed) {
			return false
		}
	}
	return true
}

func countActiveSources(srcs [4]snapshot) int {
	n := 0
	for _, s := range srcs {
		if s.URL != "" || s.Text != "" {
			n++
		}
	}
	return n
}

func sourcesEqual(a, b [4]snapshot) bool {
	for i := range a {
		if a[i].URL != b[i].URL || a[i].Text != b[i].Text || a[i].Status.Disabled != b[i].Status.Disabled || a[i].Status.Hours != b[i].Status.Hours {
			return false
		}
	}
	return true
}
