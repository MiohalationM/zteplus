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
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	MaxSnapshots      = server.MaxSnapshots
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

func encodeSnapshotIndex(idx snapshotIndex) ([]byte, error) {
	if idx.Version == 0 {
		idx.Version = 1
	}
	if idx.Snapshots == nil {
		idx.Snapshots = []server.ConfigSnapshot{}
	}
	sortSnapshotsDesc(idx.Snapshots)
	return util.EncodeJSON(idx)
}

var errSnapshotSpace = errors.New("闪存可用空间不足，无法保存配置快照或索引")

// All snapshot writes hold snapMu followed by pluginHost.mu. Never count
// space expected from an eviction before its replacement index is durable.
func (a *App) checkSnapshotSpaceLocked(size int64) error {
	dir := a.snapshotsDir()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		dir = filepath.Dir(a.store.Path())
	}
	free, err := a.flashFree(dir)
	floor := max(a.store.Get().Plugins.FlashFloorBytes, snapshotMinFlashFloor)
	if err != nil || free < floor || free-floor < size+snapshotFlashHeadroom {
		return errSnapshotSpace
	}
	return nil
}

func (a *App) saveSnapshotIndexLocked(idx snapshotIndex) error {
	data, err := encodeSnapshotIndex(idx)
	if err != nil {
		return err
	}
	return a.writeSnapshotIndexLocked(data)
}

func (a *App) writeSnapshotIndexLocked(data []byte) error {
	if err := a.checkSnapshotSpaceLocked(int64(len(data))); err != nil {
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
	lists := 0
	for _, l := range p.Lists {
		if l.URL != "" || len(l.Packed) > 0 {
			lists++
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
		Devices:   len(p.Devices),
		Lists:     lists,
		Rules:     len(p.Allow) + len(p.Block),
		WOL:       len(p.WOL),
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
func (a *App) CreateSnapshot(ctx context.Context, req server.SnapshotCreateRequest) (outcomeValue server.ConfigSnapshot, outcomeErr error) {
	defer func() { a.recordOutcome("snapshot.create", outcomeErr) }()
	if err := ctx.Err(); err != nil {
		return server.ConfigSnapshot{}, err
	}
	a.snapMu.Lock()
	defer a.snapMu.Unlock()

	recipes := a.capturePluginRecipes()
	a.feedMu.Lock()
	cfg := a.store.Get()
	portable, err := a.captureSettingsWithRecipes(cfg, recipes)
	a.feedMu.Unlock()
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	snap, gz, err := a.prepareSnapshotLocked(portable, req)
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	a.pluginHost.mu.Lock()
	defer a.pluginHost.mu.Unlock()
	commit, _, err := a.stageSnapshotLocked(snap, gz, "")
	if err != nil {
		return server.ConfigSnapshot{}, err
	}
	return snap, commit()
}

// Prepare under snapMu only. Compression must not block plugin supervision.
func (a *App) prepareSnapshotLocked(portable portableSettings, req server.SnapshotCreateRequest) (server.ConfigSnapshot, []byte, error) {
	source := normalizeSnapshotSource(req.Source)
	name, err := sanitizeSnapshotName(req.Name, source)
	if err != nil {
		return server.ConfigSnapshot{}, nil, err
	}
	note, err := sanitizeSnapshotNote(req.Note)
	if err != nil {
		return server.ConfigSnapshot{}, nil, err
	}
	pinned := req.Pinned
	if req.Pin != nil && !pinned {
		pinned = *req.Pin
	}
	gz, err := gzipPortableSettings(portable)
	if err != nil {
		return server.ConfigSnapshot{}, nil, err
	}
	if int64(len(gz)) > a.maxSnapshotsBytes() {
		return server.ConfigSnapshot{}, nil, fmt.Errorf("单个配置快照超过 %d KiB 上限，请精简本地过滤列表后重试", a.maxSnapshotsBytes()>>10)
	}
	now := a.now().UTC()
	if !now.After(a.lastSnapTime) {
		now = a.lastSnapTime.Add(time.Millisecond)
	}
	a.lastSnapTime = now
	suffix, err := util.RandomToken(4)
	if err != nil {
		return server.ConfigSnapshot{}, nil, err
	}
	id := fmt.Sprintf("snap-%s-%s", now.Format("20060102-150405"), suffix)
	return buildSnapshotMeta(id, name, note, source, pinned, now, gz, portable), gz, nil
}

// Keep both locks through commit or rollback. Retain the protected snapshot
// until the restored configuration is re-readable and its index is durable.
func (a *App) stageSnapshotLocked(snap server.ConfigSnapshot, gz []byte, protectID string) (commit, rollback func() error, err error) {
	maxSnaps, maxSnapBytes := a.maxSnapshots(), a.maxSnapshotsBytes()
	gzSize := int64(len(gz))
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		return nil, nil, err
	}
	origIdx := snapshotIndex{
		Version:   idx.Version,
		Snapshots: slices.Clone(idx.Snapshots),
	}

	// Never drop protectID from the index or disk before restore commits.
	kept := make([]server.ConfigSnapshot, 0, len(idx.Snapshots)+1)
	var removeAfterCommit []string
	var keptBytes int64
	rolling := isRollingAutoSnapshot(snap.Source, snap.Name)
	for _, s := range idx.Snapshots {
		if rolling && !s.Pinned && s.Source == "auto" && s.Name == snap.Name && s.ID != protectID {
			removeAfterCommit = append(removeAfterCommit, s.ID)
			continue
		}
		kept = append(kept, s)
		keptBytes += s.SizeBytes
	}

	for len(kept)+1 > maxSnaps || keptBytes+gzSize > maxSnapBytes {
		evictIdx := -1
		for i, s := range kept {
			if s.Pinned || (protectID != "" && s.ID == protectID) {
				continue
			}
			if evictIdx == -1 || snapshotOlder(s, kept[evictIdx]) {
				evictIdx = i
			}
		}
		if evictIdx < 0 {
			return nil, nil, errors.New("快照数量或空间已达上限，且现有快照均已锁定或受保护，请先解锁或删除旧快照")
		}
		removeAfterCommit = append(removeAfterCommit, kept[evictIdx].ID)
		keptBytes -= kept[evictIdx].SizeBytes
		kept = append(kept[:evictIdx], kept[evictIdx+1:]...)
	}

	// Keep protectID in the persisted index until commit() succeeds!
	nextIdx := snapshotIndex{
		Version:   idx.Version,
		Snapshots: append(kept, snap),
	}
	data, err := encodeSnapshotIndex(nextIdx)
	if err != nil {
		return nil, nil, err
	}
	if err := a.checkSnapshotSpaceLocked(gzSize + int64(len(data))); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(a.snapshotsDir(), 0o700); err != nil {
		return nil, nil, err
	}
	snapPath := a.snapshotFilePath(snap.ID)
	if err := util.AtomicWriteFile(snapPath, gz, 0o600); err != nil {
		return nil, nil, err
	}
	if err := a.writeSnapshotIndexLocked(data); err != nil {
		_ = os.Remove(snapPath)
		return nil, nil, err
	}

	// If protectID itself is a rolling snapshot with the same auto name, swap
	// it out ONLY when commit() runs after restore succeeds and is re-readable.
	dropOnCommit := slices.Clone(removeAfterCommit)
	finalSnaps := slices.Clone(nextIdx.Snapshots)
	if rolling && protectID != "" {
		var pruned []server.ConfigSnapshot
		for _, s := range finalSnaps {
			if s.ID == protectID && !s.Pinned && s.Source == "auto" && s.Name == snap.Name {
				dropOnCommit = append(dropOnCommit, s.ID)
				continue
			}
			pruned = append(pruned, s)
		}
		finalSnaps = pruned
	}

	commit = func() error {
		if len(finalSnaps) != len(nextIdx.Snapshots) {
			if err := a.saveSnapshotIndexLocked(snapshotIndex{Version: idx.Version, Snapshots: finalSnaps}); err != nil {
				return err
			}
		}
		for _, oldID := range dropOnCommit {
			_ = os.Remove(a.snapshotFilePath(oldID))
		}
		return nil
	}
	rollback = func() error {
		if err := a.saveSnapshotIndexLocked(origIdx); err != nil {
			return err
		}
		return os.Remove(snapPath)
	}
	return commit, rollback, nil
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

	// Capture plugin recipes before taking feedMu/modeMu to uphold
	// snapMu -> feedMu -> pluginHost.mu -> m.mu -> modeMu lock order.
	recipes := a.capturePluginRecipes()
	a.feedMu.Lock()
	a.modeMu.Lock()
	curCfg := a.store.Get()
	curPort, _ := a.captureSettingsWithRecipes(curCfg, recipes)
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

// RestoreSnapshot implements server.snapshotBackend. It preserves the target
// snapshot (including unpinned rolling auto-before-restore snapshots) until the
// restore commit succeeds and the saved config file is re-readable on disk.
func (a *App) RestoreSnapshot(ctx context.Context, id, clientIP string) (outcomeValue server.SnapshotRestoreResult, outcomeErr error) {
	origin := "panel"
	if server.IsAIRestore(ctx) {
		origin = "mcp"
	}
	finish := a.operationResult("snapshot.restore", origin)
	defer func() {
		switch {
		case outcomeErr != nil || !outcomeValue.Restored:
			finish("failed")
		case len(outcomeValue.Warnings) > 0:
			finish("partial")
		default:
			finish("success")
		}
	}()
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
		beforeCfg    config.Config
		afterCfg     config.Config
		summary      server.BackupResult
		changes      []string
		warnings     []string
		installedIDs map[string]bool
	)

	// Lock hierarchy: snapMu -> feedMu -> pluginHost.mu -> m.mu -> modeMu.
	// Capture plugin recipes and installed IDs outside modeMu so m.List()
	// never runs while holding modeMu.
	err = func() error {
		a.feedMu.Lock()
		defer a.feedMu.Unlock()
		if a.restorePending {
			return errors.New("正在恢复配置")
		}
		a.pluginHost.mu.Lock()
		defer a.pluginHost.mu.Unlock()
		beforeRecipes := a.capturePluginRecipes()
		installedIDs = a.installedPluginIDs()

		a.modeMu.Lock()
		defer a.modeMu.Unlock()

		beforeCfg = a.store.Get()
		beforePort, captureErr := a.captureSettingsWithRecipes(beforeCfg, beforeRecipes)
		var checkErr error
		summary, checkErr = a.checkBackup(ctx, &target, clientIP)
		if checkErr != nil {
			return checkErr
		}
		changes = diffSnapshotChanges(beforeCfg, beforePort, target)

		var autoSnap server.ConfigSnapshot
		var autoData []byte
		if captureErr != nil {
			warnings = append(warnings, "恢复前自动保护快照捕获失败")
		} else {
			autoSnap, autoData, captureErr = a.prepareSnapshotLocked(beforePort, server.SnapshotCreateRequest{
				Name:   "auto-before-restore",
				Note:   "恢复快照前自动保护",
				Source: "auto",
			})
			if captureErr != nil {
				warnings = append(warnings, "恢复前自动保护快照创建失败")
			}
		}

		var commitAuto, rollbackAuto func() error
		if captureErr == nil {
			cfn, rfn, autoErr := a.stageSnapshotLocked(autoSnap, autoData, snap.ID)
			if autoErr != nil {
				warnings = append(warnings, "恢复前自动保护快照创建失败")
			} else {
				commitAuto, rollbackAuto = cfn, rfn
				a.log.Printf("snapshots: staged auto-before-restore (%s) protecting %s", autoSnap.ID, snap.ID)
			}
		}

		if cErr := a.commitRestoreHot(&target); cErr != nil {
			if rollbackAuto != nil {
				cErr = errors.Join(cErr, rollbackAuto())
			}
			return cErr
		}
		// Verify committed config is re-readable before deleting the old target snapshot.
		if _, rErr := a.store.ValidateFile(); rErr != nil {
			if rollbackAuto != nil {
				rErr = errors.Join(rErr, rollbackAuto())
			}
			return fmt.Errorf("恢复后配置重读校验失败（原快照已保留）: %w", rErr)
		}
		if commitAuto != nil {
			if cErr := commitAuto(); cErr != nil {
				warnings = append(warnings, "快照索引未能更新，已保留原快照")
			}
		}
		afterCfg = a.store.Get()

		a.restoreFeeds(afterCfg)

		a.manualMu.Lock()
		a.dns.SetManualRules(afterCfg.Adblock.Whitelist, afterCfg.Adblock.Blacklist)
		a.manualMu.Unlock()

		if dErr := a.applyDNS(afterCfg); dErr != nil {
			warnings = append(warnings, "DNS 配置热加载失败")
		}
		a.syncDNSAutoProbeSchedule(afterCfg)

		if beforeCfg.Dataplane.AntiDOT != afterCfg.Dataplane.AntiDOT || beforeCfg.Dataplane.QuicReject != afterCfg.Dataplane.QuicReject {
			if guardSetter, ok := a.dp.(interface {
				SetBypassGuards(context.Context, bool, bool) error
			}); ok {
				if gErr := guardSetter.SetBypassGuards(ctx, afterCfg.Dataplane.AntiDOT, afterCfg.Dataplane.QuicReject); gErr != nil {
					warnings = append(warnings, "防绕过规则更新失败")
				}
			}
		}

		a.devs.ReplaceOverrides(afterCfg.Devices)
		if !a.dpBlocked() {
			if p, ok := a.dp.(accessPlane); ok {
				now := time.Now()
				targetPaused := a.effectivePausedLocked(afterCfg, now)
				if sErr := p.SyncAccess(ctx, targetPaused); sErr != nil {
					a.accessDirty = true
					warnings = append(warnings, "设备上网暂停规则同步失败")
				} else {
					_, v6 := a.accessStatus()
					a.accessDirty = v6 == "failed"
					if a.accessDirty || (len(targetPaused) > 0 && v6 == "unavailable") {
						warnings = append(warnings, "IPv4 暂停规则已同步，IPv6 未确认，请检查设备策略")
					}
					a.pruneExpiredTemporaryLocked(now)
				}
			}
		}

		a.dns.SetFiltering(afterCfg.Adblock.Enabled)
		if afterCfg.Adblock.Enabled {
			a.dns.Resume()
		}
		if sErr := a.syncLocalDNSLocked(ctx, afterCfg); sErr != nil {
			warnings = append(warnings, "本地 DNS 与设备策略同步失败")
		}
		return nil
	}()
	if err != nil {
		return server.SnapshotRestoreResult{}, err
	}
	a.emitRestoredPluginRecipesAlert(target.PluginRecipes, installedIDs)

	if a.ip6 != nil && !ipv6RulesEqual(beforeCfg.IPv6, afterCfg.IPv6) {
		if a.dpBlocked() {
			warnings = append(warnings, "IPv6 规则热加载已跳过，"+errDPEngineFailedMsg)
		} else {
			a.ip6Mu.Lock()
			ip6Err := a.ip6.Apply(ctx, afterCfg.IPv6)
			a.ip6Mu.Unlock()
			if ip6Err != nil {
				warnings = append(warnings, "IPv6 规则热加载失败")
			}
		}
	}

	if a.sidestore != nil && beforeCfg.SideStore.Enabled != afterCfg.SideStore.Enabled {
		var ssErr error
		if afterCfg.SideStore.Enabled {
			if err := a.dpEngineBlockedErr(); err != nil {
				warnings = append(warnings, "SideStore 状态热切换已跳过，"+errDPEngineFailedMsg)
			} else {
				ssErr = a.sidestore.Start(ctx)
			}
		} else if !a.dpBlocked() {
			ssErr = a.sidestore.Stop(ctx)
		}
		if ssErr != nil {
			warnings = append(warnings, "SideStore 状态热切换失败")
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
	if idx.Snapshots[pos].Pinned == pinned {
		return idx.Snapshots[pos], nil
	}
	idx.Snapshots[pos].Pinned = pinned
	updated := idx.Snapshots[pos]
	a.pluginHost.mu.Lock()
	defer a.pluginHost.mu.Unlock()
	if err := a.saveSnapshotIndexLocked(idx); err != nil {
		return server.ConfigSnapshot{}, err
	}
	return updated, nil
}

// DeleteSnapshot implements server.snapshotBackend.
func (a *App) DeleteSnapshot(id string, force bool) (outcomeErr error) {
	defer func() { a.recordOutcome("snapshot.delete", outcomeErr) }()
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
	a.pluginHost.mu.Lock()
	defer a.pluginHost.mu.Unlock()
	if err := a.saveSnapshotIndexLocked(idx); err != nil {
		if errors.Is(err, errSnapshotSpace) {
			return fmt.Errorf("%w，快照未删除", err)
		}
		return err
	}
	return os.Remove(a.snapshotFilePath(id))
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
	if err := validatePluginRecipes(p.PluginRecipes); err != nil {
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
	return changes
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
