package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	maxChinaIPRuleBytes       = 4 << 20
	chinaIPConfirmTTL         = 10 * time.Minute
	defaultChinaIPCheckDelay  = 3 * time.Minute
	defaultChinaIPCheckTick   = time.Hour
	chinaIPAutoUpdateRetryGap = 6 * time.Hour
)

type rulesPending struct {
	token   string
	expires time.Time
	path    string
	sha256  string
	size    int64
}

type stagedChinaIP struct {
	path   string
	sha256 string
	size   int64
	source string
}

type ruleSetKind int

const (
	ruleSetChinaIP ruleSetKind = iota
	ruleSetChinaDomain
	ruleSetGFW
)

func (k ruleSetKind) providerName() string {
	switch k {
	case ruleSetChinaDomain:
		return "china-domain"
	case ruleSetGFW:
		return "gfw"
	default:
		return "china-ip"
	}
}

func (k ruleSetKind) label() string {
	switch k {
	case ruleSetChinaDomain:
		return "国内域名规则库"
	case ruleSetGFW:
		return "海外加速规则库"
	default:
		return "大陆 IP 规则库"
	}
}

func (k ruleSetKind) flashPath(cfg config.Config) string {
	switch k {
	case ruleSetChinaDomain:
		return chinaDomainPath(cfg)
	case ruleSetGFW:
		return gfwPath(cfg)
	default:
		return chinaIPPath(cfg)
	}
}

func (k ruleSetKind) runtimePath(cfg config.Config) string {
	switch k {
	case ruleSetChinaDomain:
		return chinaDomainRuntimePath(cfg)
	case ruleSetGFW:
		return gfwRuntimePath(cfg)
	default:
		return chinaIPRuntimePath(cfg)
	}
}

func (k ruleSetKind) presets() []server.ChinaIPPreset {
	switch k {
	case ruleSetChinaDomain:
		return server.ChinaDomainPresets()
	case ruleSetGFW:
		return server.GFWPresets()
	default:
		return server.ChinaIPPresets()
	}
}

func (k ruleSetKind) presetByID(id string) (server.ChinaIPPreset, bool) {
	switch k {
	case ruleSetChinaDomain:
		return server.ChinaDomainPresetByID(id)
	case ruleSetGFW:
		return server.GFWPresetByID(id)
	default:
		return server.ChinaIPPresetByID(id)
	}
}

func (k ruleSetKind) presetIDForURL(raw string) string {
	switch k {
	case ruleSetChinaDomain:
		return server.ChinaDomainPresetIDForURL(raw)
	case ruleSetGFW:
		return server.GFWPresetIDForURL(raw)
	default:
		return server.ChinaIPPresetIDForURL(raw)
	}
}

func (k ruleSetKind) effectivePresetID(cfg config.Config) string {
	switch k {
	case ruleSetChinaDomain:
		return effectiveChinaDomainPresetID(cfg)
	case ruleSetGFW:
		return effectiveGFWPresetID(cfg)
	default:
		return effectiveChinaIPPresetID(cfg)
	}
}

func (k ruleSetKind) configuredPresetID(cfg config.Config) string {
	switch k {
	case ruleSetChinaDomain:
		return cfg.Core.ChinaDomainPresetID
	case ruleSetGFW:
		return cfg.Core.GFWPresetID
	default:
		return cfg.Core.ChinaIPPresetID
	}
}

func (k ruleSetKind) autoUpdateEnabled(cfg config.Config) bool {
	switch k {
	case ruleSetChinaDomain:
		return cfg.Core.ChinaDomainAutoUpdateEnabled()
	case ruleSetGFW:
		return cfg.Core.GFWAutoUpdateEnabled()
	default:
		return cfg.Core.ChinaIPAutoUpdateEnabled()
	}
}

func (k ruleSetKind) intervalHours(cfg config.Config) int {
	switch k {
	case ruleSetChinaDomain:
		return cfg.Core.EffectiveChinaDomainIntervalHours()
	case ruleSetGFW:
		return cfg.Core.EffectiveGFWIntervalHours()
	default:
		return cfg.Core.EffectiveChinaIPIntervalHours()
	}
}

func (a *App) ruleSetStateLocked(k ruleSetKind) (pending **rulesPending, lastCheck, nextCheck *time.Time, lastErr *string) {
	switch k {
	case ruleSetChinaDomain:
		return &a.domainRulesPending, &a.domainRulesLastCheck, &a.domainRulesNextCheck, &a.domainRulesLastError
	case ruleSetGFW:
		return &a.gfwRulesPending, &a.gfwRulesLastCheck, &a.gfwRulesNextCheck, &a.gfwRulesLastError
	default:
		return &a.rulesPending, &a.rulesLastCheck, &a.rulesNextCheck, &a.rulesLastError
	}
}

func (a *App) setRuleSetRuntime(k ruleSetKind, path string) {
	switch k {
	case ruleSetChinaDomain:
		a.setChinaDomainRuntime(path)
	case ruleSetGFW:
		a.setGFWRuntime(path)
	default:
		a.setChinaIPRuntime(path)
	}
}

func (a *App) stageRuleSet(k ruleSetKind, cfg config.Config) error {
	switch k {
	case ruleSetChinaDomain:
		return a.stageChinaDomainRules(cfg)
	case ruleSetGFW:
		return a.stageGFWRules(cfg)
	default:
		return a.stageChinaIPRules(cfg)
	}
}

func chinaIPPath(cfg config.Config) string {
	if p := strings.TrimSpace(cfg.Core.ChinaIPRulesPath); p != "" {
		return p
	}
	return config.DefaultChinaIPRulesPath
}

func chinaIPRuntimePath(cfg config.Config) string {
	return filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")
}

func chinaDomainPath(cfg config.Config) string {
	if p := strings.TrimSpace(cfg.Core.ChinaDomainRulesPath); p != "" {
		return p
	}
	return config.DefaultChinaDomainRulesPath
}

func chinaDomainRuntimePath(cfg config.Config) string {
	return filepath.Join(cfg.RuntimeDir, "rules", "china-domain.mrs")
}

func gfwPath(cfg config.Config) string {
	if p := strings.TrimSpace(cfg.Core.GFWRulesPath); p != "" {
		return p
	}
	return config.DefaultGFWRulesPath
}

func gfwRuntimePath(cfg config.Config) string {
	return filepath.Join(cfg.RuntimeDir, "rules", "gfw.mrs")
}

func effectiveChinaIPPresetID(cfg config.Config) string {
	if p, ok := server.ChinaIPPresetByID(cfg.Core.ChinaIPPresetID); ok {
		return p.ID
	}
	presets := server.ChinaIPPresets()
	if len(presets) > 0 {
		return presets[0].ID
	}
	return "metacubex-jsdelivr"
}

func effectiveChinaDomainPresetID(cfg config.Config) string {
	if p, ok := server.ChinaDomainPresetByID(cfg.Core.ChinaDomainPresetID); ok {
		return p.ID
	}
	presets := server.ChinaDomainPresets()
	if len(presets) > 0 {
		return presets[0].ID
	}
	return "metacubex-domain-jsdelivr"
}

func effectiveGFWPresetID(cfg config.Config) string {
	if p, ok := server.GFWPresetByID(cfg.Core.GFWPresetID); ok {
		return p.ID
	}
	presets := server.GFWPresets()
	if len(presets) > 0 {
		return presets[0].ID
	}
	return "metacubex-gfw-jsdelivr"
}

func countTextRuleLines(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > maxChinaIPRuleBytes {
		return 0
	}
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' || b >= 0x20 {
			continue
		}
		return 0 // binary .mrs
	}
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			n++
		}
	}
	return n
}

func (a *App) buildRuleSetStatus(cfg config.Config, k ruleSetKind) server.ChinaIPStatus {
	path := k.flashPath(cfg)
	autoUpdate := k.autoUpdateEnabled(cfg)
	intervalHours := k.intervalHours(cfg)
	st := server.ChinaIPStatus{
		Path: path, PluginFloorBytes: cfg.Plugins.FlashFloorBytes,
		RuntimePath:   k.runtimePath(cfg),
		Presets:       k.presets(),
		AutoUpdate:    autoUpdate,
		PresetID:      k.effectivePresetID(cfg),
		IntervalHours: intervalHours,
	}
	a.rulesMu.Lock()
	_, lastCheckP, nextCheckP, lastErrP := a.ruleSetStateLocked(k)
	lastCheck := *lastCheckP
	nextCheck := *nextCheckP
	lastErr := *lastErrP
	a.rulesMu.Unlock()
	if !lastCheck.IsZero() {
		st.LastCheck = lastCheck.UTC().Format(time.RFC3339)
	}
	if autoUpdate && !nextCheck.IsZero() {
		st.NextCheck = nextCheck.UTC().Format(time.RFC3339)
	}
	if lastErr != "" {
		st.LastError = lastErr
	}
	if free, err := a.flashFree(a.binDir); err == nil {
		st.PluginFreeBytes = free
	}
	if fi, ok := regularFile(path); ok {
		st.Exists = true
		st.Size = fi.Size()
		st.ModTime = fi.ModTime().UTC().Format(time.RFC3339)
		if sum, err := util.SHA256File(path); err == nil {
			st.SHA256 = sum
		}
	}
	backupPath := path + ".prev"
	if fi, ok := regularFile(backupPath); ok {
		info := &server.ChinaIPBackup{
			Path: backupPath, Exists: true, Size: fi.Size(),
			ModTime: fi.ModTime().UTC().Format(time.RFC3339),
		}
		if sum, err := util.SHA256File(backupPath); err == nil {
			info.SHA256 = sum
		}
		st.Backup = info
	}
	if st.Exists {
		st.RulesCount = countTextRuleLines(path)
	}
	runtimePath := st.RuntimePath
	if _, ok := regularFile(runtimePath); ok {
		st.RuntimeReady = true
	}
	if a.drv != nil && a.drv.Alive() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if n, err := a.drv.RuleProviderCount(ctx, k.providerName()); err == nil {
			st.RulesCount = n
			st.LoadedRules = &n
		}
		cancel()
	}
	return st
}

// ChinaIPRulesStatus implements server.Backend. It never acquires rulesOpMu so
// periodic UI status polling remains instant during downloads or reloads.
func (a *App) ChinaIPRulesStatus() server.ChinaIPStatus {
	return a.buildRuleSetStatus(a.store.Get(), ruleSetChinaIP)
}

// ChinaDomainRulesStatus implements server.Backend.
func (a *App) ChinaDomainRulesStatus() server.ChinaIPStatus {
	return a.buildRuleSetStatus(a.store.Get(), ruleSetChinaDomain)
}

// GFWRulesStatus implements server.Backend.
func (a *App) GFWRulesStatus() server.ChinaIPStatus {
	return a.buildRuleSetStatus(a.store.Get(), ruleSetGFW)
}

func (a *App) cleanupRuleSetPending(k ruleSetKind, now time.Time) {
	a.rulesMu.Lock()
	pendingP, _, _, _ := a.ruleSetStateLocked(k)
	var stale string
	if *pendingP != nil && now.After((*pendingP).expires) {
		stale = (*pendingP).path
		*pendingP = nil
	}
	a.rulesMu.Unlock()
	if stale != "" {
		_ = os.Remove(stale)
	}
}

func (a *App) stageRuleSetCandidate(ctx context.Context, cfg config.Config, k ruleSetKind, req server.ChinaIPRequest) (stagedChinaIP, int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return stagedChinaIP{}, 0, 0, err
	}
	tmpDir := filepath.Join(cfg.RuntimeDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return stagedChinaIP{}, 0, 0, err
	}
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" && strings.TrimSpace(req.PresetID) != "" {
		preset, ok := k.presetByID(req.PresetID)
		if !ok {
			return stagedChinaIP{}, 0, 0, fmt.Errorf("未知的%s预设", k.label())
		}
		rawURL = preset.URL
	}
	var staged string
	success := false
	defer func() {
		if !success && staged != "" {
			_ = os.Remove(staged)
		}
	}()
	var source string
	var size int64
	switch {
	case len(req.Data) > 0:
		if int64(len(req.Data)) > maxChinaIPRuleBytes {
			return stagedChinaIP{}, 0, 0, errors.New("规则库超过 4 MiB 限制")
		}
		f, err := os.CreateTemp(tmpDir, "rules-pending-*.mrs")
		if err != nil {
			return stagedChinaIP{}, 0, 0, err
		}
		staged = f.Name()
		if _, err := f.Write(req.Data); err != nil {
			_ = f.Close()
			return stagedChinaIP{}, 0, 0, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return stagedChinaIP{}, 0, 0, err
		}
		if err := f.Close(); err != nil {
			return stagedChinaIP{}, 0, 0, err
		}
		size = int64(len(req.Data))
		source = "upload"
	case rawURL != "":
		f, err := os.CreateTemp(tmpDir, "rules-pending-*.mrs")
		if err != nil {
			return stagedChinaIP{}, 0, 0, err
		}
		staged = f.Name()
		n, err := a.fetchRemote(ctx, rawURL, maxChinaIPRuleBytes, f)
		if err != nil {
			_ = f.Close()
			return stagedChinaIP{}, 0, 0, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return stagedChinaIP{}, 0, 0, err
		}
		if err := f.Close(); err != nil {
			return stagedChinaIP{}, 0, 0, err
		}
		size = n
		source = "fetch"
	default:
		return stagedChinaIP{}, 0, 0, errors.New("请选择 .mrs 文件或填写 HTTPS 下载地址")
	}
	if size <= 0 || size > maxChinaIPRuleBytes {
		return stagedChinaIP{}, 0, 0, errors.New("规则库必须为 1 B 至 4 MiB 的非空 .mrs 文件")
	}
	sum, err := util.SHA256File(staged)
	if err != nil {
		return stagedChinaIP{}, 0, 0, err
	}
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" {
		if !isSHA256Hex(want) {
			return stagedChinaIP{}, 0, 0, errors.New("预期 SHA-256 必须为 64 位十六进制")
		}
		if want != sum {
			return stagedChinaIP{}, 0, 0, errors.New("规则库 SHA-256 与预期不一致")
		}
	}
	oldSize := int64(0)
	if st, ok := regularFile(k.flashPath(cfg)); ok {
		oldSize = st.Size()
	}
	need := size + 4096 + oldSize
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return stagedChinaIP{}, 0, 0, fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-need < floor {
		return stagedChinaIP{}, 0, 0, fmt.Errorf("闪存空间不足：可用 %d B，需要 %d B，需保留 %d B 底线", free, need, floor)
	}
	success = true
	return stagedChinaIP{path: staged, sha256: sum, size: size, source: source}, free, floor, nil
}

func (a *App) previewRuleSet(ctx context.Context, k ruleSetKind, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	cfg := a.store.Get()
	now := time.Now()
	a.cleanupRuleSetPending(k, now)
	cand, free, floor, err := a.stageRuleSetCandidate(ctx, cfg, k, req)
	if err != nil {
		return server.ChinaIPPreview{}, err
	}
	token, err := util.RandomToken(24)
	if err != nil {
		_ = os.Remove(cand.path)
		return server.ChinaIPPreview{}, err
	}
	expires := now.Add(chinaIPConfirmTTL)
	a.rulesMu.Lock()
	pendingP, _, _, _ := a.ruleSetStateLocked(k)
	oldPending := *pendingP
	*pendingP = &rulesPending{token: token, expires: expires, path: cand.path, sha256: cand.sha256, size: cand.size}
	a.rulesMu.Unlock()
	if oldPending != nil && oldPending.path != cand.path {
		_ = os.Remove(oldPending.path)
	}
	preview := server.ChinaIPPreview{
		Confirm: token, ExpiresAt: expires.UTC().Format(time.RFC3339),
		Source: cand.source, SHA256: cand.sha256, Size: cand.size,
		PluginFreeBytes: free, PluginFloorBytes: floor,
	}
	if st, ok := regularFile(k.flashPath(cfg)); ok {
		preview.CurrentSize = st.Size()
		if s, err := util.SHA256File(k.flashPath(cfg)); err == nil {
			preview.CurrentSHA256 = s
		}
	}
	return preview, nil
}

func (a *App) PreviewChinaIPRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return a.previewRuleSet(ctx, ruleSetChinaIP, req)
}

func (a *App) PreviewChinaDomainRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return a.previewRuleSet(ctx, ruleSetChinaDomain, req)
}

func (a *App) PreviewGFWRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return a.previewRuleSet(ctx, ruleSetGFW, req)
}

// ruleSetSmartRouting reports whether buildCoreConfig emits the china-ip and
// china-domain rule-providers for cfg (mirrors internal/core/config.go).
func ruleSetSmartRouting(cfg config.Config) bool {
	return dailyEnabled(cfg) && cfg.Proxy.Sites.Routing == model.RoutingSmart
}

// ruleSetActiveInCore reports whether buildCoreConfig emits rule-provider k.
// gfw is active in both smart and selective routing; china-ip and china-domain
// are active in smart routing only.
func ruleSetActiveInCore(cfg config.Config, k ruleSetKind) bool {
	if k == ruleSetGFW {
		return dailyEnabled(cfg) && cfg.Proxy.Sites.Routing != model.RoutingGlobal
	}
	return ruleSetSmartRouting(cfg)
}

// hasCustomCoreConfig reports whether the supervisor holds a user-edited core
// YAML that diverges from buildCoreConfig. Must be called BEFORE staging
// mutates runtime rule paths.
func (a *App) hasCustomCoreConfig(cfg config.Config) bool {
	if len(a.sup.ActiveConfig()) == 0 {
		return false
	}
	return a.customRules(cfg)
}

// reloadRuleSetViaConfig rebuilds core.yaml (including the newly installed
// rule provider) and applies it via applyCoreConfigLocked (hot-reloading
// meow-rs in place with PROXY/device-route restoration and async LKG
// confirmation, or falling back to a fast restart when needed).
func (a *App) reloadRuleSetViaConfig(ctx context.Context, cfg config.Config, k ruleSetKind) error {
	if !ruleSetActiveInCore(cfg, k) {
		return nil
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		return a.RestartCore(ctx)
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if err := a.applyCoreConfigLocked(ctx, raw); err != nil {
		return err
	}
	if n, cntErr := a.drv.RuleProviderCount(ctx, k.providerName()); cntErr != nil || n <= 0 {
		// If an in-place hot-reload did not expose the newly added rule provider,
		// retry once with a fast full restart before failing.
		if err := a.sup.UpdateConfig(ctx, raw); err != nil {
			return err
		}
		if n2, cntErr2 := a.drv.RuleProviderCount(ctx, k.providerName()); cntErr2 != nil || n2 <= 0 {
			return errors.New("规则库未在核心中生效")
		}
	}
	return nil
}

func (a *App) reloadRuleSet(ctx context.Context, cfg config.Config, k ruleSetKind, smart, wasCustom bool) error {
	if a.opts.RulesReloader != nil {
		return a.opts.RulesReloader(ctx)
	}
	if cfg.Proxy.Mode == model.ModeBypass || (!smart && !wasCustom) {
		return nil
	}
	if cfg.Core.Driver == "meow-rs" && a.drv != nil && a.drv.Alive() {
		_, err := a.drv.ReloadRuleProvider(ctx, k.providerName())
		if err == nil {
			return nil
		}
		if errors.Is(err, core.ErrRuleProviderRejected) {
			return errors.New("规则库文件无效或已损坏，代理核心拒绝加载")
		}
		if errors.Is(err, core.ErrRuleProviderNotFound) {
			if wasCustom || !smart {
				return nil
			}
			return a.reloadRuleSetViaConfig(ctx, cfg, k)
		}
	}
	return a.RestartCore(ctx)
}

func (a *App) ruleSetAlreadyActive(ctx context.Context, cfg config.Config, k ruleSetKind, wantSHA string, smart, wasCustom bool) bool {
	if cfg.Core.Driver != "meow-rs" {
		return true
	}
	rtPath := k.runtimePath(cfg)
	rtSHA, err := util.SHA256File(rtPath)
	if err != nil || !strings.EqualFold(rtSHA, wantSHA) {
		return false
	}
	if smart && !wasCustom && a.opts.RulesReloader == nil && cfg.Proxy.Mode != model.ModeBypass && a.drv != nil && a.drv.Alive() {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		n, err := a.drv.RuleProviderCount(qctx, k.providerName())
		cancel()
		if err != nil || n <= 0 {
			return false
		}
	}
	return true
}

func (a *App) commitRuleSetCandidateLocked(ctx context.Context, cfg config.Config, k ruleSetKind, cand stagedChinaIP) (bool, error) {
	// Capture routing mode and custom-YAML status BEFORE staging mutates runtime
	// paths, because buildCoreConfig inspects the staged rule paths.
	smart := ruleSetActiveInCore(cfg, k)
	wasCustom := a.hasCustomCoreConfig(cfg)

	target := k.flashPath(cfg)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return false, err
	}
	backup := target + ".prev"
	var oldBytes []byte
	oldExists := false
	oldSHA := ""
	if st, ok := regularFile(target); ok {
		if st.Size() > maxChinaIPRuleBytes {
			return false, errors.New("当前规则库大小异常")
		}
		var err error
		oldBytes, err = os.ReadFile(target)
		if err != nil {
			return false, err
		}
		oldExists = true
		oldSHA = util.SHA256Hex(oldBytes)
	}
	// Avoid unnecessary JFFS2 flash wear and core reload when the exact same
	// ruleset is already on flash, staged in tmpfs, and (when active in managed
	// smart routing) loaded by the core.
	if oldExists && strings.EqualFold(oldSHA, cand.sha256) && a.ruleSetAlreadyActive(ctx, cfg, k, cand.sha256, smart, wasCustom) {
		if cfg.Core.Driver == "meow-rs" {
			a.setRuleSetRuntime(k, k.runtimePath(cfg))
		}
		return true, nil
	}

	var oldBackupBytes []byte
	oldBackupExists := false
	if _, ok := regularFile(backup); ok {
		if b, err := os.ReadFile(backup); err == nil {
			oldBackupBytes, oldBackupExists = b, true
		}
	}
	need := cand.size + 4096
	if oldExists {
		need += int64(len(oldBytes))
	}
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return false, fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-need < floor {
		return false, fmt.Errorf("闪存空间不足：可用 %d B，需要 %d B，需保留 %d B 底线", free, need, floor)
	}

	runtimePath := k.runtimePath(cfg)
	restoreRuntime := func() {
		if oldExists {
			_ = util.AtomicWriteFile(runtimePath, oldBytes, 0o600)
			a.setRuleSetRuntime(k, runtimePath)
		} else {
			_ = os.Remove(runtimePath)
			a.setRuleSetRuntime(k, "")
		}
	}
	persistFlash := func() error {
		if oldExists {
			if err := util.AtomicWriteFile(backup, oldBytes, 0o600); err != nil {
				return err
			}
		} else {
			_ = os.Remove(backup)
		}
		if err := copyFileAtomic(target, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			if oldExists {
				_ = util.AtomicWriteFile(target, oldBytes, 0o600)
			} else {
				_ = os.Remove(target)
			}
			if oldBackupExists {
				_ = util.AtomicWriteFile(backup, oldBackupBytes, 0o600)
			} else {
				_ = os.Remove(backup)
			}
			return err
		}
		return nil
	}

	// Fast path: when meow-rs is already running and either managed smart
	// routing is active or the user runs a custom YAML (which may declare the
	// provider), validate and hot-reload in tmpfs FIRST via
	// PUT /providers/rules/<name> (<50 ms, zero restart). A corrupt file is
	// rejected with zero flash writes.
	runtimeTouched := false
	if (smart || wasCustom) && a.opts.RulesReloader == nil && cfg.Proxy.Mode != model.ModeBypass && cfg.Core.Driver == "meow-rs" && a.drv != nil && a.drv.Alive() {
		if err := os.MkdirAll(filepath.Dir(runtimePath), 0o755); err != nil {
			return false, fmt.Errorf("无法准备运行规则目录: %w", err)
		}
		runtimeTouched = true
		if err := copyFileAtomic(runtimePath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			restoreRuntime()
			return false, fmt.Errorf("规则库写入运行目录失败: %w", err)
		}
		_, reloadErr := a.drv.ReloadRuleProvider(ctx, k.providerName())
		switch {
		case reloadErr == nil:
			if err := persistFlash(); err != nil {
				restoreRuntime()
				bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = a.drv.ReloadRuleProvider(bg, k.providerName())
				cancel()
				return false, fmt.Errorf("规则库写入闪存失败，已恢复原规则: %w", err)
			}
			a.setRuleSetRuntime(k, runtimePath)
			return false, nil
		case errors.Is(reloadErr, core.ErrRuleProviderRejected):
			restoreRuntime()
			return false, errors.New("规则库文件无效或已损坏，代理核心拒绝加载，已保留原规则")
		case errors.Is(reloadErr, core.ErrRuleProviderNotFound):
			if wasCustom {
				// Custom core YAML does not declare this provider: persist to
				// flash and keep the staged runtime file without overwriting
				// the user's custom YAML.
				if err := persistFlash(); err != nil {
					restoreRuntime()
					return false, fmt.Errorf("规则库写入闪存失败，已恢复原规则: %w", err)
				}
				a.setRuleSetRuntime(k, runtimePath)
				return false, nil
			}
			// First-time install when managed core.yaml did not emit the
			// provider yet: fall through to flash persist + config reload.
		default:
			restoreRuntime()
			runtimeTouched = false
		}
	}

	restoreOld := func() {
		if oldExists {
			_ = util.AtomicWriteFile(target, oldBytes, 0o600)
		} else {
			_ = os.Remove(target)
			_ = os.Remove(runtimePath)
		}
		if oldBackupExists {
			_ = util.AtomicWriteFile(backup, oldBackupBytes, 0o600)
		} else {
			_ = os.Remove(backup)
		}
		_ = a.stageRuleSet(k, cfg)
	}
	if err := persistFlash(); err != nil {
		if runtimeTouched {
			restoreRuntime()
		}
		return false, err
	}
	if err := a.stageRuleSet(k, cfg); err != nil {
		restoreOld()
		return false, fmt.Errorf("规则库写入运行目录失败，已恢复原规则: %w", err)
	}
	if err := a.reloadRuleSet(ctx, cfg, k, smart, wasCustom); err != nil {
		restoreOld()
		return false, fmt.Errorf("代理核心重载失败，已自动回退原规则: %w", err)
	}
	return false, nil
}

// UpdateChinaIPRules downloads (or reads), verifies, hot-reloads and persists
// the mainland IP ruleset in a single step without a confirmation prompt.
func (a *App) UpdateChinaIPRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	return a.updateRuleSetLocked(ctx, ruleSetChinaIP, req)
}

// UpdateChinaDomainRules downloads (or reads), verifies, hot-reloads and
// persists the mainland domain ruleset in a single step.
func (a *App) UpdateChinaDomainRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	return a.updateRuleSetLocked(ctx, ruleSetChinaDomain, req)
}

// UpdateGFWRules downloads (or reads), verifies, hot-reloads and persists the
// overseas GFW domain ruleset in a single step.
func (a *App) UpdateGFWRules(ctx context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	return a.updateRuleSetLocked(ctx, ruleSetGFW, req)
}

func (a *App) updateRuleSetLocked(ctx context.Context, k ruleSetKind, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	cfg := a.store.Get()
	cand, _, _, err := a.stageRuleSetCandidate(ctx, cfg, k, req)
	if err != nil {
		return server.ChinaIPApplyResult{}, err
	}
	defer os.Remove(cand.path)

	cfg = a.store.Get()
	unchanged, err := a.commitRuleSetCandidateLocked(ctx, cfg, k, cand)
	if err != nil {
		return server.ChinaIPApplyResult{}, err
	}

	// Clear any stale preview after a direct update.
	a.rulesMu.Lock()
	pendingP, lastCheckP, nextCheckP, lastErrP := a.ruleSetStateLocked(k)
	var stale string
	if *pendingP != nil {
		stale = (*pendingP).path
		*pendingP = nil
	}
	now := time.Now()
	*lastCheckP = now
	*lastErrP = ""
	if k.autoUpdateEnabled(cfg) {
		*nextCheckP = now.Add(time.Duration(k.intervalHours(cfg)) * time.Hour)
	}
	a.rulesMu.Unlock()
	if stale != "" {
		_ = os.Remove(stale)
	}

	// Remember the user's chosen preset for future auto-updates only if changed.
	chosenPreset := strings.TrimSpace(req.PresetID)
	if chosenPreset == "" {
		chosenPreset = k.presetIDForURL(req.URL)
	}
	if chosenPreset != "" {
		if _, ok := k.presetByID(chosenPreset); ok && chosenPreset != k.configuredPresetID(cfg) {
			_ = a.store.Update(func(c *config.Config) error {
				switch k {
				case ruleSetChinaDomain:
					c.Core.ChinaDomainPresetID = chosenPreset
				case ruleSetGFW:
					c.Core.GFWPresetID = chosenPreset
				default:
					c.Core.ChinaIPPresetID = chosenPreset
				}
				return nil
			})
		}
	}

	return server.ChinaIPApplyResult{
		OK:        true,
		Unchanged: unchanged,
		Status:    a.buildRuleSetStatus(a.store.Get(), k),
	}, nil
}

func (a *App) applyRuleSet(ctx context.Context, k ruleSetKind, confirm string) (server.ChinaIPApplyResult, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	cfg := a.store.Get()
	now := time.Now()
	a.rulesMu.Lock()
	pendingP, _, _, _ := a.ruleSetStateLocked(k)
	p := *pendingP
	valid := p != nil && strings.TrimSpace(confirm) != "" && p.token == confirm && !now.After(p.expires)
	a.rulesMu.Unlock()
	if !valid {
		return server.ChinaIPApplyResult{}, errors.New("规则库预览已失效，请重新校验文件")
	}
	if !regularFileExists(p.path) {
		return server.ChinaIPApplyResult{}, errors.New("暂存规则库缺失，请重新预览")
	}
	sum, err := util.SHA256File(p.path)
	if err != nil || !strings.EqualFold(sum, p.sha256) {
		return server.ChinaIPApplyResult{}, errors.New("暂存规则库 SHA-256 校验失败")
	}
	// Staged package is one-shot; remove it once apply runs.
	a.rulesMu.Lock()
	if *pendingP == p {
		*pendingP = nil
	}
	a.rulesMu.Unlock()
	defer os.Remove(p.path)

	unchanged, err := a.commitRuleSetCandidateLocked(ctx, cfg, k, stagedChinaIP{
		path: p.path, sha256: p.sha256, size: p.size,
	})
	if err != nil {
		return server.ChinaIPApplyResult{}, err
	}
	return server.ChinaIPApplyResult{
		OK:        true,
		Unchanged: unchanged,
		Status:    a.buildRuleSetStatus(cfg, k),
	}, nil
}

func (a *App) ApplyChinaIPRules(ctx context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return a.applyRuleSet(ctx, ruleSetChinaIP, confirm)
}

func (a *App) ApplyChinaDomainRules(ctx context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return a.applyRuleSet(ctx, ruleSetChinaDomain, confirm)
}

func (a *App) ApplyGFWRules(ctx context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return a.applyRuleSet(ctx, ruleSetGFW, confirm)
}

func (a *App) rollbackRuleSet(ctx context.Context, k ruleSetKind, reason string) (server.ChinaIPApplyResult, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	cfg := a.store.Get()
	target := k.flashPath(cfg)
	backup := target + ".prev"
	st, ok := regularFile(backup)
	if !ok || st.Size() <= 0 || st.Size() > maxChinaIPRuleBytes {
		return server.ChinaIPApplyResult{}, fmt.Errorf("没有可回退的%s备份", k.label())
	}
	oldBytes, err := os.ReadFile(backup)
	if err != nil {
		return server.ChinaIPApplyResult{}, err
	}
	var currentBytes []byte
	currentExists := false
	if cst, ok := regularFile(target); ok && cst.Size() <= maxChinaIPRuleBytes {
		if b, err := os.ReadFile(target); err == nil {
			currentBytes = b
			currentExists = true
		}
	}
	need := st.Size() + 4096
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.ChinaIPApplyResult{}, fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-need < floor {
		return server.ChinaIPApplyResult{}, fmt.Errorf("闪存空间不足，无法回退：可用 %d B，需要 %d B，底线 %d B", free, need, floor)
	}
	smart := ruleSetActiveInCore(cfg, k)
	wasCustom := a.hasCustomCoreConfig(cfg)
	if err := util.AtomicWriteFile(target, oldBytes, 0o600); err != nil {
		return server.ChinaIPApplyResult{}, err
	}
	restoreCurrent := func() {
		if currentExists {
			_ = util.AtomicWriteFile(target, currentBytes, 0o600)
		} else {
			_ = os.Remove(target)
		}
		_ = a.stageRuleSet(k, cfg)
	}
	if err := a.stageRuleSet(k, cfg); err != nil {
		restoreCurrent()
		return server.ChinaIPApplyResult{}, fmt.Errorf("规则库回退写入运行目录失败: %w", err)
	}
	if err := a.reloadRuleSet(ctx, cfg, k, smart, wasCustom); err != nil {
		restoreCurrent()
		return server.ChinaIPApplyResult{}, fmt.Errorf("代理核心重载失败，已恢复回退前规则: %w", err)
	}
	_ = reason
	return server.ChinaIPApplyResult{OK: true, Status: a.buildRuleSetStatus(cfg, k)}, nil
}

func (a *App) RollbackChinaIPRules(ctx context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return a.rollbackRuleSet(ctx, ruleSetChinaIP, reason)
}

func (a *App) RollbackChinaDomainRules(ctx context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return a.rollbackRuleSet(ctx, ruleSetChinaDomain, reason)
}

func (a *App) RollbackGFWRules(ctx context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return a.rollbackRuleSet(ctx, ruleSetGFW, reason)
}

func (a *App) updateRuleSetSettings(k ruleSetKind, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	if req.PresetID != "" {
		if _, ok := k.presetByID(req.PresetID); !ok {
			return server.ChinaIPStatus{}, fmt.Errorf("未知的%s预设", k.label())
		}
	}
	if req.IntervalHours != 0 && (req.IntervalHours < 24 || req.IntervalHours > 720) {
		return server.ChinaIPStatus{}, errors.New("自动更新周期必须为 24 至 720 小时")
	}
	cur := a.store.Get()
	changed := false
	if req.AutoUpdate != nil && *req.AutoUpdate != k.autoUpdateEnabled(cur) {
		changed = true
	}
	if req.PresetID != "" && req.PresetID != k.configuredPresetID(cur) {
		changed = true
	}
	if req.IntervalHours != 0 && req.IntervalHours != k.intervalHours(cur) {
		changed = true
	}
	if changed {
		if err := a.store.Update(func(c *config.Config) error {
			switch k {
			case ruleSetChinaDomain:
				if req.AutoUpdate != nil {
					v := *req.AutoUpdate
					c.Core.ChinaDomainAutoUpdate = &v
				}
				if req.PresetID != "" {
					c.Core.ChinaDomainPresetID = req.PresetID
				}
				if req.IntervalHours != 0 {
					c.Core.ChinaDomainIntervalHours = req.IntervalHours
				}
			case ruleSetGFW:
				if req.AutoUpdate != nil {
					v := *req.AutoUpdate
					c.Core.GFWAutoUpdate = &v
				}
				if req.PresetID != "" {
					c.Core.GFWPresetID = req.PresetID
				}
				if req.IntervalHours != 0 {
					c.Core.GFWIntervalHours = req.IntervalHours
				}
			default:
				if req.AutoUpdate != nil {
					v := *req.AutoUpdate
					c.Core.ChinaIPAutoUpdate = &v
				}
				if req.PresetID != "" {
					c.Core.ChinaIPPresetID = req.PresetID
				}
				if req.IntervalHours != 0 {
					c.Core.ChinaIPIntervalHours = req.IntervalHours
				}
			}
			return nil
		}); err != nil {
			return server.ChinaIPStatus{}, err
		}
	}
	nextCfg := a.store.Get()
	a.syncRuleSetSchedule(nextCfg, k, time.Now())
	return a.buildRuleSetStatus(nextCfg, k), nil
}

// UpdateChinaIPSettings updates the periodic auto-update preference for the
// mainland IP ruleset.
func (a *App) UpdateChinaIPSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return a.updateRuleSetSettings(ruleSetChinaIP, req)
}

// UpdateChinaDomainSettings updates the periodic auto-update preference for the
// mainland domain ruleset.
func (a *App) UpdateChinaDomainSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return a.updateRuleSetSettings(ruleSetChinaDomain, req)
}

// UpdateGFWSettings updates the periodic auto-update preference for the
// overseas GFW domain ruleset.
func (a *App) UpdateGFWSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return a.updateRuleSetSettings(ruleSetGFW, req)
}

func (a *App) computeInitialRuleSetNextCheck(cfg config.Config, k ruleSetKind, now time.Time) time.Time {
	interval := time.Duration(k.intervalHours(cfg)) * time.Hour
	if fi, ok := regularFile(k.flashPath(cfg)); ok {
		mod := fi.ModTime()
		if !mod.After(now) {
			next := mod.Add(interval)
			if next.After(now) {
				return next
			}
		}
	}
	return now
}

func (a *App) computeInitialChinaIPNextCheck(cfg config.Config, now time.Time) time.Time {
	return a.computeInitialRuleSetNextCheck(cfg, ruleSetChinaIP, now)
}

func (a *App) syncRuleSetSchedule(cfg config.Config, k ruleSetKind, now time.Time) {
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	_, _, nextCheckP, lastErrP := a.ruleSetStateLocked(k)
	if !k.autoUpdateEnabled(cfg) {
		*nextCheckP = time.Time{}
		*lastErrP = ""
		return
	}
	if nextCheckP.IsZero() {
		*nextCheckP = a.computeInitialRuleSetNextCheck(cfg, k, now)
	}
}

func (a *App) maybeStartChinaIPAutoUpdate(ctx context.Context) {
	cfg := a.store.Get()
	now := time.Now()
	a.syncRuleSetSchedule(cfg, ruleSetChinaIP, now)
	a.syncRuleSetSchedule(cfg, ruleSetChinaDomain, now)
	a.syncRuleSetSchedule(cfg, ruleSetGFW, now)

	delay := a.opts.RulesCheckInitialDelay
	if delay <= 0 {
		delay = defaultChinaIPCheckDelay
	}
	tick := a.opts.RulesCheckTick
	if tick <= 0 {
		tick = defaultChinaIPCheckTick
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a.runRuleSetAutoUpdateIfDue(ctx, ruleSetChinaIP)
		a.runRuleSetAutoUpdateIfDue(ctx, ruleSetChinaDomain)
		a.runRuleSetAutoUpdateIfDue(ctx, ruleSetGFW)
		a.runCustomRuleSetsAutoUpdateIfDue(ctx)
		tk := time.NewTicker(tick)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				a.runRuleSetAutoUpdateIfDue(ctx, ruleSetChinaIP)
				a.runRuleSetAutoUpdateIfDue(ctx, ruleSetChinaDomain)
				a.runRuleSetAutoUpdateIfDue(ctx, ruleSetGFW)
				a.runCustomRuleSetsAutoUpdateIfDue(ctx)
			}
		}
	}()
}

func (a *App) runRuleSetAutoUpdateIfDue(ctx context.Context, k ruleSetKind) {
	cfg := a.store.Get()
	if !k.autoUpdateEnabled(cfg) || a.health.busy() || a.UpdatePending() {
		return
	}
	now := time.Now()
	a.rulesMu.Lock()
	_, _, nextCheckP, _ := a.ruleSetStateLocked(k)
	next := *nextCheckP
	if next.IsZero() {
		next = a.computeInitialRuleSetNextCheck(cfg, k, now)
		*nextCheckP = next
	}
	a.rulesMu.Unlock()
	if now.Before(next) {
		return
	}

	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	// Re-check under rulesOpMu in case a manual update just succeeded.
	cfg = a.store.Get()
	if !k.autoUpdateEnabled(cfg) || a.health.busy() || a.UpdatePending() {
		return
	}
	a.rulesMu.Lock()
	_, _, nextCheckP, _ = a.ruleSetStateLocked(k)
	due := !nextCheckP.IsZero() && !time.Now().Before(*nextCheckP)
	a.rulesMu.Unlock()
	if !due {
		return
	}

	presets := k.presets()
	primaryID := k.effectivePresetID(cfg)
	ordered := make([]server.ChinaIPPreset, 0, len(presets))
	for _, p := range presets {
		if p.ID == primaryID {
			ordered = append(ordered, p)
		}
	}
	for _, p := range presets {
		if p.ID != primaryID {
			ordered = append(ordered, p)
		}
	}

	var lastErr error
	for _, p := range ordered {
		checkCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
		res, err := a.updateRuleSetLocked(checkCtx, k, server.ChinaIPRequest{
			Action: "update",
			URL:    p.URL,
		})
		cancel()
		if err == nil {
			if !res.Unchanged {
				a.log.Printf("%s: auto-updated from %s (%d rules)", k.providerName(), p.ID, res.Status.RulesCount)
			}
			return
		}
		lastErr = err
	}
	if lastErr != nil {
		failTime := time.Now()
		a.rulesMu.Lock()
		_, lastCheckP, nextCheckP, lastErrP := a.ruleSetStateLocked(k)
		*lastCheckP = failTime
		*lastErrP = lastErr.Error()
		*nextCheckP = failTime.Add(chinaIPAutoUpdateRetryGap)
		a.rulesMu.Unlock()
		a.log.Printf("%s: auto-update skipped: %v", k.providerName(), lastErr)
	}
}
