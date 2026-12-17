package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

func customRuleSetFlashDir(cfg config.Config) string {
	return filepath.Dir(chinaIPPath(cfg))
}

func customRuleSetFlashPath(cfg config.Config, id string) string {
	return filepath.Join(customRuleSetFlashDir(cfg), "custom-"+id+".mrs")
}

func customRuleSetRuntimePath(cfg config.Config, id string) string {
	return filepath.Join(cfg.RuntimeDir, "rules", "custom-"+id+".mrs")
}

func activeRulesMirror(cfg config.Config) string {
	id := strings.ToLower(strings.TrimSpace(cfg.Core.ChinaIPPresetID))
	switch {
	case strings.Contains(id, "fastly"):
		return "fastly"
	case strings.Contains(id, "github"):
		return "github"
	default:
		return "jsdelivr"
	}
}

func customRuleUses(cfg config.Config, name string) bool {
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.Action == name {
			return true
		}
	}
	return false
}

func customRuleNeedsGroup(action string) bool {
	if action == "" || action == "direct" || action == "proxy" || strings.HasPrefix(action, "ZTEPLUS-R") {
		return false
	}
	return true
}

func hasCustomRuleGroups(cfg config.Config) bool {
	if !dailyEnabled(cfg) {
		return false
	}
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.Enabled && customRuleNeedsGroup(rs.Action) {
			return true
		}
	}
	return false
}

func customRuleUsesAnyChain(cfg config.Config) bool {
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.Enabled && strings.HasPrefix(rs.Action, "ZTEPLUS-R") {
			return true
		}
	}
	return false
}

func (a *App) stageCustomRuleSets(cfg config.Config) {
	if cfg.Core.Driver != "meow-rs" {
		return
	}
	for _, rs := range cfg.Core.CustomRuleSets {
		if err := a.stageOneCustomRuleSet(cfg, rs.ID); err != nil {
			a.log.Printf("custom-rule %s: %v", rs.ID, err)
		}
	}
}

func (a *App) stageOneCustomRuleSet(cfg config.Config, id string) error {
	src := customRuleSetFlashPath(cfg, id)
	dst := customRuleSetRuntimePath(cfg, id)
	info, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(dst)
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxChinaIPRuleBytes {
		return fmt.Errorf("invalid custom ruleset file %s", id)
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return util.AtomicCopy(dst, f, maxChinaIPRuleBytes, 0o600)
}

func (a *App) customRuleSetSpecs(cfg config.Config) []core.CustomRuleSetSpec {
	if !dailyEnabled(cfg) || len(cfg.Core.CustomRuleSets) == 0 {
		return nil
	}
	out := make([]core.CustomRuleSetSpec, 0, len(cfg.Core.CustomRuleSets))
	for _, rs := range cfg.Core.CustomRuleSets {
		if !rs.Enabled {
			continue
		}
		rtPath := customRuleSetRuntimePath(cfg, rs.ID)
		if !fileReady(rtPath) {
			continue
		}
		spec := core.CustomRuleSetSpec{
			ID:       rs.ID,
			Behavior: rs.Behavior,
			Path:     rtPath,
		}
		switch {
		case rs.Action == "direct":
			spec.Target = "DIRECT"
		case rs.Action == "" || rs.Action == "proxy":
			spec.Target = "PROXY"
		case strings.HasPrefix(rs.Action, "ZTEPLUS-R"):
			spec.Target = rs.Action
		default:
			spec.Group = core.CustomRuleGroup(rs.ID)
			spec.Target = spec.Group
		}
		out = append(out, spec)
	}
	return out
}

func (a *App) syncCustomRuleGroup(ctx context.Context, idx int, rs config.CustomRuleSet, policy config.OutletPolicy, probe bool) {
	if !rs.Enabled || !customRuleNeedsGroup(rs.Action) {
		return
	}
	tag := core.CustomRuleGroup(rs.ID)
	group, err := a.drv.Group(ctx, tag)
	if err != nil {
		return
	}
	target := rs.Action
	if strings.HasPrefix(target, "region:") {
		cursorIdx := finalTier + 5 + (idx % config.MaxCustomRuleSets)
		target = a.pickRegionNode(ctx, group, target, policy, cursorIdx, probe)
	}
	if !slices.Contains(group.All, target) || policy.Nodes[target].Disabled {
		target = "REJECT"
	}
	if group.Now == target {
		return
	}
	_ = a.drv.SelectGroup(ctx, tag, target)
}

func (a *App) syncCustomRuleGroups(ctx context.Context, cfg config.Config) {
	if !hasCustomRuleGroups(cfg) || cfg.Core.Driver != "meow-rs" || a.drv == nil || !a.drv.Alive() || a.sup.SafeMode() {
		return
	}
	for i, rs := range cfg.Core.CustomRuleSets {
		if !rs.Enabled || !customRuleNeedsGroup(rs.Action) {
			continue
		}
		a.syncCustomRuleGroup(ctx, i, rs, cfg.Proxy.Policy, false)
	}
}

func (a *App) refreshCustomRuleGroups(ctx context.Context, cfg config.Config) {
	if !hasCustomRuleGroups(cfg) {
		return
	}
	for i, rs := range cfg.Core.CustomRuleSets {
		if !rs.Enabled || !customRuleNeedsGroup(rs.Action) {
			continue
		}
		if !a.modeMu.TryLock() {
			return
		}
		live := a.store.Get()
		if live.Proxy.Mode == model.ModeBypass || !a.drv.Alive() || a.sup.SafeMode() || a.customRules(live) {
			a.modeMu.Unlock()
			return
		}
		if i < len(live.Core.CustomRuleSets) && live.Core.CustomRuleSets[i].ID == rs.ID && live.Core.CustomRuleSets[i].Action == rs.Action {
			probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			a.syncCustomRuleGroup(probeCtx, i, live.Core.CustomRuleSets[i], live.Proxy.Policy, true)
			cancel()
		}
		a.modeMu.Unlock()
	}
}

func (a *App) setCustomRuleErr(id, msg string) {
	a.rulesMu.Lock()
	if a.customRulesErr == nil {
		a.customRulesErr = make(map[string]string)
	}
	if msg == "" {
		delete(a.customRulesErr, id)
	} else {
		a.customRulesErr[id] = msg
	}
	a.rulesMu.Unlock()
}

func (a *App) getCustomRuleErr(id string) string {
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	if a.customRulesErr == nil {
		return ""
	}
	return a.customRulesErr[id]
}

// CustomRuleSets implements server.Backend.
func (a *App) CustomRuleSets() server.CustomRuleSetsView {
	cfg := a.store.Get()
	view := server.CustomRuleSetsView{
		MaxItems:         config.MaxCustomRuleSets,
		Mirror:           activeRulesMirror(cfg),
		Items:            make([]server.CustomRuleSetStatus, 0, len(cfg.Core.CustomRuleSets)),
		Presets:          server.CustomRuleSetPresets(),
		PluginFloorBytes: cfg.Plugins.FlashFloorBytes,
	}
	if free, err := a.flashFree(a.binDir); err == nil {
		view.PluginFreeBytes = free
	}
	coreAlive := a.drv != nil && a.drv.Alive()
	for _, rs := range cfg.Core.CustomRuleSets {
		st := server.CustomRuleSetStatus{
			ID:        rs.ID,
			Name:      rs.Name,
			Behavior:  rs.Behavior,
			PresetID:  rs.PresetID,
			URL:       rs.URL,
			Action:    rs.Action,
			Enabled:   rs.Enabled,
			LastError: a.getCustomRuleErr(rs.ID),
		}
		flashPath := customRuleSetFlashPath(cfg, rs.ID)
		if fi, ok := regularFile(flashPath); ok {
			st.Exists = true
			st.Size = fi.Size()
			st.ModTime = fi.ModTime().UTC().Format(time.RFC3339)
			if sum, err := util.SHA256File(flashPath); err == nil {
				st.SHA256 = sum
			}
			st.RulesCount = countTextRuleLines(flashPath)
		}
		if coreAlive && rs.Enabled {
			qctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if n, err := a.drv.RuleProviderCount(qctx, core.CustomRuleProvider(rs.ID)); err == nil {
				st.RulesCount = n
				st.LoadedRules = &n
			}
			if customRuleNeedsGroup(rs.Action) {
				if g, err := a.drv.Group(qctx, core.CustomRuleGroup(rs.ID)); err == nil {
					st.CurrentOutlet = g.Now
				}
			}
			cancel()
		}
		view.Items = append(view.Items, st)
	}
	return view
}

func slugifyCustomRuleID(raw string, existing []config.CustomRuleSet) string {
	used := make(map[string]bool, len(existing)+4)
	for _, r := range []string{"ads", "china-ip", "china-domain", "gfw"} {
		used[r] = true
	}
	for _, rs := range existing {
		used[rs.ID] = true
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
				b.WriteByte('-')
			}
		}
		if b.Len() >= 24 {
			break
		}
	}
	base := strings.Trim(b.String(), "-_")
	if base == "" || (base[0] < 'a' || base[0] > 'z') && (base[0] < '0' || base[0] > '9') {
		base = "rs"
	}
	if !used[base] {
		return base
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if len(cand) <= 32 && !used[cand] {
			return cand
		}
	}
	return fmt.Sprintf("rs-%d", time.Now().Unix()%100000)
}

func (a *App) fetchCustomRuleCandidate(ctx context.Context, cfg config.Config, presetID, rawURL, mirror string, data []byte) (stagedChinaIP, string, error) {
	tmpDir := filepath.Join(cfg.RuntimeDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return stagedChinaIP{}, "", err
	}
	if len(data) > 0 {
		if int64(len(data)) > maxChinaIPRuleBytes {
			return stagedChinaIP{}, "", errors.New("规则库超过 4 MiB 限制")
		}
		f, err := os.CreateTemp(tmpDir, "custom-rule-*.mrs")
		if err != nil {
			return stagedChinaIP{}, "", err
		}
		path := f.Name()
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return stagedChinaIP{}, "", err
		}
		_ = f.Sync()
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			return stagedChinaIP{}, "", err
		}
		sum, err := util.SHA256File(path)
		if err != nil {
			_ = os.Remove(path)
			return stagedChinaIP{}, "", err
		}
		return stagedChinaIP{path: path, sha256: sum, size: int64(len(data)), source: "upload"}, "", nil
	}

	var urls []string
	if presetID != "" {
		p, ok := server.CustomRuleSetPresetByID(presetID)
		if !ok {
			return stagedChinaIP{}, "", fmt.Errorf("未知的场景规则库预设 %q", presetID)
		}
		if mirror == "" {
			mirror = activeRulesMirror(cfg)
		}
		for _, m := range server.CustomRuleSetMirrorOrder(mirror) {
			urls = append(urls, server.CustomRuleSetMirrorURL(p.Path, m))
		}
	} else if u := strings.TrimSpace(rawURL); u != "" {
		urls = []string{u}
	} else {
		return stagedChinaIP{}, "", errors.New("请选择预设、填写 HTTPS .mrs 地址或上传本地 .mrs 文件")
	}

	var lastErr error
	for _, u := range urls {
		f, err := os.CreateTemp(tmpDir, "custom-rule-*.mrs")
		if err != nil {
			return stagedChinaIP{}, "", err
		}
		path := f.Name()
		n, err := a.fetchRemote(ctx, u, maxChinaIPRuleBytes, f)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			lastErr = err
			continue
		}
		_ = f.Sync()
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			lastErr = err
			continue
		}
		if n <= 0 || n > maxChinaIPRuleBytes {
			_ = os.Remove(path)
			lastErr = errors.New("规则库必须为 1 B 至 4 MiB 的非空 .mrs 文件")
			continue
		}
		sum, err := util.SHA256File(path)
		if err != nil {
			_ = os.Remove(path)
			lastErr = err
			continue
		}
		return stagedChinaIP{path: path, sha256: sum, size: n, source: "fetch"}, u, nil
	}
	if lastErr == nil {
		lastErr = errors.New("下载规则库失败")
	}
	return stagedChinaIP{}, "", lastErr
}

func (a *App) reloadManagedCoreForCustomRules(ctx context.Context, cfg config.Config, wasCustom bool) error {
	if a.opts.RulesReloader != nil {
		return a.opts.RulesReloader(ctx)
	}
	if wasCustom || !dailyEnabled(cfg) || cfg.Proxy.Mode == model.ModeBypass || cfg.Core.Driver != "meow-rs" || a.drv == nil || !a.drv.Alive() || a.sup.SafeMode() {
		return nil
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		if err := a.RestartCore(ctx); err != nil {
			return err
		}
		a.syncCustomRuleGroups(ctx, cfg)
		return nil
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
	a.syncCustomRuleGroups(ctx, cfg)
	if customRuleUsesAnyChain(cfg) {
		a.refreshConfiguredRoutes(ctx, cfg)
	}
	return nil
}

// AddCustomRuleSet implements server.Backend.
func (a *App) AddCustomRuleSet(ctx context.Context, req server.CustomRuleSetAddRequest) (server.CustomRuleSetsView, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()

	switch strings.TrimSpace(req.Action) {
	case "refresh_all":
		if err := a.refreshAllCustomRuleSetsLocked(ctx, req.Mirror); err != nil {
			return a.CustomRuleSets(), err
		}
		return a.CustomRuleSets(), nil
	case "batch_presets":
		if err := a.addCustomPresetBatchLocked(ctx, req.Presets, req.Mirror, req.Exit); err != nil {
			return server.CustomRuleSetsView{}, err
		}
		return a.CustomRuleSets(), nil
	case "", "add":
		if err := a.addOneCustomRuleSetLocked(ctx, req); err != nil {
			return server.CustomRuleSetsView{}, err
		}
		return a.CustomRuleSets(), nil
	default:
		return server.CustomRuleSetsView{}, errors.New("未知自定义规则库操作")
	}
}

func (a *App) addCustomPresetBatchLocked(ctx context.Context, ids []string, mirror, defaultExit string) error {
	cfg := a.store.Get()
	wasCustom := a.hasCustomCoreConfig(cfg)

	seen := make(map[string]bool, len(cfg.Core.CustomRuleSets))
	for _, rs := range cfg.Core.CustomRuleSets {
		seen[rs.ID] = true
		if rs.PresetID != "" {
			seen[rs.PresetID] = true
		}
	}
	var toInstall []server.CustomRuleSetPreset
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		p, ok := server.CustomRuleSetPresetByID(id)
		if !ok {
			return fmt.Errorf("未知的场景规则库预设 %q", id)
		}
		seen[id] = true
		toInstall = append(toInstall, p)
	}
	if len(toInstall) == 0 {
		return nil
	}
	if len(cfg.Core.CustomRuleSets)+len(toInstall) > config.MaxCustomRuleSets {
		return fmt.Errorf("最多支持 %d 个场景或自定义规则库，当前已安装 %d 个", config.MaxCustomRuleSets, len(cfg.Core.CustomRuleSets))
	}

	type stagedItem struct {
		rs   config.CustomRuleSet
		cand stagedChinaIP
	}
	staged := make([]stagedItem, 0, len(toInstall))
	defer func() {
		for _, it := range staged {
			_ = os.Remove(it.cand.path)
		}
	}()
	var totalBytes int64
	for _, p := range toInstall {
		cand, usedURL, err := a.fetchCustomRuleCandidate(ctx, cfg, p.ID, "", mirror, nil)
		if err != nil {
			return fmt.Errorf("下载「%s」失败：%w", p.Name, err)
		}
		exit := strings.TrimSpace(defaultExit)
		if exit == "" {
			exit = p.DefaultAction
		}
		staged = append(staged, stagedItem{
			rs: config.CustomRuleSet{
				ID:       p.ID,
				Name:     p.Name,
				Behavior: p.Behavior,
				PresetID: p.ID,
				URL:      usedURL,
				Action:   exit,
				Enabled:  true,
			},
			cand: cand,
		})
		totalBytes += cand.size + 4096
	}

	free, err := a.flashFree(a.binDir)
	if err != nil {
		return fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-totalBytes < floor {
		return fmt.Errorf("闪存空间不足：可用 %d B，需要 %d B，需保留 %d B 底线", free, totalBytes, floor)
	}

	nextCfg := cfg.Clone()
	for _, it := range staged {
		nextCfg.Core.CustomRuleSets = append(nextCfg.Core.CustomRuleSets, it.rs)
	}
	if err := nextCfg.Validate(); err != nil {
		return err
	}

	// Stage into tmpfs first and validate combined core.yaml before writing flash.
	cleanupRuntime := func() {
		for _, it := range staged {
			_ = os.Remove(customRuleSetRuntimePath(nextCfg, it.rs.ID))
		}
	}
	for _, it := range staged {
		rt := customRuleSetRuntimePath(nextCfg, it.rs.ID)
		if err := os.MkdirAll(filepath.Dir(rt), 0o755); err != nil {
			cleanupRuntime()
			return err
		}
		if err := copyFileAtomic(rt, it.cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			cleanupRuntime()
			return err
		}
	}
	if !wasCustom && a.opts.RulesReloader == nil && dailyEnabled(nextCfg) && nextCfg.Core.Driver == "meow-rs" && nextCfg.Proxy.Mode != model.ModeBypass && a.drv != nil && a.drv.Alive() {
		raw, err := a.buildCoreConfig(nextCfg)
		if err != nil {
			cleanupRuntime()
			return err
		}
		if err := a.drv.Validate(ctx, raw); err != nil {
			cleanupRuntime()
			return errors.New("规则库文件无效或已损坏，代理核心拒绝加载")
		}
	}

	flashDir := customRuleSetFlashDir(nextCfg)
	if err := os.MkdirAll(flashDir, 0o755); err != nil {
		cleanupRuntime()
		return err
	}
	var writtenFlash []string
	rollbackFlash := func() {
		for _, p := range writtenFlash {
			_ = os.Remove(p)
		}
		cleanupRuntime()
	}
	for _, it := range staged {
		fp := customRuleSetFlashPath(nextCfg, it.rs.ID)
		if err := copyFileAtomic(fp, it.cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			rollbackFlash()
			return err
		}
		writtenFlash = append(writtenFlash, fp)
	}
	if err := a.store.Update(func(c *config.Config) error {
		for _, it := range staged {
			c.Core.CustomRuleSets = append(c.Core.CustomRuleSets, it.rs)
		}
		return nil
	}); err != nil {
		rollbackFlash()
		return err
	}
	for _, it := range staged {
		a.setCustomRuleErr(it.rs.ID, "")
	}
	return a.reloadManagedCoreForCustomRules(ctx, a.store.Get(), wasCustom)
}

func (a *App) addOneCustomRuleSetLocked(ctx context.Context, req server.CustomRuleSetAddRequest) error {
	cfg := a.store.Get()
	if len(cfg.Core.CustomRuleSets) >= config.MaxCustomRuleSets {
		return fmt.Errorf("最多支持 %d 个场景或自定义规则库", config.MaxCustomRuleSets)
	}
	wasCustom := a.hasCustomCoreConfig(cfg)

	presetID := strings.TrimSpace(req.PresetID)
	name := strings.TrimSpace(req.Name)
	behavior := strings.TrimSpace(req.Behavior)
	exit := strings.TrimSpace(req.Exit)
	id := strings.TrimSpace(req.ID)
	if presetID != "" {
		p, ok := server.CustomRuleSetPresetByID(presetID)
		if !ok {
			return fmt.Errorf("未知的场景规则库预设 %q", presetID)
		}
		if id == "" {
			id = p.ID
		}
		if name == "" {
			name = p.Name
		}
		if behavior == "" {
			behavior = p.Behavior
		}
		if exit == "" {
			exit = p.DefaultAction
		}
	}
	if behavior == "" {
		behavior = "domain"
	}
	if exit == "" {
		exit = "proxy"
	}
	if name == "" || len([]rune(name)) > 48 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("请填写 1 至 48 字的规则库名称")
	}
	if id == "" {
		id = slugifyCustomRuleID(name, cfg.Core.CustomRuleSets)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	cand, usedURL, err := a.fetchCustomRuleCandidate(ctx, cfg, presetID, req.URL, req.Mirror, req.Data)
	if err != nil {
		return err
	}
	defer os.Remove(cand.path)

	need := cand.size + 4096
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-need < floor {
		return fmt.Errorf("闪存空间不足：可用 %d B，需要 %d B，需保留 %d B 底线", free, need, floor)
	}

	entry := config.CustomRuleSet{
		ID:       id,
		Name:     name,
		Behavior: behavior,
		PresetID: presetID,
		URL:      usedURL,
		Action:   exit,
		Enabled:  enabled,
	}
	nextCfg := cfg.Clone()
	nextCfg.Core.CustomRuleSets = append(nextCfg.Core.CustomRuleSets, entry)
	if err := nextCfg.Validate(); err != nil {
		return err
	}

	rtPath := customRuleSetRuntimePath(nextCfg, entry.ID)
	if err := os.MkdirAll(filepath.Dir(rtPath), 0o755); err != nil {
		return err
	}
	if err := copyFileAtomic(rtPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
		return err
	}
	if enabled && !wasCustom && a.opts.RulesReloader == nil && dailyEnabled(nextCfg) && nextCfg.Core.Driver == "meow-rs" && nextCfg.Proxy.Mode != model.ModeBypass && a.drv != nil && a.drv.Alive() {
		raw, err := a.buildCoreConfig(nextCfg)
		if err != nil {
			_ = os.Remove(rtPath)
			return err
		}
		if err := a.drv.Validate(ctx, raw); err != nil {
			_ = os.Remove(rtPath)
			return errors.New("规则库文件无效或已损坏，代理核心拒绝加载")
		}
	}

	flashPath := customRuleSetFlashPath(nextCfg, entry.ID)
	if err := os.MkdirAll(filepath.Dir(flashPath), 0o755); err != nil {
		_ = os.Remove(rtPath)
		return err
	}
	if err := copyFileAtomic(flashPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
		_ = os.Remove(rtPath)
		return err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Core.CustomRuleSets = append(c.Core.CustomRuleSets, entry)
		return nil
	}); err != nil {
		_ = os.Remove(flashPath)
		_ = os.Remove(rtPath)
		return err
	}
	a.setCustomRuleErr(entry.ID, "")
	return a.reloadManagedCoreForCustomRules(ctx, a.store.Get(), wasCustom)
}

// UpdateCustomRuleSet implements server.Backend.
func (a *App) UpdateCustomRuleSet(ctx context.Context, id string, patch server.CustomRuleSetPatch) (server.CustomRuleSetsView, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()

	cfg := a.store.Get()
	idx := -1
	for i, rs := range cfg.Core.CustomRuleSets {
		if rs.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return server.CustomRuleSetsView{}, fmt.Errorf("未找到规则库 %q", id)
	}
	wasCustom := a.hasCustomCoreConfig(cfg)
	prevRS := cfg.Core.CustomRuleSets[idx]
	nextRS := prevRS
	if patch.Name != nil {
		nextRS.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Exit != nil {
		nextRS.Action = strings.TrimSpace(*patch.Exit)
	}
	if patch.URL != nil {
		nextRS.URL = strings.TrimSpace(*patch.URL)
	}
	if patch.Enabled != nil {
		nextRS.Enabled = *patch.Enabled
	}

	nextCfg := cfg.Clone()
	nextCfg.Core.CustomRuleSets[idx] = nextRS
	if err := nextCfg.Validate(); err != nil {
		return server.CustomRuleSetsView{}, err
	}

	fileUpdated := false
	if patch.Refresh || len(patch.Data) > 0 {
		cand, usedURL, err := a.fetchCustomRuleCandidate(ctx, nextCfg, nextRS.PresetID, nextRS.URL, activeRulesMirror(nextCfg), patch.Data)
		if err != nil {
			a.setCustomRuleErr(id, err.Error())
			return server.CustomRuleSetsView{}, err
		}
		defer os.Remove(cand.path)
		if usedURL != "" && nextRS.PresetID != "" {
			nextRS.URL = usedURL
			nextCfg.Core.CustomRuleSets[idx] = nextRS
		}

		flashPath := customRuleSetFlashPath(nextCfg, id)
		rtPath := customRuleSetRuntimePath(nextCfg, id)
		oldSHA, _ := util.SHA256File(flashPath)
		rtSHA, _ := util.SHA256File(rtPath)
		if oldSHA == "" || !strings.EqualFold(oldSHA, cand.sha256) || !strings.EqualFold(rtSHA, cand.sha256) {
			need := cand.size + 4096
			free, err := a.flashFree(a.binDir)
			if err != nil {
				return server.CustomRuleSetsView{}, fmt.Errorf("无法读取 /Plugin 可用空间: %w", err)
			}
			floor := nextCfg.Plugins.FlashFloorBytes
			if free < floor || free-need < floor {
				return server.CustomRuleSetsView{}, fmt.Errorf("闪存空间不足：可用 %d B，需要 %d B，需保留 %d B 底线", free, need, floor)
			}
			oldRT, hadOldRT := readSmallFile(rtPath)
			if err := os.MkdirAll(filepath.Dir(rtPath), 0o755); err != nil {
				return server.CustomRuleSetsView{}, err
			}
			if err := copyFileAtomic(rtPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
				return server.CustomRuleSetsView{}, err
			}
			if nextRS.Enabled && !wasCustom && a.opts.RulesReloader == nil && dailyEnabled(nextCfg) && nextCfg.Core.Driver == "meow-rs" && nextCfg.Proxy.Mode != model.ModeBypass && a.drv != nil && a.drv.Alive() {
				if prevRS == nextRS {
					// Content-only refresh: validate + hot-reload the provider in place!
					_, rerr := a.drv.ReloadRuleProvider(ctx, core.CustomRuleProvider(id))
					if errors.Is(rerr, core.ErrRuleProviderRejected) {
						restoreOptionalFile(rtPath, oldRT, hadOldRT)
						return server.CustomRuleSetsView{}, errors.New("规则库文件无效或已损坏，代理核心拒绝加载，已保留原规则")
					}
					if rerr == nil {
						if err := copyFileAtomic(flashPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
							restoreOptionalFile(rtPath, oldRT, hadOldRT)
							_, _ = a.drv.ReloadRuleProvider(ctx, core.CustomRuleProvider(id))
							return server.CustomRuleSetsView{}, err
						}
						a.setCustomRuleErr(id, "")
						return a.CustomRuleSets(), nil
					}
				} else {
					raw, err := a.buildCoreConfig(nextCfg)
					if err != nil {
						restoreOptionalFile(rtPath, oldRT, hadOldRT)
						return server.CustomRuleSetsView{}, err
					}
					if err := a.drv.Validate(ctx, raw); err != nil {
						restoreOptionalFile(rtPath, oldRT, hadOldRT)
						return server.CustomRuleSetsView{}, errors.New("规则库文件无效或已损坏，代理核心拒绝加载")
					}
				}
			}
			if err := os.MkdirAll(filepath.Dir(flashPath), 0o755); err != nil {
				restoreOptionalFile(rtPath, oldRT, hadOldRT)
				return server.CustomRuleSetsView{}, err
			}
			if err := copyFileAtomic(flashPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
				restoreOptionalFile(rtPath, oldRT, hadOldRT)
				return server.CustomRuleSetsView{}, err
			}
			fileUpdated = true
		}
		a.setCustomRuleErr(id, "")
	}

	if nextRS != prevRS {
		if err := a.store.Update(func(c *config.Config) error {
			for i := range c.Core.CustomRuleSets {
				if c.Core.CustomRuleSets[i].ID == id {
					c.Core.CustomRuleSets[i] = nextRS
					return nil
				}
			}
			return fmt.Errorf("未找到规则库 %q", id)
		}); err != nil {
			return server.CustomRuleSetsView{}, err
		}
	}

	liveCfg := a.store.Get()
	// Fast path: if only switching between region/node targets while the group
	// already existed in YAML, sync the group in place without even rewriting YAML.
	if !fileUpdated && prevRS.Enabled && nextRS.Enabled && customRuleNeedsGroup(prevRS.Action) && customRuleNeedsGroup(nextRS.Action) && prevRS.Behavior == nextRS.Behavior {
		a.syncCustomRuleGroups(ctx, liveCfg)
		return a.CustomRuleSets(), nil
	}
	if fileUpdated || nextRS.Enabled != prevRS.Enabled || nextRS.Action != prevRS.Action {
		if err := a.reloadManagedCoreForCustomRules(ctx, liveCfg, wasCustom); err != nil {
			return a.CustomRuleSets(), err
		}
	}
	return a.CustomRuleSets(), nil
}

// DeleteCustomRuleSet implements server.Backend.
func (a *App) DeleteCustomRuleSet(ctx context.Context, id string) (server.CustomRuleSetsView, error) {
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()

	cfg := a.store.Get()
	found := false
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.ID == id {
			found = true
			break
		}
	}
	if !found {
		return server.CustomRuleSetsView{}, fmt.Errorf("未找到规则库 %q", id)
	}
	wasCustom := a.hasCustomCoreConfig(cfg)
	if err := a.store.Update(func(c *config.Config) error {
		c.Core.CustomRuleSets = slices.DeleteFunc(c.Core.CustomRuleSets, func(rs config.CustomRuleSet) bool {
			return rs.ID == id
		})
		return nil
	}); err != nil {
		return server.CustomRuleSetsView{}, err
	}
	_ = os.Remove(customRuleSetFlashPath(cfg, id))
	_ = os.Remove(customRuleSetRuntimePath(cfg, id))
	a.setCustomRuleErr(id, "")
	if err := a.reloadManagedCoreForCustomRules(ctx, a.store.Get(), wasCustom); err != nil {
		return a.CustomRuleSets(), err
	}
	return a.CustomRuleSets(), nil
}

func (a *App) refreshAllCustomRuleSetsLocked(ctx context.Context, mirror string) error {
	cfg := a.store.Get()
	if mirror == "" {
		mirror = activeRulesMirror(cfg)
	}
	wasCustom := a.hasCustomCoreConfig(cfg)
	anyNeedConfigReload := false
	var firstErr error
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.PresetID == "" && rs.URL == "" {
			continue // locally uploaded ruleset, skip online refresh
		}
		cand, _, err := a.fetchCustomRuleCandidate(ctx, cfg, rs.PresetID, rs.URL, mirror, nil)
		if err != nil {
			a.setCustomRuleErr(rs.ID, err.Error())
			if firstErr == nil {
				firstErr = fmt.Errorf("更新「%s」失败：%w", rs.Name, err)
			}
			continue
		}
		flashPath := customRuleSetFlashPath(cfg, rs.ID)
		rtPath := customRuleSetRuntimePath(cfg, rs.ID)
		oldSHA, _ := util.SHA256File(flashPath)
		rtSHA, _ := util.SHA256File(rtPath)
		if oldSHA != "" && strings.EqualFold(oldSHA, cand.sha256) && strings.EqualFold(rtSHA, cand.sha256) {
			_ = os.Remove(cand.path)
			a.setCustomRuleErr(rs.ID, "")
			continue
		}
		oldRT, hadOldRT := readSmallFile(rtPath)
		_ = os.MkdirAll(filepath.Dir(rtPath), 0o755)
		if err := copyFileAtomic(rtPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			_ = os.Remove(cand.path)
			a.setCustomRuleErr(rs.ID, err.Error())
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if rs.Enabled && !wasCustom && a.opts.RulesReloader == nil && dailyEnabled(cfg) && cfg.Core.Driver == "meow-rs" && cfg.Proxy.Mode != model.ModeBypass && a.drv != nil && a.drv.Alive() {
			_, rerr := a.drv.ReloadRuleProvider(ctx, core.CustomRuleProvider(rs.ID))
			if errors.Is(rerr, core.ErrRuleProviderRejected) {
				restoreOptionalFile(rtPath, oldRT, hadOldRT)
				_ = os.Remove(cand.path)
				a.setCustomRuleErr(rs.ID, "规则库文件无效或已损坏")
				if firstErr == nil {
					firstErr = fmt.Errorf("「%s」文件无效，已保留原规则", rs.Name)
				}
				continue
			}
			if errors.Is(rerr, core.ErrRuleProviderNotFound) {
				anyNeedConfigReload = true
			}
		}
		_ = os.MkdirAll(filepath.Dir(flashPath), 0o755)
		if err := copyFileAtomic(flashPath, cand.path, maxChinaIPRuleBytes, 0o600); err != nil {
			restoreOptionalFile(rtPath, oldRT, hadOldRT)
			_ = os.Remove(cand.path)
			a.setCustomRuleErr(rs.ID, err.Error())
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_ = os.Remove(cand.path)
		a.setCustomRuleErr(rs.ID, "")
	}
	if anyNeedConfigReload {
		_ = a.reloadManagedCoreForCustomRules(ctx, a.store.Get(), wasCustom)
	}
	return firstErr
}

func (a *App) runCustomRuleSetsAutoUpdateIfDue(ctx context.Context) {
	cfg := a.store.Get()
	if !cfg.Core.ChinaIPAutoUpdateEnabled() || len(cfg.Core.CustomRuleSets) == 0 || a.health.busy() || a.UpdatePending() {
		return
	}
	interval := time.Duration(cfg.Core.EffectiveChinaIPIntervalHours()) * time.Hour
	now := time.Now()
	needAny := false
	for _, rs := range cfg.Core.CustomRuleSets {
		if rs.PresetID == "" && rs.URL == "" {
			continue
		}
		if fi, ok := regularFile(customRuleSetFlashPath(cfg, rs.ID)); !ok || now.Sub(fi.ModTime()) >= interval {
			needAny = true
			break
		}
	}
	if !needAny {
		return
	}
	a.rulesOpMu.Lock()
	defer a.rulesOpMu.Unlock()
	if a.UpdatePending() {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := a.refreshAllCustomRuleSetsLocked(checkCtx, activeRulesMirror(a.store.Get())); err != nil {
		a.log.Printf("custom-rules: auto-update skipped: %v", err)
	}
}

func readSmallFile(path string) ([]byte, bool) {
	fi, ok := regularFile(path)
	if !ok || fi.Size() > maxChinaIPRuleBytes {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return b, true
}

func restoreOptionalFile(path string, data []byte, existed bool) {
	if existed {
		_ = util.AtomicWriteFile(path, data, 0o600)
	} else {
		_ = os.Remove(path)
	}
}
