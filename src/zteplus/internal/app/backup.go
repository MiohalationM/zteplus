package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

// Keep a positive list of portable settings. Paths, auth, listeners, AI/HA
// tokens, self-update state and executable plugin content always belong to the
// destination router. Legacy proxy/core fields in old backups are silently
// ignored by json.Unmarshal.
type portableSettings struct {
	Created      time.Time
	Devices      map[string]config.DeviceOverride
	WOL          []config.WOLDevice
	Allow, Block []string
	Lists        []snapshot

	DNS                 *config.DNSConfig  `json:",omitempty"`
	AntiDOT             *bool              `json:",omitempty"`
	QuicReject          *bool              `json:",omitempty"`
	AdblockEnabled      *bool              `json:",omitempty"`
	AdblockAutoRefresh  *bool              `json:",omitempty"`
	AdblockRefreshHours *int               `json:",omitempty"`
	IPv6                *[]config.IPv6Rule `json:",omitempty"`
	SideStoreEnabled    *bool              `json:",omitempty"`
	PluginRecipes       []PluginRecipe     `json:"plugin_recipes,omitempty"`
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneDNSConfig(d config.DNSConfig) config.DNSConfig {
	d.Upstreams = slices.Clone(d.Upstreams)
	d.WAN2Upstreams = slices.Clone(d.WAN2Upstreams)
	d.Hosts = slices.Clone(d.Hosts)
	return d
}

func cloneIPv6Rules(rules []config.IPv6Rule) []config.IPv6Rule {
	out := make([]config.IPv6Rule, len(rules))
	for i, r := range rules {
		r.Ports = slices.Clone(r.Ports)
		out[i] = r
	}
	return out
}

func (a *App) captureSettings(cfg config.Config) (portableSettings, error) {
	return a.captureSettingsWithRecipes(cfg, a.capturePluginRecipes())
}

func (a *App) captureSettingsWithRecipes(cfg config.Config, recipes []PluginRecipe) (portableSettings, error) {
	if err := validatePluginRecipes(recipes); err != nil {
		return portableSettings{}, err
	}
	a.adsMetaMu.RLock()
	curLists := normalizeAdLists(a.ads.Lists)
	a.adsMetaMu.RUnlock()

	lists := make([]snapshot, server.MaxAdLists)
	var localBytes int64
	lastNonEmpty := -1
	for i, s := range curLists {
		if !adSnapshotHasContent(s) {
			continue
		}
		lastNonEmpty = i
		exported := snapshot{
			Normalized: s.Normalized,
			SortedRev:  s.SortedRev,
			URL:        s.URL,
			Status:     s.Status,
		}
		if s.URL != "" {
			exported.Status.Hours = max(1, cfg.Adblock.EffectiveRefreshHours())
			exported.Packed = nil
		} else if adSnapshotHasPayload(s) {
			rc, err := a.openAdSnapshotReader(s)
			if err != nil {
				return portableSettings{}, errors.New("无法读取本地过滤列表")
			}
			if rc != nil {
				budget := min(a.adblockFlashBudget(), int64(server.MaxBackupLocalAdBytes))
				raw, err := io.ReadAll(io.LimitReader(rc, budget+1))
				_ = rc.Close()
				if err != nil || int64(len(raw)) > budget {
					return portableSettings{}, fmt.Errorf("本地过滤列表超出导出备份上限（%d MiB），请改为在线订阅链接或精简本地列表", budget>>20)
				}
				localBytes += int64(len(raw))
				if localBytes > budget {
					return portableSettings{}, fmt.Errorf("本地过滤列表合计超出导出备份上限（%d MiB），请改为在线订阅链接或精简本地列表", budget>>20)
				}
				exported.Packed = raw
			}
		}
		lists[i] = exported
	}
	if lastNonEmpty >= 0 {
		lists = lists[:lastNonEmpty+1]
	} else {
		lists = nil
	}

	dnsCfg := cloneDNSConfig(cfg.DNS)
	antiDOT := cfg.Dataplane.AntiDOT
	quicReject := cfg.Dataplane.QuicReject
	adblockEnabled := cfg.Adblock.Enabled
	adblockAutoRefresh := cfg.Adblock.AutoRefreshEnabled()
	adblockRefreshHours := cfg.Adblock.EffectiveRefreshHours()
	ipv6Rules := cloneIPv6Rules(cfg.IPv6)
	sideStoreEnabled := cfg.SideStore.Enabled

	return portableSettings{
		Created:             time.Now().UTC(),
		Devices:             maps.Clone(cfg.Devices),
		WOL:                 slices.Clone(cfg.WOL),
		Allow:               slices.Clone(cfg.Adblock.Whitelist),
		Block:               slices.Clone(cfg.Adblock.Blacklist),
		Lists:               lists,
		DNS:                 &dnsCfg,
		AntiDOT:             &antiDOT,
		QuicReject:          &quicReject,
		AdblockEnabled:      &adblockEnabled,
		AdblockAutoRefresh:  &adblockAutoRefresh,
		AdblockRefreshHours: &adblockRefreshHours,
		IPv6:                &ipv6Rules,
		SideStoreEnabled:    &sideStoreEnabled,
		PluginRecipes:       clonePluginRecipes(recipes),
	}, nil
}

func (p *portableSettings) apply(cfg *config.Config) {
	if p.Devices == nil {
		cfg.Devices = map[string]config.DeviceOverride{}
	} else {
		cfg.Devices = maps.Clone(p.Devices)
		for mac, d := range cfg.Devices {
			icon := strings.ToLower(strings.TrimSpace(d.Icon))
			if !config.ValidDeviceIcon(icon) {
				icon = ""
			}
			if icon != d.Icon {
				d.Icon = icon
				cfg.Devices[mac] = d
			}
		}
	}
	cfg.WOL = slices.Clone(p.WOL)
	cfg.Adblock.Whitelist = slices.Clone(p.Allow)
	cfg.Adblock.Blacklist = slices.Clone(p.Block)
	if p.DNS != nil {
		cfg.DNS = cloneDNSConfig(*p.DNS)
		cfg.DNS.Normalize()
	}
	if p.AntiDOT != nil {
		cfg.Dataplane.AntiDOT = *p.AntiDOT
	}
	if p.QuicReject != nil {
		cfg.Dataplane.QuicReject = *p.QuicReject
	}
	if p.AdblockEnabled != nil {
		cfg.Adblock.Enabled = *p.AdblockEnabled
	}
	if p.AdblockAutoRefresh != nil {
		cfg.Adblock.AutoRefresh = cloneBoolPtr(p.AdblockAutoRefresh)
	}
	if p.AdblockRefreshHours != nil {
		cfg.Adblock.RefreshHours = *p.AdblockRefreshHours
	}
	if p.IPv6 != nil {
		cfg.IPv6 = cloneIPv6Rules(*p.IPv6)
	}
	if p.SideStoreEnabled != nil {
		cfg.SideStore.Enabled = *p.SideStoreEnabled
	}
}

func (p *portableSettings) validateSettings(cfg config.Config) error {
	if p.Created.IsZero() || len(p.Devices) > 512 || len(p.WOL) > 256 || len(p.Allow)+len(p.Block) > 10000 {
		return errors.New("备份缺少日期或配置数量超过限制")
	}
	for mac, d := range p.Devices {
		icon := strings.ToLower(strings.TrimSpace(d.Icon))
		if !config.ValidDeviceIcon(icon) {
			icon = ""
		}
		if icon != d.Icon {
			d.Icon = icon
			p.Devices[mac] = d
		}
		norm, err := util.NormalizeMAC(mac)
		if err != nil || mac != norm || stewards.ValidateDevicePatch(d) != nil {
			return errors.New("备份中的设备设置无效")
		}
	}
	for _, d := range p.WOL {
		if _, err := stewards.ValidateWOLDevice(d); err != nil {
			return errors.New("网络唤醒配置无效")
		}
	}
	for _, group := range [][]string{p.Allow, p.Block} {
		for _, domain := range group {
			if _, err := dnsguard.NormalizeDomain(domain); err != nil {
				return errors.New("手动过滤域名无效")
			}
		}
	}
	if p.AdblockRefreshHours != nil && (*p.AdblockRefreshHours < 1 || *p.AdblockRefreshHours > 168) {
		return errors.New("备份中的广告过滤刷新间隔无效")
	}
	if p.IPv6 != nil {
		if len(*p.IPv6) > 128 {
			return errors.New("备份中的 IPv6 规则数量超过限制")
		}
		seen := make(map[string]bool, len(*p.IPv6))
		for _, r := range *p.IPv6 {
			if seen[r.ID] {
				return errors.New("备份中的 IPv6 规则编号重复")
			}
			if _, err := stewards.ValidateIPv6Rule(r); err != nil {
				return errors.New("备份中的 IPv6 规则无效")
			}
			seen[r.ID] = true
		}
	}
	if err := validatePluginRecipes(p.PluginRecipes); err != nil {
		return err
	}
	testCfg := cfg.Clone()
	p.apply(&testCfg)
	if err := testCfg.Validate(); err != nil {
		return errors.New("备份中的设备、DNS 或过滤规则无效")
	}
	return nil
}

func checkSchedule(s snapshot) error {
	if s.URL == "" {
		return nil
	}
	if !validFeedURL(s.URL) || s.Status.Hours < 1 || s.Status.Hours > 168 {
		return errors.New("订阅地址或更新时间无效")
	}
	return nil
}

func (a *App) checkBackup(_ context.Context, p *portableSettings, client string) (server.BackupResult, error) {
	info := server.BackupResult{Created: p.Created.Format(time.RFC3339), Devices: len(p.Devices), WOL: len(p.WOL), Rules: len(p.Allow) + len(p.Block)}
	cfg := a.store.Get()
	if err := p.validateSettings(cfg); err != nil {
		return info, err
	}
	if p.DNS != nil {
		en := len(p.DNS.EnabledUpstreams()) > 0 || hasActiveLANHosts(config.Config{DNS: *p.DNS})
		info.DNSEnabled = &en
	}
	if p.AdblockEnabled != nil {
		en := *p.AdblockEnabled
		info.AdblockEnabled = &en
	}
	if p.IPv6 != nil {
		info.IPv6Rules = len(*p.IPv6)
	}
	info.PluginRecipes = len(p.PluginRecipes)
	if p.SideStoreEnabled != nil {
		en := *p.SideStoreEnabled
		info.SideStoreEnabled = &en
	}
	for _, d := range a.devs.List() {
		if p.Devices[d.MAC].Paused && (d.Internal || net.ParseIP(client) != nil && net.ParseIP(client).Equal(net.ParseIP(d.IP))) {
			return info, errors.New("备份会暂停本机或路由器内部设备，请换一台终端操作或检查备份")
		}
	}
	for _, d := range p.Devices {
		if d.Paused {
			info.Paused++
		}
	}
	if len(p.Lists) > server.MaxAdLists {
		return info, errors.New("过滤列表数量超过上限")
	}
	isolated := App{hwLimits: a.hwLimits}
	var packedTotal int64
	for i, s := range p.Lists {
		if err := checkSchedule(s); err != nil {
			return info, err
		}
		if s.Text != "" {
			return info, errors.New("过滤缓存格式异常")
		}
		if len(s.Packed) == 0 && s.URL == "" {
			p.Lists[i] = snapshot{}
			continue
		}
		packedTotal += int64(len(s.Packed))
		if budget := a.adblockFlashBudget(); packedTotal > budget {
			return info, fmt.Errorf("过滤缓存合计超过 %d MiB 上限", budget>>20)
		}
		info.Lists++
		status := server.FeedStatus{Disabled: s.Status.Disabled, Hours: s.Status.Hours, Updated: s.Status.Updated, Online: s.URL != ""}
		if len(s.Packed) > 0 {
			s.Status.Disabled = false
			s.File = ""
			rules, err := isolated.mergeAds(i, &s)
			if err != nil {
				return info, errors.New("过滤列表校验失败")
			}
			status.Count = rules.BlockLen()
			status.Exceptions = rules.AllowLen()
		}
		p.Lists[i].File = ""
		p.Lists[i].Status = status
	}
	isolated.ads.Lists = normalizeAdLists(p.Lists)
	if _, err := isolated.mergeAds(-1, nil); err != nil {
		return info, err
	}
	return info, nil
}

func (a *App) captureExportSettings() (portableSettings, error) {
	// Capture plugin recipes before taking feedMu so lock order stays clean
	// and callers never invoke m.List() under modeMu.
	recipes := a.capturePluginRecipes()
	a.feedMu.Lock()
	defer a.feedMu.Unlock()
	if a.restorePending {
		return portableSettings{}, errors.New("正在恢复配置")
	}
	return a.captureSettingsWithRecipes(a.store.Get(), recipes)
}

func (a *App) Backup(ctx context.Context, req server.BackupRequest) (server.BackupResult, error) {
	var p portableSettings
	var info server.BackupResult
	if req.Action != "export" && req.Action != "preview" && req.Action != "restore" {
		return info, errors.New("未知备份操作")
	}
	if req.Action == "export" {
		p, err := a.captureExportSettings()
		if err != nil {
			return info, err
		}
		return req.Seal(p)
	}
	a.feedMu.Lock()
	defer a.feedMu.Unlock()
	if a.restorePending {
		return info, errors.New("正在恢复配置")
	}
	if err := req.Open(&p); err != nil {
		return info, err
	}
	info, err := a.checkBackup(ctx, &p, req.ClientIP)
	if err != nil {
		return info, err
	}
	digest := util.SHA256Hex(req.Data)
	if req.Action == "preview" {
		token, err := util.RandomToken(18)
		if err != nil {
			return info, err
		}
		a.restoreToken, a.restoreDigest, a.restoreExpiry = token, digest, time.Now().Add(5*time.Minute)
		info.Confirm = token
		return info, nil
	}
	if req.Confirm == "" || req.Confirm != a.restoreToken || digest != a.restoreDigest || time.Now().After(a.restoreExpiry) {
		return info, errors.New("恢复预览已失效，请重新预览")
	}
	a.restoreToken = ""
	// Serialize the commit and the pending flag with plugin starts and writes.
	a.pluginHost.mu.Lock()
	installed := a.installedPluginIDs()
	if err := a.commitRestore(&p); err != nil {
		a.pluginHost.mu.Unlock()
		return info, err
	}
	a.restorePending = true
	a.restorePendingFlag.Store(true)
	a.pluginHost.mu.Unlock()
	a.emitRestoredPluginRecipesAlert(p.PluginRecipes, installed)
	return info, nil
}

type restoreJournal struct {
	ID             string
	Changed        bool
	Existed        bool
	RecipesChanged bool
	RecipesExisted bool
}

func (a *App) restoreDir() string {
	return filepath.Join(filepath.Dir(a.store.Path()), ".settings-restore")
}

func (a *App) recoverRestore() error {
	dir := a.restoreDir()
	raw, err := os.ReadFile(filepath.Join(dir, "journal"))
	if os.IsNotExist(err) {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return rmErr
		}
		a.loadPendingPluginRecipes("")
		return nil
	}
	if err != nil {
		return err
	}
	var journal restoreJournal
	if json.Unmarshal(raw, &journal) != nil || journal.ID == "" {
		return errors.New("恢复记录损坏")
	}
	discardRestoreID := ""
	if journal.ID != a.store.Get().RestoreID {
		discardRestoreID = journal.ID
		if journal.Changed {
			if journal.Existed {
				if err = os.Rename(filepath.Join(dir, "adblock.old"), a.feedPath("adblock")); err != nil && !os.IsNotExist(err) {
					return err
				}
			} else if err = os.Remove(a.feedPath("adblock")); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if journal.RecipesChanged {
			if recipePath := a.pendingPluginRecipesPath(); recipePath != "" {
				pendingRecipesMu.Lock()
				if journal.RecipesExisted {
					err = os.Rename(filepath.Join(dir, "recipes.old"), recipePath)
					if os.IsNotExist(err) {
						err = nil
					}
				} else {
					err = os.Remove(recipePath)
					if os.IsNotExist(err) {
						err = nil
					}
				}
				pendingRecipesMu.Unlock()
				if err != nil {
					return err
				}
			}
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	a.loadPendingPluginRecipes(discardRestoreID)
	return nil
}

func (a *App) commitRestore(p *portableSettings) error {
	return a.commitRestoreWithMode(p, false)
}

func (a *App) commitRestoreHot(p *portableSettings) error {
	return a.commitRestoreWithMode(p, true)
}

func (a *App) commitRestoreWithMode(p *portableSettings, hot bool) (err error) {
	var journal restoreJournal
	journal.ID, err = util.RandomToken(18)
	if err != nil {
		return err
	}
	dir := a.restoreDir()
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer func() {
		if cleanup := a.recoverRestore(); cleanup != nil {
			if err != nil {
				err = errors.Join(err, cleanup)
			} else {
				a.log.Printf("restore cleanup: %v", cleanup)
			}
		}
	}()
	if err := validatePluginRecipes(p.PluginRecipes); err != nil {
		return err
	}
	cfg := a.store.Get()
	p.apply(&cfg)
	cfg.DNS.CacheSize = a.clampDNSCacheSize(cfg.DNS.CacheSize)
	configData, err := util.EncodeJSON(cfg)
	if err != nil {
		return err
	}
	var (
		recipeBytes   int64
		recipePayload []byte
		clonedRecipes []PluginRecipe
	)
	if len(p.PluginRecipes) > 0 {
		clonedRecipes = clonePluginRecipes(p.PluginRecipes)
		recipePayload, err = json.Marshal(persistedPluginRecipes{
			RestoreID: journal.ID,
			Recipes:   clonedRecipes,
		})
		if err != nil {
			return err
		}
		recipeBytes = int64(len(recipePayload))
	}
	recipePath := a.pendingPluginRecipesPath()
	var (
		oldRecipes     []byte
		oldRecipesErr  error
		oldRecipeBytes int64
	)
	if recipePath != "" {
		oldRecipes, oldRecipesErr = os.ReadFile(recipePath)
		if oldRecipesErr != nil && !os.IsNotExist(oldRecipesErr) {
			return oldRecipesErr
		}
		if len(recipePayload) > 0 {
			if !bytes.Equal(oldRecipes, recipePayload) || oldRecipesErr != nil {
				journal.RecipesChanged = true
				journal.RecipesExisted = oldRecipesErr == nil
			}
		} else if oldRecipesErr == nil {
			journal.RecipesChanged = true
			journal.RecipesExisted = true
		}
		if journal.RecipesChanged && journal.RecipesExisted {
			oldRecipeBytes = int64(len(oldRecipes))
		}
	}
	freeFn := a.freeFunc
	if freeFn == nil {
		freeFn = util.FreeSpace
	}
	floor := max(5<<20, cfg.Plugins.FlashFloorBytes) + int64(len(configData)) + recipeBytes + oldRecipeBytes + 65536
	adData, err := json.Marshal(adStore{Version: 1, Lists: p.Lists})
	if err != nil {
		return err
	}
	adBudget := a.adblockFlashBudget()
	if int64(len(adData)) > adBudget+(adBudget/2) {
		return errors.New("过滤缓存超过大小上限")
	}
	old, err := os.ReadFile(a.feedPath("adblock"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	adChanged := !bytes.Equal(adData, old)
	if adChanged || len(p.PluginRecipes) > 0 || journal.RecipesChanged {
		adNeed := int64(0)
		if adChanged {
			adNeed = int64(len(adData))
		}
		if free, e := freeFn(dir); e != nil || free-adNeed < floor {
			return errors.New("闪存可用空间不足，无法恢复")
		}
	}
	if adChanged {
		journal.Changed = true
		journal.Existed = err == nil
		if err = util.AtomicWriteFile(filepath.Join(dir, "adblock.new"), adData, 0600); err != nil {
			return err
		}
	}
	if journal.RecipesChanged && journal.RecipesExisted {
		if err = util.AtomicWriteFile(filepath.Join(dir, "recipes.old"), oldRecipes, 0600); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err = util.AtomicWriteFile(filepath.Join(dir, "journal"), raw, 0600); err != nil {
		return err
	}
	if journal.RecipesChanged && recipePath != "" {
		pendingRecipesMu.Lock()
		if len(recipePayload) > 0 {
			err = util.AtomicWriteFile(recipePath, recipePayload, 0600)
		} else {
			err = os.Remove(recipePath)
			if os.IsNotExist(err) {
				err = nil
			}
		}
		pendingRecipesMu.Unlock()
		if err != nil {
			return err
		}
	}
	if journal.Changed {
		if journal.Existed {
			if err = os.Rename(a.feedPath("adblock"), filepath.Join(dir, "adblock.old")); err != nil {
				return err
			}
		}
		if err = os.Rename(filepath.Join(dir, "adblock.new"), a.feedPath("adblock")); err != nil {
			return err
		}
	}
	updateFn := func(c *config.Config) error {
		c.RestoreID = journal.ID
		p.apply(c)
		c.DNS.CacheSize = a.clampDNSCacheSize(c.DNS.CacheSize)
		return nil
	}
	if hot {
		err = a.store.UpdateHotRestore(updateFn)
	} else {
		err = a.store.Update(updateFn)
	}
	if err != nil {
		return err
	}
	a.setPendingPluginRecipesForRestore(journal.ID, clonedRecipes)
	return nil
}
