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
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

// portableRuleSets captures portable routing ruleset preferences and custom
// scene rulesets without any local filesystem paths or core secrets.
type portableRuleSets struct {
	ChinaIPAutoUpdate        *bool                  `json:"china_ip_auto_update,omitempty"`
	ChinaIPPresetID          string                 `json:"china_ip_preset_id,omitempty"`
	ChinaIPIntervalHours     int                    `json:"china_ip_interval_hours,omitempty"`
	ChinaDomainAutoUpdate    *bool                  `json:"china_domain_auto_update,omitempty"`
	ChinaDomainPresetID      string                 `json:"china_domain_preset_id,omitempty"`
	ChinaDomainIntervalHours int                    `json:"china_domain_interval_hours,omitempty"`
	GFWAutoUpdate            *bool                  `json:"gfw_auto_update,omitempty"`
	GFWPresetID              string                 `json:"gfw_preset_id,omitempty"`
	GFWIntervalHours         int                    `json:"gfw_interval_hours,omitempty"`
	CustomRuleSets           []config.CustomRuleSet `json:"custom_rule_sets,omitempty"`
}

// Keep a positive list of portable settings. Paths, auth, listeners, AI/HA
// tokens, self-update state and executable plugin content always belong to the
// destination router.
type portableSettings struct {
	Created          time.Time
	Daily, Automatic bool
	Selected         string
	Policy           config.OutletPolicy
	Sites            config.SiteRules
	Chains           [4]config.Chain
	Devices          map[string]config.DeviceOverride
	WOL              []config.WOLDevice
	Allow, Block     []string
	Sources          [4]snapshot
	Lists            []snapshot

	// Extended tunable router configuration (optional pointers so legacy ZTEP1
	// backups without these fields continue to restore cleanly).
	ProxyEnabled        *bool              `json:",omitempty"`
	ProxyMode           *model.Mode        `json:",omitempty"`
	DNS                 *config.DNSConfig  `json:",omitempty"`
	AntiDOT             *bool              `json:",omitempty"`
	QuicReject          *bool              `json:",omitempty"`
	AdblockEnabled      *bool              `json:",omitempty"`
	AdblockAutoRefresh  *bool              `json:",omitempty"`
	AdblockRefreshHours *int               `json:",omitempty"`
	RuleSets            *portableRuleSets  `json:",omitempty"`
	IPv6                *[]config.IPv6Rule `json:",omitempty"`
	SideStoreEnabled    *bool              `json:",omitempty"`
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
	p := cfg.Proxy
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
			// Online adblock slots export URL + metadata only (re-fetched on restore).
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

	proxyEnabled := p.Mode != model.ModeBypass
	proxyMode := p.Mode
	dnsCfg := cloneDNSConfig(cfg.DNS)
	antiDOT := cfg.Dataplane.AntiDOT
	quicReject := cfg.Dataplane.QuicReject
	adblockEnabled := cfg.Adblock.Enabled
	adblockAutoRefresh := cfg.Adblock.AutoRefreshEnabled()
	adblockRefreshHours := cfg.Adblock.EffectiveRefreshHours()
	ruleSets := &portableRuleSets{
		ChinaIPAutoUpdate:        cloneBoolPtr(cfg.Core.ChinaIPAutoUpdate),
		ChinaIPPresetID:          cfg.Core.ChinaIPPresetID,
		ChinaIPIntervalHours:     cfg.Core.ChinaIPIntervalHours,
		ChinaDomainAutoUpdate:    cloneBoolPtr(cfg.Core.ChinaDomainAutoUpdate),
		ChinaDomainPresetID:      cfg.Core.ChinaDomainPresetID,
		ChinaDomainIntervalHours: cfg.Core.ChinaDomainIntervalHours,
		GFWAutoUpdate:            cloneBoolPtr(cfg.Core.GFWAutoUpdate),
		GFWPresetID:              cfg.Core.GFWPresetID,
		GFWIntervalHours:         cfg.Core.GFWIntervalHours,
		CustomRuleSets:           slices.Clone(cfg.Core.CustomRuleSets),
	}
	ipv6Rules := cloneIPv6Rules(cfg.IPv6)
	sideStoreEnabled := cfg.SideStore.Enabled

	policy := p.Policy
	policy.Nodes = maps.Clone(policy.Nodes)
	out := portableSettings{
		Created:             time.Now().UTC(),
		Daily:               p.Daily,
		Automatic:           p.Automatic,
		Selected:            p.Selected,
		Policy:              policy,
		Sites:               p.Sites,
		Chains:              p.Chains,
		Devices:             maps.Clone(cfg.Devices),
		WOL:                 slices.Clone(cfg.WOL),
		Allow:               slices.Clone(cfg.Adblock.Whitelist),
		Block:               slices.Clone(cfg.Adblock.Blacklist),
		Lists:               lists,
		ProxyEnabled:        &proxyEnabled,
		ProxyMode:           &proxyMode,
		DNS:                 &dnsCfg,
		AntiDOT:             &antiDOT,
		QuicReject:          &quicReject,
		AdblockEnabled:      &adblockEnabled,
		AdblockAutoRefresh:  &adblockAutoRefresh,
		AdblockRefreshHours: &adblockRefreshHours,
		RuleSets:            ruleSets,
		IPv6:                &ipv6Rules,
		SideStoreEnabled:    &sideStoreEnabled,
	}
	for i, src := range core.Sources {
		raw, err := os.ReadFile(a.feedPath(src.Kind))
		if os.IsNotExist(err) {
			if i == 0 && cfg.Core.SubscriptionURL != "" {
				out.Sources[i].URL = cfg.Core.SubscriptionURL
				out.Sources[i].Status.Hours = max(1, cfg.Core.SubscriptionIntervalHours)
			}
			continue
		}
		if err != nil || json.Unmarshal(raw, &out.Sources[i]) != nil {
			return out, errors.New("无法读取订阅配置")
		}
		if out.Sources[i].URL != "" {
			out.Sources[i].Text = ""
		}
	}
	return out, nil
}

func (p *portableSettings) apply(cfg *config.Config) {
	cfg.Core.SubscriptionURL = ""
	cfg.Proxy.Daily, cfg.Proxy.Automatic, cfg.Proxy.Selected = p.Daily, p.Automatic, p.Selected
	policy := p.Policy
	policy.Nodes = maps.Clone(policy.Nodes)
	cfg.Proxy.Policy, cfg.Proxy.Sites, cfg.Proxy.Chains = policy, p.Sites, p.Chains
	if p.Devices == nil {
		cfg.Devices = map[string]config.DeviceOverride{}
	} else {
		cfg.Devices = maps.Clone(p.Devices)
	}
	cfg.WOL = slices.Clone(p.WOL)
	cfg.Adblock.Whitelist = slices.Clone(p.Allow)
	cfg.Adblock.Blacklist = slices.Clone(p.Block)

	if p.ProxyMode != nil {
		cfg.Proxy.Mode = *p.ProxyMode
		if *p.ProxyMode != model.ModeBypass {
			cfg.Proxy.LastActiveMode = *p.ProxyMode
		}
	} else if p.ProxyEnabled != nil {
		if !*p.ProxyEnabled {
			if cfg.Proxy.Mode != model.ModeBypass {
				cfg.Proxy.LastActiveMode = cfg.Proxy.Mode
			}
			cfg.Proxy.Mode = model.ModeBypass
		} else if cfg.Proxy.Mode == model.ModeBypass {
			cfg.Proxy.Mode = cfg.Proxy.PreferredMode()
		}
	}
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
	if p.RuleSets != nil {
		cfg.Core.ChinaIPAutoUpdate = cloneBoolPtr(p.RuleSets.ChinaIPAutoUpdate)
		cfg.Core.ChinaIPPresetID = p.RuleSets.ChinaIPPresetID
		cfg.Core.ChinaIPIntervalHours = p.RuleSets.ChinaIPIntervalHours
		cfg.Core.ChinaDomainAutoUpdate = cloneBoolPtr(p.RuleSets.ChinaDomainAutoUpdate)
		cfg.Core.ChinaDomainPresetID = p.RuleSets.ChinaDomainPresetID
		cfg.Core.ChinaDomainIntervalHours = p.RuleSets.ChinaDomainIntervalHours
		cfg.Core.GFWAutoUpdate = cloneBoolPtr(p.RuleSets.GFWAutoUpdate)
		cfg.Core.GFWPresetID = p.RuleSets.GFWPresetID
		cfg.Core.GFWIntervalHours = p.RuleSets.GFWIntervalHours
		cfg.Core.CustomRuleSets = slices.Clone(p.RuleSets.CustomRuleSets)
	}
	if p.IPv6 != nil {
		cfg.IPv6 = cloneIPv6Rules(*p.IPv6)
	}
	if p.SideStoreEnabled != nil {
		cfg.SideStore.Enabled = *p.SideStoreEnabled
	}
}

func (p *portableSettings) validateSettings(cfg config.Config) error {
	if p.Created.IsZero() || len(p.Devices) > 512 || len(p.WOL) > 256 || len(p.Selected) > 512 || len(p.Allow)+len(p.Block) > 10000 {
		return errors.New("备份缺少日期或配置数量超过限制")
	}
	for mac, d := range p.Devices {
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
	for _, chain := range p.Chains {
		if len(chain.Exit) > 512 || len(chain.Backup) > 512 || len(chain.Front) > 512 || len(chain.Region) > 2 || chain.Source != "" && core.SourceIndex(chain.Source) < 0 {
			return errors.New("代理链配置异常")
		}
	}
	if p.ProxyMode != nil && !p.ProxyMode.Valid() {
		return errors.New("备份中的代理模式无效")
	}
	if p.AdblockRefreshHours != nil && (*p.AdblockRefreshHours < 1 || *p.AdblockRefreshHours > 168) {
		return errors.New("备份中的广告过滤刷新间隔无效")
	}
	if p.RuleSets != nil {
		for _, h := range []int{p.RuleSets.ChinaIPIntervalHours, p.RuleSets.ChinaDomainIntervalHours, p.RuleSets.GFWIntervalHours} {
			if h != 0 && (h < 24 || h > 720) {
				return errors.New("备份中的规则库更新周期无效")
			}
		}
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
	testCfg := cfg.Clone()
	p.apply(&testCfg)
	if err := testCfg.Validate(); err != nil {
		return errors.New("备份中的设备、代理链、DNS 或分流规则无效")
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

func (a *App) checkBackup(ctx context.Context, p *portableSettings, client string) (server.BackupResult, error) {
	info := server.BackupResult{Created: p.Created.Format(time.RFC3339), Devices: len(p.Devices), WOL: len(p.WOL), Rules: len(p.Allow) + len(p.Block)}
	cfg := a.store.Get()
	if err := p.validateSettings(cfg); err != nil {
		return info, err
	}
	info.Routing = string(p.Sites.Routing)
	if !p.Daily {
		info.Routing = "legacy"
	} else if info.Routing == "" {
		info.Routing = "smart"
	}
	info.Automatic = p.Daily && p.Automatic
	info.SiteCount = len(strings.Fields(p.Sites.Proxy)) + len(strings.Fields(p.Sites.Direct))
	for _, domains := range p.Sites.Routes {
		info.SiteCount += len(strings.Fields(domains))
	}
	if p.ProxyMode != nil {
		info.ProxyMode = string(*p.ProxyMode)
		en := *p.ProxyMode != model.ModeBypass
		info.ProxyEnabled = &en
	} else if p.ProxyEnabled != nil {
		en := *p.ProxyEnabled
		info.ProxyEnabled = &en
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
	for _, r := range p.Chains {
		if r.Label != "" {
			info.Chains++
		}
	}
	total := 0
	for i := range p.Sources {
		s := &p.Sources[i]
		if err := checkSchedule(*s); err != nil {
			return info, err
		}
		if len(s.Packed) != 0 || len(s.Text) > feedLimit || s.URL != "" && s.Text != "" {
			return info, errors.New("节点数据格式无效")
		}
		s.Status = server.FeedStatus{Hours: s.Status.Hours, Disabled: s.Status.Disabled}
		if s.Text == "" && s.URL == "" {
			continue
		}
		info.Sources++
		if s.Text != "" {
			count, err := a.drv.CheckProvider(ctx, []byte(s.Text))
			if err != nil {
				return info, err
			}
			if i == 3 && count > 1 {
				return info, errors.New("应急备用节点只允许一个节点")
			}
			s.Status.Count = count
			if !s.Status.Disabled {
				total += count
			}
		}
	}
	if total > 512 {
		return info, errors.New("节点总数超过限制")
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
			// Also validate inactive slots, which the merged resolver would skip.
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

func (a *App) Backup(ctx context.Context, req server.BackupRequest) (server.BackupResult, error) {
	var p portableSettings
	var info server.BackupResult
	if req.Action != "export" && req.Action != "preview" && req.Action != "restore" {
		return info, errors.New("未知备份操作")
	}
	if req.Action != "export" {
		if err := req.Open(&p); err != nil {
			return info, err
		}
	}
	a.feedMu.Lock()
	defer a.feedMu.Unlock()
	if a.restorePending {
		return info, errors.New("正在恢复配置")
	}
	if req.Action == "export" {
		current, err := a.captureSettings(a.store.Get())
		if err != nil {
			return info, err
		}
		return req.Seal(current)
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	info, err := a.checkBackup(ctx, &p, req.ClientIP)
	if err != nil {
		return info, err
	}
	info.Encrypted = server.IsBackupEncrypted(req.Data)
	if req.Action == "preview" {
		a.restoreToken, err = util.RandomToken(24)
		if err != nil {
			return info, err
		}
		a.restoreDigest = util.SHA256Hex(req.Data)
		a.restoreExpiry = time.Now().Add(10 * time.Minute)
		info.Confirm = a.restoreToken
		return info, nil
	}
	if req.Confirm == "" || req.Confirm != a.restoreToken || time.Now().After(a.restoreExpiry) || a.restoreDigest != util.SHA256Hex(req.Data) {
		return info, errors.New("预览已失效，请重新检查备份")
	}
	if err = ctx.Err(); err != nil {
		return info, err
	}
	if err = a.commitRestore(&p); err != nil {
		return info, err
	}
	a.restorePending = true
	a.restorePendingFlag.Store(true)
	return info, nil
}

// A config commit carries the transaction ID. If power is lost before that
// atomic write, startup rolls all changed feed files back before loading them.
type restoreJournal struct {
	ID               string
	Changed, Existed [5]bool
}

var restoreKinds = [5]string{"proxy", "proxy2", "proxy3", "fallback", "adblock"}

func (a *App) restoreDir() string {
	return filepath.Join(filepath.Dir(a.store.Path()), ".settings-restore")
}
func (a *App) recoverRestore() error {
	dir := a.restoreDir()
	raw, err := os.ReadFile(filepath.Join(dir, "journal"))
	if os.IsNotExist(err) {
		return os.RemoveAll(dir)
	}
	if err != nil {
		return err
	}
	var journal restoreJournal
	if json.Unmarshal(raw, &journal) != nil || journal.ID == "" {
		return errors.New("恢复记录损坏")
	}
	if journal.ID != a.store.Get().RestoreID {
		for i, kind := range restoreKinds {
			if !journal.Changed[i] {
				continue
			}
			if journal.Existed[i] {
				if err = os.Rename(filepath.Join(dir, kind+".old"), a.feedPath(kind)); err != nil && !os.IsNotExist(err) {
					return err
				}
			} else if err = os.Remove(a.feedPath(kind)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return os.RemoveAll(dir)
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
	cfg := a.store.Get()
	p.apply(&cfg)
	cfg.DNS.CacheSize = a.clampDNSCacheSize(cfg.DNS.CacheSize)
	configData, err := util.EncodeJSON(cfg)
	if err != nil {
		return err
	}
	freeFn := a.freeFunc
	if freeFn == nil {
		freeFn = util.FreeSpace
	}
	floor := max(5<<20, cfg.Plugins.FlashFloorBytes) + int64(len(configData)) + 65536
	for i, kind := range restoreKinds {
		var value any
		if kind == "adblock" {
			value = adStore{Version: 1, Lists: p.Lists}
		} else {
			value = p.Sources[i]
		}
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		adBudget := a.adblockFlashBudget()
		if kind == "adblock" && int64(len(data)) > adBudget+(adBudget/2) {
			return errors.New("过滤缓存超过大小上限")
		}
		old, err := os.ReadFile(a.feedPath(kind))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if bytes.Equal(data, old) {
			continue
		}
		if free, e := freeFn(dir); e != nil || free-int64(len(data)) < floor {
			return errors.New("闪存可用空间不足，无法恢复")
		}
		journal.Changed[i] = true
		journal.Existed[i] = err == nil
		if err = util.AtomicWriteFile(filepath.Join(dir, kind+".new"), data, 0600); err != nil {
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
	for i, kind := range restoreKinds {
		if !journal.Changed[i] {
			continue
		}
		if journal.Existed[i] {
			if err = os.Rename(a.feedPath(kind), filepath.Join(dir, kind+".old")); err != nil {
				return err
			}
		}
		if err = os.Rename(filepath.Join(dir, kind+".new"), a.feedPath(kind)); err != nil {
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
		return a.store.UpdateHotRestore(updateFn)
	}
	return a.store.Update(updateFn)
}
