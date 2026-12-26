package server

import (
	"net/http"
	"slices"
	"strings"
)

// MaxAdLists is the maximum number of adblock filter list slots.  Actual rule
// capacity is governed primarily by deduplicated rule count and flash budget
// rather than an arbitrary small slot count.
const MaxAdLists = 16

type FeedRequest struct {
	Domain      string   `json:"domain,omitempty"`
	Action      string   `json:"action"`
	Preset      string   `json:"preset,omitempty"`
	Presets     []string `json:"presets,omitempty"`
	URL         string   `json:"url"`
	Text        string   `json:"text"`
	Hours       int      `json:"hours"`
	AutoRefresh *bool    `json:"auto_refresh,omitempty"`
	Preview     string   `json:"preview"`
}

var AdKinds = []string{
	"adblock", "adblock2", "adblock3", "adblock4",
	"adblock5", "adblock6", "adblock7", "adblock8",
	"adblock9", "adblock10", "adblock11", "adblock12",
	"adblock13", "adblock14", "adblock15", "adblock16",
}

type FeedStatus struct {
	Added       int         `json:"added,omitempty"`
	Removed     int         `json:"removed,omitempty"`
	Merged      int         `json:"merged,omitempty"`
	Undo        bool        `json:"undo,omitempty"`
	Decision    string      `json:"decision,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	Matches     []int       `json:"matches,omitempty"`
	Disabled    bool        `json:"disabled,omitempty"`
	Online      bool        `json:"online,omitempty"`
	URL         string      `json:"url,omitempty"`
	Bytes       int64       `json:"bytes,omitempty"`
	Quota       *FeedQuota  `json:"quota,omitempty"`
	Preset      string      `json:"preset,omitempty"`
	Count       int         `json:"count"`
	Exceptions  int         `json:"exceptions"`
	Skipped     int         `json:"skipped"`
	Hours       int         `json:"hours"`
	Updated     string      `json:"updated,omitempty"`
	NextRefresh string      `json:"next_refresh,omitempty"`
	Preview     string      `json:"preview,omitempty"`
	Error       string      `json:"error,omitempty"`
	Meta        *AdFeedMeta `json:"meta,omitempty"`
}

type FeedQuota struct {
	Used    uint64 `json:"used"`
	Total   uint64 `json:"total,omitempty"`
	Expires int64  `json:"expires,omitempty"`
}

// AdPreset describes one curated adblock filter list source.
type AdPreset struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Description  string   `json:"description,omitempty"`
	URL          string   `json:"url"`
	FallbackURLs []string `json:"-"`
	Hours        int      `json:"hours"` // 24 for backwards compatibility; global cadence governs scheduling
	Recommended  bool     `json:"recommended,omitempty"`
	Homepage     string   `json:"homepage,omitempty"`
	Category     string   `json:"category,omitempty"`     // "cn" | "global" | "privacy" | "device"
	RuleHint     int      `json:"rule_hint,omitempty"`    // approximate normalized domain rules
	SizeHintKB   int      `json:"size_hint_kb,omitempty"` // approximate compressed flash footprint in KiB
	Tags         []string `json:"tags,omitempty"`
	Warning      string   `json:"warning,omitempty"` // optional false-positive warning
}

// AdBundle is a curated one-click multi-list starter pack installed atomically.
type AdBundle struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	PresetIDs   []string `json:"preset_ids"`
	RuleHint    int      `json:"rule_hint,omitempty"`
	Recommended bool     `json:"recommended,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// AdFeedMeta exposes the unified adblock refresh schedule, merged rule budget,
// compressed flash budget, and one-click preset bundles.
type AdFeedMeta struct {
	AutoRefresh      bool       `json:"auto_refresh"`
	RefreshHours     int        `json:"refresh_hours"`
	NextRefresh      string     `json:"next_refresh,omitempty"`
	MaxLists         int        `json:"max_lists"`
	MaxRules         int        `json:"max_rules"`
	MaxListBytes     int64      `json:"max_list_bytes"`
	MergedRules      int        `json:"merged_rules"`
	MergedBlock      int        `json:"merged_block"`
	MergedAllow      int        `json:"merged_allow"`
	FlashUsedBytes   int64      `json:"flash_used_bytes"`
	FlashBudgetBytes int64      `json:"flash_budget_bytes"`
	PluginFreeBytes  int64      `json:"plugin_free_bytes,omitempty"`
	PluginFloorBytes int64      `json:"plugin_floor_bytes,omitempty"`
	Busy             bool       `json:"busy,omitempty"`
	Progress         string     `json:"progress,omitempty"`
	Bundles          []AdBundle `json:"bundles,omitempty"`
}

// The console can identify these public sources without disclosing custom URLs.
// Every preset is live-verified to stay inside the 8 MiB single-list download
// limit and fast CDN fetch window.
var adPresets = []AdPreset{
	{
		ID:          "awavenue",
		Name:        "秋风广告规则（AWAvenue）",
		Description: "精简高频的 DNS 隐私保护与追踪/广告域名过滤规则，更新频繁、极低误杀，适合作为日常基础规则（推荐首选）。",
		URL:         "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt",
		Hours:       24,
		Recommended: true,
		Homepage:    "https://github.com/TG-Twilight/AWAvenue-Ads-Rule",
		Category:    "cn",
		RuleHint:    977,
		SizeHintKB:  7,
		Tags:        []string{"国内主力", "零误杀", "推荐"},
	},
	{
		ID:           "anti_ad",
		Name:         "Anti-AD（中文综合主力）",
		Description:  "高命中率中文及海外综合广告与追踪规则（约 10.1 万条），实测零功能误杀，与秋风规则高度互补。",
		URL:          "https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-adguard.txt",
		FallbackURLs: []string{"https://anti-ad.net/adguard.txt"},
		Hours:        24,
		Recommended:  true,
		Homepage:     "https://github.com/privacy-protection-tools/anti-AD",
		Category:     "cn",
		RuleHint:     101300,
		SizeHintKB:   731,
		Tags:         []string{"国内+海外", "零误杀", "推荐"},
	},
	{
		ID:           "adguard_dns",
		Name:         "AdGuard DNS Filter",
		Description:  "AdGuard 官方综合 DNS 过滤规则（约 20.6 万条），兼顾全球网站与常见追踪器，实测零功能误杀，默认走 jsDelivr 镜像加速。",
		URL:          "https://cdn.jsdelivr.net/gh/AdguardTeam/AdguardSDNSFilter@gh-pages/Filters/filter.txt",
		FallbackURLs: []string{"https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"},
		Hours:        24,
		Recommended:  true,
		Homepage:     "https://github.com/AdguardTeam/AdguardSDNSFilter",
		Category:     "global",
		RuleHint:     205600,
		SizeHintKB:   1606,
		Tags:         []string{"全球综合", "零误杀", "推荐"},
	},
	{
		ID:           "oisd_small",
		Name:         "OISD Small（轻量综合）",
		Description:  "主打防误杀的海外轻量 DNS 过滤列表（约 6.9 万条），由 jsDelivr 镜像加速。",
		URL:          "https://cdn.jsdelivr.net/gh/sjhgvr/oisd@main/abp_small.txt",
		FallbackURLs: []string{"https://small.oisd.nl/"},
		Hours:        24,
		Homepage:     "https://oisd.nl/",
		Category:     "global",
		RuleHint:     68800,
		SizeHintKB:   553,
		Tags:         []string{"低误杀", "海外"},
	},
	{
		ID:           "oisd_big",
		Name:         "OISD Big（大型防误杀）",
		Description:  "完整版 OISD 综合规则（约 21.7 万条），涵盖 OISD Small 全部规则，零功能误杀且与 Anti-AD 互补度高。",
		URL:          "https://cdn.jsdelivr.net/gh/sjhgvr/oisd@main/abp_big.txt",
		FallbackURLs: []string{"https://big.oisd.nl/"},
		Hours:        24,
		Homepage:     "https://oisd.nl/",
		Category:     "global",
		RuleHint:     217300,
		SizeHintKB:   1539,
		Tags:         []string{"大而全", "零误杀"},
	},
	{
		ID:          "hagezi_normal",
		Name:        "HaGeZi Multi Normal",
		Description: "HaGeZi 均衡级多合一广告与追踪列表（约 17.8 万条），海外覆盖强。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "global",
		RuleHint:    177600,
		SizeHintKB:  1258,
		Tags:        []string{"海外主流"},
		Warning:     "规则覆盖较广，如遇部分站点或社区接口异常，请按需加入白名单",
	},
	{
		ID:          "hagezi_pro",
		Name:        "HaGeZi Multi PRO",
		Description: "HaGeZi 进阶高强度过滤列表（约 23.7 万条），包含 Normal 全部规则并加强追踪拦截。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "global",
		RuleHint:    237100,
		SizeHintKB:  1640,
		Tags:        []string{"激进拦截"},
		Warning:     "规则较激进，可能误拦部分站点接口或第三方快捷登录，如遇异常请按需加入白名单",
	},
	{
		ID:          "hagezi_tif_mini",
		Name:        "HaGeZi 威胁情报（防钓鱼/恶意）",
		Description: "专注拦截恶意软件、钓鱼诈骗与僵尸网络域名（约 12.6 万条），与广告列表几乎无重合，零功能误杀。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "privacy",
		RuleHint:    125900,
		SizeHintKB:  805,
		Tags:        []string{"防钓鱼", "安全", "零误杀"},
	},
	{
		ID:          "adrules_dns",
		Name:        "AdRules DNS（Cats-Team）",
		Description: "中文社区大型聚合 DNS 规则（约 22.7 万条），单开拦截力强。",
		URL:         "https://cdn.jsdelivr.net/gh/Cats-Team/AdRules@main/dns.txt",
		Hours:       24,
		Homepage:    "https://github.com/Cats-Team/AdRules",
		Category:    "cn",
		RuleHint:    227100,
		SizeHintKB:  1749,
		Tags:        []string{"国内聚合"},
		Warning:     "包含部分 CDN/PCDN 域名，且与 AdGuard/Anti-AD 高度重合，不建议同时开启",
	},
	{
		ID:          "adblockdnslite",
		Name:        "AdBlock DNS Lite（国内精简）",
		Description: "聚合 AdGuard / AdRules / 秋风等国内精简规则（约 8,500 条），体积小巧。",
		URL:         "https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdnslite.txt",
		Hours:       24,
		Homepage:    "https://github.com/217heidai/adblockfilters",
		Category:    "cn",
		RuleHint:    8500,
		SizeHintKB:  57,
		Tags:        []string{"国内精简"},
		Warning:     "包含部分站点接口与 CDN 域名，如遇访问异常请按需加入白名单",
	},
	{
		ID:           "easylistchina",
		Name:         "EasyList China",
		Description:  "经典中文网页广告规则（约 5,800 条），可与轻量国内 DNS 规则互补使用。",
		URL:          "https://easylist-downloads.adblockplus.org/easylistchina.txt",
		FallbackURLs: []string{"https://cdn.jsdelivr.net/gh/easylist/easylistchina@master/easylistchina.txt"},
		Hours:        24,
		Homepage:     "https://github.com/easylist/easylistchina",
		Category:     "cn",
		RuleHint:     5800,
		SizeHintKB:   40,
		Tags:         []string{"中文网页"},
	},
	{
		ID:          "easyprivacy",
		Name:        "EasyPrivacy",
		Description: "拦截统计和追踪请求（约 4.4 万条），部分网站功能可能受影响。",
		URL:         "https://easylist.to/easylist/easyprivacy.txt",
		Hours:       24,
		Homepage:    "https://easylist.to/",
		Category:    "privacy",
		RuleHint:    43700,
		SizeHintKB:  300,
		Tags:        []string{"追踪拦截"},
	},
	{
		ID:          "peterlowe",
		Name:        "Peter Lowe 轻量海外广告列表",
		Description: "经典极简海外广告与追踪器列表（约 3,600 条），体积极小。",
		URL:         "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext",
		Hours:       24,
		Homepage:    "https://pgl.yoyo.org/adservers/",
		Category:    "global",
		RuleHint:    3600,
		SizeHintKB:  22,
		Tags:        []string{"海外轻量"},
		Warning:     "含 t.co，会影响 X/Twitter 短链接跳转",
	},
	{
		ID:          "hagezi_xiaomi",
		Name:        "HaGeZi 小米设备隐私保护",
		Description: "拦截小米手机、电视与米家设备的广告与遥测上报（约 364 条）。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "device",
		RuleHint:    364,
		SizeHintKB:  2,
		Tags:        []string{"小米/米家"},
	},
	{
		ID:          "hagezi_huawei",
		Name:        "HaGeZi 华为设备遥测",
		Description: "拦截华为手机、智慧屏与鸿蒙系统的推广与诊断遥测（约 147 条）。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.huawei.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "device",
		RuleHint:    147,
		SizeHintKB:  1,
		Tags:        []string{"华为/鸿蒙"},
	},
	{
		ID:          "hagezi_winoffice",
		Name:        "HaGeZi Windows & Office 遥测",
		Description: "拦截 Windows 系统与 Office 后台诊断与推广遥测（约 400 条）。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.winoffice.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "device",
		RuleHint:    400,
		SizeHintKB:  2,
		Tags:        []string{"Windows"},
	},
	{
		ID:          "hagezi_apple",
		Name:        "HaGeZi Apple 遥测与广告",
		Description: "拦截 iOS / macOS 系统诊断与苹果推广追踪（约 98 条，不影响 iCloud）。",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt",
		Hours:       24,
		Homepage:    "https://github.com/hagezi/dns-blocklists",
		Category:    "device",
		RuleHint:    98,
		SizeHintKB:  1,
		Tags:        []string{"Apple"},
	},
}

var adBundles = []AdBundle{
	{
		ID:          "minimal",
		Name:        "极简零误杀",
		Description: "秋风 + Anti-AD，兼顾基础 DNS 隐私保护、追踪器与常见广告域名过滤，零功能误杀且闪存占用仅约 0.7 MiB。",
		PresetIDs:   []string{"awavenue", "anti_ad"},
		RuleHint:    101600,
		Tags:        []string{"零误杀", "轻量 ~0.7 MiB"},
	},
	{
		ID:          "balanced",
		Name:        "均衡推荐主力",
		Description: "秋风 + Anti-AD + AdGuard DNS，国内与海外高命中互补，实测零功能误杀（约 23 万条去重规则）。",
		PresetIDs:   []string{"awavenue", "anti_ad", "adguard_dns"},
		RuleHint:    230400,
		Recommended: true,
		Tags:        []string{"推荐", "零误杀", "国内+海外"},
	},
	{
		ID:          "strong",
		Name:        "强效高拦截 + 安全防护",
		Description: "均衡主力叠加 HaGeZi 威胁情报，额外拦截 12.5 万条钓鱼/恶意/诈骗域名，仍保持零功能误杀。",
		PresetIDs:   []string{"awavenue", "anti_ad", "adguard_dns", "hagezi_tif_mini"},
		RuleHint:    351500,
		Tags:        []string{"高拦截", "防钓鱼", "零误杀"},
	},
}

var compactUltralightBundle = AdBundle{
	ID:          "ultralight",
	Name:        "超轻零误杀",
	Description: "仅启用秋风规则（约 1,000 条），内存占用极低且零误杀，适合 256M 内存已安装插件时优先启用。",
	PresetIDs:   []string{"awavenue"},
	RuleHint:    977,
	Tags:        []string{"极省内存", "零误杀", "~7 KiB"},
}

// AdBundles returns a fresh copy of the built-in one-click preset bundles.
func AdBundles() []AdBundle {
	out := make([]AdBundle, len(adBundles))
	for i, b := range adBundles {
		b.PresetIDs = slices.Clone(b.PresetIDs)
		b.Tags = slices.Clone(b.Tags)
		out[i] = b
	}
	return out
}

// AdBundlesForBudget returns curated one-click starter bundles tailored to the
// router's rule limit and memory tier. On 512M+ routers (non-compact with a
// >=400k rule cap), it returns AdBundles() unchanged. On compact (256M) routers
// it drops bundles exceeding maxRules, prepends the ultra-light single-list
// starter, and promotes the lightweight "minimal" pack as recommended.
func AdBundlesForBudget(maxRules int, compact bool) []AdBundle {
	if !compact && (maxRules <= 0 || maxRules >= 400_000) {
		return AdBundles()
	}
	out := make([]AdBundle, 0, len(adBundles)+1)
	if compact && (maxRules <= 0 || compactUltralightBundle.RuleHint <= maxRules) {
		u := compactUltralightBundle
		u.PresetIDs = slices.Clone(u.PresetIDs)
		u.Tags = slices.Clone(u.Tags)
		out = append(out, u)
	}
	for _, b := range adBundles {
		if maxRules > 0 && b.RuleHint > maxRules {
			continue
		}
		cp := b
		cp.PresetIDs = slices.Clone(b.PresetIDs)
		cp.Tags = slices.Clone(b.Tags)
		if compact {
			switch cp.ID {
			case "minimal":
				cp.Recommended = true
				cp.Tags = []string{"256M 推荐", "零误杀", "轻量 ~0.7 MiB"}
			case "balanced":
				cp.Recommended = false
				cp.Tags = []string{"国内+海外", "零误杀", "需较多内存"}
			}
		}
		out = append(out, cp)
	}
	return out
}

// AdBundleByID resolves any built-in bundle ID, including compact-only bundles
// such as "ultralight".
func AdBundleByID(id string) (AdBundle, bool) {
	if id == compactUltralightBundle.ID {
		cp := compactUltralightBundle
		cp.PresetIDs = slices.Clone(cp.PresetIDs)
		cp.Tags = slices.Clone(cp.Tags)
		return cp, true
	}
	for _, b := range adBundles {
		if b.ID == id {
			cp := b
			cp.PresetIDs = slices.Clone(b.PresetIDs)
			cp.Tags = slices.Clone(b.Tags)
			return cp, true
		}
	}
	return AdBundle{}, false
}

// AdPresets returns a fresh copy of the built-in adblock presets.
func AdPresets() []AdPreset {
	out := make([]AdPreset, len(adPresets))
	for i, p := range adPresets {
		p.FallbackURLs = slices.Clone(p.FallbackURLs)
		p.Tags = slices.Clone(p.Tags)
		out[i] = p
	}
	return out
}

// AdPresetRequest shares the console's source and refresh schedule with ctl.
func AdPresetRequest(id string) (FeedRequest, bool) {
	for _, p := range adPresets {
		if id == p.ID {
			return FeedRequest{URL: p.URL, Hours: p.Hours}, true
		}
	}
	return FeedRequest{}, false
}

// AdPresetName returns the human-readable preset name for id, or id itself.
func AdPresetName(id string) string {
	for _, p := range adPresets {
		if id == p.ID && p.Name != "" {
			return p.Name
		}
	}
	return id
}

const (
	jsDelivrGHPrefix   = "https://cdn.jsdelivr.net/gh/"
	maxAdPresetMirrors = 4
)

// jsDelivrAlternateMirrors derives official jsDelivr alternate CDN edges and
// the upstream raw.githubusercontent.com origin for a built-in cdn.jsdelivr.net
// GitHub preset URL. Only official CDN and GitHub origin hosts are used.
func jsDelivrAlternateMirrors(cdnURL string, includeTestingCF bool) []string {
	if !strings.HasPrefix(cdnURL, jsDelivrGHPrefix) {
		return nil
	}
	rest := strings.TrimPrefix(cdnURL, jsDelivrGHPrefix)
	out := []string{
		"https://fastly.jsdelivr.net/gh/" + rest,
		"https://gcore.jsdelivr.net/gh/" + rest,
	}
	if includeTestingCF {
		out = append(out, "https://testingcf.jsdelivr.net/gh/"+rest)
	}
	if at := strings.IndexByte(rest, '@'); at > 0 {
		repo := rest[:at]
		afterAt := rest[at+1:]
		if slash := strings.IndexByte(afterAt, '/'); slash > 0 {
			ref := afterAt[:slash]
			path := afterAt[slash+1:]
			if ref == "latest" {
				ref = "main"
			}
			if repo != "" && ref != "" && path != "" {
				out = append(out, "https://raw.githubusercontent.com/"+repo+"/"+ref+"/"+path)
			}
		}
	}
	return out
}

// AdPresetFallbackURLs returns alternate official mirror URLs for a built-in
// preset URL (supporting explicit official origins, jsDelivr multi-CDN edges,
// and raw.githubusercontent.com fallback).
func AdPresetFallbackURLs(raw string) []string {
	for _, p := range adPresets {
		if raw != p.URL && !slices.Contains(p.FallbackURLs, raw) {
			continue
		}
		var out []string
		add := func(u string) {
			if u == "" || u == raw || slices.Contains(out, u) || len(out) >= maxAdPresetMirrors {
				return
			}
			out = append(out, u)
		}
		if raw == p.URL {
			for _, u := range p.FallbackURLs {
				add(u)
			}
		} else {
			add(p.URL)
			for _, u := range p.FallbackURLs {
				add(u)
			}
		}
		// Derive official jsDelivr alternate edges + GitHub origin from whichever
		// canonical URL in this preset points to cdn.jsdelivr.net/gh/.
		cdnSource := ""
		if strings.HasPrefix(p.URL, jsDelivrGHPrefix) {
			cdnSource = p.URL
		} else {
			for _, u := range p.FallbackURLs {
				if strings.HasPrefix(u, jsDelivrGHPrefix) {
					cdnSource = u
					break
				}
			}
		}
		if cdnSource != "" {
			for _, u := range jsDelivrAlternateMirrors(cdnSource, len(out) == 0) {
				add(u)
			}
		}
		return out
	}
	return nil
}

func AdPresetID(raw string) string {
	for _, p := range adPresets {
		if raw == p.URL || slices.Contains(p.FallbackURLs, raw) {
			return p.ID
		}
	}
	return ""
}

func (s *Server) handleFeed(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	isAd := slices.Contains(AdKinds, kind)
	if !isAd {
		http.NotFound(w, r)
		return
	}
	req := FeedRequest{Action: "status"}
	if r.Method == http.MethodPost {
		if !s.feedGate.TryLock() {
			writeError(w, 409, "feed_busy", "正在处理另一份过滤列表，请稍后重试")
			return
		}
		defer s.feedGate.Unlock()
		bodyLimit := max(int64(4<<20), int64((8<<20)+(1<<20)))
		if !decodeJSON(w, r, &req, bodyLimit) {
			return
		}
	}
	st, err := s.be.Feed(r.Context(), kind, req)
	if err != nil {
		writeError(w, 400, "feed_failed", err.Error())
		return
	}
	if kind == "adblock" && r.Method == http.MethodGet {
		sources := map[string]FeedStatus{kind: st}
		for _, key := range AdKinds[1:] {
			sources[key], err = s.be.Feed(r.Context(), key, req)
			if err != nil {
				writeError(w, 400, "feed_failed", err.Error())
				return
			}
		}
		meta := s.be.AdFeedMeta()
		st.Meta = &meta
		writeJSON(w, 200, struct {
			FeedStatus
			Sources map[string]FeedStatus `json:"sources"`
			Presets []AdPreset            `json:"presets"`
		}{st, sources, adPresets})
		return
	}
	writeJSON(w, 200, st)
}
