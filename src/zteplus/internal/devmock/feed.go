package devmock

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	mockAdFeedLimit   int64 = 8 << 20
	mockAdFlashBudget int64 = 8 << 20
)

func mockAdPresetStatus(url string, hours int) server.FeedStatus {
	u := strings.TrimSpace(url)
	id := server.AdPresetID(u)
	st := server.FeedStatus{Preset: id, Hours: hours, Online: u != "", URL: u}
	switch id {
	case "awavenue":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 977, 0, 4, 7*1024
	case "adblockdnslite":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 8480, 16, 0, 57*1024
	case "easylistchina":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 5801, 11, 11264, 40*1024
	case "easyprivacy":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 43658, 4, 13408, 300*1024
	case "peterlowe":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 3583, 0, 0, 22*1024
	case "hagezi_xiaomi":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 365, 0, 0, 2*1024
	case "hagezi_huawei":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 147, 0, 0, 1024
	case "hagezi_winoffice":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 401, 0, 0, 2*1024
	case "hagezi_apple":
		st.Count, st.Exceptions, st.Skipped, st.Bytes = 99, 0, 0, 1024
	default:
		for _, p := range server.AdPresets() {
			if p.ID == id {
				st.Count = p.RuleHint
				st.Bytes = int64(p.SizeHintKB) * 1024
				return st
			}
		}
		st.Count = 1200
		st.Bytes = 12 * 1024
	}
	return st
}

func mockAdStatusHasContent(st server.FeedStatus) bool {
	return st.Preset != "" || st.Count > 0 || st.Exceptions > 0 || st.Hours > 0 || st.Online || st.Disabled
}

func (b *Backend) adNextRefreshLocked(st server.FeedStatus) string {
	if !st.Online || st.Disabled || !b.cfg.Adblock.AutoRefreshEnabled() {
		return ""
	}
	hrs := b.cfg.Adblock.EffectiveRefreshHours()
	base := b.now()
	if st.Updated != "" {
		if parsed, err := time.Parse(time.RFC3339, st.Updated); err == nil {
			base = parsed
		}
	}
	return base.Add(time.Duration(hrs) * time.Hour).UTC().Format(time.RFC3339)
}

func (b *Backend) decorateAdStatusLocked(st server.FeedStatus) server.FeedStatus {
	if st.Online {
		st.Hours = b.cfg.Adblock.EffectiveRefreshHours()
		st.NextRefresh = b.adNextRefreshLocked(st)
	} else {
		st.Hours = 0
		st.NextRefresh = ""
	}
	st.Undo = b.previousFeeds != nil
	st.Merged = 0
	for _, key := range server.AdKinds {
		if !b.feeds[key].Disabled {
			st.Merged += b.feeds[key].Count
		}
	}
	return st
}

// AdFeedMeta implements server.Backend.
func (b *Backend) AdFeedMeta() server.AdFeedMeta {
	b.mu.Lock()
	defer b.mu.Unlock()
	auto := b.cfg.Adblock.AutoRefreshEnabled()
	hrs := b.cfg.Adblock.EffectiveRefreshHours()
	var mergedBlock, mergedAllow int
	var flashUsed int64
	var earliest time.Time
	for _, key := range server.AdKinds {
		st := b.feeds[key]
		if !mockAdStatusHasContent(st) {
			continue
		}
		flashUsed += st.Bytes
		if !st.Disabled {
			mergedBlock += st.Count
			mergedAllow += st.Exceptions
			if auto && st.Online {
				if nextStr := b.adNextRefreshLocked(st); nextStr != "" {
					if t, err := time.Parse(time.RFC3339, nextStr); err == nil {
						if earliest.IsZero() || t.Before(earliest) {
							earliest = t
						}
					}
				}
			}
		}
	}
	nextStr := ""
	if !earliest.IsZero() {
		nextStr = earliest.UTC().Format(time.RFC3339)
	}
	return server.AdFeedMeta{
		AutoRefresh:      auto,
		RefreshHours:     hrs,
		NextRefresh:      nextStr,
		MaxLists:         server.MaxAdLists,
		MaxRules:         dnsguard.MaxImportDomains,
		MaxListBytes:     mockAdFeedLimit,
		MergedRules:      mergedBlock + mergedAllow,
		MergedBlock:      mergedBlock,
		MergedAllow:      mergedAllow,
		FlashUsedBytes:   flashUsed,
		FlashBudgetBytes: mockAdFlashBudget,
		PluginFreeBytes:  22_564_480,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		Busy:             false,
		Progress:         "",
		Bundles:          server.AdBundles(),
	}
}

func (b *Backend) Feed(_ context.Context, kind string, req server.FeedRequest) (server.FeedStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.feeds == nil {
		b.feeds = map[string]server.FeedStatus{}
	}
	pending := kind + "-preview"
	var st server.FeedStatus
	ad := strings.HasPrefix(kind, "adblock")
	switch req.Action {
	case "undo":
		if !ad || b.previousFeeds == nil {
			return b.feeds[kind], errors.New("没有可恢复的版本")
		}
		b.feeds = b.previousFeeds
		b.previousFeeds = nil
		return b.decorateAdStatusLocked(b.feeds[kind]), nil
	case "lookup":
		return server.FeedStatus{Decision: "allowed"}, nil
	case "install_batch":
		if !ad {
			return st, errors.New("仅过滤列表支持批量安装")
		}
		if len(req.Presets) == 0 {
			return st, errors.New("请选择至少一个过滤列表")
		}
		installed := map[string]bool{}
		var freeSlots []string
		hasExisting := false
		for _, key := range server.AdKinds {
			cur := b.feeds[key]
			if mockAdStatusHasContent(cur) {
				hasExisting = true
				if cur.Preset != "" {
					installed[cur.Preset] = true
				}
			} else {
				freeSlots = append(freeSlots, key)
			}
		}
		var toInstall []server.FeedRequest
		seen := map[string]bool{}
		for _, rawID := range req.Presets {
			id := strings.TrimSpace(rawID)
			if id == "" || seen[id] || installed[id] {
				continue
			}
			pr, ok := server.AdPresetRequest(id)
			if !ok {
				return st, errors.New("未知过滤预设")
			}
			seen[id] = true
			toInstall = append(toInstall, pr)
		}
		if len(toInstall) == 0 {
			return b.decorateAdStatusLocked(b.feeds[kind]), nil
		}
		if len(toInstall) > len(freeSlots) {
			return st, errors.New("过滤列表槽位不足")
		}
		if hasExisting {
			b.previousFeeds = maps.Clone(b.feeds)
		} else {
			b.previousFeeds = nil
		}
		nowStr := b.now().UTC().Format(time.RFC3339)
		hrs := b.cfg.Adblock.EffectiveRefreshHours()
		for i, pr := range toInstall {
			slot := mockAdPresetStatus(pr.URL, hrs)
			slot.Updated = nowStr
			slot.NextRefresh = b.adNextRefreshLocked(slot)
			b.feeds[freeSlots[i]] = slot
		}
		return b.decorateAdStatusLocked(b.feeds[kind]), nil
	case "refresh_all":
		if !ad {
			return st, errors.New("仅过滤列表支持全部更新")
		}
		nowStr := b.now().UTC().Format(time.RFC3339)
		hrs := b.cfg.Adblock.EffectiveRefreshHours()
		for _, key := range server.AdKinds {
			cur := b.feeds[key]
			if !cur.Online || cur.Disabled {
				continue
			}
			cur.Hours = hrs
			cur.Updated = nowStr
			cur.NextRefresh = b.adNextRefreshLocked(cur)
			b.feeds[key] = cur
		}
		return b.decorateAdStatusLocked(b.feeds[kind]), nil
	case "install":
		if !ad {
			return st, errors.New("仅过滤列表支持一键安装")
		}
		targetURL := strings.TrimSpace(req.URL)
		hours := req.Hours
		if hours == 0 {
			hours = b.cfg.Adblock.EffectiveRefreshHours()
		}
		if p := strings.TrimSpace(req.Preset); p != "" {
			pr, ok := server.AdPresetRequest(p)
			if !ok {
				return st, errors.New("未知过滤预设")
			}
			targetURL = pr.URL
			if hours < 1 || hours > 168 {
				hours = b.cfg.Adblock.EffectiveRefreshHours()
			}
		} else {
			if targetURL == "" {
				return st, errors.New("请提供过滤预设或公网 HTTPS 地址")
			}
			if hours < 1 || hours > 168 {
				return st, errors.New("更新间隔为 1 至 168 小时")
			}
		}
		st = mockAdPresetStatus(targetURL, hours)
	case "preview":
		if req.URL != "" {
			if ad {
				hrs := req.Hours
				if hrs == 0 {
					hrs = b.cfg.Adblock.EffectiveRefreshHours()
				}
				st = mockAdPresetStatus(req.URL, hrs)
			} else {
				st.URL = strings.TrimSpace(req.URL)
				st.Online = st.URL != ""
				st.Hours = req.Hours
				st.Count = 12
			}
		} else if ad {
			r, err := dnsguard.ParseImport(req.Text)
			if err != nil {
				return st, err
			}
			st.Count, st.Exceptions, st.Skipped = r.Block.Len(), r.Allow.Len(), r.Skipped
			st.Bytes = max(int64(512), int64(len(req.Text))/3)
		} else {
			st.Count = strings.Count(req.Text, "name:")
		}
		if st.Count == 0 {
			return st, errors.New("没有可导入的内容")
		}
		st.Preview, _ = util.RandomToken(18)
		b.feeds[pending] = st
		return st, nil
	case "apply":
		st = b.feeds[pending]
		if req.Preview == "" || st.Preview != req.Preview {
			return st, errors.New("请重新预览")
		}
		st.Preview = ""
	case "remove":
	case "enable", "disable":
		st = b.feeds[kind]
		st.Disabled = req.Action == "disable"
	case "settings", "interval":
		if ad {
			if kind != "adblock" {
				cur := b.feeds[kind]
				if !cur.Online && cur.Hours <= 0 {
					return st, errors.New("仅在线订阅支持修改刷新间隔")
				}
			}
			if req.AutoRefresh == nil {
				if req.Hours < 1 || req.Hours > 168 {
					return st, errors.New("更新间隔为 1 至 168 小时")
				}
			} else if *req.AutoRefresh && req.Hours != 0 && (req.Hours < 1 || req.Hours > 168) {
				return st, errors.New("更新间隔为 1 至 168 小时")
			}
			if req.AutoRefresh != nil {
				v := *req.AutoRefresh
				b.cfg.Adblock.AutoRefresh = &v
			}
			if req.Hours >= 1 && req.Hours <= 168 {
				b.cfg.Adblock.RefreshHours = req.Hours
			}
			hrs := b.cfg.Adblock.EffectiveRefreshHours()
			for _, key := range server.AdKinds {
				cur := b.feeds[key]
				if !cur.Online {
					continue
				}
				cur.Hours = hrs
				cur.NextRefresh = b.adNextRefreshLocked(cur)
				b.feeds[key] = cur
			}
			return b.decorateAdStatusLocked(b.feeds[kind]), nil
		}
		st = b.feeds[kind]
		nextURL := strings.TrimSpace(req.URL)
		if nextURL != "" && nextURL != st.URL {
			if !strings.HasPrefix(nextURL, "https://") {
				return st, errors.New("请输入公网 HTTPS 订阅直链（443 端口）")
			}
			hrs := req.Hours
			if hrs == 0 {
				hrs = st.Hours
				if hrs < 1 || hrs > 168 {
					hrs = 12
				}
			}
			if hrs < 1 || hrs > 168 {
				return st, errors.New("更新间隔为 1 至 168 小时")
			}
			st.URL = nextURL
			st.Online = true
			st.Hours = hrs
			if st.Count == 0 {
				st.Count = 12
			}
			st.Error = ""
			st.Updated = b.now().UTC().Format(time.RFC3339)
			if st.Disabled || b.cfg.Proxy.Mode == model.ModeBypass {
				st.NextRefresh = ""
			} else {
				st.NextRefresh = b.now().Add(time.Duration(hrs) * time.Hour).UTC().Format(time.RFC3339)
			}
			b.feeds[kind] = st
			if i := core.SourceIndex(kind); i >= 0 {
				pref := b.cfg.Proxy.Policy.Sources[i]
				st.Settings = &pref
			}
			return st, nil
		}
		if req.Hours == 0 && nextURL != "" && nextURL == st.URL && st.Hours >= 1 && st.Hours <= 168 {
			if i := core.SourceIndex(kind); i >= 0 {
				pref := b.cfg.Proxy.Policy.Sources[i]
				st.Settings = &pref
			}
			return st, nil
		}
		if req.Hours < 1 || req.Hours > 168 {
			return st, errors.New("更新间隔为 1 至 168 小时")
		}
		if st.Hours <= 0 && st.URL == "" {
			return st, errors.New("仅在线订阅支持修改刷新间隔")
		}
		st.Hours = req.Hours
		if st.Disabled || b.cfg.Proxy.Mode == model.ModeBypass {
			st.NextRefresh = ""
		} else {
			st.NextRefresh = b.now().Add(time.Duration(req.Hours) * time.Hour).UTC().Format(time.RFC3339)
		}
		b.feeds[kind] = st
		if i := core.SourceIndex(kind); i >= 0 {
			pref := b.cfg.Proxy.Policy.Sources[i]
			st.Settings = &pref
		}
		return st, nil
	case "refresh":
		st = b.feeds[kind]
		if st.Disabled {
			return st, errors.New("请先启用来源")
		}
		if ad && !st.Online {
			return st, errors.New("仅在线订阅支持刷新")
		}
	default:
		st = b.feeds[kind]
		if ad {
			return b.decorateAdStatusLocked(st), nil
		}
		if i := core.SourceIndex(kind); i >= 0 {
			pref := b.cfg.Proxy.Policy.Sources[i]
			st.Settings = &pref
			if st.URL != "" {
				st.Online = true
			}
			if b.cfg.Proxy.Mode == model.ModeBypass {
				st.NextRefresh = ""
			}
		}
		return st, nil
	}
	delete(b.feeds, pending)
	if ad && req.Action != "refresh" {
		if mockAdStatusHasContent(b.feeds[kind]) {
			b.previousFeeds = maps.Clone(b.feeds)
		} else {
			b.previousFeeds = nil
		}
	}
	if req.Action == "remove" {
		b.feeds[kind] = server.FeedStatus{}
		if ad {
			return b.decorateAdStatusLocked(b.feeds[kind]), nil
		}
		return server.FeedStatus{}, nil
	}
	st.Updated = b.now().UTC().Format(time.RFC3339)
	if ad && st.Online {
		st.Hours = b.cfg.Adblock.EffectiveRefreshHours()
		st.NextRefresh = b.adNextRefreshLocked(st)
	}
	if !ad {
		if st.URL != "" {
			st.Online = true
		}
		if st.Disabled || b.cfg.Proxy.Mode == model.ModeBypass || st.Hours <= 0 {
			st.NextRefresh = ""
		} else {
			st.NextRefresh = b.now().Add(time.Duration(st.Hours) * time.Hour).UTC().Format(time.RFC3339)
		}
	}
	b.feeds[kind] = st
	if ad {
		return b.decorateAdStatusLocked(st), nil
	}
	if i := core.SourceIndex(kind); i >= 0 {
		pref := b.cfg.Proxy.Policy.Sources[i]
		st.Settings = &pref
	}
	return st, nil
}
