package devmock

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

const errProxyOfflineLiveAction = "代理已关闭，开启代理后可选择或测速节点"

func (b *Backend) Outlet(_ context.Context, req server.OutletRequest) (server.OutletStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := &b.cfg.Proxy
	offline := b.mode == model.ModeBypass || !b.coreRunning
	applySource := func() error {
		if req.Source == nil {
			return errors.New("请提供订阅来源设置")
		}
		i := core.SourceIndex(req.Name)
		if i < 0 {
			return errors.New("请选择订阅来源")
		}
		next := p.Policy
		pref := *req.Source
		pref.Label = strings.TrimSpace(pref.Label)
		next.Sources[i] = pref
		if err := next.Validate(); err != nil {
			return err
		}
		p.Policy = next
		return nil
	}
	switch req.Action {
	case "":
	case "source":
		if err := applySource(); err != nil {
			return server.OutletStatus{}, err
		}
	case "policy":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		if req.Policy == nil {
			return server.OutletStatus{}, errors.New("请提供选点策略")
		}
		next := p.Policy
		next.Regions, next.Strict = req.Policy.Regions, req.Policy.Strict
		if err := next.Validate(); err != nil {
			return server.OutletStatus{}, err
		}
		p.Policy = next
	case "nodes":
		if req.Source != nil {
			if err := applySource(); err != nil {
				return server.OutletStatus{}, err
			}
		} else {
			if offline {
				return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
			}
			next := p.Policy
			if next.Nodes == nil {
				next.Nodes = map[string]config.NodePreference{}
			} else {
				cloned := make(map[string]config.NodePreference, len(next.Nodes))
				for k, v := range next.Nodes {
					cloned[k] = v
				}
				next.Nodes = cloned
			}
			for _, name := range req.Names {
				n := next.Nodes[name]
				if req.Region != nil {
					n.Region = strings.ToUpper(strings.TrimSpace(*req.Region))
				}
				if req.Disabled != nil {
					n.Disabled = *req.Disabled
				}
				next.Nodes[name] = n
			}
			if err := next.Validate(); err != nil {
				return server.OutletStatus{}, err
			}
			p.Policy = next
		}
	case "diagnose":
		if offline {
			return server.OutletStatus{}, errors.New("代理已关闭，开启代理后可检查实际连接")
		}
		entries := []json.RawMessage{}
		result := server.OutletStatus{Connections: &entries, Filter: &server.FeedStatus{Decision: "allowed"}}
		if req.Resolve {
			result.DNSAnswers = []string{"192.0.2.1"}
		}
		return result, nil
	case "chain":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		if req.Slot < 0 || req.Slot >= 4 || req.Chain == nil {
			return server.OutletStatus{}, errors.New("路线无效")
		}
		if *req.Chain != (config.Chain{}) && offline {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		p.Chains[req.Slot] = *req.Chain
	case "speed", "download":
		if offline {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		if req.Action == "download" {
			b.speed = server.SpeedStatus{ID: "mock"}
			for _, n := range req.Names {
				b.speed.Results = append(b.speed.Results, server.SpeedResult{Name: n, Bytes: int64(req.Size) << 20, BPS: 2 << 20, TotalMS: int64(req.Size) * 500, FirstMS: 80})
			}
		}
		speed := b.speed
		return server.OutletStatus{Speed: &speed}, nil
	case "cancel":
		speed := b.speed
		return server.OutletStatus{Speed: &speed}, nil
	case "test-chain", "probe", "test":
		if offline {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		return server.OutletStatus{Delay: 78}, nil
	case "daily":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		p.Daily = true
	case "sites":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		if !p.Daily || req.Sites == nil || req.Previous == nil || *req.Previous != p.Sites {
			return server.OutletStatus{}, errors.New("分流方案已变化，请重新打开网站规则")
		}
		sites, err := req.Sites.Normalize()
		if err != nil {
			return server.OutletStatus{}, err
		}
		for i, v := range sites.Routes {
			if v != "" && p.Chains[i].Label == "" {
				return server.OutletStatus{}, errors.New("该代理链已被删除")
			}
		}
		p.Sites = sites
	case "auto":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		custom := b.coreCustom && b.mode != model.ModeBypass && b.mode != model.ModeExplicit
		if !p.Daily || custom {
			return server.OutletStatus{}, errors.New("请先启用网站分流")
		}
		policy := p.Policy
		if req.Policy != nil {
			policy.Regions, policy.Strict = req.Policy.Regions, req.Policy.Strict
			if err := policy.Validate(); err != nil {
				return server.OutletStatus{}, err
			}
		}
		p.Policy = policy
		p.Automatic = true
		if !offline {
			name := mockProxyGroups[0].Members[0]
			if len(p.Policy.Regions) >= 2 && p.Policy.Regions[:2] == "JP" {
				name = mockProxyGroups[0].Members[1]
			}
			b.coreMu.Lock()
			b.coreSel["PROXY"] = name
			b.coreMu.Unlock()
		}
	case "select":
		if b.safeMode {
			return server.OutletStatus{}, errors.New("当前处于安全模式，请先退出安全模式")
		}
		if offline {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		name := req.Name
		if !strings.HasPrefix(name, "ZTEPLUS-R") && !slices.Contains(mockProxyGroups[0].Members, name) {
			return server.OutletStatus{}, errors.New("请选择节点")
		}
		b.coreMu.Lock()
		b.coreSel["PROXY"] = name
		b.coreMu.Unlock()
		p.Automatic = false
		p.Selected = name
	default:
		return server.OutletStatus{}, errors.New("未知操作")
	}
	custom := b.coreCustom && b.mode != model.ModeBypass && b.mode != model.ModeExplicit
	daily := p.Daily && !custom
	if offline {
		var bound map[string]string
		if !custom {
			for _, d := range b.devices {
				if d.Route == "" {
					continue
				}
				if bound == nil {
					bound = map[string]string{}
				}
				bound[d.Route] = ""
			}
		}
		return server.OutletStatus{
			DeviceRoutes:      bound,
			Chains:            p.Chains,
			Daily:             daily,
			Custom:            custom,
			Automatic:         p.Automatic && daily,
			Policy:            p.Policy,
			ChinaIPRulesReady: b.chinaIP.Exists,
			Sites:             p.Sites,
		}, nil
	}
	nodes := map[string]server.NodeQuality{"香港 01": {Region: "HK"}, "日本 02": {Region: "JP"}}
	for name, pref := range p.Policy.Nodes {
		q := nodes[name]
		q.Disabled = pref.Disabled
		if pref.Region != "" {
			q.Region = pref.Region
			q.Corrected = true
		}
		nodes[name] = q
	}
	var loaded *int
	if p.Sites.Routing == model.RoutingSmart {
		count := 5431
		loaded = &count
	}
	bound := map[string]string{}
	for _, d := range b.devices {
		if d.Route == "" {
			continue
		}
		bound[d.Route] = d.Route
		if region, ok := strings.CutPrefix(d.Route, "region:"); ok {
			bound[d.Route] = "REJECT"
			for name, q := range nodes {
				if q.Region == region && !q.Disabled {
					bound[d.Route] = name
					break
				}
			}
		}
	}
	return server.OutletStatus{
		DeviceRoutes: bound,
		Chains:       p.Chains, Daily: daily, Custom: custom, Automatic: p.Automatic && daily, Policy: p.Policy,
		Nodes:             nodes,
		ChinaIPRulesReady: b.chinaIP.Exists, ChinaIPRulesLoaded: loaded, Sites: p.Sites,
	}, nil
}
