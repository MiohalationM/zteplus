package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/server"
)

func qualityGrade(q server.NodeQuality) string {
	switch {
	case q.Samples >= 2 && q.Passed == 0:
		return "不可用"
	case q.Samples < 3:
		return "样本不足"
	case q.Passed*4 < q.Samples*3 || q.Median >= 1000 || q.Slow*2 >= q.Samples:
		return "较差"
	case q.Passed*10 < q.Samples*9 || q.Median >= 500 || q.P90 >= 1000:
		return "一般"
	case q.Passed == q.Samples && q.Median <= 200 && q.P90 <= 400:
		return "优秀"
	default:
		return "良好"
	}
}

// Compare the last three measurements with an independent older baseline.
func (h *history) slowBaseline(now time.Time) int {
	if h == nil {
		return 0
	}
	var recent, old [20]int
	count, older, stalls := 0, 0, 0
	for i := 1; i <= len(h.results); i++ {
		sample := h.results[(h.next+len(h.results)-i)%len(h.results)]
		if sample.at == 0 || sample.at > now.Unix() || sample.at < now.Unix()-86400 {
			continue
		}
		if i <= 5 && sample.at >= now.Unix()-600 && sample.delay > 0 {
			recent[count] = sample.delay
			count++
			if sample.delay > 1000 {
				stalls++
			}
		}
		if i > 3 && sample.delay > 0 {
			old[older] = sample.delay
			older++
		}
	}
	if count < 3 {
		return 0
	}
	if stalls < 3 {
		if older < 3 {
			return 0
		}
		slices.Sort(old[:older])
		threshold := max(600, 2*old[older/2])
		for i := 1; i <= 3; i++ {
			s := h.results[(h.next+len(h.results)-i)%len(h.results)]
			if s.at < now.Unix()-600 || s.delay <= threshold {
				return 0
			}
		}
	}
	slices.Sort(recent[:count])
	return recent[count/2]
}

// scan serializes performance and recovery checks. Limit each optimization
// to a single batch and one confirmation, even with hundreds of nodes.
func (m *outletMonitor) improve(ctx context.Context, d outletDriver, generation uint64, s core.Selector, policy config.OutletPolicy, now time.Time) (string, int) {
	if now.Before(m.cooldown) || now.Sub(m.lastOptimization) < 2*time.Minute {
		return "", 0
	}
	m.mu.Lock()
	baseline := m.history[s.Now].slowBaseline(now)
	m.mu.Unlock()
	if baseline == 0 {
		return "", 0
	}
	m.lastOptimization = now
	regions := strings.Fields(policy.Regions)
	region := effectiveRegion(s.Now, policy)
	var groups [finalTier * 2][]string
	for _, name := range s.All {
		t := tier(name, regions, policy)
		if name == s.Now || t < 0 || t == finalTier {
			continue
		}
		if effectiveRegion(name, policy) != region {
			t += finalTier
		}
		groups[t] = append(groups[t], name)
	}
	budget := 3
	improves := func(delay int) bool { return delay > 0 && delay*10 <= baseline*7 && baseline-delay >= 100 }
	for range groups {
		i := m.optimizationTier
		m.optimizationTier = (i + 1) % len(groups)
		if len(groups[i]) == 0 {
			continue
		}
		name, delay, _ := m.pickTier(ctx, d, generation, i%finalTier, groups[i], budget, false)
		if delay < 0 || ctx.Err() != nil {
			return "", 0
		}
		if improves(delay) {
			confirmed := m.probe(ctx, d, generation, name, true)
			if improves(confirmed) {
				m.optimizationTier = 0
				return name, confirmed
			}
			return "", 0
		}
		budget -= len(groups[i])
		if budget <= 0 {
			break
		}
	}
	return "", 0
}

// Defer negative samples until another node has proven connectivity.
// A failing probe site or an offline WAN would otherwise poison every peer.
type failureKey struct{}
type pendingFailures struct {
	mu    sync.Mutex
	names []string
}

func (p *pendingFailures) add(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.names = append(p.names, name)
}
func (m *outletMonitor) finishChecks(generation uint64, p *pendingFailures, confirmed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation != m.generation.Load() {
		return
	}
	if !confirmed {
		m.status.Issue = "多个节点检测失败，当前出口已保留。请检查网络或检测站。"
		return
	}
	m.status.Issue = ""
	for _, name := range p.names {
		m.observe(name, 0)
	}
}
func (m *outletMonitor) observe(name string, delay int) {
	if h := m.historyFor(name); h != nil {
		h.results[h.next] = observation{time.Now().Unix(), delay}
		h.next = (h.next + 1) % len(h.results)
	}
}

func (a *App) updatePreferences(ctx context.Context, req server.OutletRequest) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cfg := a.store.Get()
	p := cfg.Proxy.Policy
	if req.Source != nil {
		i := core.SourceIndex(req.Name)
		if i < 0 {
			return errors.New("请选择订阅来源")
		}
		pref := *req.Source
		pref.Label = strings.TrimSpace(pref.Label)
		p.Sources[i] = pref
	} else {
		if len(req.Names) == 0 || len(req.Names) > 512 || (req.Disabled == nil && req.Region == nil) {
			return errors.New("请选择节点和操作")
		}
		s, err := a.drv.Selector(ctx)
		if err != nil {
			return errors.New("读取节点失败")
		}
		if p.Nodes == nil {
			p.Nodes = make(map[string]config.NodePreference)
		}
		for _, name := range req.Names {
			if !slices.Contains(s.All, name) || !eligible(name, config.OutletPolicy{}) {
				return errors.New("节点列表已更新，请刷新")
			}
			n := p.Nodes[name]
			if req.Region != nil {
				n.Region = strings.ToUpper(strings.TrimSpace(*req.Region))
			}
			if req.Disabled != nil {
				if *req.Disabled && name == s.Now {
					return errors.New("请先切换当前出口，再停用此节点")
				}
				if *req.Disabled {
					if deviceUses(cfg, name) {
						return errors.New("请先在联网设备中更换此节点对应的设备出口")
					}
					if customRuleUses(cfg, name) {
						return errors.New("请先在分流规则库中更换此节点对应的出口")
					}
					for _, r := range cfg.Proxy.Chains {
						if r.Front == name || r.Exit == name || r.Backup == name {
							return errors.New("请先解除代理链绑定")
						}
					}
				}
				n.Disabled = *req.Disabled
			}
			if n == (config.NodePreference{}) {
				delete(p.Nodes, name)
			} else {
				p.Nodes[name] = n
			}
		}
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := a.store.Update(func(c *config.Config) error { c.Proxy.Policy = p; return nil }); err != nil {
		return err
	}
	a.outlet.invalidate(len(core.Sources))
	if hasDeviceRoutes(cfg) && cfg.Proxy.Mode == "hybrid" {
		if _, err := a.syncDeviceRoutes(ctx, a.store.Get()); err != nil {
			return err
		}
	}
	a.syncCustomRuleGroups(ctx, a.store.Get())
	a.refreshRoutes(ctx)
	return nil
}
