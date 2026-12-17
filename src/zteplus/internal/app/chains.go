package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/server"
)

type chainMonitor struct {
	scan    sync.Mutex
	mu      sync.Mutex
	routes  [4]server.RouteState
	passes  [4]int
	pending [4]string
	cursor  [4]int
}

func (m *chainMonitor) snapshot() [4]server.RouteState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.routes
}
func (m *chainMonitor) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes = [4]server.RouteState{}
	m.passes = [4]int{}
	m.pending = [4]string{}
}

func availableLeaf(all []string, name string, p config.OutletPolicy) bool {
	return !p.Nodes[name].Disabled && eligible(name, config.OutletPolicy{}) && slices.Contains(all, name)
}

func chainCandidates(all []string, r config.Chain, policy config.OutletPolicy) []string {
	if r.Front != "" {
		if availableLeaf(all, r.Front, policy) {
			return []string{r.Front}
		}
		return nil
	}
	var groups [dailySources][]string
	for _, name := range all {
		i, _ := core.SplitNode(name)
		if i == dailySources || name == r.Exit || name == r.Backup || !eligible(name, config.OutletPolicy{}) || policy.Nodes[name].Disabled || policy.Sources[i].Usage == "manual" {
			continue
		}
		if r.Region != "" && effectiveRegion(name, policy) != r.Region || r.Source != "" && core.Sources[i].Kind != r.Source {
			continue
		}
		rank := sourceRank(i, policy)
		groups[rank] = append(groups[rank], name)
	}
	return slices.Concat(groups[:]...)
}

// The scratch pair has no routing rules. Check both legs together before
// exposing a new combination to ordinary traffic. Caller holds modeMu.
func (a *App) probePair(ctx context.Context, front, exit string, alternate bool) int {
	tag := core.RouteName(-1)
	if a.drv.SelectGroup(ctx, tag+"-IN", front) != nil || a.drv.SelectGroup(ctx, tag+"-OUT", exit) != nil {
		return -1
	}
	return a.probeRoute(ctx, tag+"-PAIR", alternate)
}
func (a *App) probeRoute(ctx context.Context, name string, alternate bool) int {
	m := &a.outlet
	m.init.Do(func() { m.slots = make(chan struct{}, 3) })
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	case <-ctx.Done():
		return -1
	}
	return a.drv.NodeDelay(ctx, name, alternate)
}
func (a *App) testChain(ctx context.Context, r config.Chain, cfg config.Config) (int, error) {
	a.chains.scan.Lock()
	defer a.chains.scan.Unlock()
	if strings.TrimSpace(r.Label) == "" || len([]rune(r.Label)) > 32 || r.Exit == r.Front || r.Backup == r.Exit || r.Backup != "" && r.Backup == r.Front {
		return 0, errors.New("请填写名称并选择不同的中转和出口")
	}
	if a.health.busy() || a.sup.SafeMode() || a.customRules(cfg) {
		return 0, errors.New("当前负载或配置不支持测试路线")
	}
	s, err := a.drv.Selector(ctx)
	if err != nil || !availableLeaf(s.All, r.Exit, cfg.Proxy.Policy) || r.Backup != "" && !availableLeaf(s.All, r.Backup, cfg.Proxy.Policy) {
		return 0, errors.New("出口节点不可用")
	}
	candidates := chainCandidates(s.All, r, cfg.Proxy.Policy)
	if len(candidates) == 0 {
		return 0, errors.New("没有符合条件的中转节点")
	}
	for _, front := range candidates[:min(3, len(candidates))] {
		if delay := a.probePair(ctx, front, r.Exit, false); delay > 0 {
			return delay, nil
		}
	}
	return 0, errors.New("整条 TCP 路线未通过检测，请检查节点可达性及协议组合")
}

func (a *App) applyRoute(ctx context.Context, index int, next server.RouteState) error {
	tag := core.RouteName(index)
	// A removed provider member resolves to REJECT. Avoid a partially applied
	// path during two consecutive selector changes as well.
	if err := a.drv.SelectGroup(ctx, tag, "REJECT"); err != nil {
		return err
	}
	if next.Exit == "" {
		return nil
	}
	if err := a.drv.SelectGroup(ctx, tag+"-OUT", next.Exit); err != nil {
		return err
	}
	target := tag + "-OUT"
	if next.Front != "" {
		if err := a.drv.SelectGroup(ctx, tag+"-IN", next.Front); err != nil {
			return err
		}
		target = tag + "-PAIR"
	}
	return a.drv.SelectGroup(ctx, tag, target)
}

func (a *App) checkRoute(ctx context.Context, i int, r config.Chain, all []string, p config.OutletPolicy) {
	m := &a.chains
	current := m.snapshot()[i]
	candidates := chainCandidates(all, r, p)
	m.mu.Lock()
	limit := 3
	if r.Backup != "" {
		limit = 1
	}
	if m.passes[i] > 0 && m.pending[i] != "" {
		front, _, _ := strings.Cut(m.pending[i], "\x00")
		if slices.Contains(candidates, front) {
			candidates = append([]string{front}, slices.DeleteFunc(candidates, func(n string) bool { return n == front })...)
		}
	} else if current.Front != "" && slices.Contains(candidates, current.Front) {
		candidates = append([]string{current.Front}, slices.DeleteFunc(candidates, func(n string) bool { return n == current.Front })...)
	} else if len(candidates) > limit {
		start := m.cursor[i] % len(candidates)
		candidates = slices.Concat(candidates[start:], candidates[:start])
		m.cursor[i] += limit
	}
	m.mu.Unlock()
	next := server.RouteState{State: "等待出口恢复"}
	for _, exit := range []string{r.Exit, r.Backup} {
		if !availableLeaf(all, exit, p) {
			continue
		}
		for _, front := range candidates[:min(len(candidates), limit)] {
			delay := a.probePair(ctx, front, exit, false)
			if delay < 0 {
				return
			}
			if delay > 0 {
				next = server.RouteState{Front: front, Exit: exit, State: "双跳运行", Delay: delay}
				break
			}
		}
		if next.Exit == "" {
			delay := a.probeRoute(ctx, exit, true)
			if delay < 0 {
				return
			}
			if delay > 0 {
				next = server.RouteState{Exit: exit, State: "单跳运行", Delay: delay}
			}
		}
		if next.Exit != "" {
			if exit == r.Backup {
				next.State = "备用出口 · " + next.State
			}
			break
		}
	}
	if ctx.Err() != nil {
		return
	}
	if !m.ready(i, r, current, next, availableLeaf(all, current.Exit, p)) {
		return
	}
	if current.Exit != next.Exit || current.Front != next.Front || current.State == "" {
		if err := a.applyRoute(ctx, i, next); err != nil {
			next = server.RouteState{State: "路线更新失败"}
		}
	}
	m.mu.Lock()
	m.routes[i] = next
	m.mu.Unlock()
}

// Recovery is deliberately slower than failure. A different candidate or a
// failed check breaks the streak, even if the proposed exit stays the same.
func (m *chainMonitor) ready(i int, r config.Chain, current, next server.RouteState, canKeep bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	recoveredExit := current.Exit == r.Backup && next.Exit == r.Exit
	recoveredFront := current.Exit == next.Exit && current.Front == "" && next.Front != ""
	recovering := current.State == "等待出口恢复" && next.Exit != "" || canKeep && (recoveredExit || recoveredFront)
	if !recovering {
		m.passes[i] = 0
		return true
	}
	key := next.Front + "\x00" + next.Exit
	if m.pending[i] != key {
		m.passes[i] = 0
		m.pending[i] = key
	}
	m.passes[i]++
	if m.passes[i] < 3 {
		return false
	}
	m.passes[i] = 0
	return true
}

func (a *App) refreshRoutes(ctx context.Context) {
	a.refreshConfiguredRoutes(ctx, a.store.Get())
}
func (a *App) refreshConfiguredRoutes(ctx context.Context, cfg config.Config) {
	if cfg.Proxy.Chains == ([4]config.Chain{}) || !a.drv.Alive() || a.sup.SafeMode() {
		return
	}
	a.chains.scan.Lock()
	defer a.chains.scan.Unlock()
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return
	}
	running, err := os.ReadFile(a.drv.ConfigPath())
	if err != nil || !bytes.Equal(raw, running) {
		return
	}
	s, err := a.drv.Selector(ctx)
	if err != nil {
		return
	}
	for i, r := range cfg.Proxy.Chains {
		if r.Label == "" || s.Now != core.RouteName(i) && cfg.Proxy.Sites.Routes[i] == "" && !deviceUses(cfg, core.RouteName(i)) && !customRuleUses(cfg, core.RouteName(i)) {
			continue
		}
		probe, cancel := context.WithTimeout(ctx, 12*time.Second)
		a.checkRoute(probe, i, r, s.All, cfg.Proxy.Policy)
		cancel()
	}
}

// Release modeMu between routes so a slow remote cannot delay unrelated
// changes for the combined timeout of all four routes.
func (a *App) refreshBackground(ctx context.Context, cfg config.Config) {
	for i, r := range cfg.Proxy.Chains {
		if r.Label == "" {
			continue
		}
		if !a.modeMu.TryLock() {
			return
		}
		live := a.store.Get()
		if live.Proxy.Chains != cfg.Proxy.Chains || a.customRules(live) || a.sup.SafeMode() {
			a.modeMu.Unlock()
			return
		}
		s, err := a.drv.Selector(ctx)
		if err == nil && (s.Now == core.RouteName(i) || live.Proxy.Sites.Routes[i] != "" || deviceUses(live, core.RouteName(i)) || customRuleUses(live, core.RouteName(i))) {
			probe, cancel := context.WithTimeout(ctx, 12*time.Second)
			a.chains.scan.Lock()
			a.checkRoute(probe, i, r, s.All, live.Proxy.Policy)
			a.chains.scan.Unlock()
			cancel()
		}
		a.modeMu.Unlock()
	}
}

func (a *App) chainLoop(ctx context.Context) {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if !a.health.busy() {
			cfg := a.store.Get()
			if cfg.Proxy.Mode == "hybrid" && hasDeviceRoutes(cfg) {
				a.refreshDeviceRoutes(ctx, cfg)
			}
			if cfg.Proxy.Mode != "bypass" && hasCustomRuleGroups(cfg) {
				a.refreshCustomRuleGroups(ctx, cfg)
			}
			if cfg.Proxy.Chains != ([4]config.Chain{}) {
				a.refreshBackground(ctx, cfg)
			}
		}
		timer.Reset(time.Minute)
	}
}
