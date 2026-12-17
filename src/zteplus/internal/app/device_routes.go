package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
)

func hasDeviceRoutes(cfg config.Config) bool {
	for _, d := range cfg.Devices {
		if d.Route != "" {
			return true
		}
	}
	return false
}

func deviceUses(cfg config.Config, name string) bool {
	for _, d := range cfg.Devices {
		if d.Route == name {
			return true
		}
	}
	return false
}

// Assignments are stable across DHCP changes and unrelated policy edits.
func deviceSlot(cfg config.Config, mac, target string) (int, error) {
	if target == "" {
		return 0, nil
	}
	var used [5]bool
	for key, d := range cfg.Devices {
		if key == mac {
			continue
		}
		if d.Route == target {
			return d.RouteSlot, nil
		}
		used[d.RouteSlot] = true
	}
	for i := 1; i <= 4; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, errors.New("已使用四种独立出口，请选择现有出口或先解除一个绑定")
}

func (a *App) assignDeviceRoute(mac, target string) (int, error) {
	if target == "" {
		return 0, nil
	}
	cfg := a.store.Get()
	if cfg.Proxy.Mode != "hybrid" || cfg.Core.Driver != "meow-rs" || a.customRules(cfg) || a.sup.SafeMode() || !a.drv.Alive() {
		return 0, errors.New("请先切换至智能代理模式")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	group, err := a.drv.Selector(ctx)
	if err != nil {
		return 0, err
	}
	valid := availableLeaf(group.All, target, cfg.Proxy.Policy)
	if strings.HasPrefix(target, "region:") {
		valid = len(regionPeers(group.All, target, cfg.Proxy.Policy)) > 0
	}
	for i, r := range cfg.Proxy.Chains {
		if r.Label != "" && target == core.RouteName(i) {
			valid = true
		}
	}
	if !valid {
		return 0, errors.New("所选节点、地区或代理链不可用")
	}
	return deviceSlot(cfg, mac, target)
}

func regionPeers(all []string, target string, p config.OutletPolicy) []string {
	p.Regions = strings.TrimPrefix(target, "region:")
	p.Strict = true
	var groups [dailySources][]string
	for _, name := range all {
		if rank := tier(name, []string{p.Regions}, p); rank >= 0 && rank < dailySources {
			groups[rank] = append(groups[rank], name)
		}
	}
	return slices.Concat(groups[:]...)
}

func (a *App) deviceRegion(ctx context.Context, s core.Selector, target string, p config.OutletPolicy, slot int, check bool) string {
	return a.pickRegionNode(ctx, s, target, p, finalTier+slot, check)
}

func (a *App) pickRegionNode(ctx context.Context, s core.Selector, target string, p config.OutletPolicy, cursorIdx int, check bool) string {
	peers := regionPeers(s.All, target, p)
	if len(peers) == 0 {
		return "REJECT"
	}
	if slices.Contains(peers, s.Now) {
		if !check || a.probeRoute(ctx, s.Now, false) != 0 || a.probeRoute(ctx, s.Now, true) != 0 {
			return s.Now
		}
		peers = slices.DeleteFunc(peers, func(v string) bool { return v == s.Now })
	}
	if len(peers) == 0 || a.health.busy() {
		return "REJECT"
	}
	name, _, _ := a.outlet.pickTier(ctx, a.drv, a.outlet.generation.Load(), cursorIdx, peers, 3, false)
	if name != "" {
		return name
	}
	return "REJECT"
}

func deviceTargets(cfg config.Config) (targets [5]string) {
	for _, dev := range cfg.Devices {
		targets[dev.RouteSlot] = dev.Route
	}
	return targets
}

func (a *App) syncDeviceGroup(ctx context.Context, slot int, target string, policy config.OutletPolicy, probe bool) error {
	tag := core.DeviceGroup(slot)
	group, err := a.drv.Group(ctx, tag)
	if err != nil {
		return errors.New("无法读取设备专用通道")
	}
	if strings.HasPrefix(target, "region:") {
		target = a.deviceRegion(ctx, group, target, policy, slot, probe)
	}
	if !slices.Contains(group.All, target) || policy.Nodes[target].Disabled {
		target = "REJECT"
	}
	if group.Now == target {
		return nil
	}
	return a.drv.SelectGroup(ctx, tag, target)
}

func (a *App) syncDeviceRoutes(ctx context.Context, cfg config.Config) ([5]int, error) {
	ports, err := a.drv.DevicePorts(ctx)
	if err != nil {
		return ports, err
	}
	for slot, target := range deviceTargets(cfg) {
		if target == "" {
			continue
		}
		if ports[slot] == 0 {
			return ports, errors.New("设备专用端口未启动")
		}
		if err := a.syncDeviceGroup(ctx, slot, target, cfg.Proxy.Policy, false); err != nil {
			return ports, err
		}
	}
	return ports, nil
}

// Share a single region check between every device on the same outlet. Let
// foreground edits take the lock between probes, even on a slow network.
func (a *App) refreshDeviceRoutes(ctx context.Context, cfg config.Config) {
	for slot, target := range deviceTargets(cfg) {
		if target == "" {
			continue
		}
		if !a.modeMu.TryLock() {
			return
		}
		live := a.store.Get()
		if live.Proxy.Mode != "hybrid" || !a.drv.Alive() || a.sup.SafeMode() || a.customRules(live) {
			a.modeMu.Unlock()
			return
		}
		if deviceTargets(live)[slot] == target {
			probe, cancel := context.WithTimeout(ctx, 12*time.Second)
			_ = a.syncDeviceGroup(probe, slot, target, live.Proxy.Policy, true)
			cancel()
		}
		a.modeMu.Unlock()
	}
}
