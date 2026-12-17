package app

import (
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

type healthMonitor struct {
	mu         sync.Mutex
	active     map[string]bool
	checked    int64
	overloaded bool
}

func (h *healthMonitor) busy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.overloaded || h.active["cpu_high"] || h.active["memory_low"]
}

func (h *healthMonitor) snapshot() (int64, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	codes := make([]string, 0, len(h.active))
	for code := range h.active {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return h.checked, codes
}

func (a *App) condition(code, message string, bad bool) {
	h := &a.health
	h.mu.Lock()
	if h.active == nil {
		h.active = make(map[string]bool)
	}
	changed := bad != h.active[code]
	if bad {
		h.active[code] = true
	} else {
		delete(h.active, code)
	}
	h.mu.Unlock()
	if !changed {
		return
	}
	level := "warn"
	if !bad {
		code += "_recovered"
		message = "已恢复 · " + message
		level = "info"
	}
	a.raiseAlert(model.Alert{Code: code, Level: level, Message: message})
}

// Reuse the 30-second reconcile tick and the in-memory 2-second sampler.
func (a *App) inspectHealth() {
	c := a.store.Get()
	window := a.Live(15)
	if len(window) == 15 {
		var cpu float64
		low := true
		for _, s := range window {
			cpu += s.CPUPercent
			low = low && s.MemAvailable > 0 && s.MemAvailable < 32<<20
		}
		available := window[len(window)-1].MemAvailable
		a.health.mu.Lock()
		a.health.overloaded = cpu > 70*15 || (available > 0 && available < 96<<20)
		a.health.mu.Unlock()
		a.condition("cpu_high", "30 秒平均 CPU 占用超过 85%", cpu > 85*15)
		a.condition("memory_low", "可用内存持续低于 32 MiB", low)
	}
	if free, err := util.FreeSpace(c.Plugins.Dir); err == nil {
		a.condition("plugin_low_space", "扩展存储区可用空间过低", free < c.Plugins.FlashFloorBytes)
	}
	dnsDown := (a.localDNSNeeded(c) && !a.sup.SafeMode() && !a.dns.Running()) ||
		(a.smartDNSNeeded(c) && (c.Proxy.Mode == model.ModeHybrid || c.Proxy.Mode == model.ModeTunOnly) && !a.sup.SafeMode() && a.smartDNS != nil && !a.smartDNS.Running())
	a.condition("dns_down", "本地 DNS 服务异常", dnsDown)
	for _, kind := range feedKinds {
		f := a.feedByKind(kind)
		f.statusMu.RLock()
		bad := f.status.Error != ""
		f.statusMu.RUnlock()
		message := "节点订阅更新失败"
		if strings.HasPrefix(kind, "adblock") {
			message = "过滤列表更新失败"
		}
		a.condition(kind+"_feed_error", message, bad)
	}
	proxy := c.Proxy.Mode != model.ModeBypass && !a.sup.SafeMode()
	a.condition("core_down", "代理核心未运行", proxy && !a.drv.Alive())
	if clock := a.clockStatus(); clock.Suspect {
		a.condition("clock_unsynced", clockUnsyncedMessage, true)
	} else {
		a.condition("clock_unsynced", clockUnsyncedMessage, false)
	}
	if c.Proxy.Automatic {
		st := a.outletStatus()
		a.condition("outlet_down", "自动出口连续检测失败", proxy && st.Automatic && st.Failures >= 2)
	} else {
		a.condition("outlet_down", "自动出口连续检测失败", false)
	}
	a.health.mu.Lock()
	a.health.checked = time.Now().Unix()
	a.health.mu.Unlock()
}
