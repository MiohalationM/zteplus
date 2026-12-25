package app

import (
	"fmt"
	"math"
	"sync"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
)

// The monitor samples every two seconds. A gap of more than three sampling
// periods invalidates the window. Never count multiple polls as recovery.
const (
	compactRecovery = 3
	compactMaxGap   = 6 * time.Second
)

// Only incremental costs belong here. Free already excludes pages in use.
// Optional resources are nil only when the task does not require that check.
type taskResource struct {
	free, reserved, peak, floor uint64
	known, unsupported          bool
}

type compactBudget struct {
	memory                    taskResource // free and known come from the newest traffic sample
	cgroup, tmpfs, persistent *taskResource
}

type taskDecision struct {
	state, reason string
	missing       uint64
}

func formatShortageBytes(b uint64) string {
	const (
		kib = 1 << 10
		mib = 1 << 20
	)
	switch {
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/mib)
	case b >= kib:
		return fmt.Sprintf("%.0f KiB", float64(b)/kib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (r taskResource) check(name string) taskDecision {
	if r.unsupported {
		return taskDecision{state: "blocked", reason: "缺少必要能力 · " + name}
	}
	if !r.known || (r.peak == 0 && r.floor == 0) || r.peak > math.MaxUint64-r.reserved || r.peak+r.reserved > math.MaxUint64-r.floor {
		return taskDecision{state: "unknown", reason: name + "预算无法核实"}
	}
	need := r.floor + r.peak + r.reserved
	if r.free < need {
		gap := need - r.free
		required := fmt.Sprintf("%d B", need)
		if need%(1<<20) == 0 {
			required = fmt.Sprintf("%d MiB", need>>20)
		}
		return taskDecision{state: "blocked", reason: fmt.Sprintf("%s还差 %s，需可用 %s", name, formatShortageBytes(gap), required), missing: gap}
	}
	return taskDecision{state: "allowed"}
}

func (b compactBudget) check(samples []model.TrafficSample, now time.Time) taskDecision {
	last := len(samples) - 1
	if last >= 0 {
		s := samples[last]
		age := now.Sub(s.Time)
		b.memory.known = age >= 0 && age <= compactMaxGap && !s.Time.IsZero() && s.MemTotal > 0 && s.MemAvailable <= s.MemTotal
		b.memory.free = s.MemAvailable
	} else {
		b.memory.known = false
	}
	// A known shortage still blocks if a *different* measurement is missing.
	var unknown taskDecision
	for _, row := range []struct {
		name string
		r    *taskResource
	}{{"整机内存", &b.memory}, {"cgroup 内存", b.cgroup}, {"tmpfs", b.tmpfs}, {"持久分区", b.persistent}} {
		if row.r == nil {
			continue
		}
		d := row.r.check(row.name)
		if d.state == "blocked" {
			return d
		}
		if d.state == "unknown" && unknown.state == "" {
			unknown = d
		}
	}
	if !b.memory.known {
		return taskDecision{state: "unknown", reason: "内存采样缺失或过期，等待新的有效采样"}
	}
	if unknown.state != "" {
		return unknown
	}
	if len(samples) < healthWindow {
		return taskDecision{state: "unknown", reason: "等待收满 15 次负载采样"}
	}
	// Recheck the latest rolling average and up to two previous windows.
	// This admits one waiting task after three consecutive healthy readings.
	for end := last; end >= healthWindow-1 && end > last-compactRecovery; end-- {
		var cpu float64
		for i := end; i > end-healthWindow; i-- {
			s := samples[i]
			if math.IsNaN(s.CPUPercent) || s.CPUPercent < 0 || s.CPUPercent > 100 || s.Time.IsZero() ||
				(i < last && (!s.Time.Before(samples[i+1].Time) || samples[i+1].Time.Sub(s.Time) > compactMaxGap)) {
				return taskDecision{state: "unknown", reason: "负载采样缺失或过期"}
			}
			cpu += s.CPUPercent
		}
		if cpu > busyCPU*healthWindow {
			return taskDecision{state: "deferred", reason: "CPU 繁忙，等待连续 3 次平均占用不超过 70%"}
		}
	}
	return taskDecision{state: "allowed"}
}

// Reserve one whole operation, including downloads and verification. There is
// no queue of goroutines or persistent work. The schedules retain a single due
// time each. Manual preview -> apply remains possible within a single sample.
type compactGate struct {
	mu       sync.Mutex
	running  bool
	lastAuto time.Time
	dnsRetry taskRetry // guarded by dnsAutoOpMu
}

func (g *compactGate) reserve(automatic bool, stamp time.Time) taskDecision {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running || (automatic && !stamp.After(g.lastAuto)) {
		return taskDecision{state: "deferred", reason: "等待其他后台任务结束并重新采样"}
	}
	g.running = true
	if automatic {
		g.lastAuto = stamp
	}
	return taskDecision{state: "allowed"}
}

func (g *compactGate) release() {
	g.mu.Lock()
	g.running = false
	g.mu.Unlock()
}

func (a *App) compactTier() bool { return a.hw.Tier == hwprofile.TierCompact }

// Compact (256 MiB, ~201 MiB MemTotal) routers like BE3600 Pro sit around
// 60–75 MiB MemAvailable when idle on the bench, but drop to ~20–25 MiB in
// real household use with Wi-Fi 7 clients and plugins. Use
// compactHeavyMemoryFloor (18 MiB, paired with compactMemoryLowFloor 16 MiB
// and serial GC-reclaimed adblock staging) instead of the 96 MiB floor
// calibrated for 512 MiB+ models.
func (a *App) checkCompactHeavy() (time.Time, string) {
	if !a.compactTier() {
		return time.Time{}, ""
	}
	window := a.Live(healthWindow + compactRecovery - 1)
	budget := compactBudget{memory: taskResource{floor: a.heavyMemoryFloor()}}
	if d := budget.check(window, a.now()); d.state != "allowed" {
		return time.Time{}, d.reason
	}
	if a.health.busy() {
		return time.Time{}, "等待下一轮健康检查确认负载已恢复"
	}
	return window[len(window)-1].Time, ""
}

func (a *App) beginHeavyTask(automatic bool) (func(), string) {
	if !a.compactTier() {
		if a.health.busy() {
			return nil, "路由器负载较高"
		}
		return func() {}, ""
	}
	stamp, reason := a.checkCompactHeavy()
	if reason != "" {
		return nil, reason
	}
	g := &a.health.compact
	if d := g.reserve(automatic, stamp); d.state != "allowed" {
		return nil, d.reason
	}
	return g.release, ""
}

// After three short retries, return to the user's normal refresh interval.
type taskRetry struct {
	count   int
	message string
}

func (r *taskRetry) next(reason string, retry, interval time.Duration) time.Duration {
	r.count++
	r.message = fmt.Sprintf("已延后 %d 次 · %s", r.count, reason)
	if r.count > 3 {
		r.count = 0
		r.message += "，下一常规周期再检查"
		return interval
	}
	r.message += fmt.Sprintf("，%d 分钟后再检查", int(retry/time.Minute))
	return retry
}
