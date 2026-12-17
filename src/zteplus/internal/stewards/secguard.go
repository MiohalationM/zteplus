package stewards

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/dataplane"
)

// CommandRunner runs the read-only sendcmd probes.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// SilentUpgrade is the 4B8 four-switch status.  The steward only ever reads
// these fields; it never writes CloudServer/TimeUpgrade/Upgrade.
type SilentUpgrade struct {
	Known            bool   `json:"known"`
	AutoUpgrade      int    `json:"auto_upgrade"`
	ScheduledUpgrade int    `json:"scheduled_upgrade"`
	TimerSwitch      int    `json:"timer_switch"`
	UpgradeUserCfgEn int    `json:"upgrade_user_cfg_en"`
	AllLocked        bool   `json:"all_locked"`
	ReadOnly         bool   `json:"read_only"`
	Error            string `json:"error,omitempty"`
}

// SecurityStatus is /api/v1/security/status.
type SecurityStatus struct {
	SecGuard       bool          `json:"sec_guard"`
	ProtectedPorts []int         `json:"protected_ports"`
	LanCIDR        string        `json:"lan_cidr"`
	SilentUpgrade  SilentUpgrade `json:"silent_upgrade"`
	LastCheck      time.Time     `json:"last_check"`
}

// GuardPlane is the narrow dataplane view needed by SecGuard.
type GuardPlane interface {
	EnsureSecGuard(ctx context.Context) error
	Check(ctx context.Context) dataplane.CheckResult
}

// SecGuard owns ZTEPLUS_SEC_GUARD plus the read-only firmware switch view.
type SecGuard struct {
	mu     sync.Mutex
	dp     GuardPlane
	runner CommandRunner
	lan    string
	now    func() time.Time
	last   SecurityStatus
}

// NewSecGuard creates the steward.  A nil plane reports the guard as absent
// instead of faking success.
func NewSecGuard(dp GuardPlane, runner CommandRunner, lanCIDR string, now func() time.Time) *SecGuard {
	if now == nil {
		now = time.Now
	}
	return &SecGuard{dp: dp, runner: runner, lan: lanCIDR, now: now}
}

// Ensure installs/repairs the guard without touching proxy rules.
func (s *SecGuard) Ensure(ctx context.Context) error {
	if s.dp == nil {
		return nil
	}
	return s.dp.EnsureSecGuard(ctx)
}

// Check refreshes SEC_GUARD presence and reads the four switch values.  It
// always forks the external probes, so callers polling a status page should
// prefer CheckCached.
func (s *SecGuard) Check(ctx context.Context) SecurityStatus {
	st := SecurityStatus{ProtectedPorts: []int{8085, 8086}, LanCIDR: s.lan, LastCheck: s.now()}
	if s.dp != nil {
		res := s.dp.Check(ctx)
		st.SecGuard = res.SecGuard
	}
	st.SilentUpgrade = s.readSwitches(ctx)
	s.mu.Lock()
	s.last = st
	s.mu.Unlock()
	return st
}

// CheckCached returns the previous snapshot while it is younger than maxAge,
// avoiding four subprocess forks per poll.  A non-positive maxAge always runs
// a fresh Check.
func (s *SecGuard) CheckCached(ctx context.Context, maxAge time.Duration) SecurityStatus {
	if maxAge > 0 {
		s.mu.Lock()
		last := s.last
		s.mu.Unlock()
		if !last.LastCheck.IsZero() && s.now().Sub(last.LastCheck) < maxAge {
			return last
		}
	}
	return s.Check(ctx)
}

// Last returns the last check.
func (s *SecGuard) Last() SecurityStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

const sendcmdBin = "sendcmd"

func (s *SecGuard) readSwitches(ctx context.Context) SilentUpgrade {
	out := SilentUpgrade{ReadOnly: true}
	if s.runner == nil {
		out.Error = "sendcmd runner unavailable"
		return out
	}
	fields := map[string]int{}
	tables := []string{"CloudServer", "TimeUpgrade", "Upgrade"}
	for _, table := range tables {
		stdout, stderr, err := s.runner.Run(ctx, sendcmdBin, "1", "DB", "p", table)
		if err != nil {
			out.Error = strings.TrimSpace(string(stderr))
			if out.Error == "" {
				out.Error = err.Error()
			}
			return out
		}
		for k, v := range parseDBFields(stdout) {
			fields[k] = v
		}
	}
	resolve := func(k string) (int, bool) {
		v, ok := fields[k]
		return v, ok
	}
	a, oka := resolve("AutoUpgrade")
	b, okb := resolve("ScheduledUpgrade")
	c, okc := resolve("TimerSwitch")
	d, okd := resolve("UpgradeUserCfgEn")
	if !oka || !okb || !okc || !okd {
		out.Error = "one or more upgrade switches missing"
		return out
	}
	out.Known = true
	out.AutoUpgrade, out.ScheduledUpgrade, out.TimerSwitch, out.UpgradeUserCfgEn = a, b, c, d
	out.AllLocked = a == 0 && b == 0 && c == 0 && d == 0
	return out
}

var dmNameRE = regexp.MustCompile(`<DM\s+name="([^"]+)"`)
var dmValRE = regexp.MustCompile(`(val|value)="([^"]*)"`)

// parseDBFields extracts only numeric <DM name=... val=...> fields.  Multiple
// DMs may share one line in the stock output.
func parseDBFields(b []byte) map[string]int {
	out := map[string]int{}
	for _, line := range strings.Split(string(b), "\n") {
		names := dmNameRE.FindAllStringSubmatch(line, -1)
		vals := dmValRE.FindAllStringSubmatch(line, -1)
		if len(names) == 0 || len(names) != len(vals) {
			continue
		}
		for i := range names {
			if n, err := strconv.Atoi(strings.TrimSpace(vals[i][2])); err == nil {
				out[names[i][1]] = n
			}
		}
	}
	return out
}

// ValidateGuardConfig rejects port lists that would silently disable the guard.
func ValidateGuardConfig(ports []int) error {
	if len(ports) == 0 {
		return fmt.Errorf("stewards: SEC_GUARD port list must not be empty")
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("stewards: invalid port %d", p)
		}
	}
	return nil
}
