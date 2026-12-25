package rpkg

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	MinScheduleInterval = 30 * time.Second
	MaxScheduleInterval = 7 * 24 * time.Hour
)

// Schedule represents either a fixed interval ("@every <dur>") or a standard
// 5-field cron expression ("min hour dom month dow").
type Schedule struct {
	raw      string
	interval time.Duration
	minute   uint64 // bits 0..59
	hour     uint32 // bits 0..23
	dom      uint32 // bits 1..31
	month    uint16 // bits 1..12
	dow      uint8  // bits 0..6 (0=Sunday)
	domWild  bool
	dowWild  bool
}

// ParseSchedule parses "@every <duration>" (30s..168h) or a 5-field cron expression.
func ParseSchedule(expr string) (*Schedule, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return nil, errors.New("rpkg: empty schedule")
	}
	if strings.HasPrefix(strings.ToLower(raw), "@every ") {
		durStr := strings.TrimSpace(raw[len("@every "):])
		d, err := time.ParseDuration(durStr)
		if err != nil {
			return nil, fmt.Errorf("rpkg: invalid @every schedule %q: %w", raw, err)
		}
		if d < MinScheduleInterval || d > MaxScheduleInterval {
			return nil, fmt.Errorf("rpkg: @every duration %v out of range (%v..%v)", d, MinScheduleInterval, MaxScheduleInterval)
		}
		return &Schedule{raw: raw, interval: d}, nil
	}
	fields := strings.Fields(raw)
	if len(fields) != 5 {
		return nil, fmt.Errorf("rpkg: schedule %q must be '@every <dur>' or 5-field cron", raw)
	}
	minMask, _, err := parseCronField(fields[0], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("rpkg: invalid cron minute %q: %w", fields[0], err)
	}
	hourMask, _, err := parseCronField(fields[1], 0, 23)
	if err != nil {
		return nil, fmt.Errorf("rpkg: invalid cron hour %q: %w", fields[1], err)
	}
	domMask, domWild, err := parseCronField(fields[2], 1, 31)
	if err != nil {
		return nil, fmt.Errorf("rpkg: invalid cron day-of-month %q: %w", fields[2], err)
	}
	monthMask, _, err := parseCronField(fields[3], 1, 12)
	if err != nil {
		return nil, fmt.Errorf("rpkg: invalid cron month %q: %w", fields[3], err)
	}
	dowMask, dowWild, err := parseCronField(fields[4], 0, 7)
	if err != nil {
		return nil, fmt.Errorf("rpkg: invalid cron day-of-week %q: %w", fields[4], err)
	}
	// Normalize Sunday=7 into bit 0.
	if dowMask&(1<<7) != 0 {
		dowMask |= 1 << 0
		dowMask &^= 1 << 7
	}
	return &Schedule{
		raw:     raw,
		minute:  minMask,
		hour:    uint32(hourMask),
		dom:     uint32(domMask),
		month:   uint16(monthMask),
		dow:     uint8(dowMask),
		domWild: domWild,
		dowWild: dowWild,
	}, nil
}

func parseCronField(field string, minVal, maxVal int) (uint64, bool, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return 0, false, errors.New("empty field")
	}
	wild := field == "*"
	var mask uint64
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false, errors.New("empty list item")
		}
		step := 1
		rangePart := part
		if base, stepStr, ok := strings.Cut(part, "/"); ok {
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > maxVal-minVal+1 {
				return 0, false, fmt.Errorf("invalid step %q", stepStr)
			}
			step = s
			rangePart = base
		}
		var lo, hi int
		switch {
		case rangePart == "*":
			lo, hi = minVal, maxVal
		case strings.Contains(rangePart, "-"):
			aStr, bStr, _ := strings.Cut(rangePart, "-")
			a, err1 := strconv.Atoi(aStr)
			b, err2 := strconv.Atoi(bStr)
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a > b {
				return 0, false, fmt.Errorf("invalid range %q", rangePart)
			}
			lo, hi = a, b
		default:
			v, err := strconv.Atoi(rangePart)
			if err != nil || v < minVal || v > maxVal {
				return 0, false, fmt.Errorf("invalid value %q", rangePart)
			}
			if strings.Contains(part, "/") {
				lo, hi = v, maxVal
			} else {
				lo, hi = v, v
			}
		}
		for v := lo; v <= hi; v += step {
			mask |= 1 << uint(v)
		}
	}
	if mask == 0 {
		return 0, false, errors.New("matches no values")
	}
	return mask, wild, nil
}

// Next returns the next activation strictly after t.
func (s *Schedule) Next(t time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	if s.interval > 0 {
		return t.Add(s.interval)
	}
	// Advance to the start of the next whole minute.
	cand := t.Truncate(time.Minute).Add(time.Minute)
	limit := cand.AddDate(5, 0, 0)
	const maxIterations = 5*366*24 + 4096
	for iter := 0; iter < maxIterations && !cand.After(limit); iter++ {
		prev := cand
		if s.month&(1<<uint(cand.Month())) == 0 {
			cand = advanceMonth(cand)
		} else if !s.matchDay(cand) {
			cand = advanceDay(cand)
		} else if s.hour&(1<<uint(cand.Hour())) == 0 {
			cand = advanceHour(cand)
		} else if s.minute&(1<<uint(cand.Minute())) == 0 {
			cand = cand.Add(time.Minute)
		} else {
			return cand
		}
		if !cand.After(prev) {
			return time.Time{}
		}
	}
	return time.Time{}
}

func advanceMonth(cand time.Time) time.Time {
	next := time.Date(cand.Year(), cand.Month()+1, 1, 0, 0, 0, 0, cand.Location())
	if !next.After(cand) {
		alt := cand.AddDate(0, 1, 0)
		next = time.Date(alt.Year(), alt.Month(), 1, 0, 0, 0, 0, cand.Location())
		for !next.After(cand) {
			next = next.Add(time.Minute)
		}
	}
	return next
}

func advanceDay(cand time.Time) time.Time {
	next := time.Date(cand.Year(), cand.Month(), cand.Day()+1, 0, 0, 0, 0, cand.Location())
	if !next.After(cand) {
		// Fallback across a DST spring-forward gap at midnight: step forward in elapsed time.
		minsToMidnight := 24*60 - (cand.Hour()*60 + cand.Minute())
		next = cand.Add(time.Duration(minsToMidnight) * time.Minute)
		next = time.Date(next.Year(), next.Month(), next.Day(), next.Hour(), next.Minute(), 0, 0, cand.Location())
		if !next.After(cand) {
			next = cand.Add(24 * time.Hour)
		}
	}
	return next
}

func advanceHour(cand time.Time) time.Time {
	next := time.Date(cand.Year(), cand.Month(), cand.Day(), cand.Hour()+1, 0, 0, 0, cand.Location())
	if !next.After(cand) {
		// Across a DST spring-forward gap (e.g. America/New_York 01:30 -> 02:00),
		// Go normalizes the nonexistent wall time back into 01:00. Advance in
		// elapsed time to reach the post-gap boundary cleanly (03:00 EDT).
		next = cand.Add(time.Duration(60-cand.Minute()) * time.Minute)
		next = time.Date(next.Year(), next.Month(), next.Day(), next.Hour(), next.Minute(), 0, 0, cand.Location())
		if !next.After(cand) {
			next = cand.Add(time.Hour)
		}
	}
	return next
}

func (s *Schedule) matchDay(t time.Time) bool {
	domMatch := s.dom&(1<<uint(t.Day())) != 0
	dowMatch := s.dow&(1<<uint(t.Weekday())) != 0
	if s.domWild && s.dowWild {
		return true
	}
	if s.domWild {
		return dowMatch
	}
	if s.dowWild {
		return domMatch
	}
	// Standard Vixie cron semantics: when both DOM and DOW are restricted, either matches.
	return domMatch || dowMatch
}

// ParseSemverCore parses a "X.Y.Z" (optional leading "v", optional "-pre"/"+meta")
// into three non-negative integers.
func ParseSemverCore(v string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	a, err1 := strconv.Atoi(parts[0])
	b, err2 := strconv.Atoi(parts[1])
	c, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || a < 0 || b < 0 || c < 0 {
		return 0, 0, 0, false
	}
	return a, b, c, true
}

// CompareSemver compares the X.Y.Z core of a and b, returning -1, 0, or +1.
func CompareSemver(a, b string) (int, bool) {
	a1, a2, a3, ok1 := ParseSemverCore(a)
	b1, b2, b3, ok2 := ParseSemverCore(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	if a1 != b1 {
		if a1 < b1 {
			return -1, true
		}
		return 1, true
	}
	if a2 != b2 {
		if a2 < b2 {
			return -1, true
		}
		return 1, true
	}
	if a3 != b3 {
		if a3 < b3 {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}

type semverFull struct {
	major, minor, patch int
	pre                 []string
}

func parseSemverFull(v string) (semverFull, bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	core, pre, hasPre := strings.Cut(s, "-")
	maj, min, pat, ok := ParseSemverCore(core)
	if !ok {
		return semverFull{}, false
	}
	out := semverFull{major: maj, minor: min, patch: pat}
	if hasPre {
		if pre == "" {
			return semverFull{}, false
		}
		parts := strings.Split(pre, ".")
		for _, p := range parts {
			if p == "" {
				return semverFull{}, false
			}
		}
		out.pre = parts
	}
	return out, true
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func comparePrerelease(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ai, bi := a[i], b[i]
		if ai == bi {
			continue
		}
		aNum, bNum := isASCIIDigits(ai), isASCIIDigits(bi)
		switch {
		case aNum && bNum:
			av, errA := strconv.ParseUint(ai, 10, 64)
			bv, errB := strconv.ParseUint(bi, 10, 64)
			if errA == nil && errB == nil {
				if av < bv {
					return -1
				}
				return 1
			}
			// Fallback for arbitrarily long numeric identifiers.
			if len(ai) != len(bi) {
				if len(ai) < len(bi) {
					return -1
				}
				return 1
			}
			if ai < bi {
				return -1
			}
			return 1
		case aNum:
			return -1
		case bNum:
			return 1
		default:
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func compareSemverFull(a, b string) (int, bool) {
	sa, okA := parseSemverFull(a)
	sb, okB := parseSemverFull(b)
	if !okA || !okB {
		return 0, false
	}
	if sa.major != sb.major {
		if sa.major < sb.major {
			return -1, true
		}
		return 1, true
	}
	if sa.minor != sb.minor {
		if sa.minor < sb.minor {
			return -1, true
		}
		return 1, true
	}
	if sa.patch != sb.patch {
		if sa.patch < sb.patch {
			return -1, true
		}
		return 1, true
	}
	return comparePrerelease(sa.pre, sb.pre), true
}

// HostVersionSatisfies reports whether hostVersion satisfies minVersion.
// An empty minVersion is always satisfied. Prerelease precedence follows SemVer:
// when major.minor.patch are equal, "2.1.0-rc1" does not satisfy "2.1.0", while
// "2.1.0" satisfies both "2.1.0-rc1" and "2.1.0".
func HostVersionSatisfies(hostVersion, minVersion string) bool {
	if strings.TrimSpace(minVersion) == "" {
		return true
	}
	cmp, ok := compareSemverFull(hostVersion, minVersion)
	return ok && cmp >= 0
}
