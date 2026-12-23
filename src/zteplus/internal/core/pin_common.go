package core

import (
	"math/bits"
	"os"
	"strconv"
	"strings"

	"zteplus/internal/util"
)

func allCPUMask() [16]uint64 {
	var mask [16]uint64
	for i := range mask {
		mask[i] = ^uint64(0)
	}
	return mask
}

func countAffinityMaskBits(mask [16]uint64) int {
	n := 0
	for _, w := range mask {
		n += bits.OnesCount64(w)
	}
	return n
}

func parseTaskTID(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	tid, err := strconv.Atoi(name)
	if err != nil || tid <= 0 {
		return 0, false
	}
	return tid, true
}

func runWithPinnedAffinity(
	cpu int,
	lockThread func(),
	unlockThread func(),
	getMask func() ([16]uint64, error),
	setMask func(*[16]uint64) error,
	logf func(string, ...any),
	start func() error,
) error {
	if cpu < 0 {
		return start()
	}
	if cpu > 1023 {
		if logf != nil {
			logf("pin cpu %d out of range (0..1023); starting unpinned", cpu)
		}
		return start()
	}
	lockThread()
	defer unlockThread()

	prev, err := getMask()
	if err != nil {
		prev = allCPUMask()
	}
	var target [16]uint64
	target[cpu/64] |= uint64(1) << uint(cpu%64)
	if err := setMask(&target); err != nil {
		if logf != nil {
			logf("pin cpu %d failed (%v); starting unpinned", cpu, err)
		}
		return start()
	}
	defer func() {
		restore := prev
		_ = setMask(&restore)
	}()
	return start()
}

func convergeTaskAffinity(
	listTasks func() ([]string, error),
	applyTID func(int) error,
	isGone func(error) bool,
	seedTIDs []int,
	maxRounds int,
	firstErr error,
	ignoreNotExist bool,
) (bool, error) {
	seen := make(map[int]bool, len(seedTIDs)+8)
	for _, tid := range seedTIDs {
		if tid > 0 {
			seen[tid] = true
		}
	}
	appliedAny := false
	for round := 0; round < maxRounds; round++ {
		names, err := listTasks()
		if err != nil {
			if ignoreNotExist && os.IsNotExist(err) {
				return appliedAny, firstErr
			}
			if firstErr == nil {
				firstErr = err
			}
			return appliedAny, firstErr
		}
		newInRound := 0
		for _, name := range names {
			tid, ok := parseTaskTID(name)
			if !ok || seen[tid] {
				continue
			}
			seen[tid] = true
			newInRound++
			if err := applyTID(tid); err != nil {
				if isGone != nil && isGone(err) {
					continue
				}
				if firstErr == nil {
					firstErr = err
				}
			} else {
				appliedAny = true
			}
		}
		if newInRound == 0 {
			break
		}
	}
	return appliedAny, firstErr
}

func onlineCPUsFromProbes(
	getMask func() ([16]uint64, error),
	readFile func(string) ([]byte, error),
	fallback func() int,
) int {
	if getMask != nil {
		if m, err := getMask(); err == nil {
			if n := countAffinityMaskBits(m); n > 0 {
				return n
			}
		}
	}
	if readFile != nil {
		if b, err := readFile("/sys/devices/system/cpu/online"); err == nil {
			if n := util.ParseCPUOnlineList(string(b)); n > 0 {
				return n
			}
		}
		if b, err := readFile("/proc/cpuinfo"); err == nil {
			if n := util.ParseProcCPUInfoCount(string(b)); n > 0 {
				return n
			}
		}
	}
	if fallback != nil {
		return fallback()
	}
	return 1
}

// ProcessRSS reads VmRSS from /proc/<pid>/status on Linux (0 when unavailable).
func ProcessRSS(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
			if len(fields) >= 1 {
				kb, err := strconv.ParseUint(fields[0], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}
