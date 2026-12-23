//go:build linux

package core

import (
	"log"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// StartPinned temporarily pins the calling OS thread to cpu around start() so
// the forked child atomically inherits Cpus_allowed_list: <cpu> from its very
// first instruction (ensuring runtimes like Tokio compute single-core
// parallelism before spawning workers).  The thread's previous affinity mask
// (or all CPUs if reading the previous mask failed) is always restored before
// unlocking the OS thread.  An out-of-range/invalid CPU logs non-fatally and
// still invokes start().
func StartPinned(cpu int, start func() error) error {
	return runWithPinnedAffinity(
		cpu,
		runtime.LockOSThread,
		runtime.UnlockOSThread,
		func() ([16]uint64, error) { return getCPUAffinityMask(0) },
		func(m *[16]uint64) error { return setCPUAffinityMask(0, m) },
		log.Printf,
		start,
	)
}

func startPinned(cpu int, start func() error) error { return StartPinned(cpu, start) }

// PinCPU calls sched_setaffinity(2) directly on pid and every thread in
// /proc/<pid>/task, keeping the static binary free of golang.org/x/sys.
// On-device benchmarks measured a small, positive CPU1 pinning gain.
func PinCPU(pid, cpu int) error {
	if pid <= 0 || cpu < 0 || cpu > 1023 {
		return nil
	}
	var mask [16]uint64 // 1024 CPUs, far beyond the 2-core A53
	mask[cpu/64] |= uint64(1) << uint(cpu%64)

	firstErr := setCPUAffinityMask(pid, &mask)
	if firstErr == syscall.EINVAL {
		return firstErr
	}
	taskDir := "/proc/" + strconv.Itoa(pid) + "/task"
	appliedAny, err := convergeTaskAffinity(
		func() ([]string, error) { return readDirNames(taskDir) },
		func(tid int) error { return setCPUAffinityMask(tid, &mask) },
		func(err error) bool { return err == syscall.ESRCH },
		[]int{pid},
		3,
		firstErr,
		true,
	)
	if err == syscall.ESRCH && appliedAny {
		return nil
	}
	return err
}

// UnlockAllCPUs clears any inherited single-CPU affinity mask (for example
// stock pluginmgr launching plugins with Cpus_allowed_list: 0) on the calling
// thread and every existing thread in /proc/self/task using up to 3
// convergence passes so newly cloned Go M threads cannot escape with a stale
// mask.  Callers should also raise runtime.GOMAXPROCS to match OnlineCPUs /
// hwprofile.CPUCores when GOMAXPROCS is not explicitly pinned, because Go
// initializes GOMAXPROCS from the inherited affinity count at process startup.
func UnlockAllCPUs() error {
	mask := allCPUMask()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	firstErr := setCPUAffinityMask(0, &mask)
	var seed []int
	if selfTID := syscall.Gettid(); selfTID > 0 {
		seed = []int{selfTID}
	}
	_, err := convergeTaskAffinity(
		func() ([]string, error) { return readDirNames("/proc/self/task") },
		func(tid int) error { return setCPUAffinityMask(tid, &mask) },
		func(err error) bool { return err == syscall.ESRCH },
		seed,
		3,
		firstErr,
		false,
	)
	return err
}

// OnlineCPUs returns the number of online logical CPUs usable by the process
// independently of the startup-cached runtime.NumCPU() value.  It queries
// sched_getaffinity(0) first so container/cpuset restrictions are honored
// without requiring /sys, falling back to /sys/devices/system/cpu/online,
// /proc/cpuinfo, and finally runtime.NumCPU().
func OnlineCPUs() int {
	return onlineCPUsFromProbes(
		func() ([16]uint64, error) { return getCPUAffinityMask(0) },
		os.ReadFile,
		runtime.NumCPU,
	)
}

func getCPUAffinityMask(pid int) ([16]uint64, error) {
	var mask [16]uint64
	_, _, errno := syscall.RawSyscall6(
		syscall.SYS_SCHED_GETAFFINITY,
		uintptr(pid),
		unsafe.Sizeof(mask),
		uintptr(unsafe.Pointer(&mask[0])),
		0, 0, 0,
	)
	if errno != 0 {
		return mask, errno
	}
	return mask, nil
}

func setCPUAffinityMask(pid int, mask *[16]uint64) error {
	_, _, errno := syscall.RawSyscall6(
		syscall.SYS_SCHED_SETAFFINITY,
		uintptr(pid),
		unsafe.Sizeof(*mask),
		uintptr(unsafe.Pointer(&mask[0])),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func readDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}
