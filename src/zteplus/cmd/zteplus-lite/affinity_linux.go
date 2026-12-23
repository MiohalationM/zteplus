//go:build linux

package main

import (
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

const cpuMaskWords = 16 // 512 CPUs on 32-bit, 1024 CPUs on 64-bit

func unlockAllCPUs() (online, maxProcs int, unlocked bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var mask [cpuMaskWords]uintptr
	sysOnline := 0
	if b, err := os.ReadFile("/sys/devices/system/cpu/online"); err == nil {
		sysOnline = fillCPUMask(&mask, string(b))
	}
	if sysOnline == 0 {
		for i := range mask {
			mask[i] = ^uintptr(0)
		}
	}

	// Converge up to 3 rounds so threads spawned concurrently also get unlocked.
	seen := make(map[int]struct{}, 16)
	maskBytes := unsafe.Sizeof(mask)
	for round := 0; round < 3; round++ {
		if setThreadAffinity(0, &mask, maskBytes) {
			unlocked = true
		}
		newTID := false
		if f, err := os.Open("/proc/self/task"); err == nil {
			names, _ := f.Readdirnames(-1)
			_ = f.Close()
			for _, name := range names {
				tid, err := strconv.Atoi(name)
				if err != nil || tid <= 0 {
					continue
				}
				if _, ok := seen[tid]; !ok {
					seen[tid] = struct{}{}
					newTID = true
					if setThreadAffinity(tid, &mask, maskBytes) {
						unlocked = true
					}
				}
			}
		}
		if round > 0 && !newTID {
			break
		}
	}

	var cur [cpuMaskWords]uintptr
	if _, _, errno := syscall.RawSyscall6(
		syscall.SYS_SCHED_GETAFFINITY,
		0,
		unsafe.Sizeof(cur),
		uintptr(unsafe.Pointer(&cur)),
		0, 0, 0,
	); errno == 0 {
		online = countCPUMaskBits(cur[:])
	}
	if online == 0 {
		online = sysOnline
	}
	if online == 0 {
		online = runtime.NumCPU()
	}
	maxProcs = applyGOMAXPROCS(online)
	return online, maxProcs, unlocked
}

func setThreadAffinity(tid int, mask *[cpuMaskWords]uintptr, size uintptr) bool {
	_, _, errno := syscall.RawSyscall6(
		syscall.SYS_SCHED_SETAFFINITY,
		uintptr(tid),
		size,
		uintptr(unsafe.Pointer(mask)),
		0, 0, 0,
	)
	return errno == 0
}

func fillCPUMask(mask *[cpuMaskWords]uintptr, raw string) int {
	const bitsPerWord = int(unsafe.Sizeof(uintptr(0)) * 8)
	maxCPU := cpuMaskWords * bitsPerWord
	count := 0
	forEachCPUInList(raw, func(cpu int) {
		if cpu >= 0 && cpu < maxCPU {
			w := cpu / bitsPerWord
			bit := uintptr(1) << (cpu % bitsPerWord)
			if mask[w]&bit == 0 {
				mask[w] |= bit
				count++
			}
		}
	})
	return count
}

func countCPUMaskBits(words []uintptr) int {
	n := 0
	for _, w := range words {
		for w != 0 {
			w &= w - 1
			n++
		}
	}
	return n
}
