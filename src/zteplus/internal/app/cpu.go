package app

import (
	"bytes"
	"os"
	"runtime"
	"strconv"
	"strings"

	"zteplus/internal/model"
)

// Read the kernel's online mask independently of process affinity. In
// particular, runtime.NumCPU can reflect a restricted launcher at startup.
// This projection is read-only and never pins a thread or changes Go limits.
func cpuStatus() *model.CPUStatus {
	online, _ := os.ReadFile("/sys/devices/system/cpu/online")
	status, _ := os.ReadFile("/proc/self/status")
	return cpuProjection(online, status, runtime.GOMAXPROCS(0))
}

func cpuProjection(online, status []byte, maxProcs int) *model.CPUStatus {
	out := &model.CPUStatus{Online: kernelCPUList(online), MaxProcs: maxProcs}
	for len(status) > 0 {
		line, rest, _ := bytes.Cut(status, []byte("\n"))
		if value, ok := bytes.CutPrefix(line, []byte("Cpus_allowed_list:")); ok {
			out.HostAllowed = kernelCPUList(value)
			break
		}
		status = rest
	}
	return out
}

// Accept ordered, non-overlapping Linux list ranges. Missing or malformed
// probes stay unknown. Never project raw procfs text into the API.
func kernelCPUList(value []byte) string {
	value = bytes.TrimSpace(value)
	if len(value) == 0 || len(value) > 512 {
		return ""
	}
	text := string(value)
	last := -1
	for _, part := range strings.Split(text, ",") {
		first, end, hasRange := strings.Cut(part, "-")
		lo, err := strconv.Atoi(first)
		if err != nil || lo <= last || lo > 4095 || strconv.Itoa(lo) != first {
			return ""
		}
		last = lo
		if hasRange {
			hi, err := strconv.Atoi(end)
			if err != nil || hi <= lo || hi > 4095 || strconv.Itoa(hi) != end {
				return ""
			}
			last = hi
		}
	}
	return text
}
