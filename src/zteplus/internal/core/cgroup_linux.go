//go:build linux

package core

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// cgroupSuperMagic is Linux CGROUP_SUPER_MAGIC (0x27e0eb).
const cgroupSuperMagic int64 = 0x27e0eb

// MemoryCgroupMount returns the active cgroup v1 mount exposing the memory
// controller (dedicated or co-mounted), or "" when unavailable.
func MemoryCgroupMount() string {
	mounts, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return ""
	}
	return ResolveMemoryCgroupMount(mounts)
}

func verifyCgroupMemoryMount(root string) error {
	clean := filepath.Clean(root)
	probe := clean
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return fmt.Errorf("cgroup v1 memory mount not found for %s", clean)
		}
		probe = parent
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(probe, &st); err != nil {
		return fmt.Errorf("statfs %s: %w", probe, err)
	}
	if int64(st.Type) != cgroupSuperMagic {
		return fmt.Errorf("%s is not a cgroup v1 mount (fs magic=0x%x)", probe, uint64(st.Type))
	}
	mounts, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return fmt.Errorf("read /proc/mounts: %w", err)
	}
	if !parseProcMountsMemoryMount(mounts, probe) {
		return fmt.Errorf("cgroup v1 memory controller is not mounted at %s", probe)
	}
	return nil
}
