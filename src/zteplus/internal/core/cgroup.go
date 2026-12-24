package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Cgroup is a single-layer cgroup v1 memory group used to isolate optional
// plugin processes from the zteplus control plane.
// Verified on 4B8 that memory.limit_in_bytes is enforced (rc=137 at 16 MiB).
type Cgroup struct {
	Root         string // e.g. /sys/fs/cgroup/memory/zteplus-plugins
	AllowTempDir bool   // explicit opt-in for offline unit tests using temp dirs
}

// NewCgroup returns a production group rooted at root that verifies a real
// cgroup v1 memory mount and kernel-created control files before writing.
// Empty root disables isolation.
func NewCgroup(root string) *Cgroup { return &Cgroup{Root: root} }

// NewTestCgroup returns a group backed by an ordinary temporary directory.
// Only unit tests should call this; production code must use NewCgroup.
func NewTestCgroup(root string) *Cgroup { return &Cgroup{Root: root, AllowTempDir: true} }

// Create makes the group and applies the hard memory limit in MiB.
// In production mode (!AllowTempDir), it refuses to create files inside an
// ordinary directory or tmpfs that is not a mounted cgroup v1 memory hierarchy,
// and verifies that the kernel-created memory.limit_in_bytes control file
// already exists before writing and after readback.
func (c *Cgroup) Create(limitMB int) error {
	if c == nil || c.Root == "" {
		return nil
	}
	if limitMB <= 0 {
		limitMB = 128
	}
	if !c.AllowTempDir {
		if err := verifyCgroupMemoryMount(c.Root); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
	}
	if err := os.MkdirAll(c.Root, 0o755); err != nil {
		return fmt.Errorf("cgroup: mkdir: %w", err)
	}
	if err := inheritCpusetChain(c.Root, c.AllowTempDir); err != nil {
		return fmt.Errorf("cgroup: cpuset: %w", err)
	}
	limitPath := filepath.Join(c.Root, "memory.limit_in_bytes")
	if !c.AllowTempDir {
		if err := requireExistingControlFile(limitPath); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
	}
	limit := int64(limitMB) * 1024 * 1024
	if err := writeSys(limitPath, strconv.FormatInt(limit, 10)); err != nil {
		return fmt.Errorf("cgroup: limit: %w", err)
	}
	if !c.AllowTempDir {
		raw, err := os.ReadFile(limitPath)
		if err != nil {
			return fmt.Errorf("cgroup: readback limit: %w", err)
		}
		got, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || got <= 0 || got > limit {
			return fmt.Errorf("cgroup: memory.limit_in_bytes readback mismatch (got=%q want<=%d)", strings.TrimSpace(string(raw)), limit)
		}
	}
	// Do not let the kernel use memsw beyond the same budget on kernels that
	// expose the file; failure is non-fatal.
	memswPath := filepath.Join(c.Root, "memory.memsw.limit_in_bytes")
	if c.AllowTempDir || requireExistingControlFile(memswPath) == nil {
		_ = writeSys(memswPath, strconv.FormatInt(limit, 10))
	}
	return nil
}

// Attach adds pid to the group. It never touches zteplus's own PID.
// In production mode (!AllowTempDir), it verifies the cgroup v1 memory mount
// and requires cgroup.procs to already exist so it never creates a plain file.
func (c *Cgroup) Attach(pid int) error {
	if c == nil || c.Root == "" {
		return nil
	}
	if pid <= 0 {
		return fmt.Errorf("cgroup: invalid pid %d", pid)
	}
	procsPath := filepath.Join(c.Root, "cgroup.procs")
	if !c.AllowTempDir {
		if err := verifyCgroupMemoryMount(c.Root); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
		if err := requireExistingControlFile(procsPath); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
	}
	return writeSys(procsPath, strconv.Itoa(pid))
}

// Detach moves pid back to the parent group (best effort). Writing a PID into
// <group>/cgroup.procs would re-attach it to the same group, so the parent
// file is the only correct destination.
func (c *Cgroup) Detach(pid int) {
	if c == nil || c.Root == "" || pid <= 0 {
		return
	}
	parent := filepath.Join(filepath.Dir(c.Root), "cgroup.procs")
	if !c.AllowTempDir && requireExistingControlFile(parent) != nil {
		return
	}
	_ = writeSys(parent, strconv.Itoa(pid))
}

// Usage reads memory.usage_in_bytes and memory.max_usage_in_bytes.
func (c *Cgroup) Usage() (usage, peak uint64) {
	if c == nil || c.Root == "" {
		return 0, 0
	}
	usage = readUint(filepath.Join(c.Root, "memory.usage_in_bytes"))
	peak = readUint(filepath.Join(c.Root, "memory.max_usage_in_bytes"))
	return usage, peak
}

// OOMKill reads memory.oom_control (oom_kill count) if present.
func (c *Cgroup) OOMKill() uint64 {
	if c == nil || c.Root == "" {
		return 0
	}
	b, err := os.ReadFile(filepath.Join(c.Root, "memory.oom_control"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "oom_kill ") {
			n, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "oom_kill ")), 10, 64)
			return n
		}
	}
	return 0
}

// Remove deletes the group directory once it has no tasks left. On a real
// sysfs cgroup rmdir fails while tasks remain, so the group is never destroyed
// out from under a live process.
func (c *Cgroup) Remove() error {
	if c == nil || c.Root == "" {
		return nil
	}
	if err := os.Remove(c.Root); err == nil || os.IsNotExist(err) {
		return nil
	}
	if c.AllowTempDir {
		for _, name := range []string{
			"cgroup.procs", "tasks", "memory.limit_in_bytes",
			"memory.memsw.limit_in_bytes", "memory.usage_in_bytes",
			"memory.max_usage_in_bytes", "memory.oom_control",
		} {
			_ = os.Remove(filepath.Join(c.Root, name))
		}
	}
	err := os.Remove(c.Root)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func requireExistingControlFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("control file %s unavailable: %w", filepath.Base(path), err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("control file %s is not a regular file", filepath.Base(path))
	}
	return nil
}

// ResolveMemoryCgroupMount finds the active cgroup v1 mount exposing the memory
// controller from /proc/mounts content. It prefers a dedicated memory-only
// mount (e.g. /sys/fs/cgroup/memory) and falls back to a co-mounted v1
// hierarchy (e.g. /sys/fs/cgroup on OpenWrt kernels).
// Returns "" when no cgroup v1 memory controller is mounted.
func ResolveMemoryCgroupMount(mountsRaw []byte) string {
	var bestDedicated, bestShared string
	for _, line := range strings.Split(string(mountsRaw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "cgroup" {
			continue
		}
		opts := strings.Split(fields[3], ",")
		hasMemory := false
		hasOtherController := false
		for _, opt := range opts {
			switch opt {
			case "memory":
				hasMemory = true
			case "cpuset", "cpu", "cpuacct", "blkio", "devices", "freezer", "net_cls", "net_prio", "pids", "hugetlb", "perf_event", "rdma":
				hasOtherController = true
			}
		}
		if !hasMemory {
			continue
		}
		mnt := filepath.Clean(unescapeProcMountPath(fields[1]))
		if !hasOtherController {
			if bestDedicated == "" || mnt == "/sys/fs/cgroup/memory" {
				bestDedicated = mnt
			}
		} else if bestShared == "" {
			bestShared = mnt
		}
	}
	if bestDedicated != "" {
		return bestDedicated
	}
	return bestShared
}

// inheritCpusetChain populates empty cpuset.cpus and cpuset.mems top-down when
// the memory controller is co-mounted with cpuset (e.g. unified cgroup v1 mount
// with cgroup.clone_children=0). No-op on dedicated memory mounts.
func inheritCpusetChain(root string, allowTempDir bool) error {
	hasCpuset := func(dir string) bool {
		if allowTempDir {
			_, e1 := os.Stat(filepath.Join(dir, "cpuset.cpus"))
			_, e2 := os.Stat(filepath.Join(dir, "cpuset.mems"))
			return e1 == nil && e2 == nil
		}
		return requireExistingControlFile(filepath.Join(dir, "cpuset.cpus")) == nil &&
			requireExistingControlFile(filepath.Join(dir, "cpuset.mems")) == nil
	}
	clean := filepath.Clean(root)
	if !hasCpuset(clean) {
		return nil
	}
	readTrim := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	// Walk upward to find the nearest ancestor with non-empty cpuset.cpus & cpuset.mems.
	var chain []string
	cur := clean
	var srcCPUs, srcMems string
	for {
		cpus := readTrim(filepath.Join(cur, "cpuset.cpus"))
		mems := readTrim(filepath.Join(cur, "cpuset.mems"))
		if cpus != "" && mems != "" {
			srcCPUs, srcMems = cpus, mems
			break
		}
		chain = append(chain, cur)
		parent := filepath.Dir(cur)
		if parent == cur || !hasCpuset(parent) {
			break
		}
		cur = parent
	}
	if srcCPUs == "" || srcMems == "" {
		return nil
	}
	for i := len(chain) - 1; i >= 0; i-- {
		dir := chain[i]
		if readTrim(filepath.Join(dir, "cpuset.mems")) == "" {
			if err := writeSys(filepath.Join(dir, "cpuset.mems"), srcMems); err != nil {
				return err
			}
		}
		if readTrim(filepath.Join(dir, "cpuset.cpus")) == "" {
			if err := writeSys(filepath.Join(dir, "cpuset.cpus"), srcCPUs); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseProcMountsMemoryMount reports whether path lies inside a mounted cgroup
// v1 filesystem exposing the memory controller option.
func parseProcMountsMemoryMount(mountsRaw []byte, targetPath string) bool {
	clean := filepath.Clean(targetPath)
	bestLen := -1
	bestOK := false
	for _, line := range strings.Split(string(mountsRaw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mnt := filepath.Clean(unescapeProcMountPath(fields[1]))
		if clean != mnt && !strings.HasPrefix(clean, strings.TrimSuffix(mnt, "/")+"/") {
			continue
		}
		if len(mnt) <= bestLen {
			continue
		}
		bestLen = len(mnt)
		if fields[2] != "cgroup" {
			bestOK = false
			continue
		}
		hasMemory := false
		for _, opt := range strings.Split(fields[3], ",") {
			if opt == "memory" {
				hasMemory = true
				break
			}
		}
		bestOK = hasMemory
	}
	return bestOK
}

func unescapeProcMountPath(p string) string {
	if !strings.Contains(p, `\`) {
		return p
	}
	repl := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return repl.Replace(p)
}

func writeSys(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

func readUint(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}
