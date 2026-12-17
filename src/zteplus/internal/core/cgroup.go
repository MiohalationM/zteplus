package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Cgroup is a single-layer cgroup v1 memory group.  Only the proxy core PID is
// attached; zteplus stays outside so a core OOM cannot take the UI down.
// Verified on 4B8 that memory.limit_in_bytes is enforced (rc=137 at 16 MiB).
type Cgroup struct {
	Root string // e.g. /sys/fs/cgroup/memory/zteplus-core
}

// NewCgroup returns a group rooted at root.  Empty root disables isolation.
func NewCgroup(root string) *Cgroup { return &Cgroup{Root: root} }

// Create makes the group and applies the hard memory limit in MiB.
func (c *Cgroup) Create(limitMB int) error {
	if c == nil || c.Root == "" {
		return nil
	}
	if limitMB <= 0 {
		limitMB = 128
	}
	if err := os.MkdirAll(c.Root, 0o755); err != nil {
		return fmt.Errorf("cgroup: mkdir: %w", err)
	}
	limit := int64(limitMB) * 1024 * 1024
	if err := writeSys(filepath.Join(c.Root, "memory.limit_in_bytes"), strconv.FormatInt(limit, 10)); err != nil {
		return fmt.Errorf("cgroup: limit: %w", err)
	}
	// Do not let the kernel use memsw beyond the same budget on kernels that
	// expose the file; failure is non-fatal.
	_ = writeSys(filepath.Join(c.Root, "memory.memsw.limit_in_bytes"), strconv.FormatInt(limit, 10))
	return nil
}

// Attach adds pid to the group.  It never touches zteplus's own PID.
func (c *Cgroup) Attach(pid int) error {
	if c == nil || c.Root == "" {
		return nil
	}
	if pid <= 0 {
		return fmt.Errorf("cgroup: invalid pid %d", pid)
	}
	return writeSys(filepath.Join(c.Root, "cgroup.procs"), strconv.Itoa(pid))
}

// Detach moves pid back to the parent group (best effort).  Writing a PID into
// <group>/cgroup.procs would re-attach it to the same group, so the parent
// file is the only correct destination.
func (c *Cgroup) Detach(pid int) {
	if c == nil || c.Root == "" || pid <= 0 {
		return
	}
	parent := filepath.Join(filepath.Dir(c.Root), "cgroup.procs")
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

// Remove deletes the group directory once it has no tasks left.  On a real
// sysfs cgroup rmdir fails while tasks remain, so the group is never destroyed
// out from under a live process.
func (c *Cgroup) Remove() error {
	if c == nil || c.Root == "" {
		return nil
	}
	if err := os.Remove(c.Root); err == nil || os.IsNotExist(err) {
		return nil
	}
	// A real cgroup v1 directory contains virtual files that cannot be
	// unlinked.  On a test filesystem they are ordinary files, so clean the
	// known names and retry.  On sysfs the removals fail harmlessly and rmdir
	// succeeds once the group has no tasks.
	for _, name := range []string{
		"cgroup.procs", "tasks", "memory.limit_in_bytes",
		"memory.memsw.limit_in_bytes", "memory.usage_in_bytes",
		"memory.max_usage_in_bytes", "memory.oom_control",
	} {
		_ = os.Remove(filepath.Join(c.Root, name))
	}
	err := os.Remove(c.Root)
	if os.IsNotExist(err) {
		return nil
	}
	return err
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
