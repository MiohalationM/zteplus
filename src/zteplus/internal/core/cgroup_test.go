package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupRejectsOrdinaryDirectoryInProductionMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-a-cgroup")
	cg := NewCgroup(dir)
	if err := cg.Create(64); err == nil {
		t.Fatal("expected production Cgroup.Create to reject ordinary temp dir")
	}
	if _, err := os.Stat(filepath.Join(dir, "memory.limit_in_bytes")); !os.IsNotExist(err) {
		t.Fatal("production Cgroup.Create must not write memory.limit_in_bytes into an ordinary dir")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cg.Attach(1234); err == nil {
		t.Fatal("expected production Cgroup.Attach to reject ordinary temp dir")
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); !os.IsNotExist(err) {
		t.Fatal("production Cgroup.Attach must not create cgroup.procs in an ordinary dir")
	}
}

func TestCgroupTestBackendAllowsTempDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fake-cg")
	cg := NewTestCgroup(dir)
	if err := cg.Create(32); err != nil {
		t.Fatalf("NewTestCgroup.Create: %v", err)
	}
	if err := cg.Attach(42); err != nil {
		t.Fatalf("NewTestCgroup.Attach: %v", err)
	}
	if err := cg.Remove(); err != nil {
		t.Fatalf("NewTestCgroup.Remove: %v", err)
	}
}

func TestParseProcMountsMemoryMount(t *testing.T) {
	mounts := []byte("" +
		"tmpfs /sys/fs/cgroup tmpfs ro,nosuid,nodev,noexec,mode=755 0 0\n" +
		"cgroup /sys/fs/cgroup/cpu cgroup rw,relatime,cpu 0 0\n" +
		"cgroup /sys/fs/cgroup/memory cgroup rw,relatime,memory 0 0\n" +
		"tmpfs /sys/fs/cgroup/memory/nested tmpfs rw,relatime 0 0\n")

	cases := []struct {
		path string
		want bool
	}{
		{"/sys/fs/cgroup", false},
		{"/sys/fs/cgroup/cpu/zteplus-plugins", false},
		{"/sys/fs/cgroup/memory", true},
		{"/sys/fs/cgroup/memory/zteplus-plugins", true},
		{"/sys/fs/cgroup/memory/nested/foo", false},
		{"/tmp/ordinary", false},
	}
	for _, tc := range cases {
		if got := parseProcMountsMemoryMount(mounts, tc.path); got != tc.want {
			t.Errorf("parseProcMountsMemoryMount(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestResolveMemoryCgroupMount(t *testing.T) {
	splitMounts := []byte("" +
		"tmpfs /sys/fs/cgroup tmpfs ro,nosuid,nodev,noexec,mode=755 0 0\n" +
		"cgroup /sys/fs/cgroup/cpu cgroup rw,relatime,cpu 0 0\n" +
		"cgroup /sys/fs/cgroup/memory cgroup rw,relatime,memory 0 0\n")
	if got := ResolveMemoryCgroupMount(splitMounts); got != "/sys/fs/cgroup/memory" {
		t.Fatalf("split mount = %q, want /sys/fs/cgroup/memory", got)
	}

	coMounts := []byte("" +
		"cgroup /sys/fs/cgroup cgroup rw,nosuid,nodev,noexec,relatime,cpuset,cpu,cpuacct,blkio,memory,devices,freezer,net_cls,pids,rdma 0 0\n")
	if got := ResolveMemoryCgroupMount(coMounts); got != "/sys/fs/cgroup" {
		t.Fatalf("unified co-mount = %q, want /sys/fs/cgroup", got)
	}

	noMemMounts := []byte("" +
		"cgroup /sys/fs/cgroup cgroup rw,nosuid,nodev,noexec,relatime,blkio,devices,freezer,net_cls,pids,rdma 0 0\n")
	if got := ResolveMemoryCgroupMount(noMemMounts); got != "" {
		t.Fatalf("no-memory mount = %q, want empty", got)
	}
}

func TestCgroupCreateInheritsEmptyCpuset(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "zteplus-plugins")
	leaf := filepath.Join(parent, "lan-speed")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate co-mounted cgroup v1 root with populated cpuset and empty child files.
	if err := os.WriteFile(filepath.Join(root, "cpuset.cpus"), []byte("0-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cpuset.mems"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{parent, leaf} {
		for _, f := range []string{"cpuset.cpus", "cpuset.mems"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	cg := NewTestCgroup(leaf)
	if err := cg.Create(32); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, dir := range []string{parent, leaf} {
		cpus, _ := os.ReadFile(filepath.Join(dir, "cpuset.cpus"))
		mems, _ := os.ReadFile(filepath.Join(dir, "cpuset.mems"))
		if string(cpus) != "0-1\n" || string(mems) != "0\n" {
			t.Fatalf("%s cpuset = (%q, %q), want (0-1, 0)", dir, string(cpus), string(mems))
		}
	}
}
