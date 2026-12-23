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
