package workflow

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHStartScriptsPreserveFactoryDevNodes(t *testing.T) {
	scripts := map[string]string{
		"ssh32StartScript":      ssh32StartScript,
		"ssh32StartScriptARM64": ssh32StartScriptARM64,
		"liteSSHStartScript":    liteSSHStartScript,
	}
	for name, body := range scripts {
		assertPOSIXShellSyntax(t, name, body)
		if !strings.Contains(body, "sync_dev_nodes()") {
			t.Errorf("%s missing sync_dev_nodes helper", name)
		}
		if !strings.Contains(body, `mount -t devtmpfs devtmpfs "$DEVTMP"`) {
			t.Errorf("%s must pre-populate singleton devtmpfs before mounting /dev", name)
		}
		if !strings.Contains(body, `mount -o bind / "$ORIGROOT"`) {
			t.Errorf("%s missing non-recursive bind-mount fallback for shadowed /dev", name)
		}
		if !strings.Contains(body, `/dev/boardcfg`) || !strings.Contains(body, `/dev/switch_dev`) {
			t.Errorf("%s missing /dev/boardcfg and /dev/switch_dev recovery sentinels", name)
		}
		// Extract only the sync_dev_nodes + devpts section and assert zero BusyBox v1.17.2 banned applets.
		start := strings.Index(body, "sync_dev_nodes()")
		end := strings.Index(body, `rmdir "$ORIGROOT"`)
		if start < 0 || end < start {
			t.Fatalf("%s: cannot locate devtmpfs block markers", name)
		}
		snippet := body[start : end+len(`rmdir "$ORIGROOT" 2>/dev/null`)]
		assertNoSR7011BannedApplets(t, name+"(devtmpfs)", snippet)
		if strings.Contains(snippet, "local ") {
			t.Errorf("%s(devtmpfs) uses non-POSIX 'local' keyword", name)
		}
	}
}

func TestSyncDevNodesShellHelperBehavior(t *testing.T) {
	start := strings.Index(ssh32StartScript, "sync_dev_nodes() (")
	if start < 0 {
		t.Fatal("sync_dev_nodes not found in ssh32StartScript")
	}
	endRel := strings.Index(ssh32StartScript[start:], "\n)\n")
	if endRel < 0 {
		t.Fatal("end of sync_dev_nodes not found")
	}
	fnDef := ssh32StartScript[start : start+endRel+2]

	root := t.TempDir()
	src := filepath.Join(root, "src")
	dst := filepath.Join(root, "dst")
	if err := os.MkdirAll(filepath.Join(src, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "pts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "subonly"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dst, "net"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Populate fake factory /dev entries.
	mustWrite := func(p, data string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(src, "boardcfg"), "factory-boardcfg")
	mustWrite(filepath.Join(src, "switch_dev"), "factory-switch")
	mustWrite(filepath.Join(src, "ptmx"), "factory-ptmx")
	mustWrite(filepath.Join(src, "pts", "0"), "should-skip-pts")
	mustWrite(filepath.Join(src, "net", "tun"), "factory-tun")
	mustWrite(filepath.Join(src, "net", "zte_extra"), "factory-net-extra")
	mustWrite(filepath.Join(src, "subonly", "chip0"), "factory-subonly")
	if err := os.Symlink("boardcfg", filepath.Join(src, "boardcfg_link")); err != nil {
		t.Fatal(err)
	}
	// Directory in src whose namesake in dst is a symlink must NOT be traversed.
	if err := os.MkdirAll(filepath.Join(src, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(filepath.Join(src, "fd", "0"), "factory-fd0")

	// Pre-populate devtmpfs dst entries that MUST NOT be overwritten.
	mustWrite(filepath.Join(dst, "ptmx"), "devtmpfs-ptmx")
	mustWrite(filepath.Join(dst, "net", "tun"), "devtmpfs-tun")
	if err := os.Symlink("/nonexistent-target", filepath.Join(dst, "fd")); err != nil {
		t.Fatal(err)
	}

	script := "#!/bin/sh\nset -e\n" + fnDef + "\nsync_dev_nodes \"$1\" \"$2\"\n"
	cmd := exec.Command("/bin/sh", "-c", script, "test", src, dst)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sync_dev_nodes failed: %v\noutput: %s", err, string(out))
	}

	// Missing static nodes & subdirs copied.
	for rel, want := range map[string]string{
		"boardcfg":      "factory-boardcfg",
		"switch_dev":    "factory-switch",
		"net/zte_extra": "factory-net-extra",
		"subonly/chip0": "factory-subonly",
	} {
		got, err := os.ReadFile(filepath.Join(dst, rel))
		if err != nil {
			t.Fatalf("expected %s to be copied: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", rel, string(got), want)
		}
	}
	// Existing devtmpfs entries preserved untouched.
	for rel, want := range map[string]string{
		"ptmx":    "devtmpfs-ptmx",
		"net/tun": "devtmpfs-tun",
	} {
		got, err := os.ReadFile(filepath.Join(dst, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("%s was overwritten: got %q, want %q", rel, string(got), want)
		}
	}
	// Symlink copied as symlink.
	linkTarget, err := os.Readlink(filepath.Join(dst, "boardcfg_link"))
	if err != nil || linkTarget != "boardcfg" {
		t.Errorf("boardcfg_link target = %q (err=%v), want boardcfg", linkTarget, err)
	}
	// Dangling symlink in dst preserved and not traversed.
	fdTarget, err := os.Readlink(filepath.Join(dst, "fd"))
	if err != nil || fdTarget != "/nonexistent-target" {
		t.Errorf("dst/fd symlink was clobbered: target=%q err=%v", fdTarget, err)
	}
	// pts skipped.
	if _, err := os.Lstat(filepath.Join(dst, "pts")); !os.IsNotExist(err) {
		t.Errorf("pts should be skipped, got err=%v", err)
	}
}
