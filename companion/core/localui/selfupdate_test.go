package localui

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyToolSelfUpdateWindowsMacOSAndLinux(t *testing.T) {
	t.Run("windows_rename_aside_and_replace", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "ZTEPlus-Tool-windows-amd64.exe")
		orig := []byte("MZold-binary-content")
		if err := os.WriteFile(exe, orig, 0o644); err != nil {
			t.Fatal(err)
		}
		next := []byte("MZnew-binary-v1.1.0")
		got, err := ApplyToolSelfUpdate(exe, next, "ZTEPlus-Tool-windows-amd64.exe", "windows")
		if err != nil {
			t.Fatalf("ApplyToolSelfUpdate(windows): %v", err)
		}
		wantExe := filepath.Clean(exe)
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			wantExe = filepath.Clean(resolved)
		}
		if filepath.Clean(got) != wantExe && filepath.Clean(got) != filepath.Clean(exe) {
			t.Fatalf("got path %q, want %q", got, wantExe)
		}
		after, err := os.ReadFile(exe)
		if err != nil || !bytes.Equal(after, next) {
			t.Fatalf("replaced exe mismatch: got %q, err=%v", after, err)
		}
		old, err := os.ReadFile(exe + ".old")
		if err != nil || !bytes.Equal(old, orig) {
			t.Fatalf("expected .old backup of previous exe, got %q, err=%v", old, err)
		}
	})

	t.Run("macos_extract_from_launcher_zip_and_refresh_readme", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "zteplus-tool")
		readme := filepath.Join(dir, "使用说明.txt")
		if err := os.WriteFile(exe, []byte{0xcf, 0xfa, 0xed, 0xfe, 0x01}, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(readme, []byte("old readme"), 0o644); err != nil {
			t.Fatal(err)
		}

		macho := []byte{0xcf, 0xfa, 0xed, 0xfe, 0x02, 0x03, 0x04}
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		w1, _ := zw.Create("ZTEPlus-Tool-macOS/zteplus-tool")
		_, _ = w1.Write(macho)
		w2, _ := zw.Create("ZTEPlus-Tool-macOS/使用说明.txt")
		_, _ = w2.Write([]byte("new readme v1.1.0"))
		_ = zw.Close()

		if _, err := ApplyToolSelfUpdate(exe, zbuf.Bytes(), "ZTEPlus-Tool-darwin-arm64.zip", "darwin"); err != nil {
			t.Fatalf("ApplyToolSelfUpdate(darwin): %v", err)
		}
		after, err := os.ReadFile(exe)
		if err != nil || !bytes.Equal(after, macho) {
			t.Fatalf("macOS binary not updated: %x", after)
		}
		afterReadme, err := os.ReadFile(readme)
		if err != nil || string(afterReadme) != "new readme v1.1.0" {
			t.Fatalf("readme not refreshed: %q", afterReadme)
		}
	})

	t.Run("linux_atomic_elf_replace_and_rejects_bad_magic", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "ZTEPlus-Tool-linux-amd64")
		if err := os.WriteFile(exe, []byte{0x7f, 'E', 'L', 'F', 1}, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyToolSelfUpdate(exe, []byte("not-an-elf"), "ZTEPlus-Tool-linux-amd64", "linux"); err == nil {
			t.Fatalf("expected invalid ELF magic to be rejected")
		}
		next := []byte{0x7f, 'E', 'L', 'F', 2, 3, 4}
		if _, err := ApplyToolSelfUpdate(exe, next, "ZTEPlus-Tool-linux-amd64", "linux"); err != nil {
			t.Fatalf("ApplyToolSelfUpdate(linux): %v", err)
		}
		after, _ := os.ReadFile(exe)
		if !bytes.Equal(after, next) {
			t.Fatalf("linux binary not updated")
		}
	})

	t.Run("android_rejected_cleanly", func(t *testing.T) {
		if _, err := ApplyToolSelfUpdate("/data/app/x", []byte("MZ1234"), "x.apk", "android"); err == nil {
			t.Fatalf("expected android in-place self-update to be rejected")
		}
	})
}

func TestStageAndroidAPKUpdateAndCleanup(t *testing.T) {
	workDir := t.TempDir()

	// Reject non-ZIP / non-APK payloads.
	if _, err := StageAndroidAPKUpdate(workDir, []byte("<html>404</html>"), "bad.apk"); err == nil {
		t.Fatal("expected non-APK HTML payload to be rejected")
	}
	var noManifest bytes.Buffer
	zw := zip.NewWriter(&noManifest)
	w, _ := zw.Create("README.txt")
	_, _ = w.Write([]byte("not an apk"))
	_ = zw.Close()
	if _, err := StageAndroidAPKUpdate(workDir, noManifest.Bytes(), "no-manifest.apk"); err == nil {
		t.Fatal("expected ZIP without AndroidManifest.xml to be rejected")
	}

	// Build a minimal valid synthetic APK archive.
	var validAPK bytes.Buffer
	aw := zip.NewWriter(&validAPK)
	mw, _ := aw.Create("AndroidManifest.xml")
	_, _ = mw.Write([]byte("binary-manifest-placeholder"))
	_ = aw.Close()

	staged, err := StageAndroidAPKUpdate(workDir, validAPK.Bytes(), "../ZTEPlus-Tool-android-arm64.apk")
	if err != nil {
		t.Fatalf("StageAndroidAPKUpdate: %v", err)
	}
	wantPath := filepath.Join(workDir, "updates", "ZTEPlus-Tool-android-arm64.apk")
	if filepath.Clean(staged) != filepath.Clean(wantPath) {
		t.Fatalf("staged path = %q, want %q", staged, wantPath)
	}
	got, err := os.ReadFile(staged)
	if err != nil || !bytes.Equal(got, validAPK.Bytes()) {
		t.Fatalf("staged APK mismatch: err=%v len=%d", err, len(got))
	}

	CleanupStaleAndroidUpdateAPKs(workDir)
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("expected CleanupStaleAndroidUpdateAPKs to remove %s, err=%v", staged, err)
	}
}
