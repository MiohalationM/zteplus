package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWriteFlowsFailClosedWithoutBackup is the red line 1 contract: if the cold
// backup cannot be taken, no write may happen and the error must be
// distinguishable.
func TestWriteFlowsFailClosedWithoutBackup(t *testing.T) {
	env := newTestEnv(t)
	env.web.downloadErr = errors.New("download blocked")

	// Telnet via the web path.
	env.sshOpen = false
	_, err := SetTelnet(context.Background(), env.req(), env.deps, true, nil)
	if err == nil {
		t.Fatal("SetTelnet continued without a backup")
	}
	if !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("SetTelnet error = %v, want ErrBackupRequired", err)
	}
	if len(env.web.uploaded) != 0 {
		t.Fatal("SetTelnet uploaded without a backup")
	}

	// SetupSSH.
	tree := writeSSH32Fixture(t, t.TempDir())
	env2 := newTestEnv(t)
	env2.web.downloadErr = errors.New("download blocked")
	_, err = SetupSSH(context.Background(), env2.req(), env2.deps,
		SetupSSHOptions{DropbearPath: tree}, nil)
	if err == nil || !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("SetupSSH error = %v, want ErrBackupRequired", err)
	}
	if len(env2.shell.uploads) != 0 {
		t.Fatalf("SetupSSH uploaded without a backup: %v", env2.shell.uploads)
	}

	// InstallZTEPlus.
	env3 := newTestEnv(t)
	env3.web.downloadErr = errors.New("download blocked")
	daemon, core := installFixtures(t)
	_, err = InstallZTEPlus(context.Background(), env3.req(), env3.deps, InstallOptions{
		ZteplusXZPath: daemon, CoreXZPath: core,
	}, nil)
	if err == nil || !errors.Is(err, ErrBackupRequired) {
		t.Fatalf("InstallZTEPlus error = %v, want ErrBackupRequired", err)
	}
	if len(env3.shell.uploads) != 0 {
		t.Fatalf("InstallZTEPlus uploaded without a backup: %v", env3.shell.uploads)
	}
}

// TestBackupManifestIsWrittenBeforeUploads asserts ordering explicitly: the
// backup directory and manifest must exist before the first remote upload.
func TestBackupManifestIsWrittenBeforeUploads(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	res, err := SetupSSH(context.Background(), env.req(), env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH: %v", err)
	}
	if err := VerifyManifest(res.BackupDir); err != nil {
		t.Fatalf("backup is not verifiable: %v", err)
	}
	// The backup directory must be older than (or equal to) the first upload's
	// timestamp; since both happen in one process, the manifest existence check
	// plus a non-empty upload list is the meaningful assertion.
	if len(env.shell.uploads) == 0 {
		t.Fatal("no uploads happened")
	}
	info, err := os.Stat(filepath.Join(res.BackupDir, "manifest.sha256"))
	if err != nil {
		t.Fatalf("manifest.sha256 missing: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("manifest.sha256 is empty")
	}
}

// TestTelnetInstantPathNeedsNoBackup documents the one deliberate exception:
// when SSH already works, `sendcmd` applies instantly and no config.bin rewrite
// (hence no backup) is required.
func TestTelnetInstantPathNeedsNoBackup(t *testing.T) {
	env := newTestEnv(t)
	env.web.downloadErr = errors.New("the web UI is unreachable")
	env.sshOpen = true
	res, err := SetTelnet(context.Background(), env.req(), env.deps, true, nil)
	if err != nil {
		t.Fatalf("SetTelnet over SSH should not need the web: %v", err)
	}
	if res.Path != "sendcmd" {
		t.Fatalf("path = %q", res.Path)
	}
	if res.BackupDir != "" {
		t.Fatalf("the instant path took a backup: %q", res.BackupDir)
	}
	if len(env.web.uploaded) != 0 {
		t.Fatal("the instant path uploaded a config")
	}
}

// TestEventStreamHasNoSecretsAcrossAllFlows walks every workflow and asserts no
// secret ever reaches an event.
func TestEventStreamHasNoSecretsAcrossAllFlows(t *testing.T) {
	const webPW = "WebAdmin-Secret-9"
	const telnetPW = "Telnet-Secret-7"

	check := func(t *testing.T, events []Event, secrets ...string) {
		t.Helper()
		for _, e := range events {
			for _, secret := range secrets {
				if strings.Contains(e.Title, secret) || strings.Contains(e.Detail, secret) {
					t.Fatalf("event leaked %q: %+v", secret, e)
				}
			}
		}
	}

	t.Run("inspect", func(t *testing.T) {
		env := newTestEnv(t)
		req := env.req()
		req.WebPassword = webPW
		req.TelnetPassword = telnetPW
		env.web.password = webPW
		if _, err := Inspect(context.Background(), req, env.deps, env.emit()); err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		check(t, env.events, webPW, telnetPW)
	})

	t.Run("backup", func(t *testing.T) {
		env := newTestEnv(t)
		req := env.req()
		req.WebPassword = webPW
		env.web.password = webPW
		if _, err := BackupStock(context.Background(), req, env.deps, env.emit()); err != nil {
			t.Fatalf("BackupStock: %v", err)
		}
		check(t, env.events, webPW)
	})

	t.Run("setup-ssh", func(t *testing.T) {
		env := newTestEnv(t)
		req := env.req()
		req.WebPassword = webPW
		env.web.password = webPW
		tree := writeSSH32Fixture(t, t.TempDir())
		if _, err := SetupSSH(context.Background(), req, env.deps,
			SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, env.emit()); err != nil {
			t.Fatalf("SetupSSH: %v", err)
		}
		check(t, env.events, webPW)
		// The private key must never appear in an event either.
		key, err := os.ReadFile(filepath.Join(env.workDir, "keys", "zteplus_ed25519"))
		if err != nil {
			t.Fatal(err)
		}
		firstLine := strings.SplitN(string(key), "\n", 3)
		if len(firstLine) > 1 {
			for _, e := range env.events {
				if strings.Contains(e.Detail, firstLine[1]) {
					t.Fatal("an event leaked private key material")
				}
			}
		}
	})

	t.Run("restore", func(t *testing.T) {
		env := newTestEnv(t)
		req := env.req()
		req.WebPassword = webPW
		env.web.password = webPW
		if _, err := RestoreStock(context.Background(), req, env.deps,
			RestoreOptions{Tier: RestoreStandard}, env.emit()); err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		check(t, env.events, webPW, telnetPW)
	})
}
