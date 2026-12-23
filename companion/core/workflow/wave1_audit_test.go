package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func TestWave1AuditRestoreIdentityAndManifestFirmwareGuards(t *testing.T) {
	sr7100Prof, _ := ztecfg.ProfileByID("be5100")
	sr7100XML := []byte(`<?xml version="1.0"?><DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE5100 / ZXSLC SR7100"/></Row></Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
</DB>`)
	blob, err := ztecfg.Encode(sr7100XML, sr7100Prof.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}

	writeBackup := func(dir, profileID, fw, host string) string {
		t.Helper()
		cfgPath := filepath.Join(dir, "config.bin")
		if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		sum, sz, err := FileDigest(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteManifest(dir, Manifest{
			SchemaVersion: 1, WebBinding: binding(sum, "web", "synthetic-board"),
			Host:      host,
			ProfileID: profileID,
			Firmware:  fw,
			Files:     []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
		}); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}

	t.Run("ssh_and_telnet_fallback_reject_boardtype_conflict_with_zero_side_effects", func(t *testing.T) {
		for _, mode := range []string{"ssh", "telnet_fallback"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				cfgPath := writeBackup(t.TempDir(), "be5100", "V1.0.0.4B8.8000", env.req().HostOrDefault())
				env.web.deviceInfo = WebDeviceInfo{Model: "", Firmware: "V1.0.0.4B8.8000", Serial: "synthetic-board"}
				env.shell.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "SR7310\n"}
				env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.4B8.8000\n"}
				env.sshOpen = mode == "ssh"
				env.telnetOK = mode == "telnet_fallback"
				if mode == "telnet_fallback" {
					env.setOpenPorts(map[int]bool{TelnetPort: true})
					env.web.configBlob = encodeTelnetEnabledConfig(t, "TelPass-1", "")
					env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) { return env.shell, nil }
				}

				req := env.req()
				req.ProfileID = "auto"
				_, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{
					Tier:                RestoreFull,
					ConfirmFull:         true,
					RestoreConfigBin:    true,
					ConfigBinPath:       cfgPath,
					AllowTelnetFallback: mode == "telnet_fallback",
				}, nil)
				if err == nil || !strings.Contains(err.Error(), "boardtype") {
					t.Fatalf("mode=%s err=%v, want boardtype conflict error", mode, err)
				}
				if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
					t.Fatalf("mode=%s had web side effects: uploads=%d reboots=%d", mode, len(env.web.uploaded), env.web.rebootWaited)
				}
				for _, cmd := range env.shell.seen {
					if strings.Contains(cmd, "rm -rf") || strings.Contains(cmd, "DB save") || strings.Contains(cmd, "DB delr") || strings.Contains(cmd, "stop.sh") {
						t.Fatalf("mode=%s ran mutating command on conflict: %s", mode, cmd)
					}
				}
			})
		}
	})

	t.Run("manifest_firmware_mismatch_rejected_before_any_mutation", func(t *testing.T) {
		env := newTestEnv(t)
		cfgPath := writeBackup(t.TempDir(), "be5100", "V1.0.0.4B8.8000", env.req().HostOrDefault())
		env.web.deviceInfo = WebDeviceInfo{Model: "BE5100", Firmware: "V1.0.0.5B1.8000"}
		env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.5B1.8000\n"}

		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    cfgPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "固件") {
			t.Fatalf("err=%v, want manifest firmware mismatch", err)
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 || len(env.shell.seen) != 0 {
			t.Fatalf("firmware mismatch had side effects: uploads=%d reboots=%d cmds=%v", len(env.web.uploaded), env.web.rebootWaited, env.shell.seen)
		}
	})

	t.Run("lite_branch_rejects_mismatched_boardtype_before_cleanup", func(t *testing.T) {
		env := newTestEnv(t)
		cfgPath := writeBackup(t.TempDir(), "be5100", "V1.0.0.4B8.8000", env.req().HostOrDefault())
		env.web.deviceInfo = WebDeviceInfo{Model: "", Firmware: "V1.0.0.4B8.8000", Serial: "synthetic-board"}
		env.shell.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "E1630\n"}
		env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.4B8.8000\n"}

		req := env.req()
		req.ProfileID = "auto"
		_, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    cfgPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "boardtype") {
			t.Fatalf("err=%v, want boardtype conflict on lite device", err)
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
			t.Fatalf("lite conflict had side effects: uploads=%d reboots=%d", len(env.web.uploaded), env.web.rebootWaited)
		}
	})
}

func TestWave1AuditBackupAutoModeConflictingIdentity(t *testing.T) {
	env := newTestEnv(t)
	sr7100Prof, _ := ztecfg.ProfileByID("be5100")
	// Web reports SR7100, XML DevInfo reports SR7310 (same Type-4 key family).
	conflictXML := []byte(`<?xml version="1.0"?><DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE6800 Pro+ / ZXSLC SR7310"/></Row></Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
</DB>`)
	blob, err := ztecfg.Encode(conflictXML, sr7100Prof.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	env.web.configBlob = blob
	env.web.deviceInfo = WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}

	req := env.req()
	req.ProfileID = "auto"
	_, err = BackupStock(context.Background(), req, env.deps, nil)
	if err == nil || !strings.Contains(err.Error(), "身份冲突") {
		t.Fatalf("err=%v, want auto-mode identity conflict", err)
	}
	if entries, rErr := os.ReadDir(filepath.Join(env.workDir, "backups")); rErr == nil && len(entries) != 0 {
		t.Fatalf("conflicting backup should not be persisted, got %d entries", len(entries))
	}
}

func TestWave1AuditSameIPHostSwapOwnershipAndSwitchSnapshot(t *testing.T) {
	localOwned := &installRecord{
		SchemaVersion:         1,
		Product:               "zteplus",
		Host:                  "192.168.5.1",
		ProfileID:             "sr7310",
		Firmware:              "V1.0.0.4B8.8000",
		SSHHostKeyFingerprint: "SHA256:old-router-fp",
		PreExistingSSH:        false,
	}
	// Missing remote records + different host fingerprint -> MUST protect SSH (unknown).
	own := resolveSSHOwnershipForIdentity(nil, localOwned, nil, "SHA256:new-router-fp", "be5100", "V1.0.0.4B8.8000")
	if own != sshOwnershipUnknown {
		t.Fatalf("ownership on swapped host = %q, want unknown", own)
	}
	if keep, _, _ := shouldKeepSSH(RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, own); !keep {
		t.Fatal("swapped host SSH must be protected by default")
	}
	// Missing host fingerprint -> MUST NOT claim owned.
	ownNoFP := resolveSSHOwnershipForIdentity(nil, localOwned, nil, "", "sr7310", "V1.0.0.4B8.8000")
	if ownNoFP != sshOwnershipUnknown {
		t.Fatalf("ownership with missing live fingerprint = %q, want unknown", ownNoFP)
	}
	// Exact fingerprint + profile + firmware match -> owned.
	ownMatch := resolveSSHOwnershipForIdentity(nil, localOwned, nil, "SHA256:old-router-fp", "sr7310", "V1.0.0.4B8.8000")
	if ownMatch != sshOwnershipOwned {
		t.Fatalf("ownership on matching identity = %q, want owned", ownMatch)
	}

	// Upgrade switch snapshots on disk are bound to host key + profile + firmware.
	wd := t.TempDir()
	_, err := saveLocalUpgradeSwitchesOriginalForIdentity(wd, "192.168.5.1", "SHA256:fp-A", "be5100", "V1.0.0.4B8.8000", map[string]string{
		"CloudServer.AutoUpgrade": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := readLocalUpgradeSwitchesFallbackForIdentity(wd, "192.168.5.1", "SHA256:fp-B", "be5100", "V1.0.0.4B8.8000"); len(got) != 0 {
		t.Fatalf("mismatched fingerprint reused switch snapshot: %+v", got)
	}
	if got := readLocalUpgradeSwitchesFallbackForIdentity(wd, "192.168.5.1", "SHA256:fp-A", "sr7310", "V1.0.0.4B8.8000"); len(got) != 0 {
		t.Fatalf("mismatched profile reused switch snapshot: %+v", got)
	}
	if got := readLocalUpgradeSwitchesFallbackForIdentity(wd, "192.168.5.1", "SHA256:fp-A", "be5100", "V1.0.0.4B8.8000"); got["CloudServer.AutoUpgrade"] != "1" {
		t.Fatalf("matching identity failed to load switch snapshot: %+v", got)
	}
}

func TestWave1AuditRescueFirmwareAndJournalRetentionOnSyncFailure(t *testing.T) {
	t.Run("rejects_mismatched_local_mirror_firmware", func(t *testing.T) {
		wd := t.TempDir()
		mirrorPath := localJournalMirrorPath(wd, "192.168.5.1")
		if err := os.MkdirAll(filepath.Dir(mirrorPath), 0o700); err != nil {
			t.Fatal(err)
		}
		j := StockTuningJournal{
			SchemaVersion: 1,
			ProfileID:     "be5100",
			Firmware:      "V1.0.0.7B4.8000",
			Baseline: map[string]StockTuningBaselineEntry{
				"csp:LEDCfg:0:Switch": {Kind: "csp_set", Table: "LEDCfg", Row: 0, Field: "Switch", OrigValue: "1"},
			},
		}
		raw, _ := json.Marshal(j)
		if err := os.WriteFile(mirrorPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		tr := newPWFakeTransport()
		var mutated bool
		tr.onRun = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion") {
				return "V1.0.0.4B8.8000\n", "", 0, nil
			}
			if strings.Contains(cmd, "DB set") || strings.Contains(cmd, "DB save") {
				mutated = true
			}
			if strings.Contains(cmd, "test -f") {
				return "", "", 1, nil
			}
			return "", "", 0, nil
		}
		deps := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }}
		_, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: wd, ProfileID: "be5100"}, deps, RollbackStockTuningOptions{}, nil)
		if err == nil || !strings.Contains(err.Error(), "跨固件") {
			t.Fatalf("err=%v, want cross-firmware rescue rejection", err)
		}
		if mutated {
			t.Fatal("mismatched local mirror mutated live router")
		}
	})

	t.Run("retains_local_mirror_when_remote_journal_sync_fails", func(t *testing.T) {
		for _, failMode := range []string{"df_error", "upload_error", "mv_error"} {
			t.Run(failMode, func(t *testing.T) {
				wd := t.TempDir()
				mirrorPath := localJournalMirrorPath(wd, "192.168.5.1")
				j := StockTuningJournal{
					SchemaVersion: 1,
					ProfileID:     "be5100",
					Firmware:      "V1.0.0.4B8.8000",
					Baseline: map[string]StockTuningBaselineEntry{
						"csp:LEDCfg:0:Switch": {Kind: "csp_set", Table: "LEDCfg", Row: 0, Field: "Switch", OrigValue: "1"},
					},
				}
				raw, _ := json.Marshal(j)
				tr := &uploadErrTransport{
					pwFakeTransport: newPWFakeTransport(),
					uploadErr:       nil,
				}
				if failMode == "upload_error" {
					tr.uploadErr = errors.New("synthetic upload failure")
				}
				tr.onRun = func(cmd string) (string, string, int, error) {
					switch {
					case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
						return "V1.0.0.4B8.8000\n", "", 0, nil
					case strings.Contains(cmd, "cat "+shellSingleQuote(StockTuningJournalPath)):
						return string(raw), "", 0, nil
					case strings.Contains(cmd, "df -k"):
						if failMode == "df_error" {
							return "", "df boom", 1, errors.New("df failed")
						}
						return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/mtdblock7 32768 10240 22528 31% /Plugin\n", "", 0, nil
					case strings.Contains(cmd, "mv -f") && strings.Contains(cmd, StockTuningJournalPath):
						if failMode == "mv_error" {
							return "", "ro fs", 1, nil
						}
					}
					return "ok\n", "", 0, nil
				}
				deps := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }}
				res, err := RollbackStockTuning(context.Background(), Request{Host: "192.168.5.1", WorkDir: wd, ProfileID: "be5100"}, deps, RollbackStockTuningOptions{}, nil)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(res.Warnings) == 0 {
					t.Fatalf("expected warning on %s, got none", failMode)
				}
				saved, rErr := os.ReadFile(mirrorPath)
				if rErr != nil {
					t.Fatalf("read mirror: %v", rErr)
				}
				var after StockTuningJournal
				if err := json.Unmarshal(saved, &after); err != nil {
					t.Fatal(err)
				}
				if len(after.Baseline) != 1 {
					t.Fatalf("local mirror baseline was cleared despite %s: %+v", failMode, after.Baseline)
				}
			})
		}
	})
}

type uploadErrTransport struct {
	*pwFakeTransport
	uploadErr error
}

func (u *uploadErrTransport) UploadBytes(ctx context.Context, path string, data []byte, perm uint32) error {
	if u.uploadErr != nil {
		return u.uploadErr
	}
	return u.pwFakeTransport.UploadBytes(ctx, path, data, perm)
}

type cancelAwareAuthTransport struct {
	mu           sync.Mutex
	files        map[string][]byte
	canceledIO   int
	failRestore  bool
	corruptRead  bool
	useBase64Lit bool
}

func (c *cancelAwareAuthTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if ctx.Err() != nil {
		c.mu.Lock()
		c.canceledIO++
		c.mu.Unlock()
		return "", "", 1, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.Contains(cmd, "test -f ") {
		for p := range c.files {
			if strings.Contains(cmd, shellQuote(p)) {
				return "yes\n", "", 0, nil
			}
		}
		return "no\n", "", 0, nil
	}
	if strings.Contains(cmd, "base64 -d") || strings.Contains(cmd, "> ") && strings.Contains(cmd, "authorized_keys") {
		if c.failRestore && strings.Contains(cmd, ".tmp") {
			return "", "disk full", 1, errors.New("disk full")
		}
	}
	return "", "", 0, nil
}

func (c *cancelAwareAuthTransport) UploadBytes(ctx context.Context, path string, data []byte, _ uint32) error {
	if ctx.Err() != nil {
		c.mu.Lock()
		c.canceledIO++
		c.mu.Unlock()
		return ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failRestore && bytes.Equal(data, []byte("ssh-ed25519 ORIG-KEY\n")) {
		return errors.New("restore write failed")
	}
	c.files[path] = append([]byte(nil), data...)
	return nil
}

func (c *cancelAwareAuthTransport) DownloadBytes(ctx context.Context, path string) ([]byte, error) {
	if ctx.Err() != nil {
		c.mu.Lock()
		c.canceledIO++
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.corruptRead {
		return []byte("corrupted"), nil
	}
	data, ok := c.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (c *cancelAwareAuthTransport) Close() error { return nil }

func TestWave1AuditThreePathCancelRollback(t *testing.T) {
	origKey := []byte("ssh-ed25519 ORIG-KEY\n")
	newKey := "ssh-ed25519 NEW-KEY"

	for _, tc := range []struct {
		name     string
		authPath string
		call     func(ctx context.Context, tr Transport, deps Deps, req Request) (Transport, error)
		useLite  bool
	}{
		{
			name:     "standard",
			authPath: SSH32Dir + "/dbd/authorized_keys",
			call: func(ctx context.Context, tr Transport, deps Deps, req Request) (Transport, error) {
				return trySSHFastPath(ctx, tr, deps, req, newKey)
			},
		},
		{
			name:     "qduu",
			authPath: SSH32Dir + "/dbd/authorized_keys",
			call: func(ctx context.Context, tr Transport, deps Deps, req Request) (Transport, error) {
				return tryQDUUSSHFastPath(ctx, tr, deps, req.HostOrDefault(), req, newKey)
			},
			useLite: true,
		},
		{
			name:     "lite",
			authPath: liteAuthorizedKeysPath,
			call: func(ctx context.Context, tr Transport, deps Deps, req Request) (Transport, error) {
				return tryLiteSSHFastPath(ctx, tr, deps, req, req.HostOrDefault(), newKey)
			},
			useLite: true,
		},
	} {
		t.Run(tc.name+"_restores_on_cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var tr Transport
			if tc.useLite {
				fs := newLiteFakeShell(5 * 1024)
				fs.files[tc.authPath] = append([]byte(nil), origKey...)
				tr = &cancelWrappingShell{inner: fs}
			} else {
				tr = &cancelAwareAuthTransport{files: map[string][]byte{tc.authPath: append([]byte(nil), origKey...)}}
			}

			deps := Deps{
				OpenSSH: func(context.Context, Request) (Transport, error) {
					cancel()
					return nil, context.Canceled
				},
				Sleep: func(context.Context, time.Duration) error { return nil },
			}
			_, err := tc.call(ctx, tr, deps, Request{Host: "192.168.5.1"})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err=%v, want context.Canceled", err)
			}
			switch x := tr.(type) {
			case *cancelAwareAuthTransport:
				if x.canceledIO != 0 {
					t.Fatalf("rollback issued %d calls on canceled ctx", x.canceledIO)
				}
				if !bytes.Equal(x.files[tc.authPath], origKey) {
					t.Fatalf("restored bytes=%q, want %q", x.files[tc.authPath], origKey)
				}
			case *cancelWrappingShell:
				if x.canceledIO != 0 {
					t.Fatalf("rollback issued %d calls on canceled ctx", x.canceledIO)
				}
				if !bytes.Equal(x.inner.files[tc.authPath], origKey) {
					t.Fatalf("restored bytes=%q, want %q", x.inner.files[tc.authPath], origKey)
				}
			}
		})

		t.Run(tc.name+"_surfaces_rollback_failure", func(t *testing.T) {
			tr := &cancelAwareAuthTransport{
				files:       map[string][]byte{tc.authPath: append([]byte(nil), origKey...)},
				failRestore: true,
			}
			err := restoreAuthorizedKeysWithDetachedCtx(context.Background(), tr, "192.168.5.1", tc.authPath, origKey, true, false)
			if err == nil || !strings.Contains(err.Error(), "恢复未确认") {
				t.Fatalf("err=%v, want explicit rollback failure", err)
			}
		})
	}
}

type cancelWrappingShell struct {
	inner      *liteFakeShell
	canceledIO int
}

func (w *cancelWrappingShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if ctx.Err() != nil {
		w.canceledIO++
		return "", "", 1, ctx.Err()
	}
	return w.inner.Run(ctx, cmd)
}
func (w *cancelWrappingShell) UploadBytes(ctx context.Context, path string, data []byte, perm uint32) error {
	if ctx.Err() != nil {
		w.canceledIO++
		return ctx.Err()
	}
	return w.inner.UploadBytes(ctx, path, data, perm)
}
func (w *cancelWrappingShell) DownloadBytes(ctx context.Context, path string) ([]byte, error) {
	if ctx.Err() != nil {
		w.canceledIO++
		return nil, ctx.Err()
	}
	return w.inner.DownloadBytes(ctx, path)
}
func (w *cancelWrappingShell) Close() error { return nil }

func TestWave1AuditDetectLANBridgeCIDR(t *testing.T) {
	cases := []struct {
		name      string
		ipOut     string
		ifOut     string
		host      string
		wantAddr  string
		wantCIDR  string
		wantDet   bool
		wantError bool
	}{
		{
			name:     "slash23_ip_addr",
			ipOut:    "5: br0    inet 192.168.5.1/23 brd 192.168.5.255 scope global br0\n",
			host:     "192.168.5.1",
			wantAddr: "192.168.5.1",
			wantCIDR: "192.168.4.0/23",
			wantDet:  true,
		},
		{
			name:     "slash24_ip_addr",
			ipOut:    "5: br0    inet 192.168.10.1/24 brd 192.168.10.255 scope global br0\n",
			host:     "192.168.10.1",
			wantAddr: "192.168.10.1",
			wantCIDR: "192.168.10.0/24",
			wantDet:  true,
		},
		{
			name:     "slash25_ifconfig",
			ifOut:    "br0       Link encap:Ethernet  HWaddr 00:00:00:00:00:00\n          inet addr:10.0.1.129  Bcast:10.0.1.255  Mask:255.255.255.128\n",
			host:     "10.0.1.129",
			wantAddr: "10.0.1.129",
			wantCIDR: "10.0.1.128/25",
			wantDet:  true,
		},
		{
			name:     "multi_addr_picks_matching_host",
			ipOut:    "5: br0    inet 192.168.5.1/24 scope global br0\n5: br0    inet 10.10.0.1/23 scope global br0\n",
			host:     "10.10.0.1",
			wantAddr: "10.10.0.1",
			wantCIDR: "10.10.0.0/23",
			wantDet:  true,
		},
		{
			name:      "multi_addr_ambiguous_fails",
			ipOut:     "5: br0    inet 192.168.5.1/24 scope global br0\n5: br0    inet 10.10.0.1/23 scope global br0\n",
			host:      "router.local",
			wantError: true,
		},
		{
			name:      "hostname_without_br0_fails",
			host:      "router.local",
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newPWFakeTransport()
			tr.onRun = func(cmd string) (string, string, int, error) {
				if strings.Contains(cmd, "ip -o -4 addr show dev br0") {
					return tc.ipOut, "", 0, nil
				}
				if strings.Contains(cmd, "ifconfig br0") {
					return tc.ifOut, "", 0, nil
				}
				return "", "", 0, nil
			}
			addr, cidr, det, err := detectLANBridgeCIDR(context.Background(), tr, tc.host)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got (%q, %q, %v)", addr, cidr, det)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if addr != tc.wantAddr || cidr != tc.wantCIDR || det != tc.wantDet {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", addr, cidr, det, tc.wantAddr, tc.wantCIDR, tc.wantDet)
			}
		})
	}
}

func TestWave1AuditRestorePlanResidualAndUnification(t *testing.T) {
	t.Run("residual_plugininfo_row_3_and_0", func(t *testing.T) {
		for _, rowNo := range []int{0, 3} {
			env := newTestEnv(t)
			env.shell.pluginRows = []PluginInfoRow{{
				Row:      rowNo,
				ID:       "zteplus",
				StartCMD: ExpectedStartCMD("zteplus"),
				Fields:   map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")},
			}}
			req := env.req()
			req.ProfileID = "be5100"
			ins, err := Inspect(context.Background(), req, env.deps, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !ins.ZTEPlus.PluginInfoKnown || ins.ZTEPlus.PluginInfoRow != rowNo {
				t.Fatalf("row=%d inspect mismatch: %+v", rowNo, ins.ZTEPlus)
			}
			plan := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard}, true)
			if plan.AlreadyClean || plan.Channel != "ssh" {
				t.Fatalf("row=%d plan reported AlreadyClean=%v Channel=%q, want false/ssh", rowNo, plan.AlreadyClean, plan.Channel)
			}
			if _, err := RestoreStock(context.Background(), req, env.deps, RestoreOptions{Tier: RestoreStandard}, nil); err != nil {
				t.Fatal(err)
			}
			if len(env.shell.pluginRows) != 0 {
				t.Fatalf("row=%d executor left %d rows", rowNo, len(env.shell.pluginRows))
			}
		}
	})

	t.Run("plugininfo_read_failure_never_reports_clean", func(t *testing.T) {
		ins := &InspectResult{
			WebOK:   true,
			SSH:     SSHSection{Open: true, Authenticated: true},
			ZTEPlus: PluginFact{PluginInfoRow: -1, PluginInfoReadFailed: true},
		}
		plan := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard}, true)
		if plan.AlreadyClean {
			t.Fatalf("PluginInfoReadFailed must not report AlreadyClean: %+v", plan)
		}
	})

	t.Run("qduu_and_lite_hooks_prevent_already_clean", func(t *testing.T) {
		qduuIns := &InspectResult{
			ProfileID: "sr7011",
			WebOK:     true,
			SSH:       SSHSection{Authenticated: false},
			Facts:     []SSHFact{{Name: "UU 自启钩子", Value: "zteplus"}},
			ZTEPlus:   PluginFact{PluginInfoRow: -1},
		}
		if p := PlanRestore(qduuIns, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true); p.AlreadyClean {
			t.Fatalf("QDUU hook present must not report AlreadyClean: %+v", p)
		}

		liteIns := &InspectResult{
			ProfileID:   "e2631",
			SupportTier: "lite_beta",
			WebOK:       true,
			Facts:       []SSHFact{{Name: "QDCfg.OwdptsplugindEnable", Value: "1"}},
			ZTEPlus:     PluginFact{PluginInfoRow: -1},
		}
		if p := PlanRestore(liteIns, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true); p.AlreadyClean {
			t.Fatalf("Lite hook present must not report AlreadyClean: %+v", p)
		}
	})
}

func TestWave1AuditLiteInstallPreBackupAndPostFloor(t *testing.T) {
	disableLiteEphemeralServer(t)

	sh := newLiteFakeShell(5 * 1024)
	sh.files[LiteBinaryXZ] = []byte("old-lite-xz")
	sh.files[LiteConfigPath] = []byte(`{"ok":true}`)

	daemonXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}, bytes.Repeat([]byte("L"), 1024)...)
	tmp := t.TempDir()
	daemonPath := filepath.Join(tmp, "zteplus-lite-arm5.xz")
	if err := os.WriteFile(daemonPath, daemonXZ, 0o600); err != nil {
		t.Fatal(err)
	}

	var cmds []string
	backupIdx, stopIdx := -1, -1
	tr := &liteHookTransport{
		inner: sh,
		onRun: func(cmd string) {
			cmds = append(cmds, cmd)
			if backupIdx < 0 && strings.Contains(cmd, "config.json.pending && sync") && strings.Contains(cmd, "mv") {
				backupIdx = len(cmds) - 1
			}
			if stopIdx < 0 && strings.Contains(cmd, "kill") && strings.Contains(cmd, "zteplus-lite") {
				stopIdx = len(cmds) - 1
			}
			if strings.Contains(cmd, "/bin/sh "+liteBinStartPath) {
				// Simulate /status dropping below floor after start.
				sh.mu.Lock()
				sh.statusFreeKB = 2 * 1024
				sh.mu.Unlock()
			}
		},
	}

	profile, _ := ztecfg.ProfileByID("e2631")
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	_, err := installZTEPlusLite(context.Background(), Request{Host: "192.168.5.1", WorkDir: t.TempDir(), ProfileID: "e2631"}, deps, InstallOptions{ZteplusXZPath: daemonPath}, profile, &BackupResult{Dir: t.TempDir()}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("expected ErrFlashFloor on post-install /status below floor, got %v", err)
	}
	if backupIdx < 0 || stopIdx < 0 || backupIdx <= stopIdx {
		t.Fatalf("persistent journal needs confirmed stop before moving originals: backupIdx=%d stopIdx=%d", backupIdx, stopIdx)
	}
	if !containsSubstring(cmds, liteUndoCmd) || string(sh.files[LiteBinaryXZ]) != "old-lite-xz" {
		t.Fatal("failed upgrade must restore original without copying it from volatile storage")
	}
}

type liteHookTransport struct {
	inner *liteFakeShell
	onRun func(cmd string)
}

func (l *liteHookTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if l.onRun != nil {
		l.onRun(cmd)
	}
	return l.inner.Run(ctx, cmd)
}
func (l *liteHookTransport) UploadBytes(ctx context.Context, path string, data []byte, perm uint32) error {
	return l.inner.UploadBytes(ctx, path, data, perm)
}
func (l *liteHookTransport) DownloadBytes(ctx context.Context, path string) ([]byte, error) {
	return l.inner.DownloadBytes(ctx, path)
}
func (l *liteHookTransport) Close() error { return nil }
