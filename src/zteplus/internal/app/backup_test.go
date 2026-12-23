package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func TestBackupRoundtrip(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	const mac = "02:00:00:00:00:01"
	if err := a.store.Update(func(c *config.Config) error {
		c.Devices = map[string]config.DeviceOverride{mac: {Role: model.RoleSmart, Alias: "TV", Known: true}}
		c.Adblock.Blacklist = []string{"manual.example.net"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.commitAd(2, &snapshot{Text: "ads.example.net"}, true, false); err != nil {
		t.Fatal(err)
	}
	req := server.BackupRequest{Action: "export", Password: "private test password"}
	file, err := a.Backup(ctx, req)
	if err != nil {
		t.Fatal("encrypted export", err)
	}
	req.Data = file.Data
	var plain json.RawMessage
	if err = req.Open(&plain); err != nil || bytes.Contains(plain, []byte(a.store.Get().Auth.HAToken)) {
		t.Fatal("backup scope", err)
	}
	b := newTestApp(t)
	old := b.store.Get()
	req.Action = "preview"
	bad := req
	bad.Password = "incorrect password"
	if _, err = b.Backup(ctx, bad); err == nil {
		t.Fatal("incorrect key accepted")
	}
	preview, err := b.Backup(ctx, req)
	if err != nil || preview.Devices != 1 || preview.Lists != 1 || preview.Rules != 1 || len(b.store.Get().Devices) != 0 {
		t.Fatal(preview, err)
	}
	req.Action = "restore"
	if _, err = b.Backup(ctx, req); err == nil {
		t.Fatal("missing confirmation accepted")
	}
	req.Confirm = preview.Confirm
	if _, err = b.Backup(ctx, req); err != nil {
		t.Fatal(err)
	}
	reopened, err := config.Open(b.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	cfg := reopened.Get()
	if cfg.Devices[mac].Alias != "TV" || cfg.Auth.HAToken != old.Auth.HAToken || cfg.RuntimeDir != old.RuntimeDir {
		t.Fatal("wrong settings after restart")
	}
	b.restoreFeeds(cfg)
	decision, err := b.lookupAd("ads.example.net")
	if err != nil || decision.Decision != "blocked" {
		t.Fatal("adblock feed not restored", decision, err)
	}
}

func TestInterruptedBackupRestore(t *testing.T) {
	a := newTestApp(t)
	dir := a.restoreDir()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j := restoreJournal{ID: "pending", Changed: true, Existed: true}
	raw, _ := json.Marshal(j)
	for file, data := range map[string][]byte{
		filepath.Join(dir, "journal"):     raw,
		filepath.Join(dir, "adblock.old"): []byte("original"),
		a.feedPath("adblock"):             []byte("replacement"),
	} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.recoverRestore(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(a.feedPath("adblock")); string(got) != "original" {
		t.Fatal("original file lost")
	}
}

func TestBackupZTEP0PlaintextAndShortPassword(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	plainRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: ""})
	if err != nil {
		t.Fatalf("plaintext export failed: %v", err)
	}
	if plainRes.Encrypted {
		t.Fatal("expected Encrypted=false for empty password export")
	}
	if !bytes.HasPrefix(plainRes.Data, []byte("ZTEP0")) || len(plainRes.Data) < 37 {
		t.Fatalf("expected ZTEP0 header, got prefix=%q len=%d", plainRes.Data[:min(5, len(plainRes.Data))], len(plainRes.Data))
	}

	var p1, p2 portableSettings
	if err := (server.BackupRequest{Data: plainRes.Data}).Open(&p1); err != nil {
		t.Fatalf("ZTEP0 open with empty password failed: %v", err)
	}
	if err := (server.BackupRequest{Data: plainRes.Data, Password: "ignored-password"}).Open(&p2); err != nil {
		t.Fatalf("ZTEP0 open with non-empty password failed: %v", err)
	}

	tampered := append([]byte(nil), plainRes.Data...)
	tampered[len(tampered)-1] ^= 0xff
	if err := (server.BackupRequest{Data: tampered}).Open(&p1); err == nil {
		t.Fatal("tampered ZTEP0 accepted")
	}
	if err := (server.BackupRequest{Data: plainRes.Data[:20]}).Open(&p1); err == nil {
		t.Fatal("truncated ZTEP0 accepted")
	}
	if err := (server.BackupRequest{Data: []byte("ZTEP9" + string(make([]byte, 64)))}).Open(&p1); err == nil {
		t.Fatal("unknown backup header accepted")
	}

	shortRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: "abc"})
	if err != nil {
		t.Fatalf("short password export failed: %v", err)
	}
	if !shortRes.Encrypted || !bytes.HasPrefix(shortRes.Data, []byte("ZTEP1")) {
		t.Fatalf("expected ZTEP1 encrypted export, got encrypted=%v", shortRes.Encrypted)
	}
	if err := (server.BackupRequest{Data: shortRes.Data, Password: ""}).Open(&p1); err == nil || err.Error() != "该备份已加密，请输入备份口令" {
		t.Fatalf("empty password on ZTEP1 err=%v want 该备份已加密，请输入备份口令", err)
	}
	if err := (server.BackupRequest{Data: shortRes.Data, Password: "abc"}).Open(&p1); err != nil {
		t.Fatalf("short password open failed: %v", err)
	}

	tooLong := string(bytes.Repeat([]byte("x"), 513))
	if _, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: tooLong}); err == nil || err.Error() != "备份口令不能超过 512 字节" {
		t.Fatalf("oversized password err=%v want 备份口令不能超过 512 字节", err)
	}
}
