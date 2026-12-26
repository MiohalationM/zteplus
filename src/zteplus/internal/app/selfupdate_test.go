package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

type fakeUpdateXZ struct{}

func (fakeUpdateXZ) Decompress(_ context.Context, src string, dst io.Writer) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	const magic = "XZFAKE"
	if len(b) < 18 || string(b[12:18]) != magic {
		return errors.New("invalid fake xz payload")
	}
	payload := b[18:]
	if bytes.HasPrefix(payload, []byte("BOMB")) {
		chunk := make([]byte, 32<<10)
		remaining := int64(maxSelfUpdateBinary + 2048)
		for remaining > 0 {
			n := int64(len(chunk))
			if remaining < n {
				n = remaining
			}
			if _, err := dst.Write(chunk[:n]); err != nil {
				return err
			}
			remaining -= n
		}
		return nil
	}
	_, err = dst.Write(payload)
	return err
}

func testStaticELF(machine uint16, dynamic bool) []byte {
	bin := make([]byte, 64+56+16)
	copy(bin[0:4], []byte{0x7f, 'E', 'L', 'F'})
	bin[4] = 2
	bin[5] = 1
	bin[6] = 1
	binary.LittleEndian.PutUint16(bin[16:18], 2) // ET_EXEC
	binary.LittleEndian.PutUint16(bin[18:20], machine)
	binary.LittleEndian.PutUint64(bin[32:40], 64)
	binary.LittleEndian.PutUint16(bin[54:56], 56)
	binary.LittleEndian.PutUint16(bin[56:58], 1)
	pt := uint32(1) // PT_LOAD
	if dynamic {
		pt = 3 // PT_INTERP
	}
	binary.LittleEndian.PutUint32(bin[64:68], pt)
	copy(bin[len(bin)-4:], []byte("TEST"))
	return bin
}

func testReleasePackage(payload []byte, flags byte) []byte {
	// XZ stream header: magic + flags bytes (CRC32 = byte7 low nibble 1).
	hdr := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, flags, 0, 0, 0, 0}
	out := append(hdr, []byte("XZFAKE")...)
	return append(out, payload...)
}

func testBinaryPackage(label string) ([]byte, []byte) {
	elf := append(testStaticELF(183, false), []byte(label)...)
	return testReleasePackage(elf, 0x01), elf
}

func newFeatureApp(t *testing.T, free *atomic.Int64, mutate func(*Options)) *App {
	t.Helper()
	if free == nil {
		free = &atomic.Int64{}
		free.Store(1 << 30)
	}
	dir := t.TempDir()
	opts := Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		BinDir:             filepath.Join(dir, "bin"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		UpdateDecompressor: fakeUpdateXZ{},
		FreeSpace: func(string) (int64, error) {
			return free.Load(), nil
		},
	}
	if mutate != nil {
		mutate(&opts)
	}
	a, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func seedUpdatePackage(t *testing.T, a *App, pkg []byte) string {
	t.Helper()
	if err := os.WriteFile(a.updatePackagePath(), pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := util.SHA256Hex(pkg)
	if err := os.WriteFile(a.updateSHAFile(), []byte(sum+"  zteplus.xz\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestSelfUpdatePreviewApplyConfirmRollback(t *testing.T) {
	newPkg, newELF := testBinaryPackage("-new")
	newSUM := util.SHA256Hex(newPkg)
	exePath := filepath.Join(t.TempDir(), "zteplus-running")
	if err := os.WriteFile(exePath, newELF, 0o755); err != nil {
		t.Fatal(err)
	}
	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateSelfExecutable = func() (string, error) { return exePath, nil }
	})
	oldPkg, _ := testBinaryPackage("-old")
	oldSUM := seedUpdatePackage(t, a, oldPkg)

	req := server.UpdatePreviewRequest{Action: "upload", Data: newPkg, Version: model.Version, Notes: "test notes"}
	preview, err := a.PreviewUpdate(t.Context(), req)
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if preview.Confirm == "" || preview.PackageSHA256 != newSUM || preview.BinarySHA256 != util.SHA256Hex(newELF) {
		t.Fatalf("preview=%+v", preview)
	}
	if preview.Signed || preview.SignatureState != "unsigned" {
		t.Fatalf("unexpected signature state: %+v", preview)
	}
	if preview.PluginFloorBytes != config.DefaultFlashFloorBytes || preview.PluginFreeAfter >= preview.PluginFreeBytes {
		t.Fatalf("space preview wrong: %+v", preview)
	}
	// Wrong confirm token is rejected without touching the package.
	if _, err := a.ApplyUpdate(t.Context(), "wrong-token"); err == nil {
		t.Fatal("bad confirm accepted")
	}
	res, err := a.ApplyUpdate(t.Context(), preview.Confirm)
	if err != nil || !res.OK || !res.Pending || !res.Restart {
		t.Fatalf("ApplyUpdate=%+v err=%v", res, err)
	}
	if res.State.TargetSHA256 != newSUM || res.State.TargetVersion != model.Version || !res.State.Pending {
		t.Fatalf("state=%+v", res.State)
	}
	gotPkg, _ := os.ReadFile(a.updatePackagePath())
	if !bytes.Equal(gotPkg, newPkg) {
		t.Fatal("new package not installed")
	}
	if readSidecarSHA(a.updateSHAFile()) != newSUM {
		t.Fatal("sha256 sidecar not updated")
	}
	gotPrev, _ := os.ReadFile(a.updateBackupPath())
	if !bytes.Equal(gotPrev, oldPkg) || readSidecarSHA(a.updateBackupSHAFile()) != oldSUM {
		t.Fatal(".prev backup mismatch")
	}
	nextBin, err := os.ReadFile(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next"))
	if err != nil || !bytes.Equal(nextBin, newELF) {
		t.Fatalf("zteplus.next mismatch err=%v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err == nil {
		t.Fatal("confirm token was not one-shot")
	}

	st := a.UpdateStatus()
	if !st.Pending || st.Backup == nil || !st.Backup.Exists || st.ReclaimableBytes == 0 || st.PackageSHA256 != newSUM {
		t.Fatalf("status=%+v", st)
	}
	if _, err := a.DeleteUpdateBackup(t.Context()); err == nil {
		t.Fatal("backup deleted while update pending")
	}
	confirmed, err := a.ConfirmUpdate(t.Context())
	if err != nil || confirmed.Pending || confirmed.State.ConfirmedAt == "" || confirmed.FreedBytes <= 0 {
		t.Fatalf("ConfirmUpdate=%+v err=%v", confirmed, err)
	}
	if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
		t.Fatal("ConfirmUpdate did not automatically reclaim backup files")
	}
	if st := a.UpdateStatus(); st.Backup != nil || st.ReclaimableBytes != 0 {
		t.Fatalf("status after confirm=%+v", st)
	}
	// DeleteUpdateBackup remains available for leftover backups (e.g. older builds).
	if err := os.WriteFile(a.updateBackupPath(), oldPkg, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.updateBackupSHAFile(), []byte(oldSUM+"  zteplus.xz.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	del, err := a.DeleteUpdateBackup(t.Context())
	if err != nil || del.FreedBytes <= 0 {
		t.Fatalf("DeleteUpdateBackup=%+v err=%v", del, err)
	}
	if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
		t.Fatal("backup files not removed")
	}
	if st := a.UpdateStatus(); st.Backup != nil || st.ReclaimableBytes != 0 {
		t.Fatalf("status after cleanup=%+v", st)
	}

	// Apply a second release, then roll back to the first.
	thirdPkg, thirdELF := testBinaryPackage("-third")
	_ = thirdELF
	preview2, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: thirdPkg, Version: "0.6.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview2.Confirm); err != nil {
		t.Fatal(err)
	}
	if readSidecarSHA(a.updateSHAFile()) != util.SHA256Hex(thirdPkg) {
		t.Fatal("second apply failed")
	}
	rb, err := a.RollbackUpdate(t.Context(), "回退测试")
	if err != nil || !rb.OK || rb.Pending || !rb.Restart {
		t.Fatalf("RollbackUpdate=%+v err=%v", rb, err)
	}
	if rb.State.LastRollbackReason != "回退测试" || rb.State.Pending {
		t.Fatalf("rollback state=%+v", rb.State)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, newPkg) {
		t.Fatal("rollback did not restore package")
	}
	if readSidecarSHA(a.updateSHAFile()) != newSUM {
		t.Fatal("rollback sha sidecar wrong")
	}
	rbBin, err := os.ReadFile(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next"))
	if err != nil || !bytes.Equal(rbBin, newELF) {
		t.Fatalf("rollback next binary mismatch err=%v", err)
	}
	// Corrupted rollback checksum must be refused.
	if err := os.WriteFile(a.updateBackupSHAFile(), []byte("deadbeef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RollbackUpdate(t.Context(), ""); err == nil {
		t.Fatal("corrupt backup checksum accepted")
	}
}

func TestSelfUpdateRejectsBadPackagesAndSpace(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	newApp := func() *App { return newFeatureApp(t, free, nil) }

	validPkg, _ := testBinaryPackage("-valid")
	cases := []struct {
		name  string
		build func(t *testing.T) []byte
		req   func([]byte) server.UpdatePreviewRequest
		want  string
	}{
		{
			name: "crc64 xz header rejected",
			build: func(t *testing.T) []byte {
				elf := testStaticELF(183, false)
				return testReleasePackage(elf, 0x04)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "CRC32",
		},
		{
			name: "non aarch64 ELF rejected",
			build: func(t *testing.T) []byte {
				return testReleasePackage(testStaticELF(62, false), 0x01)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "AArch64",
		},
		{
			name: "dynamic ELF rejected",
			build: func(t *testing.T) []byte {
				return testReleasePackage(testStaticELF(183, true), 0x01)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "PT_INTERP",
		},
		{
			name: "non ELF rejected",
			build: func(t *testing.T) []byte {
				return testReleasePackage([]byte("not an elf binary"), 0x01)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "ELF",
		},
		{
			name: "compression bomb rejected",
			build: func(t *testing.T) []byte {
				return testReleasePackage([]byte("BOMB"), 0x01)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "24 MiB",
		},
		{
			name: "package over 5 MiB rejected",
			build: func(t *testing.T) []byte {
				return bytes.Repeat([]byte{1}, maxSelfUpdatePackage+1)
			},
			req:  func(p []byte) server.UpdatePreviewRequest { return server.UpdatePreviewRequest{Data: p} },
			want: "5 MiB",
		},
		{
			name:  "expected sha mismatch rejected",
			build: func(t *testing.T) []byte { return validPkg },
			req: func(p []byte) server.UpdatePreviewRequest {
				return server.UpdatePreviewRequest{Data: p, SHA256: strings.Repeat("0", 64)}
			},
			want: "SHA-256",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newApp()
			_, err := a.PreviewUpdate(t.Context(), tc.req(tc.build(t)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want contains %q", err, tc.want)
			}
		})
	}

	t.Run("plugin floor rejected", func(t *testing.T) {
		a := newApp()
		free.Store(config.DefaultFlashFloorBytes - 1)
		defer free.Store(1 << 30)
		if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: validPkg}); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
			t.Fatalf("low flash err=%v", err)
		}
	})
	t.Run("1x peak space boundary checked", func(t *testing.T) {
		a := newApp()
		newPkg, _ := testSizedBinaryPackage("-new-3m", 3<<20)
		defer free.Store(1 << 30)

		// Fresh install (no existing package): 1 byte short of floor + 1x need must be rejected.
		freshNeed := updatePeakFlashBytes(int64(len(newPkg)), false)
		free.Store(config.DefaultFlashFloorBytes + freshNeed - 1)
		if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg}); err == nil || !strings.Contains(err.Error(), "闪存空间不足") || !strings.Contains(err.Error(), "MiB") {
			t.Fatalf("expected 1x peak space rejection with MiB, got err=%v", err)
		}
		free.Store(config.DefaultFlashFloorBytes + freshNeed)
		if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg}); err != nil {
			t.Fatalf("expected floor+1x need to succeed on fresh install, got err=%v", err)
		}

		// With an existing 3 MiB package:
		// - floor + dualNeed - 1 falls back to RAM-backed in-place swap.
		// - floor + dualNeed stays in dual-slot mode (never over-reserving 2x).
		oldPkg, _ := testSizedBinaryPackage("-existing-3m", 3<<20)
		seedUpdatePackage(t, a, oldPkg)
		dualNeed := updatePeakFlashBytes(int64(len(newPkg)), true)
		tightFree := config.DefaultFlashFloorBytes + dualNeed - 1
		free.Store(tightFree)
		pInPlace, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
		if err != nil {
			t.Fatalf("expected tight-flash in-place preview to succeed, got err=%v", err)
		}
		if wantAfter := tightFree + int64(len(oldPkg)) - int64(len(newPkg)); pInPlace.PluginFreeAfter != wantAfter {
			t.Fatalf("in-place PluginFreeAfter=%d want %d", pInPlace.PluginFreeAfter, wantAfter)
		}
		free.Store(config.DefaultFlashFloorBytes + dualNeed)
		pDual, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
		if err != nil {
			t.Fatalf("expected floor+1x need to succeed with existing 3MiB package, got err=%v", err)
		}
		if pDual.PluginFreeAfter != config.DefaultFlashFloorBytes {
			t.Fatalf("dual-slot PluginFreeAfter=%d want floor %d", pDual.PluginFreeAfter, config.DefaultFlashFloorBytes)
		}
	})
}

func TestSelfUpdateSignatureVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, _ := testBinaryPackage("-signed")
	sig := ed25519.Sign(priv, pkg)
	sigB64 := base64.StdEncoding.EncodeToString(sig)
	a := newFeatureApp(t, nil, nil)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Plugins.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sigB64, Version: "0.5.0"})
	if err != nil {
		t.Fatalf("signed preview: %v", err)
	}
	if !preview.Signed || preview.SignatureState != "verified" {
		t.Fatalf("signature status=%+v", preview)
	}
	// A bad signature is rejected.
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: base64.StdEncoding.EncodeToString(bad)}); err == nil {
		t.Fatal("invalid signature accepted")
	}
	// Signature without a configured public key is rejected (fail closed).
	b := newFeatureApp(t, nil, nil)
	if _, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sigB64}); err == nil {
		t.Fatal("signature accepted without key")
	}
	// Unsigned package still previews when a key is configured.
	p2, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
	if err != nil || p2.Signed || p2.SignatureState != "unsigned" {
		t.Fatalf("unsigned preview=%+v err=%v", p2, err)
	}
	// release_pubkey_path alias also works.
	if err := b.Store().Update(func(c *config.Config) error {
		c.Update.ReleasePubkeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if p3, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sigB64}); err != nil || !p3.Signed {
		t.Fatalf("alias key preview=%+v err=%v", p3, err)
	}
}

func TestSelfUpdateBuiltinReleasePublicKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origKey := BuiltinReleasePublicKey
	t.Cleanup(func() { BuiltinReleasePublicKey = origKey })

	pkg, _ := testBinaryPackage("-builtin-sig")
	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pkg))

	// 1. Default BuiltinReleasePublicKey is valid 32-byte Ed25519.
	if _, err := DecodeEd25519PublicKey(origKey); err != nil {
		t.Fatalf("default BuiltinReleasePublicKey invalid: %v", err)
	}

	// 2. When BuiltinReleasePublicKey matches, signature verifies without any key file on disk.
	BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(pub)
	a := newFeatureApp(t, nil, nil)
	p, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sigB64, Version: "0.5.0"})
	if err != nil || !p.Signed || p.SignatureState != "verified" {
		t.Fatalf("builtin key verify failed: preview=%+v err=%v", p, err)
	}

	// 3. When BuiltinReleasePublicKey is empty and no key file is set, fails closed.
	BuiltinReleasePublicKey = ""
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sigB64}); err == nil {
		t.Fatal("signature accepted with no builtin or configured key")
	}
}

func TestSelfUpdateEmbeddedBinarySignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origKey := BuiltinReleasePublicKey
	t.Cleanup(func() { BuiltinReleasePublicKey = origKey })
	BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(pub)

	rawELF := append(testStaticELF(183, false), []byte("-embedded")...)
	sig := ed25519.Sign(priv, rawELF)
	signedELF := make([]byte, 0, len(rawELF)+embeddedSigTrailerLen)
	signedELF = append(signedELF, rawELF...)
	signedELF = append(signedELF, embeddedSigMagic...)
	signedELF = append(signedELF, sig...)
	signedELF = append(signedELF, embeddedSigMagic...)

	signedPkg := testReleasePackage(signedELF, 0x01)
	a := newFeatureApp(t, nil, nil)

	// 1. Single-file upload with embedded signature verifies cleanly with no separate .sig input.
	p, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: signedPkg, Version: "0.5.1"})
	if err != nil || !p.Signed || p.SignatureState != "verified" {
		t.Fatalf("embedded signature preview failed: preview=%+v err=%v", p, err)
	}

	// 2. Tampering with any byte inside the signed binary fails closed.
	tampered := append([]byte(nil), signedPkg...)
	tampered[len(tampered)-embeddedSigTrailerLen-1] ^= 0x01
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: tampered}); err == nil {
		t.Fatal("tampered embedded signature was accepted")
	}

	// 3. Wrong key fails closed.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(otherPub)
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: signedPkg}); err == nil {
		t.Fatal("embedded signature verified against wrong public key")
	}

	// 4. Plain unsigned ELF still previews as unsigned without error.
	unsignedPkg := testReleasePackage(rawELF, 0x01)
	pUnsigned, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: unsignedPkg})
	if err != nil || pUnsigned.Signed || pUnsigned.SignatureState != "unsigned" {
		t.Fatalf("unsigned preview failed: preview=%+v err=%v", pUnsigned, err)
	}
}

func TestSelfUpdateManifestCheckAndFetch(t *testing.T) {
	// Production URL validator rejects non-HTTPS and private/loopback literals.
	a := newFeatureApp(t, nil, nil)
	if _, err := a.CheckUpdate(t.Context(), "http://example.com/release.json"); err == nil {
		t.Fatal("http manifest URL accepted")
	}
	if _, err := a.CheckUpdate(t.Context(), "https://127.0.0.1:4443/release.json"); err == nil {
		t.Fatal("loopback manifest URL accepted by default validator")
	}

	newPkg, newELF := testBinaryPackage("-online")
	newSUM := util.SHA256Hex(newPkg)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, newPkg))
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	_ = os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/release.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(server.UpdateManifest{
			Version: "9.9.9", Build: "test", PublishedAt: "2026-12-15T00:00:00Z",
			Notes: "online release", URL: srv.URL + "/pkg.xz", SHA256: newSUM,
			Size: int64(len(newPkg)), Signature: sig,
		})
	})
	mux.HandleFunc("/bad.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"9.9.9","url":"` + srv.URL + `/pkg.xz","sha256":"zz","size":1}`))
	})
	mux.HandleFunc("/pkg.xz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newPkg)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/pkg.xz", http.StatusFound)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	b := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if !strings.HasPrefix(raw, "https://") {
				return errors.New("https required")
			}
			return nil
		}
	})
	if err := b.Store().Update(func(c *config.Config) error {
		c.Update.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check, err := b.CheckUpdate(t.Context(), srv.URL+"/release.json")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !check.HasUpdate || check.Comparison <= 0 || check.LatestVersion != "9.9.9" || check.Notes != "online release" {
		t.Fatalf("check=%+v", check)
	}
	if st := b.UpdateStatus(); st.LastCheck == nil || st.LastCheck.SHA256 != newSUM || st.Pending {
		t.Fatalf("status after check=%+v", st)
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := b.CheckUpdate(canceled, srv.URL+"/release.json"); err == nil {
		t.Fatal("canceled check succeeded")
	}
	if st := b.UpdateStatus(); st.LastCheckError != "" || st.LastCheck == nil || st.LastCheck.SHA256 != newSUM {
		t.Fatalf("cancellation damaged previous check: %+v", st)
	}
	if _, err := b.CheckUpdate(t.Context(), srv.URL+"/bad.json"); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	if _, err := b.CheckUpdate(t.Context(), srv.URL+"/redirect"); err == nil {
		t.Fatal("redirect manifest accepted")
	}

	// Fetch preview from the manifest, verify signature and apply.
	preview, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Action: "fetch", ManifestURL: srv.URL + "/release.json"})
	if err != nil {
		t.Fatalf("fetch preview: %v", err)
	}
	if preview.PackageSHA256 != newSUM || preview.Version != "9.9.9" || !preview.Signed || preview.BinarySize != int64(len(newELF)) {
		t.Fatalf("fetch preview=%+v", preview)
	}
	if _, err := b.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("apply fetched: %v", err)
	}
	if got, _ := os.ReadFile(b.updatePackagePath()); !bytes.Equal(got, newPkg) {
		t.Fatal("fetched package not applied")
	}

	// Direct package URL requires an expected SHA-256.
	c := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if !strings.HasPrefix(raw, "https://") {
				return errors.New("https required")
			}
			return nil
		}
	})
	if _, err := c.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Action: "fetch", URL: srv.URL + "/pkg.xz"}); err == nil {
		t.Fatal("direct URL without sha accepted")
	}
	if p, err := c.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "fetch", URL: srv.URL + "/pkg.xz", SHA256: newSUM, Version: "9.9.9",
	}); err != nil || p.PackageSHA256 != newSUM {
		t.Fatalf("direct URL preview=%+v err=%v", p, err)
	}
}

func TestSelfUpdateAutoConfirmTimer(t *testing.T) {
	pkg, elf := testBinaryPackage("-auto")
	runningBin := filepath.Join(t.TempDir(), "running-zteplus")
	if err := os.WriteFile(runningBin, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateConfirmDelay = 25 * time.Millisecond
		o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
		o.UpdateHealthCheck = func(context.Context) error { return nil }
	})
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatal(err)
	}
	if !a.UpdatePending() {
		t.Fatal("expected UpdatePending() == true after ApplyUpdate")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.maybeStartUpdateConfirm(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := a.UpdateStatus()
		if !st.Pending && !a.UpdatePending() && st.State.ConfirmedAt != "" {
			if st.State.BootAttempts == 0 {
				t.Fatal("boot_attempts not recorded")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pending update was not auto-confirmed: pendingFlag=%v status=%+v", a.UpdatePending(), a.UpdateStatus())
}

func TestSelfUpdateSemverAndXZFlagByte6(t *testing.T) {
	if compareReleaseVersions("0.4.13", "0.4.9") <= 0 {
		t.Fatal("expected 0.4.13 > 0.4.9")
	}
	if compareReleaseVersions("0.4.13", "0.4.13-rc3") <= 0 {
		t.Fatal("expected 0.4.13 > 0.4.13-rc3")
	}
	if compareReleaseVersions("0.4.12", "0.4.13-rc3") >= 0 {
		t.Fatal("expected 0.4.12 < 0.4.13-rc3")
	}
	if compareReleaseVersions("v0.4.13-rc3", "0.4.13-rc3") != 0 {
		t.Fatal("expected v0.4.13-rc3 == 0.4.13-rc3")
	}
	prevStamp := buildStamp
	t.Cleanup(func() { SetBuildStamp(prevStamp) })
	SetBuildStamp("0.4.13-rc3+9a0548d")
	if got := currentReleaseVersion(); got != "0.4.13-rc3" {
		t.Fatalf("currentReleaseVersion=%q want 0.4.13-rc3", got)
	}

	// Byte 6 must be 0x00 per XZ spec; (hdr[6]=0x01, hdr[7]=0x00) must be rejected.
	bad := filepath.Join(t.TempDir(), "bad-flag6.xz")
	hdr := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x01, 0x00, 0, 0, 0, 0}
	if err := os.WriteFile(bad, hdr, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateXZCRC32Header(bad); err == nil {
		t.Fatal("XZ header with non-zero byte 6 should be rejected")
	}
}

func TestSelfUpdateGitHubRedirectsAndToggles(t *testing.T) {
	newPkg, _ := testBinaryPackage("-gh302")
	newSUM := util.SHA256Hex(newPkg)
	var hits int
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/assets/manifest.json", http.StatusFound)
	})
	mux.HandleFunc("/assets/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(server.UpdateManifest{
			Version: "9.8.7", Build: "gh-test", PublishedAt: "2026-12-15T00:00:00Z",
			Notes: "github redirect test", URL: srv.URL + "/latest/zteplus.xz",
			SHA256: newSUM, Size: int64(len(newPkg)),
		})
	})
	mux.HandleFunc("/latest/zteplus.xz", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/cdn/zteplus.xz", http.StatusFound)
	})
	mux.HandleFunc("/cdn/zteplus.xz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newPkg)
	})
	mux.HandleFunc("/bad-redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://insecure.example.com/manifest.json", http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected redirect target")
		}
		o.UpdateCheckInitialDelay = 20 * time.Millisecond
		o.UpdateCheckInterval = time.Hour
	})

	// 1. Valid GitHub-style 302 redirect succeeds for both manifest and package.
	check, err := a.CheckUpdate(t.Context(), srv.URL+"/latest/manifest.json")
	if err != nil || !check.HasUpdate || check.LatestVersion != "9.8.7" {
		t.Fatalf("redirect CheckUpdate failed: check=%+v err=%v", check, err)
	}
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "fetch", ManifestURL: srv.URL + "/latest/manifest.json",
	})
	if err != nil || preview.PackageSHA256 != newSUM {
		t.Fatalf("redirect PreviewUpdate failed: preview=%+v err=%v", preview, err)
	}

	// 2. Unsafe redirect target and redirect loops are rejected.
	if _, err := a.CheckUpdate(t.Context(), srv.URL+"/bad-redirect"); err == nil {
		t.Fatal("unsafe redirect target was accepted")
	}
	if _, err := a.CheckUpdate(t.Context(), srv.URL+"/loop"); err == nil {
		t.Fatal("redirect loop was accepted")
	}

	// 3. Disabling OnlineEnabled clears LastCheck, blocks online check/fetch,
	//    and still allows local offline .xz uploads.
	f := false
	st, err := a.UpdateSettings(t.Context(), server.UpdateSettingsPatch{OnlineEnabled: &f})
	if err != nil || st.OnlineEnabled || st.AutoCheck || st.LastCheck != nil {
		t.Fatalf("UpdateSettings(false): st=%+v err=%v", st, err)
	}
	if _, err := a.CheckUpdate(t.Context(), srv.URL+"/latest/manifest.json"); err == nil {
		t.Fatal("CheckUpdate succeeded while OnlineEnabled=false")
	}
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "fetch", ManifestURL: srv.URL + "/latest/manifest.json",
	}); err == nil {
		t.Fatal("online fetch succeeded while OnlineEnabled=false")
	}
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg}); err != nil {
		t.Fatalf("offline upload must still work when OnlineEnabled=false: %v", err)
	}

	// 4. Background auto-check skips silently when disabled, runs once when enabled.
	beforeHits := hits
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.maybeStartUpdateCheck(ctx)
	time.Sleep(60 * time.Millisecond)
	if hits != beforeHits {
		t.Fatalf("auto_check made %d requests while disabled", hits-beforeHits)
	}
	cancel()

	tr := true
	urlStr := srv.URL + "/latest/manifest.json"
	if _, err := a.UpdateSettings(t.Context(), server.UpdateSettingsPatch{
		OnlineEnabled: &tr, AutoCheck: &tr, ManifestURL: &urlStr,
	}); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	a.maybeStartUpdateCheck(ctx2)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := a.UpdateStatus(); st.LastCheck != nil && st.LastCheck.LatestVersion == "9.8.7" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("background auto_check did not populate LastCheck: %+v", a.UpdateStatus())
}

type nonResettableWriter struct {
	buf bytes.Buffer
}

func (w *nonResettableWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}

func TestSelfUpdateStatusNonBlockingDuringSlowFetch(t *testing.T) {
	pkg, _ := testBinaryPackage("-slow")
	pkgSUM := util.SHA256Hex(pkg)
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write(pkg)
	}))
	defer srv.Close()

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.RuntimeFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected")
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
			Action: "fetch", URL: srv.URL + "/pkg.xz", SHA256: pkgSUM, Version: "0.9.0",
		})
		done <- err
	}()

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("PreviewUpdate returned before reaching server: %v", err)
	}
	start := time.Now()
	st := a.UpdateStatus()
	elapsed := time.Since(start)
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if st.Version == "" || elapsed > 300*time.Millisecond {
		t.Fatalf("UpdateStatus blocked during slow fetch: elapsed=%v status=%+v", elapsed, st)
	}
}

func TestSelfUpdate35sConfirmAndBinaryVersionExtraction(t *testing.T) {
	if defaultUpdateAutoConfirm != 35*time.Second {
		t.Fatalf("defaultUpdateAutoConfirm = %v, want 35s", defaultUpdateAutoConfirm)
	}

	ver, build := parseUpdateBinaryVersion("zteplus 0.5.0 (1693e75) api=v1 firmware>=V1.0.0.4B8.8000\n")
	if ver != "0.5.0" || build != "0.5.0+1693e75" {
		t.Fatalf("parseUpdateBinaryVersion = (%q, %q)", ver, build)
	}
	if v, b := parseUpdateBinaryVersion("zteplus v0.5.1-rc1\n"); v != "0.5.1-rc1" || b != "" {
		t.Fatalf("parseUpdateBinaryVersion prerelease = (%q, %q)", v, b)
	}
	for _, bad := range []string{"", "not-zteplus 1.0.0", "zteplus invalid-ver", "zteplus"} {
		if v, _ := parseUpdateBinaryVersion(bad); v != "" {
			t.Fatalf("parseUpdateBinaryVersion(%q) = %q, want empty", bad, v)
		}
	}

	// Probe an executable helper script via runUpdateBinaryVersion (works on Linux WSL).
	dir := t.TempDir()
	goodBin := filepath.Join(dir, "fake-zteplus")
	if err := os.WriteFile(goodBin, []byte("#!/bin/sh\necho 'zteplus 0.5.2 (abc1234) api=v1 firmware>=V1.0.0.4B8.8000'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, b := runUpdateBinaryVersion(t.Context(), goodBin); v != "0.5.2" || b != "0.5.2+abc1234" {
		t.Fatalf("runUpdateBinaryVersion(good) = (%q, %q)", v, b)
	}
	// Non-runnable dummy ELF falls back cleanly to "" without error.
	dummyBin := filepath.Join(dir, "dummy-elf")
	if err := os.WriteFile(dummyBin, testStaticELF(183, false), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, b := runUpdateBinaryVersion(t.Context(), dummyBin); v != "" || b != "" {
		t.Fatalf("runUpdateBinaryVersion(dummy) = (%q, %q), want empty", v, b)
	}

	// Zero-exec static buildinfo parsing works on both semver modules and (devel)+vcs.revision binaries.
	if v, b := parseBuildInfoVersion(&debug.BuildInfo{
		Main:     debug.Module{Version: "v0.5.3"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "1693e7503e387ad6df342afb437d81bbb1cf42ef"}},
	}); v != "0.5.3" || b != "0.5.3+1693e75" {
		t.Fatalf("parseBuildInfoVersion(semver+vcs) = (%q, %q)", v, b)
	}
	if v, b := parseBuildInfoVersion(&debug.BuildInfo{
		Main:     debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "1693e7503e387ad6df342afb437d81bbb1cf42ef"}},
	}); v != "" || b != "1693e75" {
		t.Fatalf("parseBuildInfoVersion(devel+vcs) = (%q, %q)", v, b)
	}
	if v, b := parseBuildInfoVersion(&debug.BuildInfo{
		Main:     debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{{Key: "-ldflags", Value: "-s -w -X main.buildVersion=0.5.4 -X main.buildCommit=abcdef1"}},
	}); v != "0.5.4" || b != "0.5.4+abcdef1" {
		t.Fatalf("parseBuildInfoVersion(ldflags) = (%q, %q)", v, b)
	}
	if v, b := extractStaticUpdateBinaryVersion(dummyBin); v != "" || b != "" {
		t.Fatalf("extractStaticUpdateBinaryVersion(dummy) = (%q, %q), want empty", v, b)
	}
}

func TestSelfUpdateUnsignedPreviewNeverExecutesBinary(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newFeatureApp(t, nil, nil)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Update.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var execCalls atomic.Int32
	origProbe := probeSignedBinaryVersion
	probeSignedBinaryVersion = func(context.Context, string) (string, string) {
		execCalls.Add(1)
		return "0.5.9", "0.5.9+deadbee"
	}
	t.Cleanup(func() { probeSignedBinaryVersion = origProbe })

	// 1. Unsigned offline upload MUST NEVER execute the binary during preview.
	pkg, _ := testBinaryPackage("-unsigned-noexec")
	pUnsigned, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
	if err != nil {
		t.Fatalf("unsigned PreviewUpdate: %v", err)
	}
	if pUnsigned.Signed || execCalls.Load() != 0 {
		t.Fatalf("unsigned upload executed binary: signed=%v execCalls=%d", pUnsigned.Signed, execCalls.Load())
	}

	// 2. Ed25519-verified offline upload MAY probe --version and populates Version/Build.
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pkg))
	pSigned, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Signature: sig})
	if err != nil {
		t.Fatalf("signed PreviewUpdate: %v", err)
	}
	if !pSigned.Signed || execCalls.Load() != 1 || pSigned.Version != "0.5.9" || pSigned.Build != "0.5.9+deadbee" {
		t.Fatalf("signed upload preview mismatch: preview=%+v execCalls=%d", pSigned, execCalls.Load())
	}
}

func TestSelfUpdatePendingFlagLifecycleAndNoConfigSnapshot(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	dir := t.TempDir()
	baseOpts := Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		BinDir:             filepath.Join(dir, "bin"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		UpdateDecompressor: fakeUpdateXZ{},
		FreeSpace: func(string) (int64, error) {
			return free.Load(), nil
		},
	}
	a, err := New(baseOpts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	if a.UpdatePending() || a.Status().UpdatePending {
		t.Fatal("expected UpdatePending=false on clean boot")
	}

	oldPkg, _ := testBinaryPackage("-old-ro")
	seedUpdatePackage(t, a, oldPkg)
	newPkg, newELF := testBinaryPackage("-new-ro")
	exePath := filepath.Join(t.TempDir(), "zteplus-running-ro")
	if err := os.WriteFile(exePath, newELF, 0o755); err != nil {
		t.Fatal(err)
	}
	baseOpts.UpdateSelfExecutable = func() (string, error) { return exePath, nil }
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: model.Version})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatal(err)
	}
	if !a.UpdatePending() || !a.Status().UpdatePending {
		t.Fatalf("expected UpdatePending=true after ApplyUpdate: flag=%v status=%v", a.UpdatePending(), a.Status().UpdatePending)
	}
	legacyPreUpdate := a.Store().Path() + ".pre-update"
	if regularFileExists(legacyPreUpdate) {
		t.Fatal("ApplyUpdate should no longer create config.json.pre-update")
	}

	// Simulate booting a fresh daemon against the same BinDir while update-state.json has pending=true.
	restarted, err := New(baseOpts)
	if err != nil {
		t.Fatalf("restarted New: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close(context.Background()) })
	if !restarted.UpdatePending() || !restarted.Status().UpdatePending {
		t.Fatalf("restarted App did not sync UpdatePending from update-state.json: flag=%v status=%v", restarted.UpdatePending(), restarted.Status().UpdatePending)
	}

	// Plant a stray legacy config.json.pre-update and confirm: should clear flag and clean up legacy file.
	if err := os.WriteFile(legacyPreUpdate, []byte(`{"legacy":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := restarted.ConfirmUpdate(t.Context()); err != nil || res.Pending {
		t.Fatalf("ConfirmUpdate: res=%+v err=%v", res, err)
	}
	if restarted.UpdatePending() || restarted.Status().UpdatePending {
		t.Fatalf("expected UpdatePending=false after ConfirmUpdate: flag=%v status=%v", restarted.UpdatePending(), restarted.Status().UpdatePending)
	}
	if regularFileExists(legacyPreUpdate) {
		t.Fatal("ConfirmUpdate did not clean up stray legacy config.json.pre-update")
	}

	// Apply another release, plant stray legacy file, and roll back: should clear flag and clean up legacy file.
	thirdPkg, _ := testBinaryPackage("-third-ro")
	preview2, err := restarted.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: thirdPkg, Version: "0.7.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.ApplyUpdate(t.Context(), preview2.Confirm); err != nil {
		t.Fatal(err)
	}
	if !restarted.UpdatePending() {
		t.Fatal("expected UpdatePending=true after second ApplyUpdate")
	}
	if err := os.WriteFile(legacyPreUpdate, []byte(`{"legacy":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := restarted.RollbackUpdate(t.Context(), "回退测试"); err != nil || res.Pending || !res.Restart {
		t.Fatalf("RollbackUpdate: res=%+v err=%v", res, err)
	}
	if restarted.UpdatePending() || restarted.Status().UpdatePending {
		t.Fatalf("expected UpdatePending=false after RollbackUpdate: flag=%v status=%v", restarted.UpdatePending(), restarted.Status().UpdatePending)
	}
	if regularFileExists(legacyPreUpdate) {
		t.Fatal("RollbackUpdate did not clean up stray legacy config.json.pre-update")
	}
}

func testSizedBinaryPackage(label string, targetSize int) ([]byte, []byte) {
	elf := append(testStaticELF(183, false), []byte(label)...)
	const headerLen = 18 // 12-byte XZ header + 6-byte "XZFAKE"
	if pad := targetSize - headerLen - len(elf); pad > 0 {
		elf = append(elf, bytes.Repeat([]byte{byte(len(label) + 0x21)}, pad)...)
	}
	return testReleasePackage(elf, 0x01), elf
}

func assertNoTempUpdateFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, ".link-") || strings.Contains(name, ".tmp-") {
			t.Fatalf("unexpected leftover temp file in %s: %s", dir, name)
		}
	}
}

func TestSelfUpdateHardlinkBackupInodeIndependence(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	oldPkg, _ := testSizedBinaryPackage("-old-v1", 256<<10)
	oldSUM := seedUpdatePackage(t, a, oldPkg)

	// Pre-populate an older .prev backup to prove atomic replacement.
	olderPkg, _ := testSizedBinaryPackage("-older-v0", 200<<10)
	if err := os.WriteFile(a.updateBackupPath(), olderPkg, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.updateBackupSHAFile(), []byte(util.SHA256Hex(olderPkg)+"  zteplus.xz.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origPkgStat, err := os.Lstat(a.updatePackagePath())
	if err != nil {
		t.Fatal(err)
	}

	newPkg, _ := testSizedBinaryPackage("-new-v2", 300<<10)
	newSUM := util.SHA256Hex(newPkg)

	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.5.0"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}

	newPkgStat, err := os.Lstat(a.updatePackagePath())
	if err != nil {
		t.Fatal(err)
	}
	prevStat, err := os.Lstat(a.updateBackupPath())
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(origPkgStat, prevStat) {
		t.Fatal("expected zteplus.xz.prev to preserve original zteplus.xz inode via zero-copy hardlink")
	}
	if os.SameFile(newPkgStat, prevStat) {
		t.Fatal("expected zteplus.xz and zteplus.xz.prev to be independent inodes after atomic replace")
	}

	gotNew, err := os.ReadFile(a.updatePackagePath())
	if err != nil || !bytes.Equal(gotNew, newPkg) || util.SHA256Hex(gotNew) != newSUM {
		t.Fatalf("new package content/sha mismatch err=%v", err)
	}
	gotPrev, err := os.ReadFile(a.updateBackupPath())
	if err != nil || !bytes.Equal(gotPrev, oldPkg) || util.SHA256Hex(gotPrev) != oldSUM {
		t.Fatalf("backup package content/sha mismatch err=%v", err)
	}
	if readSidecarSHA(a.updateBackupSHAFile()) != oldSUM {
		t.Fatalf("backup sha sidecar mismatch: got=%s want=%s", readSidecarSHA(a.updateBackupSHAFile()), oldSUM)
	}
	assertNoTempUpdateFiles(t, a.binDir)
}

func TestSelfUpdateBE5100TightFlashAndHardlinkRollback(t *testing.T) {
	// Live BE5100 scenario: 7,507,968 B (~7.16 MiB) free, 2.50 MiB floor,
	// existing ~3.04 MiB zteplus.xz and ~3.03 MiB zteplus.xz.prev, upgrading to ~3.06 MiB.
	const be5100Free = int64(7_507_968)
	free := &atomic.Int64{}
	free.Store(be5100Free)
	a := newFeatureApp(t, free, nil)

	oldPkg, oldELF := testSizedBinaryPackage("-be5100-old", 3_187_671)
	oldSUM := seedUpdatePackage(t, a, oldPkg)
	olderPrev, _ := testSizedBinaryPackage("-be5100-older-prev", 3_177_185)
	if err := os.WriteFile(a.updateBackupPath(), olderPrev, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.updateBackupSHAFile(), []byte(util.SHA256Hex(olderPrev)+"  zteplus.xz.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origPkgStat, err := os.Lstat(a.updatePackagePath())
	if err != nil {
		t.Fatal(err)
	}

	newPkg, _ := testSizedBinaryPackage("-be5100-new", 3_209_040)
	newSUM := util.SHA256Hex(newPkg)

	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.5.0"})
	if err != nil {
		t.Fatalf("BE5100 7.16 MiB free PreviewUpdate failed: %v", err)
	}
	wantNeed := updatePeakFlashBytes(int64(len(newPkg)), true)
	if preview.PluginFreeBytes != be5100Free || preview.PluginFloorBytes != config.DefaultFlashFloorBytes || preview.PluginFreeAfter != be5100Free-wantNeed {
		t.Fatalf("unexpected preview space accounting: %+v (want freeAfter=%d)", preview, be5100Free-wantNeed)
	}
	if preview.PluginFreeAfter < preview.PluginFloorBytes {
		t.Fatalf("freeAfter (%d) below floor (%d)", preview.PluginFreeAfter, preview.PluginFloorBytes)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("BE5100 7.16 MiB free ApplyUpdate failed: %v", err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, newPkg) || readSidecarSHA(a.updateSHAFile()) != newSUM {
		t.Fatal("new package not installed properly")
	}
	if gotPrev, _ := os.ReadFile(a.updateBackupPath()); !bytes.Equal(gotPrev, oldPkg) || readSidecarSHA(a.updateBackupSHAFile()) != oldSUM {
		t.Fatal("old package not backed up properly")
	}
	prevStat, err := os.Lstat(a.updateBackupPath())
	if err != nil || !os.SameFile(origPkgStat, prevStat) {
		t.Fatalf("expected hardlink backup inode match err=%v", err)
	}
	assertNoTempUpdateFiles(t, a.binDir)

	// Tight flash rollback: only 2.00 MiB free (below both the 3.04 MiB package size and 2.50 MiB floor).
	// Even a hard link requires metadata and an atomic sidecar write.
	free.Store(2 << 20)
	if _, err := a.RollbackUpdate(t.Context(), "below floor"); err == nil {
		t.Fatal("allowed rollback below floor")
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, newPkg) {
		t.Fatal("rejected rollback changed current generation")
	}
	free.Store(config.DefaultFlashFloorBytes + (64 << 10))
	rb, err := a.RollbackUpdate(t.Context(), "紧空间回退")
	if err != nil || !rb.OK || rb.Pending || !rb.Restart {
		t.Fatalf("tight-flash RollbackUpdate failed: res=%+v err=%v", rb, err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, oldPkg) || readSidecarSHA(a.updateSHAFile()) != oldSUM {
		t.Fatal("rollback did not restore exact old package")
	}
	if rbBin, err := os.ReadFile(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")); err != nil || !bytes.Equal(rbBin, oldELF) {
		t.Fatalf("rollback next binary mismatch err=%v", err)
	}
	pkgAfterRBStat, err := os.Lstat(a.updatePackagePath())
	if err != nil || !os.SameFile(pkgAfterRBStat, prevStat) {
		t.Fatalf("expected rollback to hardlink backup inode err=%v", err)
	}
	assertNoTempUpdateFiles(t, a.binDir)

	// Re-upgrading right after a hardlink rollback (zteplus.xz and zteplus.xz.prev
	// already share the same inode) must handle POSIX same-inode rename cleanly
	// without leaving stray .link-* files behind.
	free.Store(be5100Free)
	thirdPkg, _ := testSizedBinaryPackage("-be5100-third", 3_209_040)
	preview3, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: thirdPkg, Version: "0.5.1"})
	if err != nil {
		t.Fatalf("post-rollback PreviewUpdate failed: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview3.Confirm); err != nil {
		t.Fatalf("post-rollback ApplyUpdate failed: %v", err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, thirdPkg) {
		t.Fatal("third package not installed")
	}
	if gotPrev, _ := os.ReadFile(a.updateBackupPath()); !bytes.Equal(gotPrev, oldPkg) {
		t.Fatal("backup lost during post-rollback upgrade")
	}
	thirdStat, err := os.Lstat(a.updatePackagePath())
	prevStat3, err2 := os.Lstat(a.updateBackupPath())
	if err != nil || err2 != nil || os.SameFile(thirdStat, prevStat3) {
		t.Fatalf("expected independent inodes after post-rollback upgrade err=%v err2=%v", err, err2)
	}
	assertNoTempUpdateFiles(t, a.binDir)

	// Extreme low flash (< 4 KiB metadata reserve) must still reject rollback cleanly.
	free.Store(512)
	if _, err := a.RollbackUpdate(t.Context(), "no-meta-space"); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected rollback rejection when < metaNeed free, got err=%v", err)
	}
}

func TestSelfUpdateSpaceErrorMessageAndBackupHint(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(2_000_000) // ~1.91 MiB free: insufficient even for in-place 3.04 -> 3.06 MiB above 2.50 MiB floor
	a := newFeatureApp(t, free, nil)
	oldPkg, _ := testSizedBinaryPackage("-hint-old", 3_187_671)
	seedUpdatePackage(t, a, oldPkg)
	newPkg, _ := testSizedBinaryPackage("-hint-new", 3_209_040)

	// 1. Without existing .prev backup: shows human-readable MiB, no backup cleanup hint.
	_, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
	if err == nil {
		t.Fatal("expected insufficient space error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "闪存空间不足") || !strings.Contains(msg, "MiB") || !strings.Contains(msg, "底线") {
		t.Fatalf("space error missing MiB/floor details: %q", msg)
	}
	if strings.Contains(msg, "清理旧版备份") {
		t.Fatalf("unexpected backup cleanup hint when no backup exists: %q", msg)
	}

	// 2. With existing hardlinked .prev backup (0 reclaimable package bytes): appends backup cleanup hint.
	if err := os.Link(a.updatePackagePath(), a.updateBackupPath()); err != nil {
		t.Fatal(err)
	}
	_, err = a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
	if err == nil {
		t.Fatal("expected insufficient space error with backup present")
	}
	msg = err.Error()
	if !strings.Contains(msg, "闪存空间不足") || !strings.Contains(msg, "MiB") || !strings.Contains(msg, "清理旧版备份") {
		t.Fatalf("space error missing MiB or backup hint: %q", msg)
	}

	// 3. ApplyUpdate also emits the same human-readable MiB + hint if free drops after preview.
	free.Store(1 << 30)
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
	if err != nil {
		t.Fatalf("PreviewUpdate with ample space: %v", err)
	}
	free.Store(2_000_000)
	_, err = a.ApplyUpdate(t.Context(), preview.Confirm)
	if err == nil || !strings.Contains(err.Error(), "闪存空间不足") || !strings.Contains(err.Error(), "MiB") || !strings.Contains(err.Error(), "清理旧版备份") {
		t.Fatalf("ApplyUpdate space error mismatch: %v", err)
	}
}

func TestSelfUpdateHardlinkFallbackCopyAndSpaceGuard(t *testing.T) {
	origLink := linkFile
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	t.Cleanup(func() { linkFile = origLink })

	free := &atomic.Int64{}
	free.Store(7_507_968) // Enough for 1x hardlink, NOT enough for 2x copy fallback above 2.5 MiB floor.
	a := newFeatureApp(t, free, nil)
	oldPkg, _ := testSizedBinaryPackage("-fb-old", 3_187_671)
	oldSUM := seedUpdatePackage(t, a, oldPkg)
	newPkg, _ := testSizedBinaryPackage("-fb-new", 3_209_040)

	// 1. Copy fallback respects JFFS2 floor and refuses when 2x copy would breach floor.
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.5.0"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected copy fallback space guard error, got: %v", err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, oldPkg) {
		t.Fatal("old package was modified after failed copy fallback")
	}

	// 2. With ample flash, copy fallback succeeds cleanly via util.AtomicWriteFile.
	free.Store(1 << 30)
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("ApplyUpdate copy fallback with ample space failed: %v", err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, newPkg) {
		t.Fatal("new package not installed via fallback")
	}
	if gotPrev, _ := os.ReadFile(a.updateBackupPath()); !bytes.Equal(gotPrev, oldPkg) || readSidecarSHA(a.updateBackupSHAFile()) != oldSUM {
		t.Fatal("backup mismatch via fallback")
	}

	// 3. Rollback copy fallback rejects tight flash, succeeds with ample flash.
	free.Store(3 << 20) // Below floor + 3.04 MiB copy need
	if _, err := a.RollbackUpdate(t.Context(), "tight-fallback"); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected rollback copy fallback space error, got: %v", err)
	}
	free.Store(1 << 30)
	if res, err := a.RollbackUpdate(t.Context(), "ample-fallback"); err != nil || !res.OK {
		t.Fatalf("rollback copy fallback failed: res=%+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, oldPkg) {
		t.Fatal("rollback copy fallback did not restore old package")
	}
}

func TestSelfUpdateHardlinkSharedInodeReclaimableAndFreedBytes(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	oldPkg, _ := testSizedBinaryPackage("-shared-old", 256<<10)
	seedUpdatePackage(t, a, oldPkg)
	newPkg, _ := testSizedBinaryPackage("-shared-new", 300<<10)

	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.5.0"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}

	prevSHAInfo, err := os.Stat(a.updateBackupSHAFile())
	if err != nil {
		t.Fatalf("stat backup sha: %v", err)
	}
	// Before rollback, zteplus.xz and zteplus.xz.prev are distinct inodes, so
	// ReclaimableBytes includes both the backup package and its .sha256 sidecar.
	stBefore := a.UpdateStatus()
	wantIndependent := int64(len(oldPkg)) + prevSHAInfo.Size()
	if stBefore.ReclaimableBytes != wantIndependent {
		t.Fatalf("ReclaimableBytes before rollback = %d, want %d", stBefore.ReclaimableBytes, wantIndependent)
	}

	// Hardlink rollback makes zteplus.xz and zteplus.xz.prev share the same inode.
	if _, err := a.RollbackUpdate(t.Context(), "shared-inode-test"); err != nil {
		t.Fatalf("RollbackUpdate: %v", err)
	}
	curStat, err := os.Stat(a.updatePackagePath())
	if err != nil {
		t.Fatalf("stat current pkg: %v", err)
	}
	prevStat, err := os.Stat(a.updateBackupPath())
	if err != nil {
		t.Fatalf("stat backup pkg: %v", err)
	}
	if !os.SameFile(curStat, prevStat) {
		t.Fatal("expected hardlink rollback to share inode between zteplus.xz and zteplus.xz.prev")
	}

	// UpdateStatus must report Backup.Exists + Size, while excluding prevStat.Size()
	// from ReclaimableBytes because unlinking a shared hardlink frees 0 flash bytes.
	stAfterRB := a.UpdateStatus()
	if stAfterRB.Backup == nil || !stAfterRB.Backup.Exists || stAfterRB.Backup.Size != int64(len(oldPkg)) {
		t.Fatalf("unexpected backup info after rollback: %+v", stAfterRB.Backup)
	}
	if stAfterRB.ReclaimableBytes != prevSHAInfo.Size() {
		t.Fatalf("ReclaimableBytes after hardlink rollback = %d, want %d (sidecar only)", stAfterRB.ReclaimableBytes, prevSHAInfo.Size())
	}

	// DeleteUpdateBackup must report FreedBytes == sidecar size only, and leave zteplus.xz intact.
	del, err := a.DeleteUpdateBackup(t.Context())
	if err != nil {
		t.Fatalf("DeleteUpdateBackup: %v", err)
	}
	if del.FreedBytes != prevSHAInfo.Size() {
		t.Fatalf("FreedBytes after hardlink rollback = %d, want %d (sidecar only)", del.FreedBytes, prevSHAInfo.Size())
	}
	if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
		t.Fatal("backup files not removed")
	}
	if got, err := os.ReadFile(a.updatePackagePath()); err != nil || !bytes.Equal(got, oldPkg) {
		t.Fatalf("current zteplus.xz corrupted after unlinking shared backup hardlink: err=%v", err)
	}
	if stClean := a.UpdateStatus(); stClean.Backup != nil || stClean.ReclaimableBytes != 0 {
		t.Fatalf("status after backup cleanup = %+v", stClean)
	}
}

func TestSelfUpdateAutoConfirmVerifiesRunningBinaryVersionAndHealth(t *testing.T) {
	// 1. Mismatched running executable (without .prev backup) refuses auto-confirm and raises alert.
	t.Run("mismatch_elf_without_backup_refuses_confirm", func(t *testing.T) {
		wrongBin := filepath.Join(t.TempDir(), "old-zteplus")
		if err := os.WriteFile(wrongBin, append(testStaticELF(183, false), []byte("-wrong-running")...), 0o755); err != nil {
			t.Fatal(err)
		}
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return wrongBin, nil }
			o.UpdateHealthCheck = func(context.Context) error { return nil }
		})
		pkg, _ := testBinaryPackage("-expected-target")
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)
		time.Sleep(100 * time.Millisecond)

		st := a.UpdateStatus()
		if !st.Pending || !a.UpdatePending() || st.State.ConfirmedAt != "" {
			t.Fatalf("mismatched running binary should NOT auto-confirm: pendingFlag=%v status=%+v", a.UpdatePending(), st)
		}
		foundAlert := false
		for _, al := range a.alerts.Snapshot() {
			if al.Code == "update_confirm_mismatch" {
				foundAlert = true
			}
		}
		if !foundAlert {
			t.Fatal("expected update_confirm_mismatch alert when running binary mismatches target")
		}
	})

	// 2. Mismatched running executable WITH valid .prev backup refuses confirm and triggers automatic rollback + restart hook.
	t.Run("mismatch_elf_with_backup_triggers_auto_rollback", func(t *testing.T) {
		wrongBin := filepath.Join(t.TempDir(), "old-zteplus")
		if err := os.WriteFile(wrongBin, append(testStaticELF(183, false), []byte("-old-running")...), 0o755); err != nil {
			t.Fatal(err)
		}
		var restarted atomic.Bool
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return wrongBin, nil }
			o.UpdateHealthCheck = func(context.Context) error { return nil }
		})
		a.SetUpdateRestartHook(func() { restarted.Store(true) })

		oldPkg, _ := testBinaryPackage("-old-backup")
		oldSUM := seedUpdatePackage(t, a, oldPkg)
		newPkg, _ := testBinaryPackage("-new-target")
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if restarted.Load() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		st := a.UpdateStatus()
		if !restarted.Load() {
			t.Fatalf("expected restart hook on mismatch auto-rollback; status=%+v", st)
		}
		if st.State.ConfirmedAt != "" || st.Pending || st.State.LastRollbackReason == "" {
			t.Fatalf("expected rollback (not confirm) on binary mismatch: state=%+v", st.State)
		}
		if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, oldPkg) || readSidecarSHA(a.updateSHAFile()) != oldSUM {
			t.Fatal("auto-rollback on mismatch did not restore .prev package on flash")
		}
	})

	// 3. Mismatched TargetVersion refuses auto-confirm even when ELF SHA matches.
	t.Run("mismatch_version_refuses_confirm", func(t *testing.T) {
		pkg, elf := testBinaryPackage("-ver-mismatch")
		runningBin := filepath.Join(t.TempDir(), "running-zteplus")
		if err := os.WriteFile(runningBin, elf, 0o755); err != nil {
			t.Fatal(err)
		}
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
			o.UpdateHealthCheck = func(context.Context) error { return nil }
		})
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Version: "99.99.99"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)
		time.Sleep(100 * time.Millisecond)

		st := a.UpdateStatus()
		if !st.Pending || st.State.ConfirmedAt != "" {
			t.Fatalf("version mismatch should refuse auto-confirm: %+v", st)
		}
	})

	// 4. Failed HTTP health probe refuses auto-confirm.
	t.Run("failed_http_health_refuses_confirm", func(t *testing.T) {
		pkg, elf := testBinaryPackage("-health-fail")
		runningBin := filepath.Join(t.TempDir(), "running-zteplus")
		if err := os.WriteFile(runningBin, elf, 0o755); err != nil {
			t.Fatal(err)
		}
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
			o.UpdateHealthCheck = func(context.Context) error { return errors.New("bind failed") }
		})
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)
		time.Sleep(100 * time.Millisecond)

		st := a.UpdateStatus()
		if !st.Pending || st.State.ConfirmedAt != "" {
			t.Fatalf("failed HTTP health check should refuse auto-confirm: %+v", st)
		}
	})

	// 5. Embedded ZTEPSIG1 signed trailer strips cleanly so running ELF matches TargetELFSHA256.
	t.Run("embedded_sig_trailer_matches_and_confirms", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		origKey := BuiltinReleasePublicKey
		t.Cleanup(func() { BuiltinReleasePublicKey = origKey })
		BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(pub)

		rawELF := append(testStaticELF(183, false), []byte("-signed-confirm")...)
		sig := ed25519.Sign(priv, rawELF)
		signedELF := make([]byte, 0, len(rawELF)+embeddedSigTrailerLen)
		signedELF = append(signedELF, rawELF...)
		signedELF = append(signedELF, embeddedSigMagic...)
		signedELF = append(signedELF, sig...)
		signedELF = append(signedELF, embeddedSigMagic...)
		signedPkg := testReleasePackage(signedELF, 0x01)

		// Running executable has the raw ELF (or signed ELF with trailer) -> both must match!
		runningBin := filepath.Join(t.TempDir(), "running-signed-zteplus")
		if err := os.WriteFile(runningBin, signedELF, 0o755); err != nil {
			t.Fatal(err)
		}
		prevStamp := buildStamp
		t.Cleanup(func() { SetBuildStamp(prevStamp) })
		SetBuildStamp("0.9.1+abc1234")

		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
			o.UpdateHealthCheck = func(context.Context) error { return nil }
		})
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: signedPkg, Version: "0.9.1"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := a.UpdateStatus()
			if !st.Pending && st.State.ConfirmedAt != "" {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("signed binary with embedded ZTEPSIG1 trailer failed to auto-confirm: %+v", a.UpdateStatus())
	})
}

func TestSelfUpdateZeroCopyNextRenameTmpfsPrecheckAndRollbackAtomicity(t *testing.T) {
	// 1. ApplyUpdate moves preview ELF to zteplus.next via zero-copy os.Rename (same inode).
	t.Run("zero_copy_rename_to_next", func(t *testing.T) {
		a := newFeatureApp(t, nil, nil)
		pkg, elf := testBinaryPackage("-zerocopy")
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Version: "0.6.1"})
		if err != nil {
			t.Fatal(err)
		}
		a.updateMu.Lock()
		previewBinPath := a.updatePending.binPath
		a.updateMu.Unlock()
		beforeStat, err := os.Lstat(previewBinPath)
		if err != nil {
			t.Fatalf("stat preview bin: %v", err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatalf("ApplyUpdate: %v", err)
		}
		nextPath := filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")
		afterStat, err := os.Lstat(nextPath)
		if err != nil {
			t.Fatalf("stat zteplus.next: %v", err)
		}
		if !os.SameFile(beforeStat, afterStat) {
			t.Fatal("expected ApplyUpdate to zero-copy rename preview ELF to zteplus.next (same inode)")
		}
		if _, err := os.Stat(previewBinPath); !os.IsNotExist(err) {
			t.Fatalf("preview ELF path still exists after rename: %v", err)
		}
		if got, err := os.ReadFile(nextPath); err != nil || !bytes.Equal(got, elf) {
			t.Fatalf("zteplus.next content mismatch: err=%v", err)
		}
	})

	// 2. Tmpfs free-space precheck rejects PreviewUpdate & RollbackUpdate when < need + 4 MiB headroom.
	t.Run("tmpfs_space_precheck", func(t *testing.T) {
		rtFree := &atomic.Int64{}
		rtFree.Store(3 << 20) // below 4 MiB tmpfs headroom
		a := newFeatureApp(t, nil, func(o *Options) {
			o.RuntimeFreeSpace = func(string) (int64, error) { return rtFree.Load(), nil }
		})
		pkg, _ := testSizedBinaryPackage("-tmpfs-tight", 1<<20)
		if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg}); err == nil || !strings.Contains(err.Error(), "tmpfs") {
			t.Fatalf("expected tmpfs space error on PreviewUpdate, got: %v", err)
		}

		// With ample tmpfs space, install + apply succeeds; then dropping tmpfs below 4 MiB blocks RollbackUpdate.
		rtFree.Store(64 << 20)
		oldPkg, _ := testSizedBinaryPackage("-tmpfs-old", 1<<20)
		seedUpdatePackage(t, a, oldPkg)
		p, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg, Version: "0.6.2"})
		if err != nil {
			t.Fatalf("PreviewUpdate with ample tmpfs: %v", err)
		}
		if _, err := a.ApplyUpdate(t.Context(), p.Confirm); err != nil {
			t.Fatalf("ApplyUpdate with ample tmpfs: %v", err)
		}
		rtFree.Store(2 << 20)
		if _, err := a.RollbackUpdate(t.Context(), "tmpfs-tight"); err == nil || !strings.Contains(err.Error(), "tmpfs") {
			t.Fatalf("expected tmpfs space error on RollbackUpdate, got: %v", err)
		}
	})

	// 2b. Tmpfs precheck automatically reclaims stopped plugin cache/ dirs and adds an actionable hint when running plugins keep tmpfs tight.
	t.Run("tmpfs_precheck_reclaims_stopped_plugin_cache", func(t *testing.T) {
		dir := t.TempDir()
		rtDir := filepath.Join(dir, "run")
		plugRun := filepath.Join(rtDir, "rpkg-v1")
		stoppedCache := filepath.Join(plugRun, "plug-stopped", "cache")
		runningCache := filepath.Join(plugRun, "plug-running", "cache")

		a := newFeatureApp(t, nil, func(o *Options) {
			o.RuntimeFreeSpace = func(string) (int64, error) {
				// Simulate tight tmpfs until stoppedCache is deleted.
				if _, err := os.Stat(stoppedCache); err == nil {
					return 3 << 20, nil
				}
				return 32 << 20, nil
			}
		})
		m, err := rpkghost.New(rpkghost.Options{
			Root:          filepath.Join(dir, "plugins", "rpkg-v1"),
			Runtime:       plugRun,
			Floor:         1024,
			MemoryCapMB:   64,
			Free:          func(string) (int64, error) { return 50 << 20, nil },
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.StopAll(context.Background()) })
		if _, err := m.InstallScript(t.Context(), rpkghost.ScriptSpec{
			ID:        "plug-stopped",
			Name:      "Stopped Plugin",
			RunScript: "#!/bin/sh\nsleep 30\n",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.InstallScript(t.Context(), rpkghost.ScriptSpec{
			ID:        "plug-running",
			Name:      "Running Plugin",
			RunScript: "#!/bin/sh\nsleep 30\n",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context(), "plug-running"); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stoppedCache, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stoppedCache, "payload.bin"), bytes.Repeat([]byte("a"), 8192), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(runningCache, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runningCache, "active.bin"), bytes.Repeat([]byte("b"), 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		a.pluginHost.signed.Store(m)

		if err := a.checkUpdateTmpfsSpace(rtDir, 8<<20); err != nil {
			t.Fatalf("expected checkUpdateTmpfsSpace to succeed after reclaiming stopped cache, got: %v", err)
		}
		if _, err := os.Stat(stoppedCache); !os.IsNotExist(err) {
			t.Fatalf("expected stopped plugin cache to be deleted, err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(runningCache, "active.bin")); err != nil {
			t.Fatalf("running plugin cache must stay intact: %v", err)
		}

		// When space is still tight despite no stopped cache left, error must guide user to stop running plugins.
		a.opts.RuntimeFreeSpace = func(string) (int64, error) { return 3 << 20, nil }
		err = a.checkUpdateTmpfsSpace(rtDir, 8<<20)
		if err == nil || !strings.Contains(err.Error(), "运行中插件") {
			t.Fatalf("expected actionable running-plugin hint in tmpfs error, got: %v", err)
		}

		// With ample RAM, the self-imposed runtime tmpfs cap is raised by the
		// shortfall instead of asking the user to stop plugins.
		var free atomic.Int64
		free.Store(3 << 20)
		var grownBy int64
		a.opts.RuntimeFreeSpace = func(string) (int64, error) { return free.Load(), nil }
		a.opts.MemAvailable = func() (int64, error) { return 230 << 20, nil }
		a.opts.RuntimeTmpfsGrow = func(_ string, extra int64) (int64, error) {
			grownBy = extra
			free.Add(extra)
			return (64 << 20) + extra, nil
		}
		if err := a.checkUpdateTmpfsSpace(rtDir, 8<<20); err != nil {
			t.Fatalf("expected tmpfs cap raise to satisfy update, got: %v", err)
		}
		// shortfall = 8+4-3 = 9 MiB, +2 MiB slack = 11 MiB.
		if grownBy != 11<<20 {
			t.Fatalf("grew by %d, want %d", grownBy, 11<<20)
		}

		// Low RAM (compact routers) must never raise the cap.
		free.Store(3 << 20)
		grownBy = 0
		a.opts.MemAvailable = func() (int64, error) { return 40 << 20, nil }
		if err := a.checkUpdateTmpfsSpace(rtDir, 8<<20); err == nil || grownBy != 0 {
			t.Fatalf("low RAM must refuse growth: err=%v grownBy=%d", err, grownBy)
		}

		// Oversized shortfall beyond the growth cap is refused.
		a.opts.MemAvailable = func() (int64, error) { return 1 << 30, nil }
		if err := a.checkUpdateTmpfsSpace(rtDir, 40<<20); err == nil || grownBy != 0 {
			t.Fatalf("oversized shortfall must refuse growth: err=%v grownBy=%d", err, grownBy)
		}

		// When the kernel silently ignores remount, diagnostics record the failure truthfully.
		a.opts.RuntimeTmpfsGrow = func(string, int64) (int64, error) {
			return 0, errors.New("util: kernel ignored tmpfs remount size increase (cap remains 64 MiB)")
		}
		if err := a.checkUpdateTmpfsSpace(rtDir, 8<<20); err == nil {
			t.Fatal("expected error when kernel ignores tmpfs remount")
		}
		if note, _ := a.diagnosticSelfUpdate()["tmpfs_grow_last"].(string); !strings.Contains(note, "kernel ignored tmpfs remount") {
			t.Fatalf("diagnosticSelfUpdate tmpfs_grow_last = %q", note)
		}
	})

	// 3. RollbackUpdate stages .next BEFORE mutating flash, and removes .next + restores flash if flash write fails!
	t.Run("rollback_flash_failure_cleans_next_and_restores_flash", func(t *testing.T) {
		a := newFeatureApp(t, nil, nil)
		oldPkg, _ := testBinaryPackage("-rb-old")
		seedUpdatePackage(t, a, oldPkg)
		newPkg, _ := testBinaryPackage("-rb-new")
		newSUM := util.SHA256Hex(newPkg)
		p, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.6.3"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), p.Confirm); err != nil {
			t.Fatal(err)
		}
		nextPath := filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")
		_ = os.Remove(nextPath) // simulate clean post-exec runtime

		origWriteSHA := writeUpdateSHAFile
		writeUpdateSHAFile = func(string, []byte, os.FileMode) error {
			return errors.New("injected flash ENOSPC on sha sidecar")
		}
		_, rbErr := a.RollbackUpdate(t.Context(), "flash-fail")
		writeUpdateSHAFile = origWriteSHA
		if rbErr == nil {
			t.Fatal("expected RollbackUpdate to fail on injected sha sidecar error")
		}
		// zteplus.next MUST be removed so runtime does not diverge from flash!
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatalf("zteplus.next was left behind after failed rollback flash write: %v", err)
		}
		// Flash package & sidecar MUST be restored to pre-rollback newPkg!
		if got, err := os.ReadFile(a.updatePackagePath()); err != nil || !bytes.Equal(got, newPkg) {
			t.Fatalf("flash zteplus.xz diverged after rollback failure: err=%v", err)
		}
		if gotSHA := readSidecarSHA(a.updateSHAFile()); gotSHA != newSUM {
			t.Fatalf("flash zteplus.xz.sha256 diverged: got %q want %q", gotSHA, newSUM)
		}
		assertNoTempUpdateFiles(t, a.binDir)
	})
}

func TestSelfUpdatePreviewAutoCleanupOnExpiryAndStartupSweep(t *testing.T) {
	// 1. Preview staging files are automatically deleted when the preview token expires.
	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdatePreviewTTL = 40 * time.Millisecond
	})
	pkg1, _ := testBinaryPackage("-expire-1")
	p1, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg1})
	if err != nil {
		t.Fatal(err)
	}
	a.updateMu.Lock()
	pkg1Path, bin1Path := a.updatePending.pkgPath, a.updatePending.binPath
	a.updateMu.Unlock()
	if !regularFileExists(pkg1Path) || !regularFileExists(bin1Path) {
		t.Fatal("staged preview files missing immediately after PreviewUpdate")
	}

	// Wait for the expiry timer (40ms + 20ms grace) to fire automatically.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !regularFileExists(pkg1Path) && !regularFileExists(bin1Path) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if regularFileExists(pkg1Path) || regularFileExists(bin1Path) {
		t.Fatalf("expired preview files were not auto-cleaned: pkg=%v bin=%v", regularFileExists(pkg1Path), regularFileExists(bin1Path))
	}
	if _, err := a.ApplyUpdate(t.Context(), p1.Confirm); err == nil {
		t.Fatal("expired preview token accepted after auto-cleanup")
	}

	// 2. Token guard: replacing a preview before the old timer fires NEVER wipes the newer preview.
	b := newFeatureApp(t, nil, func(o *Options) {
		o.UpdatePreviewTTL = 150 * time.Millisecond
	})
	pkgA, _ := testBinaryPackage("-guard-A")
	if _, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkgA}); err != nil {
		t.Fatal(err)
	}
	b.updateMu.Lock()
	oldToken := b.updatePending.token
	b.updateMu.Unlock()
	pkgB, _ := testBinaryPackage("-guard-B")
	if _, err := b.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkgB}); err != nil {
		t.Fatal(err)
	}
	b.updateMu.Lock()
	newPkgPath, newBinPath := b.updatePending.pkgPath, b.updatePending.binPath
	b.updateMu.Unlock()
	// Simulate old timer callback running late with the old token.
	b.cleanupPendingUpdateToken(oldToken, time.Now().Add(time.Hour))
	if !regularFileExists(newPkgPath) || !regularFileExists(newBinPath) {
		t.Fatal("stale preview token wiped newer preview files")
	}

	// 3. Startup sweep removes orphaned update-preview-*, update-pkg-*, update-bin-*, update-rollback-* files.
	dir := t.TempDir()
	rtDir := filepath.Join(dir, "run")
	rtTmp := filepath.Join(rtDir, "tmp")
	if err := os.MkdirAll(rtTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	orphans := []string{
		filepath.Join(rtTmp, "update-preview-orphan.bin"),
		filepath.Join(rtTmp, "update-pkg-orphan.xz"),
		filepath.Join(rtTmp, "update-bin-orphan.elf"),
		filepath.Join(rtTmp, "update-rollback-orphan.elf"),
		filepath.Join(rtDir, "update-preview-root.tmp"),
	}
	keepFile := filepath.Join(rtTmp, "unrelated-user.tmp")
	for _, p := range append(orphans, keepFile) {
		if err := os.WriteFile(p, []byte("orphan"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         rtDir,
		BinDir:             filepath.Join(dir, "bin"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		UpdateDecompressor: fakeUpdateXZ{},
	})
	if err != nil {
		t.Fatalf("New with orphans: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	for _, p := range orphans {
		if regularFileExists(p) {
			t.Fatalf("startup sweep did not remove orphan %s", p)
		}
	}
	if !regularFileExists(keepFile) {
		t.Fatalf("startup sweep unexpectedly deleted unrelated file %s", keepFile)
	}
}

func TestSelfUpdateRollbackHardlinkDisabledSidecarFailure(t *testing.T) {
	origLink := linkFile
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	t.Cleanup(func() { linkFile = origLink })

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, nil)
	oldPkg, _ := testSizedBinaryPackage("-rb-nohl-old", 256<<10)
	seedUpdatePackage(t, a, oldPkg)
	newPkg, _ := testSizedBinaryPackage("-rb-nohl-new", 300<<10)
	newSUM := util.SHA256Hex(newPkg)

	p, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "0.7.1"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), p.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}
	nextPath := filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")
	_ = os.Remove(nextPath)

	// 1. Space check aborts rollback BEFORE overwriting pkgPath when hardlink is unavailable
	//    and free space is enough for 1x backup copy + meta + floor, but NOT enough for
	//    curPkgStat.Size() + bStat.Size() + metaNeed + floor.
	floor := a.Store().Get().Plugins.FlashFloorBytes
	free.Store(floor + int64(len(oldPkg)) + 64<<10)
	if _, err := a.RollbackUpdate(t.Context(), "nohl-insufficient-space"); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected insufficient flash error before copy backup, got: %v", err)
	}
	if got, err := os.ReadFile(a.updatePackagePath()); err != nil || !bytes.Equal(got, newPkg) {
		t.Fatalf("active zteplus.xz mutated after space-aborted rollback: err=%v", err)
	}
	if gotSHA := readSidecarSHA(a.updateSHAFile()); gotSHA != newSUM {
		t.Fatalf("active zteplus.xz.sha256 mutated: got %q want %q", gotSHA, newSUM)
	}

	// 2. Combined fault: hardlink disabled + SHA256 sidecar write fails -> copy backup MUST
	//    restore active zteplus.xz and zteplus.xz.sha256 cleanly with 100% consistency!
	free.Store(1 << 30)
	origWriteSHA := writeUpdateSHAFile
	writeUpdateSHAFile = func(string, []byte, os.FileMode) error {
		return errors.New("injected sha256 sidecar write failure")
	}
	t.Cleanup(func() { writeUpdateSHAFile = origWriteSHA })

	_, rbErr := a.RollbackUpdate(t.Context(), "combined-nohl-sha-fail")
	writeUpdateSHAFile = origWriteSHA
	if rbErr == nil || !strings.Contains(rbErr.Error(), "injected sha256 sidecar write failure") {
		t.Fatalf("expected injected sha write failure, got: %v", rbErr)
	}
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatalf("zteplus.next left behind after failed rollback: %v", err)
	}
	gotPkg, err := os.ReadFile(a.updatePackagePath())
	if err != nil || !bytes.Equal(gotPkg, newPkg) {
		t.Fatalf("active zteplus.xz diverged after combined hardlink+sha rollback fault: err=%v", err)
	}
	gotSHA := readSidecarSHA(a.updateSHAFile())
	if gotSHA != newSUM || util.SHA256Hex(gotPkg) != gotSHA {
		t.Fatalf("active zteplus.xz and zteplus.xz.sha256 inconsistent: sidecar=%q pkg=%q want=%q", gotSHA, util.SHA256Hex(gotPkg), newSUM)
	}
	assertNoTempUpdateFiles(t, a.binDir)
	entries, err := os.ReadDir(a.binDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".rb-bak-") {
			t.Fatalf("leftover rollback backup file in binDir: %s", e.Name())
		}
	}
}

func TestSelfUpdateCanonicalManifestSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pkg, _ := testBinaryPackage("-canonical-manifest")
	pkgSUM := util.SHA256Hex(pkg)
	coreSUM := strings.Repeat("a", 64)

	var srv *httptest.Server
	var currentManifest server.UpdateManifest
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(currentManifest)
	})
	mux.HandleFunc("/zteplus.xz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(pkg)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	baseManifest := server.UpdateManifest{
		Version:     "9.10.11",
		Build:       "9.10.11+abc1234",
		PublishedAt: "2026-12-17T00:00:00Z",
		Notes:       "canonical signed release",
		URL:         srv.URL + "/zteplus.xz",
		SHA256:      strings.ToUpper(pkgSUM), // uppercase in JSON must normalize to lowercase in canonical payload
		Size:        int64(len(pkg)),
		// Intentionally unsorted order (zteplus before core) to prove canonical sorting by (kind, name).
		Files: []server.UpdateManifestFile{
			{Name: "zteplus.xz", Kind: "zteplus", URL: srv.URL + "/zteplus.xz", SHA256: strings.ToUpper(pkgSUM)},
			{Name: "extra-pkg.xz", Kind: "core", URL: srv.URL + "/extra-pkg.xz", SHA256: strings.ToUpper(coreSUM)},
		},
	}

	wantPayload := strings.Join([]string{
		"ZTEPLUS-MANIFEST-V1",
		"version=9.10.11",
		"build=9.10.11+abc1234",
		"published_at=2026-12-17T00:00:00Z",
		"url=" + srv.URL + "/zteplus.xz",
		"sha256=" + pkgSUM,
		"size=" + strings.TrimSpace(string(mustJSONBytes(t, len(pkg)))),
		"file=core|extra-pkg.xz|" + coreSUM + "|" + srv.URL + "/extra-pkg.xz",
		"file=zteplus|zteplus.xz|" + pkgSUM + "|" + srv.URL + "/zteplus.xz",
		"",
	}, "\n")
	gotPayload := string(canonicalManifestPayload(baseManifest))
	if gotPayload != wantPayload {
		t.Fatalf("canonicalManifestPayload mismatch:\ngot:\n%s\nwant:\n%s", gotPayload, wantPayload)
	}

	manSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(wantPayload)))
	baseManifest.ManifestSignature = manSig
	currentManifest = baseManifest

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.RuntimeFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected")
		}
	})
	if err := a.Store().Update(func(c *config.Config) error {
		c.Update.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Valid canonical manifest_signature passes both CheckUpdate and PreviewUpdate(fetch).
	chk, err := a.CheckUpdate(t.Context(), srv.URL+"/manifest.json")
	if err != nil || chk.LatestVersion != "9.10.11" || !chk.HasUpdate {
		t.Fatalf("CheckUpdate with valid manifest_signature failed: chk=%+v err=%v", chk, err)
	}
	prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "fetch", ManifestURL: srv.URL + "/manifest.json",
	})
	if err != nil || !prev.Signed || prev.SignatureState != "verified" || prev.PackageSHA256 != pkgSUM {
		t.Fatalf("PreviewUpdate with valid manifest_signature failed: prev=%+v err=%v", prev, err)
	}

	// 2. Tampering ANY signed metadata field fails closed in both CheckUpdate and PreviewUpdate!
	tamperCases := []struct {
		name   string
		mutate func(*server.UpdateManifest)
	}{
		{"tampered_version", func(m *server.UpdateManifest) { m.Version = "9.10.12" }},
		{"tampered_build", func(m *server.UpdateManifest) { m.Build = "9.10.11+evil000" }},
		{"tampered_published_at", func(m *server.UpdateManifest) { m.PublishedAt = "2026-12-18T00:00:00Z" }},
		{"tampered_url", func(m *server.UpdateManifest) { m.URL = srv.URL + "/zteplus.xz?x=1" }},
		{"tampered_size", func(m *server.UpdateManifest) { m.Size = int64(len(pkg)) + 1 }},
		{"tampered_file_entry", func(m *server.UpdateManifest) { m.Files[1].SHA256 = strings.Repeat("b", 64) }},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := baseManifest
			tampered.Files = append([]server.UpdateManifestFile(nil), baseManifest.Files...)
			tc.mutate(&tampered)
			currentManifest = tampered
			if _, err := a.CheckUpdate(t.Context(), srv.URL+"/manifest.json"); err == nil {
				t.Fatalf("CheckUpdate accepted %s manifest", tc.name)
			}
			if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
				Action: "fetch", ManifestURL: srv.URL + "/manifest.json",
			}); err == nil {
				t.Fatalf("PreviewUpdate accepted %s manifest", tc.name)
			}
		})
	}

	// 3. Backward compatibility: legacy manifest without manifest_signature still works.
	legacy := baseManifest
	legacy.ManifestSignature = ""
	legacy.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pkg))
	currentManifest = legacy
	if _, err := a.CheckUpdate(t.Context(), srv.URL+"/manifest.json"); err != nil {
		t.Fatalf("legacy CheckUpdate failed: %v", err)
	}
	if prev2, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "fetch", ManifestURL: srv.URL + "/manifest.json",
	}); err != nil || !prev2.Signed {
		t.Fatalf("legacy PreviewUpdate failed: prev=%+v err=%v", prev2, err)
	}
}

func mustJSONBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSelfUpdateAutoConfirmHealthCheckRetry(t *testing.T) {
	t.Run("transient_health_failure_retries_and_confirms", func(t *testing.T) {
		pkg, elf := testBinaryPackage("-health-retry-ok")
		runningBin := filepath.Join(t.TempDir(), "running-zteplus")
		if err := os.WriteFile(runningBin, elf, 0o755); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
			o.UpdateHealthCheck = func(context.Context) error {
				if calls.Add(1) <= 2 {
					return errors.New("transient local HTTP timeout")
				}
				return nil
			}
		})
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := a.UpdateStatus()
			if !st.Pending && st.State.ConfirmedAt != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		st := a.UpdateStatus()
		if st.Pending || st.State.ConfirmedAt == "" {
			t.Fatalf("expected auto-confirm after transient health check retry: calls=%d status=%+v", calls.Load(), st)
		}
		if calls.Load() != 3 {
			t.Fatalf("expected 3 health check attempts (2 transient failures + 1 success), got %d", calls.Load())
		}
		for _, al := range a.alerts.Snapshot() {
			if al.Code == "update_confirm_health_failed" {
				t.Fatalf("unexpected update_confirm_health_failed alert after successful retry: %+v", al)
			}
		}
	})

	t.Run("persistent_health_failure_exhausts_retries_and_raises_alert", func(t *testing.T) {
		pkg, elf := testBinaryPackage("-health-retry-fail")
		runningBin := filepath.Join(t.TempDir(), "running-zteplus")
		if err := os.WriteFile(runningBin, elf, 0o755); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateConfirmDelay = 20 * time.Millisecond
			o.UpdateSelfExecutable = func() (string, error) { return runningBin, nil }
			o.UpdateHealthCheck = func(context.Context) error {
				calls.Add(1)
				return errors.New("persistent HTTP 503")
			}
		})
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a.maybeStartUpdateConfirm(ctx)

		deadline := time.Now().Add(2 * time.Second)
		foundAlert := false
		for time.Now().Before(deadline) {
			for _, al := range a.alerts.Snapshot() {
				if al.Code == "update_confirm_health_failed" {
					foundAlert = true
					break
				}
			}
			if foundAlert {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !foundAlert {
			t.Fatalf("expected update_confirm_health_failed alert after exhausting retries (calls=%d)", calls.Load())
		}
		if calls.Load() != 4 {
			t.Fatalf("expected 4 health check attempts (initial + 3 retries), got %d", calls.Load())
		}
		st := a.UpdateStatus()
		if !st.Pending || st.State.ConfirmedAt != "" {
			t.Fatalf("persistent health failure must refuse auto-confirm: %+v", st)
		}
	})
}

type testRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newOfflineMirrorTestClient(t *testing.T, direct func(*http.Request) (*http.Response, error), servers ...*httptest.Server) *http.Client {
	t.Helper()
	transports := make(map[string]http.RoundTripper, len(servers))
	for _, s := range servers {
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatalf("parse server URL %q: %v", s.URL, err)
		}
		transports[u.Host] = s.Client().Transport
	}
	return &http.Client{
		Transport: testRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if tr, ok := transports[req.URL.Host]; ok {
				return tr.RoundTrip(req)
			}
			if direct != nil {
				return direct(req)
			}
			return nil, errors.New("unexpected offline request host: " + req.URL.Host)
		}),
	}
}

func makeSignedTestManifest(priv ed25519.PrivateKey, ver, pkgURL string, pkg []byte) server.UpdateManifest {
	man := server.UpdateManifest{
		Version:     ver,
		Build:       ver + "+deadbee",
		PublishedAt: "2026-12-17T00:00:00Z",
		Notes:       "signed mirror test release",
		URL:         pkgURL,
		SHA256:      util.SHA256Hex(pkg),
		Size:        int64(len(pkg)),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pkg)),
	}
	man.ManifestSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonicalManifestPayload(man)))
	return man
}

func TestSelfUpdateMirrorFallback(t *testing.T) {
	const (
		officialManifestURL = config.DefaultUpdateManifestURL
		officialPkgURL      = "https://github.com/MiohalationM/zteplus/releases/download/v9.12.0/zteplus.xz"
	)

	t.Run("official_url_matching_and_default_prefixes", func(t *testing.T) {
		validURLs := []string{
			officialManifestURL,
			officialPkgURL,
			"https://GITHUB.COM/MiohalationM/zteplus/releases/download/v1.0.0/manifest.json",
		}
		for _, u := range validURLs {
			if !isOfficialGitHubReleaseURL(u) {
				t.Fatalf("isOfficialGitHubReleaseURL(%q) = false, want true", u)
			}
		}
		invalidURLs := []string{
			"",
			"http://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json",
			"https://github.com:8443/MiohalationM/zteplus/releases/latest/download/manifest.json",
			"https://user:pass@github.com/MiohalationM/zteplus/releases/latest/download/manifest.json",
			"https://github.com.evil.example/MiohalationM/zteplus/releases/latest/download/manifest.json",
			"https://github.com/OtherUser/zteplus/releases/latest/download/manifest.json",
			"https://github.com/MiohalationM/zteplus/raw/main/manifest.json",
			"https://github.com/MiohalationM/zteplus/releases/../../OtherUser/zteplus/releases/manifest.json",
			"https://custom.example.com/manifest.json",
		}
		for _, u := range invalidURLs {
			if isOfficialGitHubReleaseURL(u) {
				t.Fatalf("isOfficialGitHubReleaseURL(%q) = true, want false", u)
			}
		}
		if len(defaultUpdateMirrorPrefixes) != 4 || defaultUpdateMirrorPrefixes[0] != defaultOfficialUpdateCDNBase {
			t.Fatalf("defaultUpdateMirrorPrefixes = %v, want 4 built-in prefixes starting with %s", defaultUpdateMirrorPrefixes, defaultOfficialUpdateCDNBase)
		}
		for _, p := range defaultUpdateMirrorPrefixes {
			mirrored, ok := buildUpdateMirrorURL(normalizeUpdateMirrorPrefix(p), officialManifestURL)
			if !ok {
				t.Fatalf("buildUpdateMirrorURL(%q, %q) failed", p, officialManifestURL)
			}
			if err := validatePublicFeedURL(mirrored); err != nil {
				t.Fatalf("validatePublicFeedURL(%q) rejected built-in mirror: %v", mirrored, err)
			}
		}
		if got, ok := officialUpdateCDNURL(officialPkgURL); !ok || got != "https://dl.zteplus.org/v9.12.0/zteplus.xz" {
			t.Fatalf("officialUpdateCDNURL(%q) = (%q, %v)", officialPkgURL, got, ok)
		}
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pkg, pkgELF := testBinaryPackage("-mirror-v912")
	pkgSUM := util.SHA256Hex(pkg)
	signedMan := makeSignedTestManifest(priv, "9.12.0", officialPkgURL, pkg)

	newTestApp := func(t *testing.T, client *http.Client, allowPrefixes ...string) *App {
		t.Helper()
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateHTTPClient = client
			o.UpdateURLValidator = func(raw string) error {
				if strings.HasPrefix(raw, "https://github.com/") || strings.HasPrefix(raw, "https://custom.example.com/") {
					return nil
				}
				for _, p := range allowPrefixes {
					if strings.HasPrefix(raw, p) {
						return nil
					}
				}
				return errors.New("rejected test URL: " + raw)
			}
		})
		if err := a.Store().Update(func(c *config.Config) error {
			c.Update.PublicKeyPath = keyFile
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}

	// (a) Direct GitHub fails (502 and dial error) -> falls back to mirror -> verifies Ed25519 manifest_signature -> succeeds.
	t.Run("check_update_falls_back_to_signed_mirror", func(t *testing.T) {
		var directHits, mirrorHits atomic.Int32
		mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mirrorHits.Add(1)
			if r.URL.Path != "/"+officialManifestURL {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(signedMan)
		}))
		defer mirror.Close()

		origMirrors := updateMirrorPrefixes
		updateMirrorPrefixes = []string{mirror.URL} // intentionally omit trailing slash to test normalization
		t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

		var failWith502 atomic.Bool
		failWith502.Store(true)
		client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
			directHits.Add(1)
			if failWith502.Load() {
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Status:     "502 Bad Gateway",
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("upstream blocked")),
					Request:    req,
				}, nil
			}
			return nil, errors.New("simulated TCP connect timeout")
		}, mirror)

		a := newTestApp(t, client, mirror.URL+"/")

		// Case 1: direct returns HTTP 502.
		chk, err := a.CheckUpdate(t.Context(), "")
		if err != nil {
			t.Fatalf("CheckUpdate via mirror (502 direct) failed: %v", err)
		}
		if !chk.HasUpdate || chk.LatestVersion != "9.12.0" || chk.ManifestURL != officialManifestURL || chk.URL != officialPkgURL || chk.SHA256 != pkgSUM {
			t.Fatalf("unexpected CheckUpdate result: %+v", chk)
		}
		if directHits.Load() != 1 || mirrorHits.Load() != 1 {
			t.Fatalf("hits mismatch: direct=%d mirror=%d, want 1/1", directHits.Load(), mirrorHits.Load())
		}

		// Case 2: direct returns network dial error.
		failWith502.Store(false)
		chk2, err := a.CheckUpdate(t.Context(), officialManifestURL)
		if err != nil || chk2.LatestVersion != "9.12.0" {
			t.Fatalf("CheckUpdate via mirror (dial error direct) failed: chk=%+v err=%v", chk2, err)
		}
		if directHits.Load() != 2 || mirrorHits.Load() != 2 {
			t.Fatalf("hits mismatch after dial error: direct=%d mirror=%d, want 2/2", directHits.Load(), mirrorHits.Load())
		}
	})

	// Canonical direct origin returning tampered manifest MUST fail closed immediately without touching mirrors.
	t.Run("direct_tampered_manifest_fails_closed_without_mirror", func(t *testing.T) {
		var mirrorHits atomic.Int32
		mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mirrorHits.Add(1)
			_ = json.NewEncoder(w).Encode(signedMan)
		}))
		defer mirror.Close()

		origMirrors := updateMirrorPrefixes
		updateMirrorPrefixes = []string{mirror.URL + "/"}
		t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

		tampered := signedMan
		tampered.Version = "9.99.99"
		rawTampered := mustJSONBytes(t, tampered)
		client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(rawTampered)),
				Request:    req,
			}, nil
		}, mirror)

		a := newTestApp(t, client, mirror.URL+"/")
		if _, err := a.CheckUpdate(t.Context(), officialManifestURL); err == nil {
			t.Fatal("CheckUpdate accepted tampered direct manifest")
		}
		if mirrorHits.Load() != 0 {
			t.Fatalf("mirrors were queried (%d times) after canonical direct manifest failed verification", mirrorHits.Load())
		}
	})

	// (b) Unsigned and tampered mirror manifests are rejected; falls back to next mirror with valid Ed25519 signature.
	t.Run("unsigned_and_tampered_mirrors_rejected_falls_back_to_valid_mirror", func(t *testing.T) {
		var hitsUnsigned, hitsTampered, hitsValid atomic.Int32

		unsignedMan := signedMan
		unsignedMan.ManifestSignature = ""
		mirrorUnsigned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitsUnsigned.Add(1)
			_ = json.NewEncoder(w).Encode(unsignedMan)
		}))
		defer mirrorUnsigned.Close()

		tamperedMan := signedMan
		tamperedMan.Version = "9.12.1-evil"
		mirrorTampered := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitsTampered.Add(1)
			_ = json.NewEncoder(w).Encode(tamperedMan)
		}))
		defer mirrorTampered.Close()

		mirrorValid := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitsValid.Add(1)
			if r.URL.Path != "/"+officialManifestURL {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(signedMan)
		}))
		defer mirrorValid.Close()

		origMirrors := updateMirrorPrefixes
		updateMirrorPrefixes = []string{mirrorUnsigned.URL + "/", mirrorTampered.URL + "/", mirrorValid.URL + "/"}
		t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

		client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("direct github unreachable")
		}, mirrorUnsigned, mirrorTampered, mirrorValid)

		a := newTestApp(t, client, mirrorUnsigned.URL+"/", mirrorTampered.URL+"/", mirrorValid.URL+"/")
		chk, err := a.CheckUpdate(t.Context(), officialManifestURL)
		if err != nil {
			t.Fatalf("CheckUpdate should succeed via third valid mirror: %v", err)
		}
		if chk.LatestVersion != "9.12.0" || chk.SHA256 != pkgSUM {
			t.Fatalf("unexpected CheckUpdate result: %+v", chk)
		}
		if hitsUnsigned.Load() != 1 || hitsTampered.Load() != 1 || hitsValid.Load() != 1 {
			t.Fatalf("unexpected mirror hit counts: unsigned=%d tampered=%d valid=%d", hitsUnsigned.Load(), hitsTampered.Load(), hitsValid.Load())
		}

		// When NO mirror has a valid signature, fail closed with signature error.
		updateMirrorPrefixes = []string{mirrorUnsigned.URL + "/", mirrorTampered.URL + "/"}
		if _, err := a.CheckUpdate(t.Context(), officialManifestURL); err == nil || !strings.Contains(err.Error(), "签名") {
			t.Fatalf("expected signature failure when all mirrors are unsigned/tampered, got: %v", err)
		}
	})

	// (c) PreviewUpdate(Action:"fetch") when direct GitHub fails -> fetches manifest via mirror 1
	//     -> tries mirror 1 for zteplus.xz -> mirror 1 serves corrupted bytes (wrong SHA-256)
	//     -> resets temp file, tries direct (fails), falls back to mirror 2 -> succeeds & verifies!
	t.Run("preview_fetch_recovers_from_corrupted_mirror_package", func(t *testing.T) {
		var mu sync.Mutex
		var pkgAttemptOrder []string
		recordPkg := func(src string) {
			mu.Lock()
			pkgAttemptOrder = append(pkgAttemptOrder, src)
			mu.Unlock()
		}

		corruptPayload := append([]byte("CORRUPTED-MIRROR1-PAYLOAD-"), pkg...)
		mirror1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + officialManifestURL:
				_ = json.NewEncoder(w).Encode(signedMan)
			case "/" + officialPkgURL:
				recordPkg("mirror1")
				_, _ = w.Write(corruptPayload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror1.Close()

		mirror2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + officialPkgURL:
				recordPkg("mirror2")
				_, _ = w.Write(pkg)
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror2.Close()

		origMirrors := updateMirrorPrefixes
		updateMirrorPrefixes = []string{mirror1.URL + "/", mirror2.URL + "/"}
		t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

		client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == officialPkgURL {
				recordPkg("direct")
			}
			return nil, errors.New("direct github blocked")
		}, mirror1, mirror2)

		a := newTestApp(t, client, mirror1.URL+"/", mirror2.URL+"/")
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
			Action:      "fetch",
			ManifestURL: officialManifestURL,
		})
		if err != nil {
			t.Fatalf("PreviewUpdate via mirror fallback failed: %v", err)
		}
		if preview.Source != "fetch" || preview.PackageSHA256 != pkgSUM || preview.PackageSize != int64(len(pkg)) ||
			preview.BinarySize != int64(len(pkgELF)) || !preview.Signed || preview.SignatureState != "verified" ||
			preview.Version != "9.12.0" || preview.ManifestURL != officialManifestURL {
			t.Fatalf("unexpected PreviewUpdate result: %+v", preview)
		}
		wantOrder := []string{"mirror1", "direct", "mirror2"}
		if strings.Join(pkgAttemptOrder, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("package attempt order = %v, want %v", pkgAttemptOrder, wantOrder)
		}
		// Verify staged file was cleanly reset/truncated (no bytes concatenated from mirror1) and applies cleanly.
		if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatalf("ApplyUpdate after mirror fallback failed: %v", err)
		}
		if got, err := os.ReadFile(a.updatePackagePath()); err != nil || !bytes.Equal(got, pkg) {
			t.Fatalf("applied package mismatch after mirror recovery: err=%v len=%d want=%d", err, len(got), len(pkg))
		}
	})

	// (d) Non-official custom URLs NEVER fall back to mirrors (manifest, other GitHub repo, and direct package fetch).
	t.Run("non_official_custom_urls_never_use_mirrors", func(t *testing.T) {
		var mirrorHits atomic.Int32
		mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mirrorHits.Add(1)
			_ = json.NewEncoder(w).Encode(signedMan)
		}))
		defer mirror.Close()

		origMirrors := updateMirrorPrefixes
		updateMirrorPrefixes = []string{mirror.URL + "/"}
		t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

		client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Status:     "502 Bad Gateway",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("custom origin down")),
				Request:    req,
			}, nil
		}, mirror)

		a := newTestApp(t, client, mirror.URL+"/")

		if _, err := a.CheckUpdate(t.Context(), "https://custom.example.com/manifest.json"); err == nil {
			t.Fatal("expected custom manifest URL check to fail when origin returns 502")
		}
		if _, err := a.CheckUpdate(t.Context(), "https://github.com/OtherUser/zteplus/releases/latest/download/manifest.json"); err == nil {
			t.Fatal("expected non-official GitHub repo manifest URL check to fail when origin returns 502")
		}
		if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
			Action: "fetch",
			URL:    "https://custom.example.com/zteplus.xz",
			SHA256: pkgSUM,
		}); err == nil {
			t.Fatal("expected custom direct package fetch to fail when origin returns 502")
		}
		if mirrorHits.Load() != 0 {
			t.Fatalf("mirrors were hit %d times for non-official custom URLs, want 0", mirrorHits.Load())
		}
	})
}

func TestSelfUpdateHedgedMirrorFailover(t *testing.T) {
	const (
		officialManifestURL = config.DefaultUpdateManifestURL
		officialPkgURL      = "https://github.com/MiohalationM/zteplus/releases/download/v9.13.0/zteplus.xz"
	)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, _ := testBinaryPackage("-hedged-v913")
	pkgSUM := util.SHA256Hex(pkg)
	signedMan := makeSignedTestManifest(priv, "9.13.0", officialPkgURL, pkg)

	mirror0Started := make(chan struct{})
	mirror0Canceled := make(chan struct{})
	var startOnce, cancelOnce sync.Once
	var mirror0Hits, mirror1Hits atomic.Int32
	var mirror1SawMirror0Started atomic.Bool

	stalledMirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirror0Hits.Add(1)
		startOnce.Do(func() { close(mirror0Started) })
		select {
		case <-r.Context().Done():
			cancelOnce.Do(func() { close(mirror0Canceled) })
		case <-time.After(5 * time.Second):
		}
	}))
	defer stalledMirror.Close()

	fastMirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirror1Hits.Add(1)
		select {
		case <-mirror0Started:
			mirror1SawMirror0Started.Store(true)
		default:
		}
		if r.URL.Path != "/"+officialManifestURL {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(signedMan)
	}))
	defer fastMirror.Close()

	origMirrors := updateMirrorPrefixes
	origHedgeDelay := updateMirrorHedgeDelay
	updateMirrorPrefixes = []string{stalledMirror.URL + "/", fastMirror.URL + "/"}
	updateMirrorHedgeDelay = 40 * time.Millisecond
	t.Cleanup(func() {
		updateMirrorPrefixes = origMirrors
		updateMirrorHedgeDelay = origHedgeDelay
	})

	client := newOfflineMirrorTestClient(t, func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("direct github stalled")
	}, stalledMirror, fastMirror)

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = client
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, "https://github.com/") ||
				strings.HasPrefix(raw, stalledMirror.URL+"/") ||
				strings.HasPrefix(raw, fastMirror.URL+"/") {
				return nil
			}
			return errors.New("rejected test URL: " + raw)
		}
	})
	if err := a.Store().Update(func(c *config.Config) error {
		c.Update.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	chk, err := a.CheckUpdate(t.Context(), officialManifestURL)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hedged CheckUpdate failed: %v", err)
	}
	if !chk.HasUpdate || chk.LatestVersion != "9.13.0" || chk.SHA256 != pkgSUM {
		t.Fatalf("unexpected CheckUpdate result: %+v", chk)
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("hedged CheckUpdate took %v, expected well under stall duration", elapsed)
	}
	if mirror0Hits.Load() != 1 || mirror1Hits.Load() != 1 {
		t.Fatalf("unexpected mirror hits: mirror0=%d mirror1=%d, want 1/1", mirror0Hits.Load(), mirror1Hits.Load())
	}
	if !mirror1SawMirror0Started.Load() {
		t.Fatal("mirror1 ran before mirror0 started; expected staggered hedge")
	}
	select {
	case <-mirror0Canceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("stalled mirror0 request was not canceled after mirror1 succeeded")
	}
}

func TestSelfUpdateDirectELFModeApplyConfirmDeleteAndRollback(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(14 << 20)
	a := newFeatureApp(t, free, nil)

	// Seed Layout 2 Direct-ELF mode (zteplus exists, zteplus.xz does NOT exist).
	_, oldELF := testBinaryPackage("-direct-old")
	oldSHA := util.SHA256Hex(oldELF)
	if err := os.WriteFile(a.directELFPath(), oldELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.directELFSHAFile(), []byte(oldSHA+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldMD5, err := md5FileHex(a.directELFPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.directELFMD5File(), []byte(oldMD5+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !a.isDirectELFMode() {
		t.Fatal("expected isDirectELFMode() == true")
	}

	newPkg, newELF := testBinaryPackage("-direct-new")
	newSHA := util.SHA256Hex(newELF)
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
		Action: "upload", Data: newPkg, Version: "1.2.0",
	})
	if err != nil {
		t.Fatalf("Direct-ELF PreviewUpdate failed: %v", err)
	}
	if preview.CurrentPackageSHA != oldSHA || preview.CurrentPackageSize != int64(len(oldELF)) {
		t.Fatalf("unexpected direct preview baseline: %+v", preview)
	}
	// Direct-ELF preview must remove temporary decompressed ELF from tmpfs while keeping pkgPath.
	tmpDir := filepath.Join(a.Store().Get().RuntimeDir, "tmp")
	if bins, _ := filepath.Glob(filepath.Join(tmpDir, "update-bin-*.elf")); len(bins) != 0 {
		t.Fatalf("Direct-ELF PreviewUpdate must delete temporary binPath from tmpfs, found %v", bins)
	}
	if pkgs, _ := filepath.Glob(filepath.Join(tmpDir, "update-pkg-*.xz")); len(pkgs) != 1 {
		t.Fatalf("Direct-ELF PreviewUpdate must retain pkgPath in tmpfs, found %v", pkgs)
	}

	res, err := a.ApplyUpdate(t.Context(), preview.Confirm)
	if err != nil || !res.OK || !res.Pending || !res.Restart {
		t.Fatalf("Direct-ELF ApplyUpdate = %+v err=%v", res, err)
	}
	if res.State.TargetSHA256 != newSHA || res.State.PreviousSHA256 != oldSHA {
		t.Fatalf("unexpected Direct-ELF state: %+v", res.State)
	}
	if regularFileExists(a.updatePackagePath()) {
		t.Fatal("Direct-ELF apply must not create zteplus.xz")
	}
	if regularFileExists(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")) {
		t.Fatal("Direct-ELF apply must not pin zteplus.next in tmpfs")
	}
	gotBin, err := os.ReadFile(a.directELFPath())
	if err != nil || !bytes.Equal(gotBin, newELF) {
		t.Fatalf("Direct-ELF binary not updated: err=%v", err)
	}
	if st, err := os.Stat(a.directELFPath()); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("Direct-ELF binary not executable: err=%v mode=%v", err, st.Mode())
	}
	newMD5, _ := md5FileHex(a.directELFPath())
	if readSidecarSHA(a.directELFSHAFile()) != newSHA || readSidecarSHA(a.directELFMD5File()) != newMD5 {
		t.Fatalf("Direct-ELF sidecars mismatch: sha=%q md5=%q", readSidecarSHA(a.directELFSHAFile()), readSidecarSHA(a.directELFMD5File()))
	}
	if gotPrev, _ := os.ReadFile(a.directELFBackupPath()); !bytes.Equal(gotPrev, oldELF) {
		t.Fatal("Direct-ELF .prev backup mismatch")
	}
	if readSidecarSHA(a.directELFBackupSHAFile()) != oldSHA || readSidecarSHA(a.directELFBackupMD5File()) != oldMD5 {
		t.Fatal("Direct-ELF .prev sidecars mismatch")
	}

	st := a.UpdateStatus()
	if st.PackagePath != a.directELFPath() || st.PackageSHA256 != newSHA || st.Backup == nil || st.Backup.Path != a.directELFBackupPath() {
		t.Fatalf("unexpected Direct-ELF UpdateStatus: %+v", st)
	}

	// Rollback restores old ELF + SHA-256 + MD5 sidecars without staging in tmpfs.
	rb, err := a.RollbackUpdate(t.Context(), "direct rollback test")
	if err != nil || !rb.OK || rb.Pending || !rb.Restart {
		t.Fatalf("Direct-ELF RollbackUpdate = %+v err=%v", rb, err)
	}
	if got, _ := os.ReadFile(a.directELFPath()); !bytes.Equal(got, oldELF) {
		t.Fatal("Direct-ELF rollback did not restore old binary")
	}
	if readSidecarSHA(a.directELFSHAFile()) != oldSHA || readSidecarSHA(a.directELFMD5File()) != oldMD5 {
		t.Fatal("Direct-ELF rollback did not restore sidecars")
	}
	if regularFileExists(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")) {
		t.Fatal("Direct-ELF rollback must not pin zteplus.next in tmpfs")
	}

	// Delete backup removes .prev + .prev.sha256 + .prev.md5 cleanly.
	if _, err := a.DeleteUpdateBackup(t.Context()); err != nil {
		t.Fatalf("Direct-ELF DeleteUpdateBackup failed: %v", err)
	}
	if regularFileExists(a.directELFBackupPath()) || regularFileExists(a.directELFBackupSHAFile()) || regularFileExists(a.directELFBackupMD5File()) {
		t.Fatal("Direct-ELF backup files not cleaned up")
	}

	// Space floor enforced in Direct-ELF mode (free below 2.50 MiB).
	free.Store(config.DefaultFlashFloorBytes - 1)
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg}); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected Direct-ELF flash floor rejection, got %v", err)
	}
	free.Store(14 << 20)

	// Hardlink fallback still works for >5 MiB direct ELF binaries (uses maxSelfUpdateBinary).
	bigOldELF := append(testStaticELF(183, false), bytes.Repeat([]byte("A"), 6<<20)...)
	if err := os.WriteFile(a.directELFPath(), bigOldELF, 0o755); err != nil {
		t.Fatal(err)
	}
	origLink := linkFile
	linkFile = func(string, string) error { return errors.New("EXDEV no hardlinks") }
	t.Cleanup(func() { linkFile = origLink })
	pBig, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "1.2.1"})
	if err != nil {
		t.Fatalf("big Direct-ELF preview: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), pBig.Confirm); err != nil {
		t.Fatalf("big Direct-ELF apply with copy fallback failed: %v", err)
	}
	if got, _ := os.ReadFile(a.directELFBackupPath()); !bytes.Equal(got, bigOldELF) {
		t.Fatal("big Direct-ELF .prev backup mismatch after copy fallback")
	}
	if got, _ := os.ReadFile(a.directELFPath()); !bytes.Equal(got, newELF) {
		t.Fatal("big Direct-ELF binary mismatch after copy fallback")
	}
}

// TestSelfUpdateDirectELFPostWriteSpaceFloorRollback verifies P1·09: if real
// post-write free space drops below FlashFloorBytes, applyUpdateDirectELFLocked
// restores the previous binary & sidecars and returns an error.
func TestSelfUpdateDirectELFPostWriteSpaceFloorRollback(t *testing.T) {
	oldELF := append(testStaticELF(183, false), []byte("old-elf-v1")...)
	newELF := append(testStaticELF(183, false), []byte("new-elf-v2")...)
	newPkg := testReleasePackage(newELF, 0x01)
	oldSHA := util.SHA256Hex(oldELF)
	oldMD5 := md5HexBytes(oldELF)

	var free atomic.Int64
	free.Store(14 << 20)
	var directPath string
	a := newFeatureApp(t, nil, func(o *Options) {
		o.FreeSpace = func(string) (int64, error) {
			if directPath != "" {
				if cur, err := os.ReadFile(directPath); err == nil && bytes.Equal(cur, newELF) {
					return config.DefaultFlashFloorBytes - 1, nil
				}
			}
			return free.Load(), nil
		}
	})
	directPath = a.directELFPath()
	if err := os.WriteFile(a.directELFPath(), oldELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.directELFSHAFile(), []byte(oldSHA+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.directELFMD5File(), []byte(oldMD5+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "2.0.0"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err == nil || !strings.Contains(err.Error(), "低于安全底线") {
		t.Fatalf("expected post-write floor rollback error, got %v", err)
	}
	if got, _ := os.ReadFile(a.directELFPath()); !bytes.Equal(got, oldELF) {
		t.Fatal("Direct-ELF binary was not restored after post-write floor failure")
	}
	if readSidecarSHA(a.directELFSHAFile()) != oldSHA || readSidecarSHA(a.directELFMD5File()) != oldMD5 {
		t.Fatal("Direct-ELF sidecars were not restored after post-write floor failure")
	}
	if a.UpdatePending() {
		t.Fatal("UpdatePending must remain false after post-write rollback")
	}
}

// TestSelfUpdateManualConfirmVerifiesRunningBinary verifies P1·09: manual
// ConfirmUpdate refuses to clear pending state when the running binary digest
// does not match the staged update target.
func TestSelfUpdateManualConfirmVerifiesRunningBinary(t *testing.T) {
	wrongELF := append(testStaticELF(183, false), []byte("wrong-running-elf")...)
	targetELF := append(testStaticELF(183, false), []byte("target-elf")...)
	targetPkg := testReleasePackage(targetELF, 0x01)
	exePath := filepath.Join(t.TempDir(), "running-zteplus")
	if err := os.WriteFile(exePath, wrongELF, 0o755); err != nil {
		t.Fatal(err)
	}

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateSelfExecutable = func() (string, error) { return exePath, nil }
	})
	prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: targetPkg, Version: "9.9.9"})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}
	if _, err := a.ConfirmUpdate(t.Context()); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("expected ConfirmUpdate mismatch error, got %v", err)
	}
	if !a.UpdatePending() {
		t.Fatal("UpdatePending must remain true after rejected manual confirm")
	}
}

// TestSelfUpdateLateCheckResponseBlockedByDisableAndURLChange verifies P1·09:
// disabling online updates or switching the manifest URL cancels any in-flight
// check and prevents its late response from overwriting LastCheck; CheckState
// distinguishes disabled/unchecked/source_unreachable/up_to_date/update_available.
func TestSelfUpdateLateCheckResponseBlockedByDisableAndURLChange(t *testing.T) {
	entered := make(chan struct{}, 2)
	var releaseMu sync.Mutex
	release := make(chan struct{})
	getRelease := func() chan struct{} {
		releaseMu.Lock()
		defer releaseMu.Unlock()
		return release
	}
	var failMode atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-getRelease():
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`{"version":"9.9.9","build":"late","url":"https://example.invalid/zteplus.xz","sha256":"` + strings.Repeat("a", 64) + `","size":1024}`))
	}))
	defer srv.Close()

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(string) error { return nil }
	})

	if st := a.UpdateStatus(); st.CheckState != "unchecked" {
		t.Fatalf("initial CheckState=%q want unchecked", st.CheckState)
	}

	failMode.Store(true)
	if _, err := a.CheckUpdate(t.Context(), srv.URL+"/manifest.json"); err == nil {
		t.Fatal("expected CheckUpdate error when source unreachable")
	}
	if st := a.UpdateStatus(); st.CheckState != "source_unreachable" || st.LastCheckError == "" {
		t.Fatalf("expected source_unreachable with LastCheckError, got state=%q err=%q", st.CheckState, st.LastCheckError)
	}

	failMode.Store(false)
	errCh := make(chan error, 1)
	go func() {
		_, err := a.CheckUpdate(context.Background(), srv.URL+"/manifest.json")
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("check request never reached server")
	}
	off := false
	st, err := a.UpdateSettings(t.Context(), server.UpdateSettingsPatch{OnlineEnabled: &off})
	if err != nil {
		t.Fatalf("UpdateSettings disable: %v", err)
	}
	if st.CheckState != "disabled" || st.LastCheck != nil {
		t.Fatalf("expected disabled with nil LastCheck, got state=%q last=%+v", st.CheckState, st.LastCheck)
	}
	close(release)
	if err := <-errCh; err == nil {
		t.Fatal("expected cancelled/stale check to return error")
	}
	if st := a.UpdateStatus(); st.LastCheck != nil || st.CheckState != "disabled" {
		t.Fatalf("late response overwrote disabled update state: %+v", st)
	}

	on := true
	_, _ = a.UpdateSettings(t.Context(), server.UpdateSettingsPatch{OnlineEnabled: &on})
	releaseMu.Lock()
	release = make(chan struct{})
	releaseMu.Unlock()
	go func() {
		_, err := a.CheckUpdate(context.Background(), srv.URL+"/old.json")
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("second check request never reached server")
	}
	newURL := srv.URL + "/new.json"
	st, err = a.UpdateSettings(t.Context(), server.UpdateSettingsPatch{ManifestURL: &newURL})
	if err != nil {
		t.Fatalf("UpdateSettings url switch: %v", err)
	}
	if st.CheckState != "unchecked" {
		t.Fatalf("expected unchecked after URL switch, got %q", st.CheckState)
	}
	close(getRelease())
	if err := <-errCh; err == nil {
		t.Fatal("expected old-URL check to fail after URL switch")
	}
	if st := a.UpdateStatus(); st.LastCheck != nil {
		t.Fatalf("late old-URL response overwrote LastCheck: %+v", st.LastCheck)
	}
}

func TestHealthFailureRecoveryTargets(t *testing.T) {
	for _, backup := range []bool{false, true} {
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateHealthCheck = func(context.Context) error { return errors.New("local fail") }
		})
		old, _ := testBinaryPackage("-stable")
		if backup {
			seedUpdatePackage(t, a, old)
		}
		pkg, _ := testBinaryPackage("-candidate")
		preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: pkg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
			t.Fatal(err)
		}
		restarts, stops := 0, 0
		a.SetUpdateRestartHook(func() { restarts++ })
		a.SetUpdateStopHook(func() { stops++ })
		a.autoConfirmUpdate(t.Context(), time.Millisecond)
		if backup {
			actual, _ := os.ReadFile(a.updatePackagePath())
			if restarts != 1 || stops != 0 || a.UpdateStatus().Pending || !bytes.Equal(actual, old) {
				t.Fatal("verified previous generation not restored")
			}
		} else if _, err = os.Stat(a.store.Path() + ".direct"); err != nil || stops != 1 || restarts != 0 {
			t.Fatal("missing direct recovery", err)
		}
	}
}

func uniqueDirDiskBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	type fileKey struct {
		info os.FileInfo
	}
	var seen []fileKey
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := os.Stat(filepath.Join(dir, e.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		dup := false
		for _, k := range seen {
			if os.SameFile(k.info, info) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		seen = append(seen, fileKey{info: info})
		total += info.Size()
	}
	return total
}

func TestSelfUpdateConfirmAndAutoConfirmReclaimBackup(t *testing.T) {
	t.Run("manual_confirm_reclaims_backup", func(t *testing.T) {
		oldPkg, _ := testSizedBinaryPackage("-reclaim-old", 256<<10)
		newPkg, newELF := testSizedBinaryPackage("-reclaim-new", 260<<10)
		exePath := filepath.Join(t.TempDir(), "running-manual")
		if err := os.WriteFile(exePath, newELF, 0o755); err != nil {
			t.Fatal(err)
		}
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateSelfExecutable = func() (string, error) { return exePath, nil }
		})
		seedUpdatePackage(t, a, oldPkg)
		prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: model.Version})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err != nil {
			t.Fatal(err)
		}
		shaStat, err := os.Stat(a.updateBackupSHAFile())
		if err != nil {
			t.Fatal(err)
		}
		wantFreed := int64(len(oldPkg)) + shaStat.Size()
		res, err := a.ConfirmUpdate(t.Context())
		if err != nil {
			t.Fatalf("ConfirmUpdate: %v", err)
		}
		if res.Pending || res.FreedBytes != wantFreed {
			t.Fatalf("ConfirmUpdate=%+v want freed=%d", res, wantFreed)
		}
		if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
			t.Fatal("backup files were not reclaimed on manual confirm")
		}
		if st := a.UpdateStatus(); st.Backup != nil || st.ReclaimableBytes != 0 {
			t.Fatalf("unexpected status after manual confirm: %+v", st)
		}
	})

	t.Run("auto_confirm_reclaims_backup", func(t *testing.T) {
		oldPkg, _ := testSizedBinaryPackage("-auto-reclaim-old", 256<<10)
		newPkg, newELF := testSizedBinaryPackage("-auto-reclaim-new", 260<<10)
		exePath := filepath.Join(t.TempDir(), "running-auto")
		if err := os.WriteFile(exePath, newELF, 0o755); err != nil {
			t.Fatal(err)
		}
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateSelfExecutable = func() (string, error) { return exePath, nil }
			o.UpdateHealthCheck = func(context.Context) error { return nil }
		})
		seedUpdatePackage(t, a, oldPkg)
		prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: model.Version})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err != nil {
			t.Fatal(err)
		}
		if !regularFileExists(a.updateBackupPath()) || !regularFileExists(a.updateBackupSHAFile()) {
			t.Fatal("expected .prev backup before auto-confirm")
		}
		a.autoConfirmUpdate(t.Context(), time.Millisecond)
		if a.UpdatePending() {
			t.Fatal("expected UpdatePending() == false after auto-confirm")
		}
		if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
			t.Fatal("backup files were not reclaimed on auto-confirm")
		}
		if st := a.UpdateStatus(); st.Pending || st.Backup != nil || st.ReclaimableBytes != 0 || st.State.ConfirmedAt == "" {
			t.Fatalf("unexpected status after auto-confirm: %+v", st)
		}
	})
}

func TestSelfUpdateTightFlashInPlaceSwap(t *testing.T) {
	oldPkg, _ := testSizedBinaryPackage("-tight-old", (3400 << 10))
	newPkg, newELF := testSizedBinaryPackage("-tight-new", (3450 << 10))
	newSUM := util.SHA256Hex(newPkg)

	var capacity int64
	var minObservedFree atomic.Int64
	minObservedFree.Store(1 << 60)
	var binDir string
	a := newFeatureApp(t, nil, func(o *Options) {
		o.FreeSpace = func(string) (int64, error) {
			if binDir == "" {
				return 3584 << 10, nil
			}
			f := capacity - uniqueDirDiskBytes(binDir)
			for {
				cur := minObservedFree.Load()
				if f >= cur || minObservedFree.CompareAndSwap(cur, f) {
					break
				}
			}
			return f, nil
		}
	})
	binDir = a.binDir
	seedUpdatePackage(t, a, oldPkg)
	// Start with exactly 3.50 MiB free on /Plugin: dual-slot (3.37 MiB + 2.50 MiB)
	// does NOT fit, while RAM-backed in-place swap keeps >= 2.50 MiB floor.
	const initialFree = int64(3584 << 10)
	capacity = uniqueDirDiskBytes(binDir) + initialFree
	minObservedFree.Store(initialFree)

	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "2.1.0"})
	if err != nil {
		t.Fatalf("tight-flash PreviewUpdate failed: %v", err)
	}
	wantAfter := initialFree + int64(len(oldPkg)) - int64(len(newPkg))
	if preview.PluginFreeAfter != wantAfter || preview.PluginFreeAfter < config.DefaultFlashFloorBytes {
		t.Fatalf("unexpected tight-flash preview=%+v wantAfter=%d", preview, wantAfter)
	}

	res, err := a.ApplyUpdate(t.Context(), preview.Confirm)
	if err != nil {
		t.Fatalf("tight-flash ApplyUpdate failed: %v", err)
	}
	if !res.OK || res.Pending || !res.Restart || res.State.ConfirmedAt == "" || res.State.TargetSHA256 != newSUM {
		t.Fatalf("unexpected tight-flash ApplyUpdate result=%+v", res)
	}
	if a.UpdatePending() {
		t.Fatal("UpdatePending must be false after in-place swap")
	}
	if regularFileExists(a.updateBackupPath()) || regularFileExists(a.updateBackupSHAFile()) {
		t.Fatal("in-place swap must not leave .prev backup files on flash")
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, newPkg) || readSidecarSHA(a.updateSHAFile()) != newSUM {
		t.Fatal("in-place swap did not install verified new package")
	}
	if nextBin, err := os.ReadFile(filepath.Join(a.Store().Get().RuntimeDir, "bin", "zteplus.next")); err != nil || !bytes.Equal(nextBin, newELF) {
		t.Fatalf("in-place zteplus.next mismatch err=%v", err)
	}
	if gotMin := minObservedFree.Load(); gotMin < config.DefaultFlashFloorBytes {
		t.Fatalf("tight-flash swap breached flash floor: minObservedFree=%d floor=%d", gotMin, config.DefaultFlashFloorBytes)
	}
	if st := a.UpdateStatus(); st.Pending || st.Backup != nil || st.ReclaimableBytes != 0 {
		t.Fatalf("unexpected status after in-place swap: %+v", st)
	}
	assertNoTempUpdateFiles(t, a.binDir)

	// Case B: dual-slot succeeds by reclaiming a distinct stale .prev backup first.
	stalePrev, _ := testSizedBinaryPackage("-stale-prev", 3400<<10)
	if err := os.WriteFile(a.updateBackupPath(), stalePrev, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.updateBackupSHAFile(), []byte(util.SHA256Hex(stalePrev)+"  zteplus.xz.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	thirdPkg, _ := testSizedBinaryPackage("-dual-reclaim-new", 3450<<10)
	// Free = 3.50 MiB, stale .prev = 3.32 MiB -> reclaiming stale .prev yields 6.82 MiB, enough for dual-slot!
	capacity = uniqueDirDiskBytes(binDir) + initialFree
	minObservedFree.Store(initialFree)
	pB, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: thirdPkg, Version: "2.2.0"})
	if err != nil {
		t.Fatalf("Case B PreviewUpdate failed: %v", err)
	}
	resB, err := a.ApplyUpdate(t.Context(), pB.Confirm)
	if err != nil || !resB.OK || !resB.Pending || !resB.Restart {
		t.Fatalf("Case B ApplyUpdate=%+v err=%v", resB, err)
	}
	if gotPrev, _ := os.ReadFile(a.updateBackupPath()); !bytes.Equal(gotPrev, newPkg) {
		t.Fatal("Case B did not preserve previous generation as hardlink backup")
	}
	if gotMin := minObservedFree.Load(); gotMin < config.DefaultFlashFloorBytes {
		t.Fatalf("Case B breached flash floor: minObservedFree=%d floor=%d", gotMin, config.DefaultFlashFloorBytes)
	}
}

func TestSelfUpdateTightFlashInPlaceRollbackOnWriteFailure(t *testing.T) {
	cases := []struct {
		name string
		hook func(dst, src string, limit int64, perm os.FileMode) error
		want string
	}{
		{
			name: "write_error",
			hook: func(dst, src string, limit int64, perm os.FileMode) error {
				return errors.New("simulated flash write failure")
			},
			want: "simulated flash write failure",
		},
		{
			name: "corrupt_sha_after_write",
			hook: func(dst, src string, limit int64, perm os.FileMode) error {
				return os.WriteFile(dst, []byte("corrupted-payload"), perm)
			},
			want: "SHA-256",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldPkg, _ := testSizedBinaryPackage("-rb-old", 3400<<10)
			newPkg, _ := testSizedBinaryPackage("-rb-new", 3450<<10)
			var capacity int64
			var binDir string
			a := newFeatureApp(t, nil, func(o *Options) {
				o.FreeSpace = func(string) (int64, error) {
					if binDir == "" {
						return 3584 << 10, nil
					}
					return capacity - uniqueDirDiskBytes(binDir), nil
				}
			})
			binDir = a.binDir
			oldSUM := seedUpdatePackage(t, a, oldPkg)
			capacity = uniqueDirDiskBytes(binDir) + (3584 << 10)

			prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg, Version: "3.0.0"})
			if err != nil {
				t.Fatalf("PreviewUpdate: %v", err)
			}
			origWrite := writeUpdatePackageFile
			writeUpdatePackageFile = tc.hook
			t.Cleanup(func() { writeUpdatePackageFile = origWrite })

			_, err = a.ApplyUpdate(t.Context(), prev.Confirm)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
			gotOld, rerr := os.ReadFile(a.updatePackagePath())
			if rerr != nil || !bytes.Equal(gotOld, oldPkg) {
				t.Fatalf("original zteplus.xz was not restored byte-identically from RAM: err=%v len=%d want=%d", rerr, len(gotOld), len(oldPkg))
			}
			if readSidecarSHA(a.updateSHAFile()) != oldSUM {
				t.Fatalf("original sha256 sidecar mismatch: got=%q want=%q", readSidecarSHA(a.updateSHAFile()), oldSUM)
			}
			if a.UpdatePending() {
				t.Fatal("UpdatePending must remain false after failed in-place swap")
			}
		})
	}
}

func TestSelfUpdateTightFlashRejectsTrulyInsufficient(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1536 << 10) // 1.50 MiB free
	a := newFeatureApp(t, free, nil)
	oldPkg, _ := testSizedBinaryPackage("-low-old", 3400<<10) // ~3.32 MiB
	seedUpdatePackage(t, a, oldPkg)
	newPkg, _ := testSizedBinaryPackage("-low-new", 4096<<10) // ~4.00 MiB

	// 1.50 + 3.32 - 4.06 = 0.76 MiB < 2.50 MiB floor: strictly rejected.
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg}); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected PreviewUpdate rejection for truly insufficient flash, got %v", err)
	}

	// Also reject in ApplyUpdate if free space drops after a valid preview.
	free.Store(1 << 30)
	prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: newPkg})
	if err != nil {
		t.Fatalf("PreviewUpdate with ample space: %v", err)
	}
	free.Store(1536 << 10)
	if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("expected ApplyUpdate rejection for truly insufficient flash, got %v", err)
	}
	if got, _ := os.ReadFile(a.updatePackagePath()); !bytes.Equal(got, oldPkg) {
		t.Fatal("existing package was modified despite insufficient space rejection")
	}
}

type updateRoundTripFunc func(*http.Request) (*http.Response, error)

func (f updateRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type countingStallBody struct {
	prefix     []byte
	sentPrefix bool
	closed     chan struct{}
	closeOnce  sync.Once
	closeCount atomic.Int32
}

func (b *countingStallBody) Read(p []byte) (int, error) {
	if !b.sentPrefix && len(b.prefix) > 0 {
		b.sentPrefix = true
		n := copy(p, b.prefix)
		return n, nil
	}
	<-b.closed
	return 0, errors.New("body closed after stall")
}

func (b *countingStallBody) Close() error {
	b.closeCount.Add(1)
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestSelfUpdateSlowSteadyDownloadAndProgressPhases(t *testing.T) {
	origIdle := updatePackageIdleTimeout
	origMax := updatePackageCandidateMaxTimeout
	updatePackageIdleTimeout = 140 * time.Millisecond
	updatePackageCandidateMaxTimeout = 5 * time.Second
	t.Cleanup(func() {
		updatePackageIdleTimeout = origIdle
		updatePackageCandidateMaxTimeout = origMax
	})

	pkg, _ := testSizedBinaryPackage("-slow-steady", 16<<10)
	pkgSUM := util.SHA256Hex(pkg)
	rawNotes := "  ## 更新内容\r\n- 第一条\r- 第二条\r\n  "
	wantNotes := "## 更新内容\n- 第一条\n- 第二条"

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(server.UpdateManifest{
			Version: "9.20.0", Build: "slow-steady", PublishedAt: "2026-12-25T00:00:00Z",
			Notes: rawNotes, URL: srv.URL + "/release/zteplus-v9.20.0.xz",
			SHA256: pkgSUM, Size: int64(len(pkg)),
		})
	})
	mux.HandleFunc("/release/zteplus-v9.20.0.xz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		flusher, _ := w.(http.Flusher)
		// Send 10 chunks spaced 45ms apart (~450ms total > 140ms idle timeout).
		chunkSize := (len(pkg) + 9) / 10
		for off := 0; off < len(pkg); off += chunkSize {
			end := off + chunkSize
			if end > len(pkg) {
				end = len(pkg)
			}
			_, _ = w.Write(pkg[off:end])
			if flusher != nil {
				flusher.Flush()
			}
			if end < len(pkg) {
				time.Sleep(45 * time.Millisecond)
			}
		}
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected test URL")
		}
	})

	// Multi-line notes normalized and preserved in CheckUpdate.
	chk, err := a.CheckUpdate(t.Context(), srv.URL+"/manifest.json")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if chk.Notes != wantNotes {
		t.Fatalf("CheckUpdate notes=%q want %q", chk.Notes, wantNotes)
	}

	var (
		mu             sync.Mutex
		cur            server.UpdateProgress
		snapshots      []server.UpdateProgress
		byteMarks      int
		beforeVerifyN  int
		sawPositiveBps bool
		maxDownloaded  int64
	)
	ctx := server.WithUpdateProgress(t.Context(), server.UpdateProgressHooks{
		Update: func(fn func(*server.UpdateProgress)) {
			mu.Lock()
			fn(&cur)
			snapshots = append(snapshots, cur)
			if cur.SpeedBps > 0 {
				sawPositiveBps = true
			}
			if cur.Phase == "downloading" && cur.DownloadedBytes > maxDownloaded {
				maxDownloaded = cur.DownloadedBytes
			}
			mu.Unlock()
		},
		MarkByteAt: func(tm time.Time) {
			if !tm.IsZero() {
				mu.Lock()
				byteMarks++
				mu.Unlock()
			}
		},
		BeforeVerify: func() error {
			mu.Lock()
			beforeVerifyN++
			mu.Unlock()
			return nil
		},
	})

	start := time.Now()
	prev, err := a.PreviewUpdate(ctx, server.UpdatePreviewRequest{
		Action:      "fetch",
		ManifestURL: srv.URL + "/manifest.json",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("slow steady PreviewUpdate failed after %v: %v", elapsed, err)
	}
	if elapsed <= updatePackageIdleTimeout {
		t.Fatalf("expected download duration %v to exceed idle timeout %v", elapsed, updatePackageIdleTimeout)
	}
	if prev.PackageSHA256 != pkgSUM || prev.Notes != wantNotes {
		t.Fatalf("unexpected preview: sha=%s want=%s notes=%q wantNotes=%q", prev.PackageSHA256, pkgSUM, prev.Notes, wantNotes)
	}

	mu.Lock()
	defer mu.Unlock()
	if beforeVerifyN != 1 {
		t.Fatalf("BeforeVerify called %d times, want 1", beforeVerifyN)
	}
	if byteMarks == 0 {
		t.Fatal("expected MarkByteAt calls during download")
	}
	if !sawPositiveBps {
		t.Fatalf("expected positive speed_bps during slow steady transfer; snapshots=%+v", snapshots)
	}
	if maxDownloaded != int64(len(pkg)) {
		t.Fatalf("max downloaded bytes=%d want %d", maxDownloaded, len(pkg))
	}

	// Verify phase order: manifest -> downloading -> verifying.
	order := make([]string, 0, 3)
	var sawFileName, sawSource bool
	var lastVerify server.UpdateProgress
	for _, s := range snapshots {
		if len(order) == 0 || order[len(order)-1] != s.Phase {
			order = append(order, s.Phase)
		}
		if s.Phase == "downloading" {
			if s.FileName == "zteplus-v9.20.0.xz" {
				sawFileName = true
			}
			if s.Source == "GitHub 直连" {
				sawSource = true
			}
		}
		if s.Phase == "verifying" {
			lastVerify = s
		}
	}
	if strings.Join(order, "->") != "manifest->downloading->verifying" {
		t.Fatalf("phase order=%v want manifest->downloading->verifying", order)
	}
	if !sawFileName || !sawSource {
		t.Fatalf("missing metadata in downloading phase: sawFileName=%v sawSource=%v", sawFileName, sawSource)
	}
	if lastVerify.DownloadedBytes != int64(len(pkg)) || lastVerify.TotalBytes != int64(len(pkg)) || lastVerify.SpeedBps != 0 || lastVerify.StalledSec != 0 {
		t.Fatalf("unexpected verifying snapshot: %+v", lastVerify)
	}
}

func TestSelfUpdateMidStreamStallFallbackAndNotesCap(t *testing.T) {
	// Verify human-friendly mirror labels.
	if got := updateMirrorLabel("https://dl.zteplus.org/"); got != "官方加速 dl.zteplus.org" {
		t.Fatalf("dl label=%q", got)
	}
	if got := updateMirrorLabel(""); got != "GitHub 直连" {
		t.Fatalf("direct label=%q", got)
	}
	if got := updateMirrorLabel("https://gh-proxy.org/"); got != "镜像 gh-proxy.org" {
		t.Fatalf("proxy label=%q", got)
	}

	// Verify >4000-rune multi-line notes are capped at 4000 runes with trailing ellipsis.
	hugeNotes := strings.Repeat("行一\r\n", 1500) // 4500 runes after CRLF->LF normalization
	pkg, _ := testBinaryPackage("-stall-fallback")
	pkgSUM := util.SHA256Hex(pkg)
	const officialPkgURL = "https://github.com/MiohalationM/zteplus/releases/download/v9.21.0/zteplus.xz"

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signedMan := makeSignedTestManifest(priv, "9.21.0", officialPkgURL, pkg)
	signedMan.Notes = hugeNotes
	manJSON, err := json.Marshal(signedMan)
	if err != nil {
		t.Fatal(err)
	}
	parsedMan, err := parseUpdateManifest(manJSON)
	if err != nil {
		t.Fatalf("parseUpdateManifest huge notes: %v", err)
	}
	noteRunes := []rune(parsedMan.Notes)
	if len(noteRunes) != maxUpdateNotesRunes || !strings.HasSuffix(parsedMan.Notes, "…") || !strings.Contains(parsedMan.Notes, "\n") || strings.Contains(parsedMan.Notes, "\r") {
		t.Fatalf("unexpected capped notes: len=%d suffix=%q hasLF=%v hasCR=%v", len(noteRunes), string(noteRunes[len(noteRunes)-1]), strings.Contains(parsedMan.Notes, "\n"), strings.Contains(parsedMan.Notes, "\r"))
	}

	origIdle := updatePackageIdleTimeout
	origMax := updatePackageCandidateMaxTimeout
	origMirrors := updateMirrorPrefixes
	updatePackageIdleTimeout = 100 * time.Millisecond
	updatePackageCandidateMaxTimeout = 5 * time.Second
	const mirror1Prefix = "https://mirror1.example.test/"
	const mirror2Prefix = "https://mirror2.example.test/"
	updateMirrorPrefixes = []string{mirror1Prefix, mirror2Prefix}
	t.Cleanup(func() {
		updatePackageIdleTimeout = origIdle
		updatePackageCandidateMaxTimeout = origMax
		updateMirrorPrefixes = origMirrors
	})

	stallBody := &countingStallBody{
		prefix: append([]byte("PARTIAL-GARBAGE-"), pkg[:8]...),
		closed: make(chan struct{}),
	}
	var attemptOrder []string
	var orderMu sync.Mutex
	record := func(label string) {
		orderMu.Lock()
		attemptOrder = append(attemptOrder, label)
		orderMu.Unlock()
	}

	rt := updateRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case config.DefaultUpdateManifestURL:
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				ContentLength: int64(len(manJSON)),
				Body:          io.NopCloser(bytes.NewReader(manJSON)),
				Request:       req,
			}, nil
		case officialPkgURL:
			record("direct")
			return nil, errors.New("direct github blocked")
		case mirror1Prefix + officialPkgURL:
			record("mirror1")
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				ContentLength: int64(len(pkg)),
				Body:          stallBody,
				Request:       req,
			}, nil
		case mirror2Prefix + officialPkgURL:
			record("mirror2")
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				ContentLength: int64(len(pkg)),
				Body:          io.NopCloser(bytes.NewReader(pkg)),
				Request:       req,
			}, nil
		default:
			return nil, errors.New("unexpected URL: " + req.URL.String())
		}
	})

	a := newFeatureApp(t, nil, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{Transport: rt}
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, "https://github.com/") ||
				strings.HasPrefix(raw, mirror1Prefix) ||
				strings.HasPrefix(raw, mirror2Prefix) {
				return nil
			}
			return errors.New("rejected test URL")
		}
	})
	if err := a.Store().Update(func(c *config.Config) error {
		c.Update.PublicKeyPath = keyFile
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var (
		progMu        sync.Mutex
		cur           server.UpdateProgress
		sources       []string
		sawResetAfter bool
		sawMirror1    bool
	)
	ctx := server.WithUpdateProgress(t.Context(), server.UpdateProgressHooks{
		Update: func(fn func(*server.UpdateProgress)) {
			progMu.Lock()
			fn(&cur)
			if cur.Phase == "downloading" && cur.Source != "" {
				if len(sources) == 0 || sources[len(sources)-1] != cur.Source {
					sources = append(sources, cur.Source)
				}
				if cur.Source == "镜像 mirror1.example.test" {
					sawMirror1 = true
				}
				if sawMirror1 && cur.Source == "镜像 mirror2.example.test" && cur.DownloadedBytes == 0 {
					sawResetAfter = true
				}
			}
			progMu.Unlock()
		},
	})

	prev, err := a.PreviewUpdate(ctx, server.UpdatePreviewRequest{
		Action:      "fetch",
		ManifestURL: config.DefaultUpdateManifestURL,
	})
	if err != nil {
		t.Fatalf("stall fallback PreviewUpdate failed: %v", err)
	}
	if prev.PackageSHA256 != pkgSUM || !prev.Signed {
		t.Fatalf("unexpected preview after fallback: %+v", prev)
	}
	if len([]rune(prev.Notes)) != maxUpdateNotesRunes || !strings.HasSuffix(prev.Notes, "…") {
		t.Fatalf("preview notes not capped cleanly: len=%d", len([]rune(prev.Notes)))
	}
	if got := stallBody.closeCount.Load(); got != 1 {
		t.Fatalf("stalled mirror body Close() called %d times, want exactly 1", got)
	}
	if strings.Join(attemptOrder, ",") != "direct,mirror1,mirror2" {
		t.Fatalf("attempt order=%v want direct,mirror1,mirror2", attemptOrder)
	}
	progMu.Lock()
	defer progMu.Unlock()
	if strings.Join(sources, ",") != "GitHub 直连,镜像 mirror1.example.test,镜像 mirror2.example.test" {
		t.Fatalf("progress sources=%v", sources)
	}
	if !sawResetAfter {
		t.Fatal("expected DownloadedBytes to reset to 0 when switching to mirror2")
	}

	// Verify applied package contains no leftover bytes from stalled mirror1.
	if _, err := a.ApplyUpdate(t.Context(), prev.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}
	if got, err := os.ReadFile(a.updatePackagePath()); err != nil || !bytes.Equal(got, pkg) {
		t.Fatalf("applied package corrupted: err=%v len=%d want=%d", err, len(got), len(pkg))
	}
}

func TestSelfUpdateOfficialCDNPreferredFirst(t *testing.T) {
	const (
		officialManifestURL = config.DefaultUpdateManifestURL
		cdnManifestURL      = "https://dl.zteplus.org/latest/manifest.json"
		officialPkgURL      = "https://github.com/MiohalationM/zteplus/releases/download/v9.14.0/zteplus.xz"
		cdnPkgURL           = "https://dl.zteplus.org/v9.14.0/zteplus.xz"
		communityMirror     = "https://community.example.test/"
	)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pkg, _ := testBinaryPackage("-cdn-first-v914")
	pkgSUM := util.SHA256Hex(pkg)
	signedMan := makeSignedTestManifest(priv, "9.14.0", officialPkgURL, pkg)
	unsignedMan := signedMan
	unsignedMan.ManifestSignature = ""
	tamperedMan := signedMan
	tamperedMan.Version = "9.99.0-evil"

	origMirrors := updateMirrorPrefixes
	updateMirrorPrefixes = []string{defaultOfficialUpdateCDNBase, communityMirror}
	t.Cleanup(func() { updateMirrorPrefixes = origMirrors })

	newApp := func(t *testing.T, rt updateRoundTripFunc) *App {
		t.Helper()
		a := newFeatureApp(t, nil, func(o *Options) {
			o.UpdateHTTPClient = &http.Client{Transport: rt}
			o.UpdateURLValidator = func(raw string) error {
				if strings.HasPrefix(raw, "https://github.com/") ||
					strings.HasPrefix(raw, defaultOfficialUpdateCDNBase) ||
					strings.HasPrefix(raw, communityMirror) {
					return nil
				}
				return errors.New("unexpected URL: " + raw)
			}
		})
		if err := a.Store().Update(func(c *config.Config) error {
			c.Update.PublicKeyPath = keyFile
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}

	// 1. Valid signed CDN manifest + CDN package wins FIRST with zero GitHub/community hits.
	t.Run("cdn_manifest_and_package_first", func(t *testing.T) {
		var order []string
		a := newApp(t, func(req *http.Request) (*http.Response, error) {
			order = append(order, req.URL.String())
			switch req.URL.String() {
			case cdnManifestURL:
				raw := mustJSONBytes(t, signedMan)
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
			case cdnPkgURL:
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(pkg)), Body: io.NopCloser(bytes.NewReader(pkg)), Request: req}, nil
			default:
				t.Fatalf("expected only official CDN hits, got %s", req.URL.String())
				return nil, nil
			}
		})

		chk, err := a.CheckUpdate(t.Context(), officialManifestURL)
		if err != nil || chk.LatestVersion != "9.14.0" {
			t.Fatalf("CheckUpdate via CDN failed: chk=%+v err=%v", chk, err)
		}
		prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Action: "fetch", ManifestURL: officialManifestURL})
		if err != nil || prev.PackageSHA256 != pkgSUM || !prev.Signed {
			t.Fatalf("PreviewUpdate via CDN failed: prev=%+v err=%v", prev, err)
		}
		want := []string{cdnManifestURL, cdnManifestURL, cdnPkgURL}
		if strings.Join(order, ",") != strings.Join(want, ",") {
			t.Fatalf("order=%v want %v", order, want)
		}
	})

	// 2. Unsigned or tampered CDN manifest is rejected and falls back to direct GitHub.
	t.Run("unsigned_or_tampered_cdn_manifest_falls_back_to_direct", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			man  server.UpdateManifest
		}{
			{"unsigned", unsignedMan},
			{"tampered", tamperedMan},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var order []string
				a := newApp(t, func(req *http.Request) (*http.Response, error) {
					order = append(order, req.URL.String())
					switch req.URL.String() {
					case cdnManifestURL:
						raw := mustJSONBytes(t, tc.man)
						return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
					case officialManifestURL:
						raw := mustJSONBytes(t, signedMan)
						return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
					default:
						t.Fatalf("unexpected URL: %s", req.URL.String())
						return nil, nil
					}
				})
				chk, err := a.CheckUpdate(t.Context(), officialManifestURL)
				if err != nil || chk.LatestVersion != "9.14.0" {
					t.Fatalf("%s fallback failed: chk=%+v err=%v", tc.name, chk, err)
				}
				if strings.Join(order, ",") != cdnManifestURL+","+officialManifestURL {
					t.Fatalf("order=%v want cdn,direct", order)
				}
			})
		}
	})

	// 3. Corrupted CDN package (SHA-256 mismatch) resets temp file and falls back to direct GitHub.
	t.Run("corrupted_cdn_package_falls_back_to_direct", func(t *testing.T) {
		var order []string
		corrupt := append([]byte("BAD-CDN-"), pkg...)
		a := newApp(t, func(req *http.Request) (*http.Response, error) {
			order = append(order, req.URL.String())
			switch req.URL.String() {
			case cdnManifestURL:
				raw := mustJSONBytes(t, signedMan)
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
			case cdnPkgURL:
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(corrupt)), Body: io.NopCloser(bytes.NewReader(corrupt)), Request: req}, nil
			case officialPkgURL:
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(pkg)), Body: io.NopCloser(bytes.NewReader(pkg)), Request: req}, nil
			default:
				t.Fatalf("unexpected URL: %s", req.URL.String())
				return nil, nil
			}
		})
		prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Action: "fetch", ManifestURL: officialManifestURL})
		if err != nil || prev.PackageSHA256 != pkgSUM {
			t.Fatalf("corrupted CDN package fallback failed: prev=%+v err=%v", prev, err)
		}
		want := []string{cdnManifestURL, cdnPkgURL, officialPkgURL}
		if strings.Join(order, ",") != strings.Join(want, ",") {
			t.Fatalf("order=%v want %v", order, want)
		}
	})

	// 4. Online fetch must fail fast BEFORE downloading package when tmpfs fits the
	// compressed package but lacks headroom for package + decompressed ELF peak.
	t.Run("preflight_rejects_low_tmpfs_before_downloading_package", func(t *testing.T) {
		pkgDownloads := 0
		bigMan := makeSignedTestManifest(priv, "9.14.0", officialPkgURL, bytes.Repeat([]byte("A"), 3<<20))

		a := newApp(t, func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case cdnManifestURL, officialManifestURL:
				raw := mustJSONBytes(t, bigMan)
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
			default:
				pkgDownloads++
				return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("should not download")), Request: req}, nil
			}
		})
		// 14 MiB free is enough for 3+4=7 MiB compressed pkg, but NOT 3+12+4=19 MiB peak.
		a.opts.RuntimeFreeSpace = func(string) (int64, error) { return 14 << 20, nil }
		_, err = a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Action: "fetch", ManifestURL: officialManifestURL})
		if err == nil || !strings.Contains(err.Error(), "tmpfs") {
			t.Fatalf("expected tmpfs space error before download, got: %v", err)
		}
		if pkgDownloads != 0 {
			t.Fatalf("downloaded package %d times despite insufficient tmpfs peak space", pkgDownloads)
		}
	})

	// 5. Direct-URL / unknown-size fetch keeps compressed-size preflight so a small
	// package is not falsely rejected with a 29 MiB worst-case peak check.
	t.Run("unknown_size_direct_fetch_not_over_rejected_by_max_peak", func(t *testing.T) {
		a := newApp(t, func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case cdnPkgURL, officialPkgURL:
				return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(pkg)), Body: io.NopCloser(bytes.NewReader(pkg)), Request: req}, nil
			default:
				t.Fatalf("unexpected URL: %s", req.URL.String())
				return nil, nil
			}
		})
		// 14 MiB free is < 29 MiB (5 + 20 + 4), but >= 9 MiB (5 + 4) and easily fits small pkg + ELF + 4 MiB.
		a.opts.RuntimeFreeSpace = func(string) (int64, error) { return 14 << 20, nil }
		prev, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{
			Action:  "fetch",
			URL:     officialPkgURL,
			SHA256:  pkgSUM,
			Version: "9.14.0",
		})
		if err != nil || prev.PackageSHA256 != pkgSUM {
			t.Fatalf("direct unknown-size fetch failed with 14 MiB free: prev=%+v err=%v", prev, err)
		}
	})
}

func TestTmpfsGrowthReservesActualNeed(t *testing.T) {
	a := newTestApp(t)
	avail := int64(1 << 30)
	a.opts.MemAvailable = func() (int64, error) { return avail, nil }
	a.opts.RuntimeTmpfsGrow = func(string, int64) (int64, error) { t.Fatal("unexpected remount"); return 0, nil }
	a.hw.Tier = hwprofile.TierCompact
	if _, ok := a.growRuntimeTmpfs(t.TempDir(), 1<<20, 16<<20); ok {
		t.Fatal("compact grew")
	}
	a.hw.Tier = hwprofile.TierStandard
	avail = updateTmpfsGrowMemFloor + (8 << 20)
	if _, ok := a.growRuntimeTmpfs(t.TempDir(), 1<<20, 16<<20); ok {
		t.Fatal("growth ignored actual need")
	}
}

func startTestConnectProxy(t *testing.T, targetAddr string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		hits.Add(1)
		upConn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer upConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(upConn, bufRW)
		}()
		go func() {
			defer upConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, upConn)
		}()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRemoteFetchRespectsProxyAndKeepsDirectSSRFGuard(t *testing.T) {
	if reflect.ValueOf(currentRemoteProxyFunc()).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("default remote proxy function must be http.ProxyFromEnvironment")
	}

	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write([]byte(`{"version":"2.3.5"}`))
		case "/feed.txt":
			_, _ = w.Write([]byte("0.0.0.0 ads.example.test\n"))
		case "/redir-no-proxy":
			http.Redirect(w, r, "https://direct.example.org/payload", http.StatusFound)
		case "/redir-private":
			http.Redirect(w, r, "https://192.168.1.1/secret", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(targetSrv.Close)

	var proxyHits atomic.Int32
	proxySrv := startTestConnectProxy(t, targetSrv.Listener.Addr().String(), &proxyHits)
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	origProxy := currentRemoteProxyFunc()
	t.Cleanup(func() {
		remoteProxyMu.Lock()
		remoteProxyFunc = origProxy
		remoteProxyMu.Unlock()
	})

	feedLookupMu.Lock()
	origPrimary := feedPrimaryLookup
	origFallback := feedFallbackLookup
	feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.1.50")}, nil
	}
	feedFallbackLookup = nil
	feedLookupMu.Unlock()
	t.Cleanup(func() {
		feedLookupMu.Lock()
		feedPrimaryLookup = origPrimary
		feedFallbackLookup = origFallback
		feedLookupMu.Unlock()
	})

	targetTLS := &tls.Config{
		RootCAs:    targetSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		MinVersion: tls.VersionTLS12,
	}
	a := newFeatureApp(t, nil, nil)

	// 1. Proxied HTTPS download via loopback/LAN proxy succeeds for both self-update and adblock feeds.
	remoteProxyMu.Lock()
	remoteProxyFunc = func(req *http.Request) (*url.URL, error) {
		if strings.EqualFold(req.URL.Hostname(), "example.com") {
			return proxyURL, nil
		}
		return nil, nil
	}
	remoteProxyMu.Unlock()

	var buf bytes.Buffer
	n, err := a.fetchRemoteWithOpts(t.Context(), "https://example.com/manifest.json", 4096, &buf, remoteFetchOpts{
		validateURL:   validatePublicFeedURL,
		directTLS:     targetTLS,
		directTimeout: 5 * time.Second,
	})
	if err != nil || n == 0 || buf.String() != `{"version":"2.3.5"}` {
		t.Fatalf("proxied fetchRemoteWithOpts failed: n=%d body=%q err=%v", n, buf.String(), err)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("proxyHits=%d want 1", proxyHits.Load())
	}

	var feedBody string
	err = fetchFeedWithOpts(t.Context(), "https://example.com/feed.txt", feedTransportOpts{
		validateURL:   validatePublicFeedURL,
		directTLS:     targetTLS,
		directTimeout: 5 * time.Second,
	}, func(resp *http.Response) (bool, error) {
		raw, rerr := io.ReadAll(resp.Body)
		feedBody = string(raw)
		return false, rerr
	})
	if err != nil || !strings.Contains(feedBody, "ads.example.test") {
		t.Fatalf("proxied fetchFeedWithOpts failed: body=%q err=%v", feedBody, err)
	}
	if proxyHits.Load() != 2 {
		t.Fatalf("proxyHits=%d want 2", proxyHits.Load())
	}

	// 2. Host matching NO_PROXY (proxyFunc returns nil) still enforces direct dialFeed SSRF block.
	buf.Reset()
	_, err = a.fetchRemoteWithOpts(t.Context(), "https://direct.example.org/manifest.json", 4096, &buf, remoteFetchOpts{
		validateURL:   validatePublicFeedURL,
		directTLS:     targetTLS,
		directTimeout: 5 * time.Second,
	})
	if !errors.Is(err, errFeedPolicy) {
		t.Fatalf("direct NO_PROXY host resolving to private IP must fail policy, got: %v", err)
	}
	if proxyHits.Load() != 2 {
		t.Fatalf("NO_PROXY request must not hit proxy: hits=%d", proxyHits.Load())
	}

	// 3. Redirect from proxied host to NO_PROXY host resolving to private IP enforces direct SSRF guard.
	buf.Reset()
	_, err = a.fetchRemoteWithOpts(t.Context(), "https://example.com/redir-no-proxy", 4096, &buf, remoteFetchOpts{
		validateURL:   validatePublicFeedURL,
		directTLS:     targetTLS,
		directTimeout: 5 * time.Second,
	})
	if !errors.Is(err, errFeedPolicy) {
		t.Fatalf("redirect to NO_PROXY private-IP host must fail policy, got: %v", err)
	}
	if proxyHits.Load() != 3 {
		t.Fatalf("expected exactly one proxy hit before NO_PROXY redirect block, got %d", proxyHits.Load())
	}

	// 4. Redirect to private IP literal is blocked by CheckRedirect before opening a second proxy tunnel.
	buf.Reset()
	_, err = a.fetchRemoteWithOpts(t.Context(), "https://example.com/redir-private", 4096, &buf, remoteFetchOpts{
		validateURL:   validatePublicFeedURL,
		directTLS:     targetTLS,
		directTimeout: 5 * time.Second,
	})
	if !errors.Is(err, errFeedPolicy) {
		t.Fatalf("redirect to private IP literal must fail policy, got: %v", err)
	}
	if proxyHits.Load() != 4 {
		t.Fatalf("expected exactly one proxy hit before private redirect block, got %d", proxyHits.Load())
	}

	// 5. MarketClient exposes proxyAwareTransport whose ConfigureMarketTransport updates both inner transports.
	mc := a.MarketClient()
	pat, ok := mc.Transport.(*proxyAwareTransport)
	if !ok || pat.direct == nil || pat.proxied == nil {
		t.Fatalf("MarketClient transport=%T, want *proxyAwareTransport", mc.Transport)
	}
	origDirect := pat.direct
	origProxied := pat.proxied
	configured := pat.ConfigureMarketTransport(
		func(tr *http.Transport) bool {
			return tr.ResponseHeaderTimeout < 30*time.Second || tr.DisableKeepAlives
		},
		func(tr *http.Transport) *http.Transport {
			cp := tr.Clone()
			cp.ResponseHeaderTimeout = 30 * time.Second
			cp.DisableKeepAlives = false
			return cp
		},
	).(*proxyAwareTransport)
	if configured == pat || configured.direct == origDirect || configured.proxied == origProxied {
		t.Fatal("ConfigureMarketTransport did not clone inner transports")
	}
	if configured.direct.ResponseHeaderTimeout != 30*time.Second || configured.direct.DisableKeepAlives ||
		configured.proxied.ResponseHeaderTimeout != 30*time.Second || configured.proxied.DisableKeepAlives {
		t.Fatalf("inner transports not updated: direct=%+v proxied=%+v", configured.direct, configured.proxied)
	}
	if origDirect.ResponseHeaderTimeout != 12*time.Second || !origDirect.DisableKeepAlives {
		t.Fatal("ConfigureMarketTransport mutated original direct transport")
	}
	if again := configured.ConfigureMarketTransport(
		func(tr *http.Transport) bool {
			return tr.ResponseHeaderTimeout < 30*time.Second || tr.DisableKeepAlives
		},
		func(tr *http.Transport) *http.Transport { return tr.Clone() },
	); again != configured {
		t.Fatal("ConfigureMarketTransport unexpectedly double-cloned already-configured transport")
	}
}
