package rpkg

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackInspectExtractSignedAndUnsigned(t *testing.T) {
	src := t.TempDir()
	manifest := `{
  "format": 1,
  "id": "demo-svc",
  "name": "Demo Service",
  "version": "1.2.3",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "stop": "scripts/down.sh",
  "config_file": "custom.yaml",
  "args": ["--config", "${RPKG_CONFIG_DIR}/app.yaml"],
  "privileged": true,
  "network": {
    "dns_port": 1056,
    "redirect_tcp_port": 7892,
    "net_up": "scripts/up.sh",
    "net_down": "scripts/down.sh"
  },
  "web_ui": { "port": 9090, "path": "/ui/", "mount": "menu" }
}`
	schema := `{"fields":[{"key":"host","label":"Host","type":"text","default":"127.0.0.1"},{"key":"token","label":"Token","type":"secret","required":true}]}`
	tpl := "host: {{ .host }}\ntoken: {{ yamlQuote .token }}\n"
	for rel, body := range map[string]string{
		"manifest.json":      manifest,
		"ui-schema.json":     schema,
		"templates/app.yaml": tpl,
		"bin/run.sh":         "#!/bin/sh\necho ok\n",
		"scripts/up.sh":      "#!/bin/sh\nexit 0\n",
		"scripts/down.sh":    "#!/bin/sh\nexit 0\n",
	} {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Unsigned tar.gz package succeeds cleanly.
	var unsigned bytes.Buffer
	rep, err := Pack(context.Background(), src, &unsigned, PackOptions{Format: "tar.gz"})
	if err != nil {
		t.Fatalf("pack unsigned: %v", err)
	}
	if rep.SignatureStatus != SigUnsigned || rep.Manifest.ID != "demo-svc" {
		t.Fatalf("unexpected unsigned report: %+v", rep)
	}

	// 2. Signed plain tar package verifies with matching pubkey and rejects wrong pubkey.
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var signed bytes.Buffer
	srep, err := Pack(context.Background(), src, &signed, PackOptions{Format: "tar", PrivateKey: priv})
	if err != nil {
		t.Fatalf("pack signed: %v", err)
	}
	if srep.SignatureStatus != SigVerified || srep.Publisher != Digest(pub) {
		t.Fatalf("unexpected signed report: %+v", srep)
	}
	if srep.Manifest.Stop != "scripts/down.sh" || srep.Manifest.ConfigFile != "custom.yaml" || len(srep.Manifest.Files) != 5 {
		t.Fatal("missing Lite fields or file digests")
	}
	if _, err := Inspect(t.Context(), bytes.NewReader(unsigned.Bytes()), int64(unsigned.Len()), pub); err != ErrInvalidSignature {
		t.Fatal("unsigned package accepted with key", err)
	}
	bad := bytes.Replace(signed.Bytes(), []byte("echo ok"), []byte("echo no"), 1)
	if _, err := Inspect(t.Context(), bytes.NewReader(bad), int64(len(bad)), pub); err != ErrInvalidSignature {
		t.Fatal("file mismatch accepted", err)
	}
	wrongPub, _, _ := GenerateKeypair()
	if _, err := Inspect(context.Background(), bytes.NewReader(signed.Bytes()), int64(signed.Len()), wrongPub); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// 3. Extract + template render + secret preservation.
	dst := t.TempDir()
	ext, err := Extract(context.Background(), bytes.NewReader(unsigned.Bytes()), int64(unsigned.Len()), dst, nil)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	vals, err := ValidateValues(ext.Schema, map[string]any{"token": "s3cr3t"}, nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	// Blank secret preserves previous secret.
	vals2, err := ValidateValues(ext.Schema, map[string]any{"host": "10.0.0.1", "token": ""}, vals)
	if err != nil || vals2["token"] != "s3cr3t" || vals2["host"] != "10.0.0.1" {
		t.Fatalf("secret preserve failed: %v %v", vals2, err)
	}
	masked, set := MaskSecrets(ext.Schema, vals2)
	if masked["token"] != "" || len(set) != 1 || set[0] != "token" {
		t.Fatalf("mask secrets failed: %v %v", masked, set)
	}
	cfgDir := t.TempDir()
	if err := RenderTemplates(dst, cfgDir, vals2, nil); err != nil {
		t.Fatalf("render: %v", err)
	}
	rendered, err := os.ReadFile(filepath.Join(cfgDir, "app.yaml"))
	if err != nil || !strings.Contains(string(rendered), "host: 10.0.0.1") || !strings.Contains(string(rendered), `"s3cr3t"`) {
		t.Fatalf("unexpected rendered template: %q (%v)", string(rendered), err)
	}
}

func TestExtractNormalizesCRLFScripts(t *testing.T) {
	src := t.TempDir()
	manifest := `{
  "format": 1,
  "id": "crlf-script",
  "name": "CRLF Script",
  "version": "1.0.0",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh"
}`
	for rel, body := range map[string]string{
		"manifest.json":     manifest,
		"bin/run.sh":        "#!/bin/sh\r\necho ok\r\n",
		"scripts/helper.sh": "#!/bin/sh\r\necho helper\r\n",
	} {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var pkg bytes.Buffer
	if _, err := Pack(context.Background(), src, &pkg, PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack: %v", err)
	}

	dst := t.TempDir()
	if _, err := Extract(context.Background(), bytes.NewReader(pkg.Bytes()), int64(pkg.Len()), dst, nil); err != nil {
		t.Fatalf("extract: %v", err)
	}

	for rel, want := range map[string]string{
		"bin/run.sh":        "#!/bin/sh\necho ok\n",
		"scripts/helper.sh": "#!/bin/sh\necho helper\n",
	} {
		p := filepath.Join(dst, filepath.FromSlash(rel))
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if bytes.Contains(got, []byte("\r")) || string(got) != want {
			t.Fatalf("%s content mismatch: got %q, want %q", rel, string(got), want)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode = %04o, want 0755", rel, info.Mode().Perm())
		}
	}
}

func TestRejectPathTraversal(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.Close()
	if _, err := Inspect(context.Background(), bytes.NewReader(buf.Bytes()), int64(buf.Len()), nil); err == nil {
		t.Fatal("expected traversal rejection")
	}
}

func TestRenderAvoidsUnchangedFlashWrites(t *testing.T) {
	pkg, cfg := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(pkg, "templates"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "templates", "conf.tmpl"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	writes := 0
	opt := RenderOptions{PreserveMain: true, CheckSpace: func(int64) error { writes++; return nil }}
	for i := 0; i < 2; i++ {
		if err := RenderTemplates(pkg, cfg, nil, nil, opt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg, "main.json")); !os.IsNotExist(err) || writes != 1 {
		t.Fatal("unexpected writes", writes)
	}
	opt.PreserveMain = false
	for i := 0; i < 2; i++ {
		if err := RenderTemplates(pkg, cfg, nil, nil, opt); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 2 {
		t.Fatal("rewrote unchanged main.json")
	}
}

func TestRenderTemplatesRejectsSymlinks(t *testing.T) {
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("DO_NOT_LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked template file inside templates/.
	pkg1, cfg1 := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(pkg1, "templates"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(pkg1, "templates", "leak.conf.tmpl")); err != nil {
		t.Fatal(err)
	}
	if err := RenderTemplates(pkg1, cfg1, nil, nil); err == nil {
		t.Fatal("expected symlinked template file to be rejected")
	}
	if _, err := os.Stat(filepath.Join(cfg1, "leak.conf")); !os.IsNotExist(err) {
		t.Fatal("symlinked template output should not be created")
	}

	// 2. Symlinked templates directory itself.
	pkg2, cfg2 := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(pkg2, "templates")); err != nil {
		t.Fatal(err)
	}
	if err := RenderTemplates(pkg2, cfg2, nil, nil); err == nil {
		t.Fatal("expected symlinked templates directory to be rejected")
	}

	// 3. Symlinked subdirectory inside templates/.
	pkg3, cfg3 := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(pkg3, "templates"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pkg3, "templates", "sub")); err != nil {
		t.Fatal(err)
	}
	if err := RenderTemplates(pkg3, cfg3, nil, nil); err == nil {
		t.Fatal("expected symlinked template subdirectory to be rejected")
	}

	// 4. Normal template returns rendered file list including main.json.
	pkg4, cfg4 := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(pkg4, "templates"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg4, "templates", "app.conf.tmpl"), []byte("k={{ .k }}"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := RenderTemplatesWithFiles(pkg4, cfg4, map[string]any{"k": "v"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0] != "app.conf" || files[1] != "main.json" {
		t.Fatalf("unexpected rendered files: %v", files)
	}
}

func TestManifestCPUAffinityValidation(t *testing.T) {
	base := func(affinity string) Manifest {
		return Manifest{
			Format:      FormatVersion,
			ID:          "aff-test",
			Name:        "Affinity Test",
			Version:     "1.0.0",
			Arch:        ArchAny,
			Kind:        KindService,
			Entry:       "bin/run.sh",
			CPUAffinity: affinity,
		}
	}
	for in, want := range map[string]string{
		"":         "",
		"  AUTO ":  "auto",
		"NON_CPU0": "non_cpu0",
		"0":        "0",
		"1":        "1",
		"15":       "15",
		" 7\n":     "7",
	} {
		m := base(in)
		if err := m.NormalizeAndValidate(); err != nil {
			t.Fatalf("cpu_affinity %q rejected unexpectedly: %v", in, err)
		}
		if m.CPUAffinity != want {
			t.Fatalf("cpu_affinity %q normalized to %q, want %q", in, m.CPUAffinity, want)
		}
	}
	for _, bad := range []string{"-1", "16", "01", "+1", "cpu1", "all"} {
		m := base(bad)
		if err := m.NormalizeAndValidate(); err == nil {
			t.Fatalf("cpu_affinity %q accepted unexpectedly", bad)
		}
	}
}

func TestStopScriptVerifiedAndExecutable(t *testing.T) {
	// 1. Missing declared stop script is rejected by Pack/Inspect.
	srcMissing := t.TempDir()
	manifestMissing := `{"format":1,"id":"miss-stop","name":"Miss Stop","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","stop":"stop.sh"}`
	if err := os.MkdirAll(filepath.Join(srcMissing, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcMissing, "manifest.json"), []byte(manifestMissing), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcMissing, "bin/run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var missingBuf bytes.Buffer
	if _, err := Pack(context.Background(), srcMissing, &missingBuf, PackOptions{Format: "tar.gz"}); err == nil || !strings.Contains(err.Error(), "missing declared stop script") {
		t.Fatalf("expected missing declared stop script error, got %v", err)
	}

	// 2. Root-level stop.sh is packed with mode 0755 and normalized/chmodded on extract.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifestMissing), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "bin/run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "stop.sh"), []byte("#!/bin/sh\r\necho stop\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	if _, err := Pack(context.Background(), src, &tarBuf, PackOptions{Format: "tar"}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(tarBuf.Bytes()))
	foundStop := false
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr.Name == "stop.sh" {
			foundStop = true
			if hdr.Mode&0o777 != 0o755 {
				t.Fatalf("packed stop.sh mode = %04o, want 0755", hdr.Mode&0o777)
			}
		}
	}
	if !foundStop {
		t.Fatal("stop.sh not found in packed archive")
	}

	// Also verify Extract chmods an LF #! stop.sh even if archive had mode 0644.
	var rawTar bytes.Buffer
	tw := tar.NewWriter(&rawTar)
	for name, body := range map[string]string{
		"manifest.json": manifestMissing,
		"bin/run.sh":    "#!/bin/sh\necho ok\n",
		"stop.sh":       "#!/bin/sh\necho stop\n",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	dst := t.TempDir()
	if _, err := Extract(context.Background(), bytes.NewReader(rawTar.Bytes()), int64(rawTar.Len()), dst, nil); err != nil {
		t.Fatalf("extract: %v", err)
	}
	info, err := os.Stat(filepath.Join(dst, "stop.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("extracted stop.sh mode = %04o, want 0755", info.Mode().Perm())
	}
}

func TestMaskSecretsDropsUndeclaredAndNilSchemaValues(t *testing.T) {
	raw := map[string]any{
		"host":        "10.0.0.2",
		"token":       "super-secret",
		"legacy_pass": "should-not-leak",
	}
	nilMasked, nilSet := MaskSecrets(nil, raw)
	if len(nilMasked) != 0 || len(nilSet) != 0 {
		t.Fatalf("MaskSecrets(nil, raw) = (%v, %v), want empty", nilMasked, nilSet)
	}
	schema := &UISchema{
		Fields: []UIField{
			{Key: "host", Label: "Host", Type: "text"},
			{Key: "token", Label: "Token", Type: "secret"},
		},
	}
	masked, set := MaskSecrets(schema, raw)
	if masked["host"] != "10.0.0.2" || masked["token"] != "" {
		t.Fatalf("unexpected masked values: %v", masked)
	}
	if _, leaked := masked["legacy_pass"]; leaked {
		t.Fatalf("undeclared key leaked in MaskSecrets: %v", masked)
	}
	if len(set) != 1 || set[0] != "token" {
		t.Fatalf("unexpected secretSet: %v", set)
	}
}

func TestManifestIconValidationAndExtract(t *testing.T) {
	pngHdr := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	webpHdr := []byte("RIFF\x10\x00\x00\x00WEBP")
	jpgHdr := []byte{0xff, 0xd8, 0xff, 0xe0}
	svgData := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"></svg>`)

	for _, tc := range []struct {
		name string
		raw  []byte
		ext  string
		mime string
	}{
		{"a.png", pngHdr, ".png", "image/png"},
		{"b.webp", webpHdr, ".webp", "image/webp"},
		{"c.jpeg", jpgHdr, ".jpg", "image/jpeg"},
		{"d.svg", svgData, ".svg", "image/svg+xml"},
	} {
		ext, mime, err := DetectIconMIME(tc.name, tc.raw)
		if err != nil || ext != tc.ext || mime != tc.mime {
			t.Fatalf("DetectIconMIME(%s) = (%q, %q, %v)", tc.name, ext, mime, err)
		}
	}
	if _, _, err := DetectIconMIME("bad.png", []byte("not-a-png")); err == nil {
		t.Fatal("expected invalid PNG magic error")
	}
	if _, _, err := DetectIconMIME("bad.gif", []byte("GIF89a")); err == nil {
		t.Fatal("expected unsupported extension error")
	}
	if _, _, err := DetectIconMIME("big.png", append(pngHdr, make([]byte, MaxIconSize)...)); err == nil {
		t.Fatal("expected oversized icon error")
	}
	if _, _, err := DetectIconMIME("bad.svg", []byte("<html>not svg</html>")); err == nil {
		t.Fatal("expected invalid SVG error")
	}

	// Pack & extract with valid SVG icon.
	src := t.TempDir()
	manifest := `{"format":1,"id":"icon-demo","name":"Icon Demo","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","icon":"assets/icon.svg"}`
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(src, "assets"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifest), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin/run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "assets/icon.svg"), svgData, 0o644)
	var buf bytes.Buffer
	if _, err := Pack(context.Background(), src, &buf, PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack with icon: %v", err)
	}
	rep, err := Extract(context.Background(), bytes.NewReader(buf.Bytes()), int64(buf.Len()), t.TempDir(), nil)
	if err != nil || rep.Manifest.Icon != "assets/icon.svg" {
		t.Fatalf("extract with icon: rep=%+v err=%v", rep, err)
	}

	// Missing icon must fail inspect.
	_ = os.Remove(filepath.Join(src, "assets/icon.svg"))
	buf.Reset()
	if _, err := Pack(context.Background(), src, &buf, PackOptions{Format: "tar.gz"}); err == nil {
		t.Fatal("expected pack/inspect error when declared icon is missing")
	}
}
