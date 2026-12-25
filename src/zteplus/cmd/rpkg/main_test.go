package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestKeygenPackLintVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "plugin")
	if err := os.MkdirAll(filepath.Join(src, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"format":1,"id":"hello-tool","name":"Hello Tool","version":"1.0.0","arch":"any","kind":"service","entry":"bin/hello.sh"}`
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "bin", "hello.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(src, "publisher.seed")
	pubPath := filepath.Join(dir, "author.pub")
	pkgPath := filepath.Join(dir, "hello.rpkg")
	unsignedPath := filepath.Join(dir, "hello-unsigned.rpkg")

	var out bytes.Buffer
	if err := run([]string{"keygen", "-key", keyPath, "-pub", pubPath}, &out); err != nil {
		t.Fatalf("keygen: %v", err)
	}

	out.Reset()
	if err := run([]string{"lint", "-dir", src}, &out); err != nil {
		t.Fatalf("lint: %v", err)
	}

	alias := filepath.Join(src, "alias.seed")
	if err := os.Link(keyPath, alias); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"pack", "-dir", src, "-key", keyPath, "-out", pkgPath}, &out); err != nil {
		t.Fatalf("pack signed: %v", err)
	}
	if bytes.Contains(out.Bytes(), []byte(".seed")) {
		t.Fatal("signing seed or hard link included in package report")
	}
	for _, path := range []string{alias, keyPath} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	var packed map[string]any
	if err := json.Unmarshal(out.Bytes(), &packed); err != nil || packed["signature_status"] != "verified" {
		t.Fatalf("unexpected pack output: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"verify", "-in", pkgPath, "-pub", pubPath}, &out); err != nil {
		t.Fatalf("verify signed: %v", err)
	}

	// Unsigned pack + verify (without -pub) works cleanly; verify WITH -pub rejects unsigned.
	out.Reset()
	if err := run([]string{"pack", "-dir", src, "-out", unsignedPath}, &out); err != nil {
		t.Fatalf("pack unsigned: %v", err)
	}
	out.Reset()
	if err := run([]string{"verify", "-in", unsignedPath}, &out); err != nil {
		t.Fatalf("verify unsigned: %v", err)
	}
	if err := run([]string{"verify", "-in", unsignedPath, "-pub", pubPath}, &out); err == nil {
		t.Fatal("expected verify with -pub to reject unsigned package")
	}
}
