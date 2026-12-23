package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/timeline"
)

func put(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil || os.WriteFile(path, data, 0600) != nil {
		t.Fatal("fixture")
	}
}
func TestDetachedVerification(t *testing.T) {
	dir := t.TempDir()
	input, first, second := filepath.Join(dir, "input"), filepath.Join(dir, "first"), filepath.Join(dir, "second")
	var l timeline.Log
	parent := l.Append("plugin.install", "pending")
	put(t, input, l.Export())
	var out bytes.Buffer
	if err := run([]string{"-save", first, "-events", input}, &out); err != nil || !strings.Contains(out.String(), "#1 +") {
		t.Fatalf("first %v %s", err, out.String())
	}
	original, _ := os.ReadFile(first)
	l.Follow(parent, "plugin.install", "success")
	put(t, input, l.Export())
	out.Reset()
	if err := run([]string{"-save", second, "-after", first, "-events", input}, &out); err != nil || !strings.Contains(out.String(), "#2 +") || strings.Contains(out.String(), "#1 +") || !strings.Contains(out.String(), "← #1") {
		t.Fatalf("resume %v %s", err, out.String())
	}
	if !errors.Is(run([]string{"-save", first, input}, io.Discard), errSave) {
		t.Fatal("overwritten checkpoint")
	}
	after, _ := os.ReadFile(first)
	if !bytes.Equal(original, after) {
		t.Fatal("checkpoint changed")
	}
	data := l.Export()
	data.Entries[1].Raw[1] ^= 1
	put(t, input, data)
	out.Reset()
	dest := filepath.Join(dir, "forbidden")
	if !errors.Is(run([]string{"-save", dest, "-events", input}, &out), timeline.ErrIntegrity) || out.Len() != 0 {
		t.Fatal("replayed partial archive")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("checkpoint created")
	}
	for i := 0; i < timeline.MaxEvents+10; i++ {
		l.Append("dns.apply", "pending")
	}
	put(t, input, l.Export())
	if !errors.Is(run([]string{"-after", first, input}, io.Discard), timeline.ErrGap) {
		t.Fatal("gap not reported")
	}
	var other timeline.Log
	put(t, input, other.Export())
	if !errors.Is(run([]string{"-after", first, input}, io.Discard), timeline.ErrEpoch) {
		t.Fatal("restart not reported")
	}
}
func TestRejectAmbiguousInput(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "archive")
	var l timeline.Log
	l.Append("system.start", "success")
	data, _ := json.Marshal(l.Export())
	for _, prefix := range []string{`{"unknown":1,`, `{"count":1,`, `{"COUNT":1,`, `{}`} {
		if os.WriteFile(input, append([]byte(prefix), data[1:]...), 0600) != nil {
			t.Fatal("write")
		}
		if run([]string{input}, io.Discard) == nil {
			t.Fatal("accepted ambiguous archive")
		}
	}
	put(t, input, l.Export())
	bad := filepath.Join(dir, "bad")
	put(t, bad, timeline.Checkpoint{})
	if run([]string{"-after", bad, input}, io.Discard) == nil || run([]string{"-after=", input}, io.Discard) == nil {
		t.Fatal("ignored invalid checkpoint")
	}
	if err := os.WriteFile(bad, make([]byte, 1<<20+1), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(run([]string{bad}, io.Discard), errFile) {
		t.Fatal("oversize archive")
	}
}
