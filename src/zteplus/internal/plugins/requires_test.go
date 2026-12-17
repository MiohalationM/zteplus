package plugins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// writeTemp writes a file into dir and returns its path.
func writeTemp(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// buildCPKWithRequires builds a .cpk whose manifest declares plugin deps.
func buildCPKWithRequires(t *testing.T, dir, id string, requires []string) string {
	t.Helper()
	bin := fakeELF(t, false)
	sum := shaHex(bin)
	manifest := Manifest{
		ID: id, Name: "Needs Plugin", Version: "1.0.0",
		FirmwareMin: "V1.0.0.4B8.8000", Arch: "aarch64", MemoryMB: 2,
		Entry: "bin", BinarySHA256: sum, Requires: requires,
	}
	raw, _ := json.Marshal(manifest)
	schema := []byte(`{"version":1,"fields":[{"key":"x","label":"X","type":"text"}]}`)
	payload := []byte("XZFAKE" + string(bin))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		n string
		d []byte
	}{{FileManifest, raw}, {FileUISchema, schema}, {FilePayload, payload}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.n, Mode: 0o600, Size: int64(len(f.d)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.d); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return writeTemp(t, dir, id+".cpk", buf.Bytes())
}
