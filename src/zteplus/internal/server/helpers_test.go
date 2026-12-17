package server_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/plugins"
)

func newGzipWriter(w io.Writer) (*gzip.Writer, error) { return gzip.NewWriter(w), nil }

func writeFileMode(dir, name string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, name), data, 0o644)
}

// buildCPKWithID builds a minimal valid .cpk for the HTTP upload test.
func buildCPKWithID(t *testing.T, id string) []byte {
	t.Helper()
	// A static aarch64 ELF header with no PT_INTERP.
	bin := make([]byte, 64+56)
	copy(bin[0:4], []byte{0x7f, 'E', 'L', 'F'})
	bin[4] = 2
	bin[5] = 1
	bin[6] = 1
	bin[16] = 2 // ET_EXEC
	bin[18] = 183
	bin[54] = 56
	bin[56] = 1
	bin[32] = 64
	bin[64] = 1
	sum := sha256.Sum256(bin)
	manifest := plugins.Manifest{
		ID: id, Name: "Demo Plugin", Version: "1.0.0",
		FirmwareMin: "V1.0.0.4B8.8000", Arch: "aarch64", MemoryMB: 4,
		Entry: "bin", BinarySHA256: hex.EncodeToString(sum[:]),
	}
	rawManifest, _ := json.Marshal(manifest)
	schema := []byte(`{"version":1,"fields":[{"key":"port","label":"Port","type":"number","min":1,"max":65535,"default":9000}]}`)
	payload := []byte("XZFAKE" + string(bin))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{plugins.FileManifest, rawManifest},
		{plugins.FileUISchema, schema},
		{plugins.FilePayload, payload},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
