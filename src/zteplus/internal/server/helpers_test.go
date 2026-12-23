package server_test

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
)

func newGzipWriter(w io.Writer) (*gzip.Writer, error) { return gzip.NewWriter(w), nil }

func writeFileMode(dir, name string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, name), data, 0o644)
}
