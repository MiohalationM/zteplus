package util

import (
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"time"
)

// ErrInvalidPEMBundle reports a CA bundle that parsed to zero certificates.
var ErrInvalidPEMBundle = errors.New("util: invalid PEM certificate bundle")

// certPoolEntry is one cached bundle.  ModTime+Size identify the exact file
// version, so an atomically replaced bundle invalidates itself automatically.
type certPoolEntry struct {
	modTime time.Time
	size    int64
	pool    *x509.CertPool
}

// certPools is the process-wide CA cache.  It is keyed by path and validated
// against the file's ModTime and size, so repeated TLS setup never re-reads
// flash or re-parses PEM.
var certPools = struct {
	sync.Mutex
	entries map[string]certPoolEntry
}{entries: map[string]certPoolEntry{}}

// LoadCertPool returns the x509 pool for path, reusing the cached parse while
// the file's ModTime and size are unchanged.  A missing or unreadable file
// returns the underlying os error; a file that is not a usable PEM bundle
// returns ErrInvalidPEMBundle.
func LoadCertPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	certPools.Lock()
	defer certPools.Unlock()
	if e, ok := certPools.entries[path]; ok && e.modTime.Equal(info.ModTime()) && e.size == info.Size() {
		return e.pool, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, ErrInvalidPEMBundle
	}
	certPools.entries[path] = certPoolEntry{modTime: info.ModTime(), size: info.Size(), pool: pool}
	return pool, nil
}
