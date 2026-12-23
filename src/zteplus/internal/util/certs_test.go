package util

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCertPEM builds a throwaway self-signed certificate so the cache tests
// never depend on the host trust store.
func testCertPEM(t *testing.T, serial int64, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLoadCertPoolMissingPath(t *testing.T) {
	if _, err := LoadCertPool(""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty path err=%v", err)
	}
	missing := filepath.Join(t.TempDir(), "absent.crt")
	if _, err := LoadCertPool(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file err=%v", err)
	}
}

func TestLoadCertPoolInvalidPEM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(path, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(path); !errors.Is(err, ErrInvalidPEMBundle) {
		t.Fatalf("invalid PEM err=%v", err)
	}
}

func TestLoadCertPoolCachesAndInvalidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca-certificates.crt")
	first := testCertPEM(t, 1, "cache-test-one")
	if err := os.WriteFile(path, first, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadCertPool(path)
	if err != nil {
		t.Fatal(err)
	}
	if pool == nil {
		t.Fatal("nil pool for valid bundle")
	}
	again, err := LoadCertPool(path)
	if err != nil {
		t.Fatal(err)
	}
	if again != pool {
		t.Fatal("cached bundle was re-parsed instead of reused")
	}

	// A rewritten bundle must be picked up.  Force a distinct ModTime as well
	// so the invalidation cannot depend on the size change alone.
	second := testCertPEM(t, 2, "cache-test-two-longer-name")
	if err := os.WriteFile(path, second, 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	refreshed, err := LoadCertPool(path)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed == pool {
		t.Fatal("stale cached bundle survived a file update")
	}

	// A bundle that becomes invalid must not be served from the old cache.
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp = stamp.Add(2 * time.Minute)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(path); !errors.Is(err, ErrInvalidPEMBundle) {
		t.Fatalf("invalidated-to-garbage bundle err=%v", err)
	}
}
