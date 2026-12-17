package workflow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func signTestManifest(t *testing.T, m releaseManifest, priv ed25519.PrivateKey) releaseManifest {
	t.Helper()
	payload, err := m.canonicalPayload()
	if err != nil {
		t.Fatalf("canonicalPayload: %v", err)
	}
	sig := ed25519.Sign(priv, payload)
	m.ManifestSignature = base64.StdEncoding.EncodeToString(sig)
	return m
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestBuiltinReleasePublicKeyValid(t *testing.T) {
	pub, err := decodeEd25519PublicKey(BuiltinReleasePublicKey)
	if err != nil {
		t.Fatalf("BuiltinReleasePublicKey invalid: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key len = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
}

func TestCanonicalManifestPayloadSortingAndFormat(t *testing.T) {
	m := releaseManifest{
		Version:     "1.2.3",
		Build:       "1.2.3+abc1234",
		PublishedAt: "2026-12-17T12:00:00Z",
		URL:         "https://example.com/zteplus.xz",
		SHA256:      strings.Repeat("A", 64),
		Size:        12345,
		Files: []releaseEntry{
			{Name: "zteplus.xz", Kind: "zteplus", URL: "https://example.com/zteplus.xz", SHA256: strings.Repeat("A", 64)},
			{Name: "meow-rs.xz", Kind: "core", URL: "https://example.com/meow-rs.xz", SHA256: strings.Repeat("B", 64)},
		},
	}
	payload, err := m.canonicalPayload()
	if err != nil {
		t.Fatalf("canonicalPayload: %v", err)
	}
	want := strings.Join([]string{
		"ZTEPLUS-MANIFEST-V1",
		"version=1.2.3",
		"build=1.2.3+abc1234",
		"published_at=2026-12-17T12:00:00Z",
		"url=https://example.com/zteplus.xz",
		"sha256=" + strings.Repeat("a", 64),
		"size=12345",
		"file=core|meow-rs.xz|" + strings.Repeat("b", 64) + "|https://example.com/meow-rs.xz",
		"file=zteplus|zteplus.xz|" + strings.Repeat("a", 64) + "|https://example.com/zteplus.xz",
		"",
	}, "\n")
	if string(payload) != want {
		t.Fatalf("canonical payload mismatch:\ngot:\n%s\nwant:\n%s", string(payload), want)
	}
}

func TestManifestSignatureVerificationEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	daemonBytes := []byte("\xfd7zXZ\x00signed-daemon-payload")
	coreBytes := []byte("\xfd7zXZ\x00signed-core-payload")
	daemonSHA := shaHex(daemonBytes)
	coreSHA := shaHex(coreBytes)

	baseManifest := releaseManifest{
		Version:     "1.0.1",
		Build:       "1.0.1+deadbee",
		PublishedAt: "2026-12-17T12:00:00Z",
		URL:         "https://github.com/MiohalationM/zteplus/releases/download/v1.0.1/zteplus.xz",
		SHA256:      daemonSHA,
		Size:        int64(len(daemonBytes)),
		Files: []releaseEntry{
			{
				Name:   "zteplus.xz",
				Kind:   "zteplus",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v1.0.1/zteplus.xz",
				SHA256: daemonSHA,
			},
			{
				Name:   "meow-rs.xz",
				Kind:   "core",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v1.0.1/meow-rs.xz",
				SHA256: coreSHA,
			},
		},
	}

	signed := signTestManifest(t, baseManifest, priv)
	signedRaw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}

	// 1) Valid signed manifest on official DefaultManifestURL succeeds.
	t.Run("valid_signed_manifest_passes", func(t *testing.T) {
		env := newTestEnv(t)
		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
					}
				},
			}, nil
		}
		env.deps.DownloadArtifact = func(_ context.Context, url, wantSHA string) ([]byte, error) {
			switch url {
			case DefaultManifestURL:
				return signedRaw, nil
			case baseManifest.Files[0].URL:
				if wantSHA != daemonSHA {
					return nil, errors.New("unexpected daemon sha")
				}
				return daemonBytes, nil
			case baseManifest.Files[1].URL:
				if wantSHA != coreSHA {
					return nil, errors.New("unexpected core sha")
				}
				return coreBytes, nil
			}
			return nil, errors.New("unexpected url: " + url)
		}

		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			ReleasePublicKeys: []string{pubB64},
		}, env.emit())
		if err != nil {
			t.Fatalf("InstallZTEPlus signed manifest: %v", err)
		}
		if !res.Installed || res.Version != "1.0.1" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	// 2) Tampering with meow-rs.xz sha256 fails closed BEFORE downloading binaries.
	t.Run("tampered_core_sha256_fails", func(t *testing.T) {
		tampered := signed
		tampered.Files = append([]releaseEntry(nil), signed.Files...)
		tampered.Files[1].SHA256 = strings.Repeat("f", 64)
		tamperedRaw, _ := json.Marshal(tampered)

		env := newTestEnv(t)
		binaryDownloaded := false
		env.deps.DownloadArtifact = func(_ context.Context, url, _ string) ([]byte, error) {
			if url == DefaultManifestURL {
				return tamperedRaw, nil
			}
			binaryDownloaded = true
			return nil, errors.New("should not download tampered binary")
		}
		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("err = %v, want ErrManifestSignature", err)
		}
		if binaryDownloaded {
			t.Fatal("downloaded binary despite tampered manifest signature")
		}
	})

	// 3) Missing signature on official DefaultManifestURL fails closed.
	t.Run("missing_signature_on_official_url_fails", func(t *testing.T) {
		unsigned := baseManifest
		unsigned.ManifestSignature = ""
		unsignedRaw, _ := json.Marshal(unsigned)

		env := newTestEnv(t)
		env.deps.DownloadArtifact = func(_ context.Context, url, _ string) ([]byte, error) {
			if url == DefaultManifestURL {
				return unsignedRaw, nil
			}
			return nil, errors.New("should not download")
		}
		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("err = %v, want ErrManifestSignature", err)
		}
	})

	// 4) Custom URL with invalid signature fails unless AllowUnsignedManifest=true.
	t.Run("custom_url_invalid_signature_fails_unless_allowed", func(t *testing.T) {
		badSig := signed
		badSig.ManifestSignature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		if err := validateReleaseManifest(badSig, "https://mirror.example/manifest.json", InstallOptions{
			ReleasePublicKeys: []string{pubB64},
		}); !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("custom url bad sig = %v, want ErrManifestSignature", err)
		}
		if err := validateReleaseManifest(badSig, "https://mirror.example/manifest.json", InstallOptions{
			ReleasePublicKeys:     []string{pubB64},
			AllowUnsignedManifest: true,
		}); err != nil {
			t.Fatalf("custom url with AllowUnsignedManifest = %v, want nil", err)
		}
	})

	// 5) Empty or non-64-hex SHA256 on any manifest entry fails closed.
	t.Run("empty_or_short_sha256_fails", func(t *testing.T) {
		for _, badSHA := range []string{"", "aa", strings.Repeat("z", 64)} {
			m := baseManifest
			m.Files = append([]releaseEntry(nil), baseManifest.Files...)
			m.Files[1].SHA256 = badSHA
			if err := validateReleaseManifest(m, "https://mirror.example/manifest.json", InstallOptions{}); err == nil || !strings.Contains(err.Error(), "sha256") {
				t.Fatalf("bad core sha256 %q = %v, want sha256 error", badSHA, err)
			}
		}

		mEmptyTop := releaseManifest{
			Version: "1.0.0",
			URL:     "https://mirror.example/zteplus.xz",
			SHA256:  "",
		}
		if err := validateReleaseManifest(mEmptyTop, "https://mirror.example/manifest.json", InstallOptions{}); err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("empty top sha256 = %v, want sha256 error", err)
		}
	})
}
