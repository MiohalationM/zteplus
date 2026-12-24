package workflow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestIsGitHubReleaseURL(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{DefaultManifestURL, true},
		{"https://github.com/MiohalationM/zteplus/releases/download/v1.0.0/zteplus.xz", true},
		{"https://objects.githubusercontent.com/github-production-release-asset-123/file", true},
		{"https://release-assets.githubusercontent.com/github-production-release-asset-456/file", true},
		{"HTTPS://GITHUB.COM/MiohalationM/zteplus/releases/latest/download/manifest.json", true},
		{"http://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json", false},
		{"https://github.com.evil.com/MiohalationM/zteplus/releases/latest/download/manifest.json", false},
		{"https://user:pass@github.com/MiohalationM/zteplus/releases/latest/download/manifest.json", false},
		{"https://github.com", false},
		{"https://github.com/", false},
		{"https://example.com/manifest.json", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsGitHubReleaseURL(tc.url); got != tc.want {
			t.Errorf("IsGitHubReleaseURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestMirrorCandidates(t *testing.T) {
	ghURL := DefaultManifestURL
	customNonGH := "https://internal.example.com/zteplus/manifest.json"

	t.Run("non_github_never_proxied", func(t *testing.T) {
		for _, mode := range []string{"", "auto", "mirror", "direct"} {
			got, err := MirrorCandidates(customNonGH, mode, "https://custom.mirror.example/")
			if err != nil {
				t.Fatalf("mode=%q err=%v", mode, err)
			}
			want := []string{customNonGH}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mode=%q got=%v, want=%v", mode, got, want)
			}
		}
	})

	t.Run("auto_default_order", func(t *testing.T) {
		got, err := MirrorCandidates(ghURL, "", "")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want := []string{
			"https://dl.zteplus.org/latest/manifest.json",
			ghURL,
			"https://gh-proxy.org/" + ghURL,
			"https://edgeone.gh-proxy.org/" + ghURL,
			"https://gh-proxy.com/" + ghURL,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v\nwant=%v", got, want)
		}
	})

	t.Run("mirror_mode_order", func(t *testing.T) {
		got, err := MirrorCandidates(ghURL, "mirror", "")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want := []string{
			"https://dl.zteplus.org/latest/manifest.json",
			"https://gh-proxy.org/" + ghURL,
			"https://edgeone.gh-proxy.org/" + ghURL,
			"https://gh-proxy.com/" + ghURL,
			ghURL,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v\nwant=%v", got, want)
		}
	})

	t.Run("direct_mode_no_mirrors", func(t *testing.T) {
		got, err := MirrorCandidates(ghURL, "direct", "https://custom.example")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want := []string{ghURL}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v, want=%v", got, want)
		}
	})

	t.Run("custom_prefix_in_auto_tries_custom_first_and_deduplicates", func(t *testing.T) {
		// Custom prefix without trailing slash matches built-in -> deduplicated!
		got, err := MirrorCandidates(ghURL, "auto", "https://gh-proxy.org")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want := []string{
			"https://gh-proxy.org/" + ghURL,
			"https://dl.zteplus.org/latest/manifest.json",
			ghURL,
			"https://edgeone.gh-proxy.org/" + ghURL,
			"https://gh-proxy.com/" + ghURL,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v\nwant=%v", got, want)
		}

		// Distinct custom prefix in auto mode: custom -> dl.zteplus.org -> direct -> builtins.
		got2, err := MirrorCandidates(ghURL, "", "https://my-proxy.example/gh")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want2 := []string{
			"https://my-proxy.example/gh/" + ghURL,
			"https://dl.zteplus.org/latest/manifest.json",
			ghURL,
			"https://gh-proxy.org/" + ghURL,
			"https://edgeone.gh-proxy.org/" + ghURL,
			"https://gh-proxy.com/" + ghURL,
		}
		if !reflect.DeepEqual(got2, want2) {
			t.Fatalf("got2=%v\nwant2=%v", got2, want2)
		}
	})

	t.Run("custom_prefix_in_mirror_mode", func(t *testing.T) {
		got, err := MirrorCandidates(ghURL, "mirror", "https://my-proxy.example/")
		if err != nil {
			t.Fatalf("MirrorCandidates: %v", err)
		}
		want := []string{
			"https://my-proxy.example/" + ghURL,
			"https://dl.zteplus.org/latest/manifest.json",
			"https://gh-proxy.org/" + ghURL,
			"https://edgeone.gh-proxy.org/" + ghURL,
			"https://gh-proxy.com/" + ghURL,
			ghURL,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v\nwant=%v", got, want)
		}
	})

	t.Run("official_cdn_rewrite_and_unwrap", func(t *testing.T) {
		if u, ok := OfficialCDNURL("https://github.com/MiohalationM/zteplus/releases/download/v2.0.4/zteplus.xz"); !ok || u != "https://dl.zteplus.org/v2.0.4/zteplus.xz" {
			t.Fatalf("OfficialCDNURL tag = (%q, %v)", u, ok)
		}
		if _, ok := OfficialCDNURL("https://github.com/OtherUser/zteplus/releases/latest/download/manifest.json"); ok {
			t.Fatal("non-official repo must not map to dl.zteplus.org")
		}
		if !isOfficialManifestURL("https://dl.zteplus.org/latest/manifest.json") {
			t.Fatal("dl.zteplus.org official manifest must enforce signature policy")
		}
	})

	t.Run("rejects_invalid_prefixes_and_mode", func(t *testing.T) {
		badPrefixes := []string{
			"http://gh-proxy.org/",
			"ftp://gh-proxy.org/",
			"https://user:pass@gh-proxy.org/",
			"https://user@gh-proxy.org/",
			"https://gh-proxy.org/ bad",
			"https://gh-proxy.org/\n",
			"https://gh-proxy.org/\t",
			"   ",
			"https://:8443/",
			"https://gh-proxy.org/?url=1",
			"https://gh-proxy.org/#frag",
			"not-a-url",
		}
		for _, bad := range badPrefixes {
			if _, err := MirrorCandidates(ghURL, "auto", bad); err == nil {
				t.Errorf("MirrorCandidates accepted invalid custom prefix %q", bad)
			}
		}
		if _, err := MirrorCandidates(ghURL, "bogus-mode", ""); err == nil {
			t.Error("MirrorCandidates accepted invalid mirror mode")
		}
	})
}

func TestIsOfficialManifestURLUnwrapsMirrors(t *testing.T) {
	if !isOfficialManifestURL("https://gh-proxy.org/" + DefaultManifestURL) {
		t.Fatal("mirrored built-in official manifest URL should still be treated as official")
	}
	if !isOfficialManifestURL("https://custom.mirror.example/" + DefaultManifestURL) {
		t.Fatal("mirrored custom official manifest URL should still be treated as official")
	}
	if isOfficialManifestURL("https://mirror.example/manifest.json") {
		t.Fatal("non-official manifest URL should not be treated as official")
	}
}

func makeSignedReleaseFixture(t *testing.T, version string) (pubB64 string, signed releaseManifest, signedRaw, daemonBytes, coreBytes []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 = base64.StdEncoding.EncodeToString(pub)
	daemonBytes = []byte("\xfd7zXZ\x00mirrored-daemon-payload")
	coreBytes = []byte("\xfd7zXZ\x00mirrored-core-payload")
	daemonSHA := shaHex(daemonBytes)
	coreSHA := shaHex(coreBytes)

	base := releaseManifest{
		Version:     version,
		Build:       version + "+abc1234",
		PublishedAt: "2026-12-17T12:00:00Z",
		URL:         "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/zteplus.xz",
		SHA256:      daemonSHA,
		Size:        int64(len(daemonBytes)),
		Files: []releaseEntry{
			{
				Name:   "zteplus.xz",
				Kind:   "zteplus",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/zteplus.xz",
				SHA256: daemonSHA,
			},
			{
				Name:   "extra-pkg.xz",
				Kind:   "core",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/extra-pkg.xz",
				SHA256: coreSHA,
			},
		},
	}
	signed = signTestManifest(t, base, priv)
	signedRaw, err = json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return pubB64, signed, signedRaw, daemonBytes, coreBytes
}

func TestInstallZTEPlusMirrorFallbackAndSignatureEnforcement(t *testing.T) {
	pubB64, signed, signedRaw, daemonBytes, coreBytes := makeSignedReleaseFixture(t, "1.2.0")

	t.Run("auto_fallback_to_second_mirror_and_reuse_for_artifacts", func(t *testing.T) {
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

		var fetched []string
		winningPrefix := "https://edgeone.gh-proxy.org/"
		env.deps.DownloadArtifact = func(_ context.Context, url, wantSHA string) ([]byte, error) {
			fetched = append(fetched, url)
			switch url {
			case winningPrefix + DefaultManifestURL:
				return signedRaw, nil
			case winningPrefix + signed.Files[0].URL:
				if wantSHA != signed.Files[0].SHA256 {
					return nil, errors.New("bad daemon sha")
				}
				return daemonBytes, nil
			case winningPrefix + signed.Files[1].URL:
				if wantSHA != signed.Files[1].SHA256 {
					return nil, errors.New("bad core sha")
				}
				return coreBytes, nil
			default:
				return nil, context.DeadlineExceeded
			}
		}

		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			MirrorMode:        "auto",
			ReleasePublicKeys: []string{pubB64},
		}, env.emit())
		if err != nil {
			t.Fatalf("InstallZTEPlus mirror fallback: %v", err)
		}
		if !res.Installed || res.Version != "1.2.0" {
			t.Fatalf("unexpected install result: %+v", res)
		}
		wantOrder := []string{
			"https://dl.zteplus.org/latest/manifest.json",
			DefaultManifestURL,
			"https://gh-proxy.org/" + DefaultManifestURL,
			winningPrefix + DefaultManifestURL,
			winningPrefix + signed.Files[0].URL,
		}
		if !reflect.DeepEqual(fetched, wantOrder) {
			t.Fatalf("fetch sequence mismatch:\ngot:  %v\nwant: %v", fetched, wantOrder)
		}
	})

	t.Run("tampered_mirror_falls_back_to_next_valid_source", func(t *testing.T) {
		tampered := signed
		tampered.Version = "9.9.9" // breaks signature
		tamperedRaw, _ := json.Marshal(tampered)

		var fetched []string
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				fetched = append(fetched, url)
				switch url {
				case "https://gh-proxy.org/" + DefaultManifestURL:
					return tamperedRaw, nil
				case "https://edgeone.gh-proxy.org/" + DefaultManifestURL:
					return signedRaw, nil
				default:
					return nil, errors.New("unreachable")
				}
			},
		}
		m, used, err := fetchManifestWithMirror(context.Background(), deps, DefaultManifestURL, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			MirrorMode:        "mirror",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err != nil {
			t.Fatalf("fetchManifestWithMirror: %v", err)
		}
		if m.Version != "1.2.0" || used != "https://edgeone.gh-proxy.org/" {
			t.Fatalf("got version=%q used=%q, want 1.2.0 / https://edgeone.gh-proxy.org/", m.Version, used)
		}
		if len(fetched) != 3 {
			t.Fatalf("fetched = %v, want 3 attempts (dl.zteplus.org -> gh-proxy -> edgeone)", fetched)
		}
	})

	t.Run("all_mirrors_tampered_returns_ErrManifestSignature", func(t *testing.T) {
		unsigned := signed
		unsigned.ManifestSignature = ""
		unsignedRaw, _ := json.Marshal(unsigned)

		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				if strings.HasPrefix(url, "https://gh-proxy.") || strings.HasPrefix(url, "https://edgeone.gh-proxy.") {
					return unsignedRaw, nil
				}
				return nil, errors.New("direct github blocked")
			},
		}
		_, _, err := fetchManifestWithMirror(context.Background(), deps, DefaultManifestURL, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			MirrorMode:        "mirror",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("err = %v, want ErrManifestSignature", err)
		}
	})

	t.Run("direct_mode_does_not_try_mirrors", func(t *testing.T) {
		var fetched []string
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				fetched = append(fetched, url)
				return nil, errors.New("connection refused")
			},
		}
		_, _, err := fetchManifestWithMirror(context.Background(), deps, DefaultManifestURL, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			MirrorMode:        "direct",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err == nil {
			t.Fatal("expected error in direct mode")
		}
		if !reflect.DeepEqual(fetched, []string{DefaultManifestURL}) {
			t.Fatalf("direct mode tried unexpected URLs: %v", fetched)
		}
	})

	t.Run("context_canceled_stops_fallback_immediately", func(t *testing.T) {
		var fetched []string
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				fetched = append(fetched, url)
				return nil, context.Canceled
			},
		}
		_, _, err := fetchManifestWithMirror(context.Background(), deps, DefaultManifestURL, InstallOptions{
			ManifestURL:       DefaultManifestURL,
			MirrorMode:        "auto",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if !reflect.DeepEqual(fetched, []string{"https://dl.zteplus.org/latest/manifest.json"}) {
			t.Fatalf("fallback continued after context.Canceled: %v", fetched)
		}
	})

	t.Run("install_rejects_invalid_mirror_prefix_before_backup", func(t *testing.T) {
		env := newTestEnv(t)
		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ManifestURL:  DefaultManifestURL,
			MirrorPrefix: "http://insecure.mirror.example/",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "https://") {
			t.Fatalf("err = %v, want https mirror prefix error", err)
		}
		if env.web.loggedIn {
			t.Fatal("InstallZTEPlus logged into router web despite invalid MirrorPrefix")
		}
	})
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "1.0.0", 0},
		{"1.0.0", "1.0.1", -1},
		{"1.0.1", "1.0.0", 1},
		{"1.2.0", "1.10.0", -1},
		{"v2.0.0", "v1.9.9", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-beta", -1},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"0.1.0-beta", "0.1.0-beta", 0},
		{"v0.1.0-beta", "0.1.0-beta", 0},
		{"0.1.0-beta", "0.1.0", -1},
		{"0.1.0", "0.1.0-beta", 1},
		{"0.1.0-beta", "0.2.0-beta", -1},
		{"0.1.0-beta.1", "0.1.0-beta.2", -1},
		{"0.1.0-beta", "0.1.0-beta.1", -1},
		{"0.1.0-1", "0.1.0-beta", -1},
		{"1.0.0+build1", "1.0.0+build2", 0},
		{"1.2", "1.2.0", 0},
		{"dev", "1.0.0", -1},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckUpdates(t *testing.T) {
	pubB64, _, signedRaw, _, _ := makeSignedReleaseFixture(t, "1.2.0")

	t.Run("detects_tool_and_router_updates_via_mirror_fallback", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				if url == "https://gh-proxy.org/"+DefaultManifestURL {
					return signedRaw, nil
				}
				return nil, context.DeadlineExceeded
			},
		}
		res, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion:   "v1.1.0",
			CurrentRouterVersion: "1.2.0-rc1",
			ReleasePublicKeys:    []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates: %v", err)
		}
		if res.LatestVersion != "1.2.0" || res.Build != "1.2.0+abc1234" || res.PublishedAt != "2026-12-17T12:00:00Z" {
			t.Fatalf("unexpected metadata: %+v", res)
		}
		if !res.ToolUpdateAvailable || !res.RouterUpdateAvailable {
			t.Fatalf("expected both updates available: %+v", res)
		}
		if res.UsedMirror != "https://gh-proxy.org/" {
			t.Fatalf("UsedMirror = %q, want https://gh-proxy.org/", res.UsedMirror)
		}
		if res.ReleasePageURL != DefaultReleasePageURL {
			t.Fatalf("ReleasePageURL = %q, want %q", res.ReleasePageURL, DefaultReleasePageURL)
		}
	})

	t.Run("already_up_to_date_and_dev_version", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				if url == DefaultManifestURL {
					return signedRaw, nil
				}
				return nil, errors.New("unexpected")
			},
		}
		res, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion:   "dev",
			CurrentRouterVersion: "1.2.0",
			ReleasePublicKeys:    []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates: %v", err)
		}
		if res.ToolUpdateAvailable {
			t.Fatal("dev tool version should not report ToolUpdateAvailable=true")
		}
		if res.RouterUpdateAvailable {
			t.Fatal("equal router version should not report RouterUpdateAvailable=true")
		}
		if res.UsedMirror != "" {
			t.Fatalf("direct fetch should leave UsedMirror empty, got %q", res.UsedMirror)
		}
	})

	t.Run("rejects_unsigned_official_manifest", func(t *testing.T) {
		_, signed, _, _, _ := makeSignedReleaseFixture(t, "1.2.0")
		signed.ManifestSignature = ""
		unsignedRaw, _ := json.Marshal(signed)
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				return unsignedRaw, nil
			},
		}
		_, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.0.0",
			ReleasePublicKeys:  []string{pubB64},
		})
		if !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("err = %v, want ErrManifestSignature", err)
		}
	})

	t.Run("decoupled_lite_version_prevents_false_router_update_and_detects_real_bumps", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		litePubB64 := base64.StdEncoding.EncodeToString(pub)
		makeManifest := func(appVer, liteVer, entryVer string) []byte {
			t.Helper()
			daemonSHA := strings.Repeat("a", 64)
			liteSHA := strings.Repeat("b", 64)
			base := releaseManifest{
				Version:     appVer,
				LiteVersion: liteVer,
				Build:       appVer + "+decoupled",
				PublishedAt: "2026-12-20T12:00:00Z",
				URL:         "https://github.com/MiohalationM/zteplus/releases/download/v" + appVer + "/zteplus.xz",
				SHA256:      daemonSHA,
				Size:        1024,
				Files: []releaseEntry{
					{
						Name:   "zteplus.xz",
						Kind:   "zteplus",
						URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + appVer + "/zteplus.xz",
						SHA256: daemonSHA,
					},
					{
						Name:    "zteplus-lite-arm5.xz",
						Kind:    "zteplus-lite",
						Version: entryVer,
						URL:     "https://github.com/MiohalationM/zteplus/releases/download/v" + appVer + "/zteplus-lite-arm5.xz",
						SHA256:  liteSHA,
					},
				},
			}
			signed := signTestManifest(t, base, priv)
			raw, mErr := json.Marshal(signed)
			if mErr != nil {
				t.Fatal(mErr)
			}
			return raw
		}

		// 1. Full suite bumps v1.1.4 -> v1.1.5 while reusing Lite 0.1.0-beta: no false update!
		raw := makeManifest("1.1.5", "0.1.0-beta", "0.1.0-beta")
		res, err := CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return raw, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.4",
			CurrentRouterVersion: "0.1.0-beta",
			RouterProduct:        "zteplus-lite",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(reused lite): %v", err)
		}
		if res.LatestVersion != "1.1.5" || res.LatestRouterVersion != "0.1.0-beta" {
			t.Fatalf("unexpected versions: %+v", res)
		}
		if !res.ToolUpdateAvailable || res.RouterUpdateAvailable {
			t.Fatalf("expected tool=true router=false for reused lite 0.1.0-beta, got %+v", res)
		}

		// 2. Lite bumps to 0.2.0-beta while full suite is 1.1.6 -> router update available!
		raw = makeManifest("1.1.6", "0.2.0-beta", "")
		res, err = CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return raw, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.6",
			CurrentRouterVersion: "0.1.0-beta",
			RouterProduct:        "zteplus-lite",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(0.2.0-beta): %v", err)
		}
		if res.LatestRouterVersion != "0.2.0-beta" || res.ToolUpdateAvailable || !res.RouterUpdateAvailable {
			t.Fatalf("expected tool=false router=true target=0.2.0-beta, got %+v", res)
		}

		// 3. Lite graduates 0.1.0-beta -> 0.1.0 (entry.Version overrides lite_version) -> update available!
		raw = makeManifest("1.1.7", "0.0.9-beta", "0.1.0")
		res, err = CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return raw, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.7",
			CurrentRouterVersion: "0.1.0-beta",
			RouterProduct:        "zteplus-lite",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(0.1.0): %v", err)
		}
		if res.LatestRouterVersion != "0.1.0" || !res.RouterUpdateAvailable {
			t.Fatalf("expected router=true target=0.1.0, got %+v", res)
		}

		// 4. Full product still tracks top-level m.Version (ignores m.LiteVersion and files[kind=zteplus].version).
		rawSpoofedFull := func() []byte {
			daemonSHA := strings.Repeat("a", 64)
			liteSHA := strings.Repeat("b", 64)
			base := releaseManifest{
				Version:     "1.1.7",
				LiteVersion: "0.0.9-beta",
				Build:       "1.1.7+decoupled",
				PublishedAt: "2026-12-20T12:00:00Z",
				URL:         "https://github.com/MiohalationM/zteplus/releases/download/v1.1.7/zteplus.xz",
				SHA256:      daemonSHA,
				Size:        1024,
				Files: []releaseEntry{
					{
						Name:    "zteplus.xz",
						Kind:    "zteplus",
						Version: "9.9.9",
						URL:     "https://github.com/MiohalationM/zteplus/releases/download/v1.1.7/zteplus.xz",
						SHA256:  daemonSHA,
					},
					{
						Name:    "zteplus-lite-arm5.xz",
						Kind:    "zteplus-lite",
						Version: "0.1.0",
						URL:     "https://github.com/MiohalationM/zteplus/releases/download/v1.1.7/zteplus-lite-arm5.xz",
						SHA256:  liteSHA,
					},
				},
			}
			signed := signTestManifest(t, base, priv)
			b, mErr := json.Marshal(signed)
			if mErr != nil {
				t.Fatal(mErr)
			}
			return b
		}()
		res, err = CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return rawSpoofedFull, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.7",
			CurrentRouterVersion: "1.1.5",
			RouterProduct:        "zteplus",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(full): %v", err)
		}
		if res.LatestRouterVersion != "1.1.7" || !res.RouterUpdateAvailable {
			t.Fatalf("expected full router=true target=1.1.7 (ignoring files[kind=zteplus].version), got %+v", res)
		}
		resUpToDate, err := CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return rawSpoofedFull, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.7",
			CurrentRouterVersion: "1.1.7",
			RouterProduct:        "zteplus",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(full up-to-date): %v", err)
		}
		if resUpToDate.LatestRouterVersion != "1.1.7" || resUpToDate.RouterUpdateAvailable {
			t.Fatalf("expected full router=false target=1.1.7 despite files[kind=zteplus].version=9.9.9, got %+v", resUpToDate)
		}

		// 5. Legacy manifest without lite_version or entry.Version falls back to m.Version.
		rawLegacy := makeManifest("1.1.8", "", "")
		res, err = CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return rawLegacy, nil },
		}, UpdateCheckOptions{
			CurrentToolVersion:   "1.1.8",
			CurrentRouterVersion: "0.1.0-beta",
			RouterProduct:        "zteplus-lite",
			ReleasePublicKeys:    []string{litePubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(legacy): %v", err)
		}
		if res.LatestRouterVersion != "1.1.8" || !res.RouterUpdateAvailable {
			t.Fatalf("expected legacy fallback target=1.1.8 router=true, got %+v", res)
		}
	})
}

func makeSignedReleaseWithToolsFixture(t *testing.T, version string) (pubB64 string, signed releaseManifest, signedRaw, winBytes, macBytes, androidBytes []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 = base64.StdEncoding.EncodeToString(pub)
	daemonBytes := []byte("\xfd7zXZ\x00daemon-payload")
	winBytes = []byte("MZfake-windows-tool-binary")
	macBytes = []byte("PK\x03\x04fake-darwin-arm64-zip")
	androidBytes = []byte("PK\x03\x04fake-android-apk")

	base := releaseManifest{
		Version:     version,
		Build:       version + "+tool99",
		PublishedAt: "2026-12-17T18:00:00Z",
		URL:         "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/zteplus.xz",
		SHA256:      shaHex(daemonBytes),
		Size:        int64(len(daemonBytes)),
		Files: []releaseEntry{
			{
				Name:   "zteplus.xz",
				Kind:   "zteplus",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/zteplus.xz",
				SHA256: shaHex(daemonBytes),
			},
			{
				Name:   "ZTEPlus-Tool-windows-amd64.exe",
				Kind:   "tool-windows-amd64",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/ZTEPlus-Tool-windows-amd64.exe",
				SHA256: shaHex(winBytes),
			},
			{
				// Deliberately test canonical filename fallback (empty/legacy kind).
				Name:   "ZTEPlus-Tool-darwin-arm64.zip",
				Kind:   "tool",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/ZTEPlus-Tool-darwin-arm64.zip",
				SHA256: shaHex(macBytes),
			},
			{
				Name:   "ZTEPlus-Tool-android-arm64.apk",
				Kind:   "tool-android-arm64",
				URL:    "https://github.com/MiohalationM/zteplus/releases/download/v" + version + "/ZTEPlus-Tool-android-arm64.apk",
				SHA256: shaHex(androidBytes),
			},
		},
	}
	signed = signTestManifest(t, base, priv)
	signedRaw, err = json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return pubB64, signed, signedRaw, winBytes, macBytes, androidBytes
}

func TestCheckUpdatesAndDownloadVerifiedToolUpdate(t *testing.T) {
	pubB64, signed, signedRaw, winBytes, macBytes, androidBytes := makeSignedReleaseWithToolsFixture(t, "1.3.0")

	t.Run("matches_by_kind_and_supports_self_update_on_desktop", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				if url == DefaultManifestURL {
					return signedRaw, nil
				}
				return nil, errors.New("unexpected")
			},
		}
		res, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.2.0",
			TargetOS:           "windows",
			TargetArch:         "amd64",
			ReleasePublicKeys:  []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates: %v", err)
		}
		if !res.SelfUpdateSupported {
			t.Fatalf("expected SelfUpdateSupported=true, got %+v", res)
		}
		if res.ToolAssetName != "ZTEPlus-Tool-windows-amd64.exe" || res.ToolAssetSHA256 != shaHex(winBytes) || res.ToolAssetURL != signed.Files[1].URL {
			t.Fatalf("unexpected tool asset fields: %+v", res)
		}
	})

	t.Run("matches_by_canonical_filename_and_does_not_collide_arm_vs_arm64", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				if url == DefaultManifestURL {
					return signedRaw, nil
				}
				return nil, errors.New("unexpected")
			},
		}
		macRes, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.2.0",
			TargetOS:           "darwin",
			TargetArch:         "arm64",
			ReleasePublicKeys:  []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(darwin/arm64): %v", err)
		}
		if !macRes.SelfUpdateSupported || macRes.ToolAssetName != "ZTEPlus-Tool-darwin-arm64.zip" || macRes.ToolAssetSHA256 != shaHex(macBytes) {
			t.Fatalf("unexpected darwin/arm64 result: %+v", macRes)
		}

		// darwin/arm must NOT accidentally match ZTEPlus-Tool-darwin-arm64.zip.
		armRes, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.2.0",
			TargetOS:           "darwin",
			TargetArch:         "arm",
			ReleasePublicKeys:  []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(darwin/arm): %v", err)
		}
		if armRes.SelfUpdateSupported || armRes.ToolAssetURL != "" {
			t.Fatalf("darwin/arm falsely matched arm64 asset: %+v", armRes)
		}
	})

	t.Run("android_and_unsupported_os_self_update_capabilities", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				switch url {
				case DefaultManifestURL:
					return signedRaw, nil
				case signed.Files[3].URL:
					return androidBytes, nil
				default:
					return nil, errors.New("unexpected")
				}
			},
		}
		res, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.2.0",
			TargetOS:           "android",
			TargetArch:         "arm64",
			ReleasePublicKeys:  []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(android): %v", err)
		}
		if !res.SelfUpdateSupported || res.ToolAssetName != "ZTEPlus-Tool-android-arm64.apk" || res.ToolAssetSHA256 != shaHex(androidBytes) {
			t.Fatalf("expected android APK metadata and SelfUpdateSupported=true, got %+v", res)
		}
		upd, err := DownloadVerifiedToolUpdate(context.Background(), deps, UpdateCheckOptions{
			TargetOS:          "android",
			TargetArch:        "arm64",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err != nil {
			t.Fatalf("DownloadVerifiedToolUpdate(android): %v", err)
		}
		if upd.AssetName != "ZTEPlus-Tool-android-arm64.apk" || string(upd.Data) != string(androidBytes) {
			t.Fatalf("unexpected android download: %+v", upd)
		}

		iosRes, err := CheckUpdates(context.Background(), deps, UpdateCheckOptions{
			CurrentToolVersion: "1.2.0",
			TargetOS:           "ios",
			TargetArch:         "arm64",
			ReleasePublicKeys:  []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(ios): %v", err)
		}
		if iosRes.SelfUpdateSupported {
			t.Fatalf("expected SelfUpdateSupported=false on ios, got %+v", iosRes)
		}
	})

	t.Run("download_verified_tool_update_prefers_winning_mirror_and_verifies_sha", func(t *testing.T) {
		winningMirror := "https://edgeone.gh-proxy.org/"
		var fetched []string
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, wantSHA string) ([]byte, error) {
				fetched = append(fetched, url)
				switch url {
				case winningMirror + DefaultManifestURL:
					return signedRaw, nil
				case winningMirror + signed.Files[1].URL:
					if wantSHA != shaHex(winBytes) {
						return nil, errors.New("wrong sha pin")
					}
					return winBytes, nil
				default:
					return nil, context.DeadlineExceeded
				}
			},
		}
		upd, err := DownloadVerifiedToolUpdate(context.Background(), deps, UpdateCheckOptions{
			TargetOS:          "windows",
			TargetArch:        "amd64",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err != nil {
			t.Fatalf("DownloadVerifiedToolUpdate: %v", err)
		}
		if upd.Version != "1.3.0" || upd.AssetName != "ZTEPlus-Tool-windows-amd64.exe" || upd.SHA256 != shaHex(winBytes) || upd.UsedMirror != winningMirror {
			t.Fatalf("unexpected DownloadedToolUpdate: %+v", upd)
		}
		if string(upd.Data) != string(winBytes) {
			t.Fatalf("downloaded bytes mismatch")
		}
		wantOrder := []string{
			"https://dl.zteplus.org/latest/manifest.json",
			DefaultManifestURL,
			"https://gh-proxy.org/" + DefaultManifestURL,
			winningMirror + DefaultManifestURL,
			winningMirror + signed.Files[1].URL,
		}
		if !reflect.DeepEqual(fetched, wantOrder) {
			t.Fatalf("fetched = %v, want %v", fetched, wantOrder)
		}
	})

	t.Run("download_verified_tool_update_falls_back_on_corrupted_mirror_bytes", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				switch url {
				case "https://gh-proxy.org/" + DefaultManifestURL:
					return signedRaw, nil
				case "https://gh-proxy.org/" + signed.Files[1].URL:
					// Return wrong bytes without checking wantSHA itself: workflow must reject & fall back.
					return []byte("corrupted-mirror-payload"), nil
				case "https://edgeone.gh-proxy.org/" + signed.Files[1].URL:
					return winBytes, nil
				default:
					return nil, context.DeadlineExceeded
				}
			},
		}
		upd, err := DownloadVerifiedToolUpdate(context.Background(), deps, UpdateCheckOptions{
			MirrorMode:        "mirror",
			TargetOS:          "windows",
			TargetArch:        "amd64",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err != nil {
			t.Fatalf("DownloadVerifiedToolUpdate fallback: %v", err)
		}
		if upd.UsedMirror != "https://edgeone.gh-proxy.org/" || string(upd.Data) != string(winBytes) {
			t.Fatalf("unexpected fallback result: mirror=%q data=%q", upd.UsedMirror, string(upd.Data))
		}
	})

	t.Run("download_verified_tool_update_rejects_unsupported_os_and_unsigned_custom_manifest", func(t *testing.T) {
		deps := Deps{
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				unsigned := signed
				unsigned.ManifestSignature = ""
				raw, _ := json.Marshal(unsigned)
				return raw, nil
			},
		}
		if _, err := DownloadVerifiedToolUpdate(context.Background(), deps, UpdateCheckOptions{
			TargetOS:          "ios",
			TargetArch:        "arm64",
			ReleasePublicKeys: []string{pubB64},
		}, nil); err == nil || !strings.Contains(err.Error(), "暂不支持") {
			t.Fatalf("ios err = %v, want unsupported platform error", err)
		}
		if _, err := DownloadVerifiedToolUpdate(context.Background(), deps, UpdateCheckOptions{
			ManifestURL:       "https://custom.example.com/manifest.json",
			TargetOS:          "linux",
			TargetArch:        "amd64",
			ReleasePublicKeys: []string{pubB64},
		}, nil); !errors.Is(err, ErrManifestSignature) {
			t.Fatalf("unsigned custom manifest err = %v, want ErrManifestSignature", err)
		}
	})
}

func TestCheckUpdatesPropagatesSanitizedNotes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	daemonSHA := strings.Repeat("d", 64)
	base := releaseManifest{
		Version:     "2.1.0",
		Build:       "2.1.0+notes",
		PublishedAt: "2026-12-25T00:00:00Z",
		URL:         "https://github.com/MiohalationM/zteplus/releases/download/v2.1.0/zteplus.xz",
		SHA256:      daemonSHA,
		Size:        2048,
	}
	signed := signTestManifest(t, base, priv)

	// 1. Multi-line notes with CRLF and lone CR are normalized and trimmed.
	withNotes := signed
	withNotes.Notes = "  \r\n## ZTEPlus v2.1.0\r\n- **下载进度**：实时速度\r- **更新日志**：应用内查看  \r\n"
	rawNotes, err := json.Marshal(withNotes)
	if err != nil {
		t.Fatal(err)
	}
	res, err := CheckUpdates(context.Background(), Deps{
		DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return rawNotes, nil },
	}, UpdateCheckOptions{
		CurrentToolVersion: "2.0.0",
		ReleasePublicKeys:  []string{pubB64},
	})
	if err != nil {
		t.Fatalf("CheckUpdates(notes): %v", err)
	}
	wantNotes := "## ZTEPlus v2.1.0\n- **下载进度**：实时速度\n- **更新日志**：应用内查看"
	if res.Notes != wantNotes {
		t.Fatalf("Notes = %q, want %q", res.Notes, wantNotes)
	}

	// 2. Oversized notes (>4000 runes) are capped at 4000 runes with trailing ellipsis.
	longNotes := signed
	longNotes.Notes = strings.Repeat("更", 4500)
	rawLong, err := json.Marshal(longNotes)
	if err != nil {
		t.Fatal(err)
	}
	resLong, err := CheckUpdates(context.Background(), Deps{
		DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return rawLong, nil },
	}, UpdateCheckOptions{
		CurrentToolVersion: "2.0.0",
		ReleasePublicKeys:  []string{pubB64},
	})
	if err != nil {
		t.Fatalf("CheckUpdates(long notes): %v", err)
	}
	if !strings.HasSuffix(resLong.Notes, "…") {
		t.Fatalf("expected truncated notes to end with ellipsis, got tail %q", resLong.Notes[len(resLong.Notes)-9:])
	}
	if got := utf8.RuneCountInString(resLong.Notes); got > maxReleaseNotesRunes {
		t.Fatalf("truncated notes rune count = %d, want <= %d", got, maxReleaseNotesRunes)
	}
}

func TestDownloadArtifactWithMirrorLiveProgress(t *testing.T) {
	var (
		mu     sync.Mutex
		events []Event
	)
	emit := func(e Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	// Nil safety for context helpers.
	if DownloadProgressFromContext(context.Background()) != nil {
		t.Fatal("expected nil callback on empty context")
	}
	if WithDownloadProgress(context.Background(), nil) == nil {
		t.Fatal("expected non-nil context when attaching nil progress func")
	}

	// 1. Known total size: maps smoothly across 20..88 and includes mirror source label.
	payload := []byte("verified-artifact")
	total := int64(4 << 20)
	deps := Deps{
		DownloadArtifact: func(dlCtx context.Context, _ string, _ string) ([]byte, error) {
			fn := DownloadProgressFromContext(dlCtx)
			if fn == nil {
				return nil, errors.New("missing DownloadProgressFromContext callback")
			}
			fn(1<<20, total, 2<<20)
			fn(2<<20, total, 2<<20)
			fn(total, total, 2<<20)
			return payload, nil
		},
	}
	got, used, err := downloadArtifactWithMirror(
		context.Background(),
		deps,
		"https://github.com/MiohalationM/zteplus/releases/download/v2.1.0/zteplus.xz",
		shaHex(payload),
		InstallOptions{MirrorMode: "direct"},
		"",
		emit,
	)
	if err != nil {
		t.Fatalf("downloadArtifactWithMirror: %v", err)
	}
	if string(got) != string(payload) || used != "" {
		t.Fatalf("unexpected result: used=%q len=%d", used, len(got))
	}

	mu.Lock()
	gotEvents := append([]Event(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 3 {
		t.Fatalf("got %d progress events, want 3: %+v", len(gotEvents), gotEvents)
	}
	wantPcts := []int{37, 54, 88}
	for i, ev := range gotEvents {
		if ev.Step != StepUpload || ev.Total != TotalSteps {
			t.Fatalf("event %d step/total = %d/%d, want %d/%d", i, ev.Step, ev.Total, StepUpload, TotalSteps)
		}
		if !strings.Contains(ev.Title, "GitHub 直连") {
			t.Fatalf("event %d title = %q, want mirror source label", i, ev.Title)
		}
		if !strings.Contains(ev.Detail, "4.00 MiB") || !strings.Contains(ev.Detail, "2.00 MiB/s") {
			t.Fatalf("event %d detail = %q, want byte total and speed", i, ev.Detail)
		}
		if ev.Percent != wantPcts[i] {
			t.Fatalf("event %d percent = %d, want %d", i, ev.Percent, wantPcts[i])
		}
	}

	// 2. Unknown total size: emits percent 45 and "已下载 ...".
	mu.Lock()
	events = nil
	mu.Unlock()
	unknownDeps := Deps{
		DownloadArtifact: func(dlCtx context.Context, _ string, _ string) ([]byte, error) {
			fn := DownloadProgressFromContext(dlCtx)
			if fn == nil {
				return nil, errors.New("missing callback")
			}
			fn(512<<10, -1, 256<<10)
			return payload, nil
		},
	}
	if _, _, err := downloadArtifactWithMirror(
		context.Background(),
		unknownDeps,
		"https://github.com/MiohalationM/zteplus/releases/download/v2.1.0/zteplus.xz",
		shaHex(payload),
		InstallOptions{MirrorMode: "auto"},
		DefaultOfficialCDNBase,
		emit,
	); err != nil {
		t.Fatalf("downloadArtifactWithMirror(unknown total): %v", err)
	}
	mu.Lock()
	gotEvents = append([]Event(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 1 {
		t.Fatalf("got %d events for unknown total, want 1", len(gotEvents))
	}
	if gotEvents[0].Percent != 45 || !strings.Contains(gotEvents[0].Detail, "已下载 512.0 KiB") || !strings.Contains(gotEvents[0].Title, "dl.zteplus.org") {
		t.Fatalf("unexpected unknown-total event: %+v", gotEvents[0])
	}
}
