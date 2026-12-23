package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkghost"
)

type updateStub struct {
	client            *http.Client
	locked, installed bool
}

func (b *updateStub) MarketClient() *http.Client { return b.client }
func (b *updateStub) TryPackageWork() (func(), bool) {
	b.locked = true
	return func() { b.locked = false }, true
}
func (b *updateStub) PluginUpdateTargets() []rpkghost.UpdateTarget     { return nil }
func (b *updateStub) PluginUpdateStatus(rpkghost.UpdateTarget, string) {}
func (b *updateStub) PluginAutoInstall(_ context.Context, _ rpkghost.UpdateTarget, id int64, f io.ReaderAt, n int64) error {
	var body [4096]byte
	if _, e := f.ReadAt(body[:], 0); e != nil || n != 4096 || body[4095] != 'z' || id != 15 || !b.locked {
		return marketChanged
	}
	b.installed = true
	return nil
}

func TestCheckRelease(t *testing.T) {
	b := new(updateStub)
	downloads := 0
	release := `{"tag_name":"v3","assets":[{"state":"uploaded","name":"demo-arm64.rpkg","id":15,"size":4096},{"state":"uploaded","name":"demo-lite.rpkg","id":16,"size":4096}]}`
	payload := strings.Repeat("z", 4096)
	b.client = &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		raw := release
		switch req.URL.String() {
		case "https://api.github.com/repos/example/sample/releases/latest":
		case "https://api.github.com/repos/example/sample/releases/assets/15":
			downloads++
			raw = payload
		default:
			t.Fatal("unexpected target")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})}
	target := rpkghost.UpdateTarget{ID: "demo", Repo: "example/sample", AssetID: 15}
	expect := func(want string) {
		t.Helper()
		got := checkRelease(t.Context(), b.client, b, target)
		if got != want || b.locked {
			t.Fatalf("got %s, expected %s", got, want)
		}
	}
	expect("current")
	target.AssetID = 12
	expect("available")
	if downloads != 0 {
		t.Fatal("automatic download without opt-in")
	}
	target.Auto = true
	expect("available")
	target.Verified = true
	expect("updated")
	if downloads != 1 || !b.installed {
		t.Fatal("download missing")
	}
	b.installed = false
	payload += "x"
	expect("failed")
	if b.installed {
		t.Fatal("bad length")
	}
	target.Repo = "bad/.."
	expect("manual")
}

type storageUpdateStub struct {
	client     *http.Client
	status     model.Status
	locked     bool
	pickedID   int64
	pickedSize int64
}

func (b *storageUpdateStub) MarketClient() *http.Client { return b.client }
func (b *storageUpdateStub) Status() model.Status       { return b.status }
func (b *storageUpdateStub) TryPackageWork() (func(), bool) {
	b.locked = true
	return func() { b.locked = false }, true
}
func (b *storageUpdateStub) PluginUpdateTargets() []rpkghost.UpdateTarget     { return nil }
func (b *storageUpdateStub) PluginUpdateStatus(rpkghost.UpdateTarget, string) {}
func (b *storageUpdateStub) PluginAutoInstall(_ context.Context, _ rpkghost.UpdateTarget, id int64, _ io.ReaderAt, n int64) error {
	b.pickedID = id
	b.pickedSize = n
	return nil
}

func TestCheckReleaseMachineAware(t *testing.T) {
	const MiB = int64(1 << 20)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 * MiB, nil }

	// Payload sized small enough for fast tests while release JSON declares realistic MiB sizes.
	// Note: checkRelease verifies downloaded length == declared asset size, so use real MiB sizes only when needed;
	// allocate reusable zero slices once for speed.
	fullSize := 19 * MiB
	slimSize := 6 * MiB
	fullPayload := make([]byte, fullSize)
	slimPayload := make([]byte, slimSize)

	newClient := func(releaseJSON string, assets map[string][]byte) *http.Client {
		return &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/repos/example/ts/releases/latest" {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(releaseJSON)), Request: req}, nil
			}
			if data, ok := assets[req.URL.Path]; ok {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Request: req}, nil
			}
			t.Fatalf("unexpected download route: %s", req.URL.Path)
			return nil, nil
		})}
	}

	dualJSON := `{"tag_name":"v2","assets":[` +
		`{"state":"uploaded","name":"tailscale-arm64.rpkg","id":10,"size":19922944},` +
		`{"state":"uploaded","name":"tailscale-arm64-slim.rpkg","id":11,"size":6291456}` +
		`]}`
	dualAssets := map[string][]byte{
		"/repos/example/ts/releases/assets/10": fullPayload,
		"/repos/example/ts/releases/assets/11": slimPayload,
	}

	run := func(free, disk int64, relJSON string, assets map[string][]byte) (string, int64) {
		t.Helper()
		b := &storageUpdateStub{
			client: newClient(relJSON, assets),
			status: model.Status{
				Storage: model.StorageStatus{
					PluginFreeBytes:        free,
					PluginFloorBytes:       config.DefaultFlashFloorBytes,
					PluginInstallableBytes: max(0, free-config.DefaultFlashFloorBytes),
				},
			},
		}
		target := rpkghost.UpdateTarget{
			ID:        "tailscale",
			Repo:      "example/ts",
			AssetID:   1,
			Auto:      true,
			Verified:  true,
			DiskBytes: disk,
		}
		got := checkRelease(t.Context(), b.client, b, target)
		if b.locked {
			t.Fatal("package lock leaked")
		}
		return got, b.pickedID
	}

	// 1. Big flash (30 MiB free) -> auto-updates full.
	if got, id := run(30*MiB, 0, dualJSON, dualAssets); got != "updated" || id != 10 {
		t.Fatalf("big flash=(%s,%d) want (updated,10)", got, id)
	}

	// 2. Tight flash BE5100 (10 MiB free -> 7.5 MiB installable) -> auto-updates slim.
	if got, id := run(10*MiB, 0, dualJSON, dualAssets); got != "updated" || id != 11 {
		t.Fatalf("tight flash=(%s,%d) want (updated,11)", got, id)
	}

	// 3. Installed slim upgrade on tight flash (3.4 MiB free + 6.0 MiB reclaimable DiskBytes).
	const free34 = 34 * MiB / 10
	if got, id := run(free34, slimSize, dualJSON, dualAssets); got != "updated" || id != 11 {
		t.Fatalf("slim upgrade=(%s,%d) want (updated,11)", got, id)
	}

	// 4. Insufficient space for even slim (3.0 MiB free, fresh install) -> manual without downloading.
	if got, id := run(3*MiB, 0, dualJSON, map[string][]byte{}); got != "manual" || id != 0 {
		t.Fatalf("insufficient space=(%s,%d) want (manual,0)", got, id)
	}

	// Reclaimed space must also cover the deficit below the flash floor and the reserve.
	if got, id := run(config.DefaultFlashFloorBytes-1, slimSize, dualJSON, nil); got != "manual" || id != 0 {
		t.Fatalf("below floor=(%s,%d) want (manual,0)", got, id)
	}

	// 5. Ambiguous dual same-arch same-variant assets -> fail closed with manual without downloading.
	ambJSON := `{"tag_name":"v2","assets":[` +
		`{"state":"uploaded","name":"foo-arm64-a.rpkg","id":20,"size":4096},` +
		`{"state":"uploaded","name":"foo-arm64-b.rpkg","id":21,"size":4096}` +
		`]}`
	if got, id := run(30*MiB, 0, ambJSON, map[string][]byte{}); got != "manual" || id != 0 {
		t.Fatalf("ambiguous=(%s,%d) want (manual,0)", got, id)
	}
}
