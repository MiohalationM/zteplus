package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func TestCheckReleaseRangeResume(t *testing.T) {
	saveMarketKnobs(t)
	marketRetryBackoff = 5 * time.Millisecond
	marketIdleStallTimeout = 200 * time.Millisecond

	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }

	payload := bytes.Repeat([]byte("z"), 4096)
	release := `{"tag_name":"v3","assets":[{"state":"uploaded","name":"demo-arm64.rpkg","id":15,"size":4096}]}`
	var attempts atomic.Int32
	b := new(updateStub)
	b.client = &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/repos/example/sample/releases/latest" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(release)), Request: req}, nil
		}
		if attempts.Add(1) == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: payload[:1024], err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {`"upd-etag"`}},
				ContentLength: int64(len(payload)),
				Request:       req,
			}, nil
		}
		if req.Header.Get("Range") != "bytes=1024-" || req.Header.Get("If-Range") != `"upd-etag"` {
			t.Fatalf("unexpected resume headers: Range=%q If-Range=%q", req.Header.Get("Range"), req.Header.Get("If-Range"))
		}
		rest := payload[1024:]
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       io.NopCloser(bytes.NewReader(rest)),
			Header: http.Header{
				"Etag":          {`"upd-etag"`},
				"Content-Range": {fmt.Sprintf("bytes 1024-4095/%d", len(payload))},
			},
			ContentLength: int64(len(rest)),
			Request:       req,
		}, nil
	})}
	target := rpkghost.UpdateTarget{ID: "demo", Repo: "example/sample", AssetID: 12, Auto: true, Verified: true}
	if got := checkRelease(t.Context(), b.client, b, target); got != "updated" || !b.installed || b.locked || attempts.Load() != 2 {
		t.Fatalf("checkRelease resume=(%s,installed=%v,locked=%v,attempts=%d)", got, b.installed, b.locked, attempts.Load())
	}
}

type installBudgetStub struct {
	client    *http.Client
	onInstall func(context.Context) error
	locked    bool
}

func (b *installBudgetStub) MarketClient() *http.Client { return b.client }
func (b *installBudgetStub) TryPackageWork() (func(), bool) {
	b.locked = true
	return func() { b.locked = false }, true
}
func (b *installBudgetStub) PluginUpdateTargets() []rpkghost.UpdateTarget     { return nil }
func (b *installBudgetStub) PluginUpdateStatus(rpkghost.UpdateTarget, string) {}
func (b *installBudgetStub) PluginAutoInstall(ctx context.Context, _ rpkghost.UpdateTarget, _ int64, _ io.ReaderAt, _ int64) error {
	return b.onInstall(ctx)
}

func TestCheckReleaseSeparateInstallBudget(t *testing.T) {
	saveMarketKnobs(t)
	marketMetaTimeout = 100 * time.Millisecond
	marketDownloadMaxTimeout = 80 * time.Millisecond
	marketInstallTimeout = 400 * time.Millisecond
	marketIdleStallTimeout = 500 * time.Millisecond

	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }

	payload := bytes.Repeat([]byte("z"), 4096)
	release := `{"tag_name":"v3","assets":[{"state":"uploaded","name":"demo-arm64.rpkg","id":15,"size":4096}]}`
	client := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/repos/example/sample/releases/latest" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(release)), Request: req}, nil
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          &slowChunkReader{data: payload, chunk: len(payload), interval: 55 * time.Millisecond},
			ContentLength: int64(len(payload)),
			Request:       req,
		}, nil
	})}

	// 1. Slow download near marketDownloadMaxTimeout still gives PluginAutoInstall its own marketInstallTimeout budget.
	target := rpkghost.UpdateTarget{ID: "demo", Repo: "example/sample", AssetID: 12, Auto: true, Verified: true}
	var remainingAtInstall time.Duration
	b := &installBudgetStub{
		client: client,
		onInstall: func(ctx context.Context) error {
			dl, ok := ctx.Deadline()
			if !ok {
				return fmt.Errorf("missing install deadline")
			}
			remainingAtInstall = time.Until(dl)
			// Exceeds the ~25ms left on dlCtx, well within marketInstallTimeout (400ms).
			select {
			case <-time.After(110 * time.Millisecond):
				return ctx.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
	checkCtx, checkCancel := context.WithTimeout(t.Context(), marketMetaTimeout+marketDownloadMaxTimeout+marketInstallTimeout)
	defer checkCancel()
	if got := checkRelease(checkCtx, client, b, target); got != "updated" || b.locked {
		t.Fatalf("checkRelease separate install budget got=%s locked=%v remaining=%v", got, b.locked, remainingAtInstall)
	}
	if remainingAtInstall < 250*time.Millisecond {
		t.Fatalf("installCtx did not receive independent marketInstallTimeout budget: remaining=%v", remainingAtInstall)
	}

	// 2. Parent ctx cancellation still cancels PluginAutoInstall promptly.
	parentCtx, parentCancel := context.WithCancel(t.Context())
	defer parentCancel()
	var installSawCancel atomic.Bool
	b2 := &installBudgetStub{
		client: client,
		onInstall: func(ctx context.Context) error {
			parentCancel()
			select {
			case <-ctx.Done():
				installSawCancel.Store(true)
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
				return nil
			}
		},
	}
	if got := checkRelease(parentCtx, client, b2, target); got != "manual" || !installSawCancel.Load() || b2.locked {
		t.Fatalf("parent cancel propagation got=%s sawCancel=%v locked=%v", got, installSawCancel.Load(), b2.locked)
	}
}

func TestCheckReleaseUsesMirrorsWithDigest(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }

	const (
		mirror = "https://m1.example.test/"
		pkgURL = "https://github.com/example/sample/releases/download/v3/demo-arm64.rpkg"
	)
	marketMirrorPrefixes = []string{mirror}
	payload := bytes.Repeat([]byte("z"), 4096)
	poisoned := bytes.Repeat([]byte("x"), 4096)
	pkgSHA := sha256HexBytes(payload)
	release := fmt.Sprintf(
		`{"tag_name":"v3","assets":[{"state":"uploaded","name":"demo-arm64.rpkg","id":15,"size":4096,"digest":"sha256:%s","browser_download_url":%q}]}`,
		pkgSHA, pkgURL,
	)

	var hits []string
	b := new(updateStub)
	b.client = &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://api.github.com/repos/example/sample/releases/latest":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(release)), ContentLength: int64(len(release)), Request: req}, nil
		case mirror + pkgURL:
			hits = append(hits, "mirror")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(poisoned)), ContentLength: int64(len(poisoned)), Request: req}, nil
		case "https://api.github.com/repos/example/sample/releases/assets/15":
			hits = append(hits, "direct")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload)), Request: req}, nil
		default:
			t.Fatalf("unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	target := rpkghost.UpdateTarget{ID: "demo", Repo: "example/sample", AssetID: 12, Auto: true, Verified: true}
	if got := checkRelease(t.Context(), b.client, b, target); got != "updated" || !b.installed || b.locked {
		t.Fatalf("checkRelease mirror fallback=(%s,installed=%v,locked=%v)", got, b.installed, b.locked)
	}
	if strings.Join(hits, ",") != "mirror,direct" {
		t.Fatalf("hits=%v want mirror,direct", hits)
	}
}
