package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type updatePreviewStubBackend struct {
	Backend
	onPreview func(context.Context, UpdatePreviewRequest) (UpdatePreview, error)
}

func (b *updatePreviewStubBackend) PreviewUpdate(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
	if b.onPreview != nil {
		return b.onPreview(ctx, req)
	}
	return UpdatePreview{Source: "fetch", Confirm: "tok-1"}, nil
}

func newUpdateProgressTestServer(onPreview func(context.Context, UpdatePreviewRequest) (UpdatePreview, error)) *Server {
	return &Server{
		be:  &updatePreviewStubBackend{onPreview: onPreview},
		log: log.New(io.Discard, "", 0),
	}
}

func TestUpdateProgressSessionIsolationAndStall(t *testing.T) {
	s := newUpdateProgressTestServer(nil)
	s.setUpdateProgressForSession("sess:A", func(p *UpdateProgress) {
		*p = UpdateProgress{
			Active:          true,
			OpID:            "upd-live-1",
			Phase:           "downloading",
			Source:          "官方加速 dl.zteplus.org",
			FileName:        "zteplus.xz",
			DownloadedBytes: 512000,
			TotalBytes:      1024000,
			SpeedBps:        42000,
			StartedAt:       time.Now().Unix(),
		}
	})
	s.setUpdateLastByteAt(time.Now())

	// Session B receives an idle empty snapshot.
	wB := httptest.NewRecorder()
	s.handleUpdateProgress(wB, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "B"))
	var snapB UpdateProgress
	if err := json.Unmarshal(wB.Body.Bytes(), &snapB); err != nil {
		t.Fatalf("decode session B progress: %v", err)
	}
	if snapB != (UpdateProgress{}) {
		t.Fatalf("session B leaked progress: %+v", snapB)
	}

	// Session A sees live progress with speed intact and stalled_sec == 0.
	wA := httptest.NewRecorder()
	s.handleUpdateProgress(wA, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
	var snapA UpdateProgress
	if err := json.Unmarshal(wA.Body.Bytes(), &snapA); err != nil {
		t.Fatalf("decode session A progress: %v", err)
	}
	if !snapA.Active || snapA.OpID != "upd-live-1" || snapA.SpeedBps != 42000 || snapA.StalledSec != 0 {
		t.Fatalf("unexpected live session A progress: %+v", snapA)
	}

	// Simulate 5 seconds without incoming bytes: stalled_sec >= 3 and speed_bps zeroed.
	s.setUpdateLastByteAt(time.Now().Add(-5 * time.Second))
	wStalled := httptest.NewRecorder()
	s.handleUpdateProgress(wStalled, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
	var snapStalled UpdateProgress
	if err := json.Unmarshal(wStalled.Body.Bytes(), &snapStalled); err != nil {
		t.Fatalf("decode stalled progress: %v", err)
	}
	if snapStalled.StalledSec < 3 || snapStalled.SpeedBps != 0 {
		t.Fatalf("expected stalled_sec >= 3 and speed_bps == 0, got %+v", snapStalled)
	}

	// Session B still sees empty snapshot while stalled.
	wB2 := httptest.NewRecorder()
	s.handleUpdateProgress(wB2, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "B"))
	var snapB2 UpdateProgress
	if err := json.Unmarshal(wB2.Body.Bytes(), &snapB2); err != nil || snapB2 != (UpdateProgress{}) {
		t.Fatalf("session B leaked stalled progress: err=%v snap=%+v", err, snapB2)
	}
}

func TestUpdateCancelValidationEarlyTombstoneAndBoundaries(t *testing.T) {
	// 1. Strict op_id validation on /cancel and /preview.
	t.Run("validation", func(t *testing.T) {
		s := newUpdateProgressTestServer(nil)
		for _, body := range []string{"", "   ", "{}", `{"op_id":""}`, `{"op_id":"bad id"}`, `{"op_id":"../x"}`} {
			w := httptest.NewRecorder()
			s.handleUpdateCancel(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(body)), "A"))
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_update"`) {
				t.Fatalf("cancel body=%q got %d %s, want 400 invalid_update", body, w.Code, w.Body.String())
			}
		}
		nilReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", nil)
		nilReq.Body = nil
		nilW := httptest.NewRecorder()
		s.handleUpdateCancel(nilW, withSession(nilReq, "A"))
		if nilW.Code != http.StatusBadRequest || !strings.Contains(nilW.Body.String(), `"invalid_update"`) {
			t.Fatalf("nil body cancel got %d %s", nilW.Code, nilW.Body.String())
		}

		pw := httptest.NewRecorder()
		s.handleUpdatePreview(pw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"bad op"}`)), "A"))
		if pw.Code != http.StatusBadRequest || !strings.Contains(pw.Body.String(), `"invalid_update"`) {
			t.Fatalf("invalid preview op_id got %d %s", pw.Code, pw.Body.String())
		}
	})

	// 2. Early-cancel tombstone blocks PreviewUpdate completely and caps at 16 entries.
	t.Run("early_cancel_tombstone", func(t *testing.T) {
		var previewCalls atomic.Int32
		s := newUpdateProgressTestServer(func(context.Context, UpdatePreviewRequest) (UpdatePreview, error) {
			previewCalls.Add(1)
			return UpdatePreview{Source: "fetch"}, nil
		})

		cw := httptest.NewRecorder()
		s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"early-upd-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":true`) || !strings.Contains(cw.Body.String(), `"status":"canceled"`) {
			t.Fatalf("early cancel=%d %s", cw.Code, cw.Body.String())
		}

		// Cross-session cannot hijack tombstone.
		cwB := httptest.NewRecorder()
		s.handleUpdateCancel(cwB, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"early-upd-1"}`)), "B"))
		if cwB.Code != http.StatusForbidden {
			t.Fatalf("cross-session early cancel=%d %s want 403", cwB.Code, cwB.Body.String())
		}

		// Matching fetch returns 499 without calling PreviewUpdate.
		pw := httptest.NewRecorder()
		s.handleUpdatePreview(pw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"early-upd-1"}`)), "A"))
		if pw.Code != statusClientClosedRequest || !strings.Contains(pw.Body.String(), `"canceled"`) {
			t.Fatalf("early-canceled preview=%d %s want 499 canceled", pw.Code, pw.Body.String())
		}
		if previewCalls.Load() != 0 {
			t.Fatalf("PreviewUpdate called %d times, want 0", previewCalls.Load())
		}

		// Progress is canceled for session A and hidden from session B.
		progA := httptest.NewRecorder()
		s.handleUpdateProgress(progA, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
		var snapA UpdateProgress
		if err := json.Unmarshal(progA.Body.Bytes(), &snapA); err != nil || snapA.Active || snapA.Phase != "canceled" || snapA.OpID != "early-upd-1" {
			t.Fatalf("unexpected session A early-cancel progress: err=%v snap=%+v", err, snapA)
		}
		progB := httptest.NewRecorder()
		s.handleUpdateProgress(progB, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "B"))
		if strings.Contains(progB.Body.String(), "early-upd-1") {
			t.Fatalf("session B leaked early-cancel progress: %s", progB.Body.String())
		}

		// Map stays bounded at updatePreCancelMaxEntries (16).
		for i := 0; i < updatePreCancelMaxEntries+6; i++ {
			w := httptest.NewRecorder()
			req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"pc-`+string(rune('a'+i%26))+`-`+strings.Repeat("1", i/26+1)+`"}`)), "A")
			s.handleUpdateCancel(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("tombstone %d failed: %d %s", i, w.Code, w.Body.String())
			}
		}
		s.updateDlMu.Lock()
		n := len(s.updatePreCanceled)
		s.updateDlMu.Unlock()
		if n > updatePreCancelMaxEntries {
			t.Fatalf("updatePreCanceled exceeded cap: %d > %d", n, updatePreCancelMaxEntries)
		}
	})

	// 3. Cancel before BeforeVerify aborts cleanly with 499; mismatch & cross-session enforced.
	t.Run("cancel_before_verify", func(t *testing.T) {
		inDownload := make(chan struct{})
		var verifyRan atomic.Bool
		var once sync.Once
		s := newUpdateProgressTestServer(func(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
			hooks := UpdateProgressFromContext(ctx)
			if hooks.Update != nil {
				hooks.Update(func(p *UpdateProgress) {
					p.Active = true
					p.Phase = "downloading"
					p.Source = "GitHub 直连"
					p.FileName = "zteplus.xz"
					p.DownloadedBytes = 100
					p.TotalBytes = 200
				})
			}
			once.Do(func() { close(inDownload) })
			<-ctx.Done()
			if hooks.BeforeVerify != nil {
				if err := hooks.BeforeVerify(); err != nil {
					return UpdatePreview{}, err
				}
			}
			verifyRan.Store(true)
			return UpdatePreview{Source: "fetch"}, nil
		})

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			w := httptest.NewRecorder()
			s.handleUpdatePreview(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"upd-dl-1"}`)), "A"))
			done <- w
		}()
		<-inDownload

		// Concurrent fetch is rejected with 409 busy.
		busyW := httptest.NewRecorder()
		s.handleUpdatePreview(busyW, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"upd-dl-2"}`)), "A"))
		if busyW.Code != http.StatusConflict || !strings.Contains(busyW.Body.String(), `"busy"`) {
			t.Fatalf("concurrent fetch got %d %s, want 409 busy", busyW.Code, busyW.Body.String())
		}

		// Mismatched op_id returns mismatch.
		mm := httptest.NewRecorder()
		s.handleUpdateCancel(mm, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"other-op"}`)), "A"))
		if mm.Code != http.StatusOK || !strings.Contains(mm.Body.String(), `"status":"mismatch"`) || !strings.Contains(mm.Body.String(), `"canceled":false`) {
			t.Fatalf("mismatch cancel=%d %s", mm.Code, mm.Body.String())
		}

		// Cross-session cancel gets 403 forbidden.
		fw := httptest.NewRecorder()
		s.handleUpdateCancel(fw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"upd-dl-1"}`)), "B"))
		if fw.Code != http.StatusForbidden {
			t.Fatalf("cross-session cancel got %d %s, want 403", fw.Code, fw.Body.String())
		}

		// Owning session cancel succeeds.
		cw := httptest.NewRecorder()
		s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"upd-dl-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":true`) || !strings.Contains(cw.Body.String(), `"status":"canceled"`) {
			t.Fatalf("valid cancel=%d %s", cw.Code, cw.Body.String())
		}

		pw := <-done
		if pw.Code != statusClientClosedRequest || !strings.Contains(pw.Body.String(), `"canceled"`) {
			t.Fatalf("canceled preview=%d %s want 499 canceled", pw.Code, pw.Body.String())
		}
		if verifyRan.Load() {
			t.Fatal("verification must not proceed after cancel")
		}
		progW := httptest.NewRecorder()
		s.handleUpdateProgress(progW, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
		var snap UpdateProgress
		if err := json.Unmarshal(progW.Body.Bytes(), &snap); err != nil || snap.Active || snap.Phase != "canceled" {
			t.Fatalf("unexpected progress after cancel: err=%v snap=%+v", err, snap)
		}
	})

	// 4. Cancel during verifying returns status:"verifying", canceled:false and completes cleanly.
	t.Run("cancel_during_verify", func(t *testing.T) {
		inVerify := make(chan struct{})
		releaseVerify := make(chan struct{})
		s := newUpdateProgressTestServer(func(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
			hooks := UpdateProgressFromContext(ctx)
			if hooks.BeforeVerify != nil {
				if err := hooks.BeforeVerify(); err != nil {
					return UpdatePreview{}, err
				}
			}
			if hooks.Update != nil {
				hooks.Update(func(p *UpdateProgress) {
					p.Active = true
					p.Phase = "verifying"
					p.DownloadedBytes = 1024
					p.TotalBytes = 1024
				})
			}
			close(inVerify)
			<-releaseVerify
			return UpdatePreview{Source: "fetch", Confirm: "tok-verified"}, nil
		})

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			w := httptest.NewRecorder()
			s.handleUpdatePreview(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"upd-ver-1"}`)), "A"))
			done <- w
		}()
		<-inVerify

		cw := httptest.NewRecorder()
		s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"upd-ver-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":false`) || !strings.Contains(cw.Body.String(), `"status":"verifying"`) {
			t.Fatalf("cancel during verify=%d %s want status:verifying", cw.Code, cw.Body.String())
		}

		close(releaseVerify)
		pw := <-done
		if pw.Code != http.StatusOK || !strings.Contains(pw.Body.String(), `"tok-verified"`) {
			t.Fatalf("verify preview=%d %s want 200", pw.Code, pw.Body.String())
		}
	})

	// 5. Verification error records phase:"error" and late cancel returns status:"done", canceled:false.
	t.Run("error_finalizes_done_not_canceled", func(t *testing.T) {
		s := newUpdateProgressTestServer(func(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
			hooks := UpdateProgressFromContext(ctx)
			if hooks.BeforeVerify != nil {
				if err := hooks.BeforeVerify(); err != nil {
					return UpdatePreview{}, err
				}
			}
			return UpdatePreview{}, errors.New("sha256 mismatch")
		})
		pw := httptest.NewRecorder()
		s.handleUpdatePreview(pw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"upd-err-1"}`)), "A"))
		if pw.Code != http.StatusConflict {
			t.Fatalf("error preview=%d %s want 409", pw.Code, pw.Body.String())
		}
		cw := httptest.NewRecorder()
		s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"upd-err-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":false`) || !strings.Contains(cw.Body.String(), `"status":"done"`) {
			t.Fatalf("late cancel after error=%d %s", cw.Code, cw.Body.String())
		}
		progW := httptest.NewRecorder()
		s.handleUpdateProgress(progW, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
		var snap UpdateProgress
		if err := json.Unmarshal(progW.Body.Bytes(), &snap); err != nil || snap.Active || snap.Phase != "error" || !strings.Contains(snap.Error, "sha256 mismatch") {
			t.Fatalf("unexpected error progress: err=%v snap=%+v", err, snap)
		}
	})
}

func TestUpdateTerminalFinalizedBeforeHTTPWrite(t *testing.T) {
	s := newUpdateProgressTestServer(func(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
		hooks := UpdateProgressFromContext(ctx)
		if hooks.Update != nil {
			hooks.Update(func(p *UpdateProgress) {
				p.Active = true
				p.Phase = "downloading"
				p.DownloadedBytes = 500
				p.TotalBytes = 500
			})
		}
		if hooks.BeforeVerify != nil {
			if err := hooks.BeforeVerify(); err != nil {
				return UpdatePreview{}, err
			}
		}
		return UpdatePreview{Source: "fetch", Confirm: "tok-write-race"}, nil
	})

	var cancelDuringWrite, progressDuringWrite string
	var cancelCode int
	rw := &writeHookResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		onFirstWrite: func() {
			cw := httptest.NewRecorder()
			s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"upd-write-race"}`)), "A"))
			cancelCode = cw.Code
			cancelDuringWrite = cw.Body.String()

			pw := httptest.NewRecorder()
			s.handleUpdateProgress(pw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
			progressDuringWrite = pw.Body.String()
		},
	}

	s.handleUpdatePreview(rw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"upd-write-race"}`)), "A"))
	if rw.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s want 200", rw.Code, rw.Body.String())
	}
	if cancelCode != http.StatusOK || !strings.Contains(cancelDuringWrite, `"canceled":false`) || !strings.Contains(cancelDuringWrite, `"status":"done"`) {
		t.Fatalf("expected cancel during HTTP Write to observe status:done, got %d %s", cancelCode, cancelDuringWrite)
	}
	if !strings.Contains(progressDuringWrite, `"phase":"done"`) || !strings.Contains(progressDuringWrite, `"active":false`) {
		t.Fatalf("expected progress during HTTP Write to already be done/inactive, got %s", progressDuringWrite)
	}
}

func TestUpdateEarlyCancelAndStaleHooksDoNotClobberActiveOp(t *testing.T) {
	opBStarted := make(chan struct{})
	releaseOpB := make(chan struct{})
	var opAHooks UpdateProgressHooks
	var opAHooksMu sync.Mutex

	s := newUpdateProgressTestServer(func(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error) {
		hooks := UpdateProgressFromContext(ctx)
		if req.OpID == "op-a-hooks" {
			opAHooksMu.Lock()
			opAHooks = hooks
			opAHooksMu.Unlock()
			return UpdatePreview{Source: "fetch", Confirm: "tok-a"}, nil
		}
		if hooks.Update != nil {
			hooks.Update(func(p *UpdateProgress) {
				p.Active = true
				p.Phase = "downloading"
				p.Source = "官方加速 dl.zteplus.org"
				p.FileName = "zteplus.xz"
				p.DownloadedBytes = 1234
				p.TotalBytes = 4096
				p.SpeedBps = 50000
			})
		}
		if hooks.MarkByteAt != nil {
			hooks.MarkByteAt(time.Now())
		}
		close(opBStarted)
		<-releaseOpB
		return UpdatePreview{Source: "fetch", Confirm: "tok-b"}, nil
	})

	// Finish op-a-hooks and keep its hook closures to verify stale callbacks are ignored during op-b.
	wA0 := httptest.NewRecorder()
	s.handleUpdatePreview(wA0, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"op-a-hooks"}`)), "A"))
	if wA0.Code != http.StatusOK {
		t.Fatalf("op-a-hooks failed: %d %s", wA0.Code, wA0.Body.String())
	}

	// Pre-cancel op-a before op-b starts.
	cw := httptest.NewRecorder()
	s.handleUpdateCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/cancel", strings.NewReader(`{"op_id":"op-a-early"}`)), "A"))
	if cw.Code != http.StatusOK {
		t.Fatalf("early cancel op-a-early failed: %d %s", cw.Code, cw.Body.String())
	}

	// Start active op-b.
	opBDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.handleUpdatePreview(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"op-b"}`)), "A"))
		opBDone <- w
	}()
	<-opBStarted

	// Delayed early-canceled op-a arrives while op-b is active.
	wA := httptest.NewRecorder()
	s.handleUpdatePreview(wA, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/system/update/preview", strings.NewReader(`{"action":"fetch","op_id":"op-a-early"}`)), "A"))
	if wA.Code != statusClientClosedRequest || !strings.Contains(wA.Body.String(), `"canceled"`) {
		t.Fatalf("early-canceled op-a got %d %s want 499 canceled", wA.Code, wA.Body.String())
	}

	// Stale hooks from op-a-hooks fire while op-b is active.
	opAHooksMu.Lock()
	staleHooks := opAHooks
	opAHooksMu.Unlock()
	staleHooks.Update(func(p *UpdateProgress) {
		p.OpID = "op-a-hooks"
		p.Phase = "error"
		p.DownloadedBytes = 0
		p.Active = false
	})
	staleHooks.MarkByteAt(time.Now().Add(-30 * time.Second))

	// op-b's live progress and stalled_sec must remain completely untouched.
	progW := httptest.NewRecorder()
	s.handleUpdateProgress(progW, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/system/update/progress", nil), "A"))
	var snap UpdateProgress
	if err := json.Unmarshal(progW.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode progress: %v", err)
	}
	if !snap.Active || snap.OpID != "op-b" || snap.Phase != "downloading" || snap.DownloadedBytes != 1234 || snap.SpeedBps != 50000 || snap.StalledSec != 0 {
		t.Fatalf("active op-b progress clobbered: %+v", snap)
	}

	close(releaseOpB)
	wB := <-opBDone
	if wB.Code != http.StatusOK || !strings.Contains(wB.Body.String(), `"tok-b"`) {
		t.Fatalf("op-b failed: %d %s", wB.Code, wB.Body.String())
	}
}
