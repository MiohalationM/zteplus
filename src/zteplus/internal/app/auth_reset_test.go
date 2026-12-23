package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"zteplus/internal/auth"
)

func TestControlAuthResetPassword(t *testing.T) {
	a := newTestApp(t)
	var hookCalls atomic.Int32
	a.SetAuthResetHook(func() { hookCalls.Add(1) })

	origHash, err := auth.HashPassword("initial-password-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetInitialPassword(origHash); err != nil {
		t.Fatal(err)
	}
	epochBefore := a.SessionEpoch()

	// 1) Malformed hash must be rejected.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/reset-password", bytes.NewBufferString(`{"password_hash":"not-a-valid-hash"}`))
	a.control(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed hash = %d, want 400", rec.Code)
	}
	if a.PasswordHash() != origHash {
		t.Fatal("malformed reset mutated password hash")
	}

	// 2) Setting a new valid PBKDF2 hash updates config, bumps epoch and fires hook.
	newHash, err := auth.HashPassword("brand-new-password-2")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"password_hash": newHash})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/reset-password", bytes.NewReader(body))
	a.control(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset with hash = %d: %s", rec.Code, rec.Body.String())
	}
	if !auth.VerifyPassword(a.PasswordHash(), "brand-new-password-2") {
		t.Fatal("new password hash did not verify")
	}
	if a.SessionEpoch() != epochBefore+1 {
		t.Fatalf("epoch = %d, want %d", a.SessionEpoch(), epochBefore+1)
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("hookCalls = %d, want 1", hookCalls.Load())
	}

	// 3) Clear mode empties password_hash, clears setup_complete, bumps epoch and fires hook.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/reset-password", bytes.NewBufferString(`{"clear":true}`))
	a.control(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear reset = %d: %s", rec.Code, rec.Body.String())
	}
	if a.PasswordHash() != "" {
		t.Fatalf("password hash not cleared: %q", a.PasswordHash())
	}
	if a.store.Get().Auth.SetupComplete {
		t.Fatal("setup_complete still true after clear")
	}
	if a.SessionEpoch() != epochBefore+2 {
		t.Fatalf("epoch = %d, want %d", a.SessionEpoch(), epochBefore+2)
	}
	if hookCalls.Load() != 2 {
		t.Fatalf("hookCalls = %d, want 2", hookCalls.Load())
	}
}
