package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$") {
		t.Fatalf("unexpected format %q", h)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(h, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword("", "anything") {
		t.Fatal("empty hash accepted")
	}
	if VerifyPassword("pbkdf2-sha256$1$bad$bad", "x") {
		t.Fatal("malformed hash accepted")
	}
}

func TestPasswordMinimumLength(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestPBKDF2Vector(t *testing.T) {
	// RFC 7914 test vector adapted: PBKDF2-HMAC-SHA256("passwd","salt",1,64).
	got := PBKDF2SHA256([]byte("passwd"), []byte("salt"), 1, 64)
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if hexOf(got) != want {
		t.Fatalf("PBKDF2 vector mismatch\n got %s\nwant %s", hexOf(got), want)
	}
}

func hexOf(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hex[c>>4], hex[c&15])
	}
	return string(out)
}

func TestSessionLifecycleAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	m := NewSessionManager(2 * time.Hour)
	m.SetClock(func() time.Time { return now })
	s, err := m.Create("admin")
	if err != nil {
		t.Fatal(err)
	}
	if s.Token == "" || s.CSRF == "" {
		t.Fatal("empty token/csrf")
	}
	got, ok := m.Get(s.Token)
	if !ok || got.Username != "admin" || got.Token != "" {
		t.Fatalf("session lookup failed: %+v ok=%v", got, ok)
	}
	if !m.ValidateCSRF(s.Token, s.CSRF) {
		t.Fatal("valid csrf rejected")
	}
	if m.ValidateCSRF(s.Token, "nope") {
		t.Fatal("invalid csrf accepted")
	}
	now = now.Add(90 * time.Minute)
	if _, ok := m.Get(s.Token); !ok {
		t.Fatal("sliding expiry did not extend session")
	}
	now = now.Add(3 * time.Hour)
	if _, ok := m.Get(s.Token); ok {
		t.Fatal("expired session accepted")
	}
}

func TestSessionSlideResetsIssuedAt(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	m := NewSessionManager(2 * time.Hour)
	m.SetClock(func() time.Time { return now })
	s, err := m.Create("admin")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(70 * time.Minute)
	slid, ok := m.Slide(s.Token)
	if !ok {
		t.Fatal("slide on a live session failed")
	}
	if slid.Created != now || slid.Expires != now.Add(2*time.Hour) {
		t.Fatalf("slide did not reset the issued timestamp: %+v", slid)
	}
	if _, ok := m.Slide("bogus"); ok {
		t.Fatal("slide accepted an unknown token")
	}
}

func TestSessionDeleteAllAndOthers(t *testing.T) {
	m := NewSessionManager(time.Hour)
	a, _ := m.Create("admin")
	b, _ := m.Create("admin")
	m.DeleteOthers(a.Token)
	if m.Count() != 1 {
		t.Fatalf("expected 1 session, got %d", m.Count())
	}
	if _, ok := m.Get(b.Token); ok {
		t.Fatal("other session survived DeleteOthers")
	}
	m.DeleteAll()
	if m.Count() != 0 {
		t.Fatal("DeleteAll failed")
	}
}

func TestRateLimiterLocksThenResets(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(3, time.Minute, 5*time.Minute)
	l.SetClock(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("192.168.5.20"); !ok {
			t.Fatalf("attempt %d unexpectedly blocked", i)
		}
		l.Failure("192.168.5.20")
	}
	ok, retry := l.Allow("192.168.5.20")
	if ok || retry <= 0 {
		t.Fatalf("expected lockout, ok=%v retry=%v", ok, retry)
	}
	if ok, _ := l.Allow("192.168.5.21"); !ok {
		t.Fatal("different IP must not be affected")
	}
	now = now.Add(5*time.Minute + time.Second)
	if ok, _ := l.Allow("192.168.5.20"); !ok {
		t.Fatal("lockout did not expire")
	}
	l.Failure("192.168.5.20")
	l.Success("192.168.5.20")
	if ok, _ := l.Allow("192.168.5.20"); !ok {
		t.Fatal("success did not clear failures")
	}
}

func TestRateLimiterWindowExpiry(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(2, 30*time.Second, time.Minute)
	l.SetClock(func() time.Time { return now })
	l.Failure("a")
	now = now.Add(31 * time.Second)
	l.Failure("a")
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("old failures must fall out of the window")
	}
	l.Failure("a")
	l.Failure("a")
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("expected lockout before Reset")
	}
	l.Reset()
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("Reset did not clear lockout")
	}
}

func TestPersistentSignedSessionSurvivesRestartAndEpochRevokes(t *testing.T) {
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	epoch := int64(1)
	secret := "super-secret-signing-key-32-bytes"

	m1 := NewSessionManager(12 * time.Hour)
	m1.SetClock(func() time.Time { return now })
	m1.ConfigureSigning(secret, func() int64 { return epoch })

	s, err := m1.CreateWithMode("admin", Remember30Days)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Persistent || s.Remember != Remember30Days || !strings.HasPrefix(s.Token, "v2.") {
		t.Fatalf("unexpected persistent session: %+v", s)
	}
	if !m1.ValidateCSRF(s.Token, s.CSRF) {
		t.Fatal("CSRF validation failed before restart")
	}

	// Simulate router reboot / daemon restart: brand-new empty SessionManager
	// using the same secret + epoch from config.json.
	m2 := NewSessionManager(12 * time.Hour)
	m2.SetClock(func() time.Time { return now.Add(24 * time.Hour) })
	m2.ConfigureSigning(secret, func() int64 { return epoch })

	got, ok := m2.Get(s.Token)
	if !ok {
		t.Fatal("persistent token did not survive restart")
	}
	if got.Username != "admin" || got.Remember != Remember30Days || !got.Persistent {
		t.Fatalf("hydrated session mismatch: %+v", got)
	}
	if got.CSRF != s.CSRF {
		t.Fatal("derived CSRF token changed across restart")
	}
	if !m2.ValidateCSRF(s.Token, s.CSRF) {
		t.Fatal("CSRF validation failed after restart")
	}

	// Tampered token must be rejected.
	if _, ok := m2.Get(s.Token + "x"); ok {
		t.Fatal("tampered signed token was accepted")
	}

	// Single logout revokes the token even before expiry.
	m2.Delete(s.Token)
	if _, ok := m2.Get(s.Token); ok {
		t.Fatal("logged-out persistent token remained valid")
	}

	// New persistent token is revoked globally when epoch bumps.
	s2, err := m2.CreateWithMode("admin", RememberPersistent)
	if err != nil {
		t.Fatal(err)
	}
	epoch++
	if _, ok := m2.Get(s2.Token); ok {
		t.Fatal("epoch bump did not revoke persistent token")
	}
}

func TestPersistentSessionReissueAndClockJumpSafety(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	epoch := int64(1)
	secret := "reissue-secret-key"

	m := NewSessionManager(12 * time.Hour)
	m.SetClock(func() time.Time { return now })
	m.ConfigureSigning(secret, func() int64 { return epoch })

	a, err := m.CreateWithMode("admin", Remember30Days)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.CreateWithMode("admin", Remember7Days)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate password change: bump epoch and re-issue caller's cookie.
	epoch++
	reissued, nextTok, ok := m.ReissueForCurrentEpoch(a.Token)
	if !ok || nextTok == a.Token || !reissued.Persistent {
		t.Fatalf("reissue failed: ok=%v next=%q", ok, nextTok)
	}
	if _, ok := m.Get(nextTok); !ok {
		t.Fatal("reissued token must be valid under new epoch")
	}
	if _, ok := m.Get(b.Token); ok {
		t.Fatal("other device persistent token survived epoch bump")
	}

	// Simulate no-RTC boot where wall clock briefly reads earlier than Created:
	// Get must still succeed and must not shorten Expires backwards.
	origExp := reissued.Expires
	now = now.Add(-48 * time.Hour)
	got, ok := m.Get(nextTok)
	if !ok {
		t.Fatal("session rejected when clock jumped earlier")
	}
	if got.Expires.Before(origExp) {
		t.Fatalf("expiry shortened on backward clock jump: got %v < %v", got.Expires, origExp)
	}
}
