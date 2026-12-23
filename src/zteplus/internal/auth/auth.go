// Package auth implements the LAN console password, session and CSRF
// primitives.  It uses only the Go standard library: PBKDF2-HMAC-SHA256 is
// implemented here so the cross-compiled static binary has no x/crypto
// dependency.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CookieName is the session cookie.  It is HttpOnly and SameSite=Strict.
const CookieName = "zteplus_session"

// CSRFHeader is required on every mutating API request.
const CSRFHeader = "X-CSRF-Token"

// PasswordIterations is the PBKDF2 work factor.  On 2x A53 a login takes
// roughly 150 ms, which is acceptable for a LAN console.
const PasswordIterations = 210_000

// MinPasswordLength is enforced for setup and password changes.
const MinPasswordLength = 8

// HashPassword returns "pbkdf2-sha256$iterations$salt$hash".
func HashPassword(password string) (string, error) {
	if len(password) < MinPasswordLength {
		return "", fmt.Errorf("auth: password must be at least %d characters", MinPasswordLength)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := PBKDF2SHA256([]byte(password), salt, PasswordIterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		PasswordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum)), nil
}

// ValidHashFormat reports whether encoded is a syntactically well-formed
// pbkdf2-sha256 password hash produced by HashPassword.
func ValidHashFormat(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10_000 || iter > 2_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) < 16 {
		return false
	}
	return true
}

// VerifyPassword checks a stored hash in constant time.  Malformed hashes are
// rejected, never treated as an empty password.
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10_000 || iter > 2_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) < 16 {
		return false
	}
	got := PBKDF2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// PBKDF2SHA256 implements RFC 8018 PBKDF2 with HMAC-SHA256.
func PBKDF2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	if iterations < 1 {
		iterations = 1
	}
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// RememberMode controls how long a console login stays valid and whether it
// survives browser/router restarts.
type RememberMode string

const (
	// RememberSession is a browser-session cookie backed by a RAM-only token
	// with the server's base SessionTTL (default 12h).
	RememberSession RememberMode = "session"
	// Remember7Days keeps the user signed in for 7 days (sliding) across restarts.
	Remember7Days RememberMode = "7d"
	// Remember30Days keeps the user signed in for 30 days (sliding) across restarts.
	Remember30Days RememberMode = "30d"
	// RememberPersistent keeps the user signed in long-term (365 days sliding)
	// across restarts until explicit logout or password/epoch revocation.
	RememberPersistent RememberMode = "persistent"
)

// ParseRememberMode validates a client-supplied remember mode.  Empty defaults
// to RememberSession for backward compatibility.
func ParseRememberMode(raw string) (RememberMode, error) {
	switch strings.TrimSpace(raw) {
	case "", string(RememberSession):
		return RememberSession, nil
	case string(Remember7Days):
		return Remember7Days, nil
	case string(Remember30Days):
		return Remember30Days, nil
	case string(RememberPersistent):
		return RememberPersistent, nil
	default:
		return "", fmt.Errorf("auth: unsupported remember mode %q", raw)
	}
}

// RememberTTL returns the sliding lifetime for mode.
func RememberTTL(mode RememberMode, baseTTL time.Duration) time.Duration {
	if baseTTL <= 0 {
		baseTTL = 12 * time.Hour
	}
	switch mode {
	case Remember7Days:
		return 7 * 24 * time.Hour
	case Remember30Days:
		return 30 * 24 * time.Hour
	case RememberPersistent:
		return 365 * 24 * time.Hour
	default:
		return baseTTL
	}
}

// Session is one authenticated browser.
type Session struct {
	ID         string       `json:"-"`
	Token      string       `json:"-"`
	CSRF       string       `json:"csrf_token"`
	Username   string       `json:"username"`
	Remember   RememberMode `json:"remember"`
	Persistent bool         `json:"persistent"`
	Created    time.Time    `json:"created_at"`
	LastSeen   time.Time    `json:"last_seen_at"`
	Expires    time.Time    `json:"expires_at"`
	ttl        time.Duration
}

type signedPayload struct {
	ID        string       `json:"id"`
	Username  string       `json:"u"`
	Epoch     int64        `json:"ep"`
	Mode      RememberMode `json:"m"`
	IssuedAt  int64        `json:"iat"`
	ExpiresAt int64        `json:"exp"`
	TTLSec    int64        `json:"ttl"`
}

const signedTokenPrefix = "v2."

// SessionManager manages LAN browser sessions.  Short browser sessions live
// purely in RAM; remembered sessions (7d / 30d / persistent) are HMAC-SHA256
// signed with the on-flash SessionSecret + SessionEpoch so they survive router
// reboots and daemon upgrades with zero flash writes per login.
type SessionManager struct {
	mu       sync.Mutex
	sessions map[string]*Session
	revoked  map[string]time.Time
	ttl      time.Duration
	now      func() time.Time
	secret   []byte
	epoch    func() int64
}

// NewSessionManager creates a manager.  ttl <= 0 means 12 hours.
func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &SessionManager{
		sessions: map[string]*Session{},
		revoked:  map[string]time.Time{},
		ttl:      ttl,
		now:      time.Now,
	}
}

// ConfigureSigning enables reboot-surviving HMAC-signed persistent cookies.
// epoch returns the current global revocation epoch; incrementing it invalidates
// every previously issued persistent cookie immediately.
func (m *SessionManager) ConfigureSigning(secret string, epoch func() int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if secret != "" {
		m.secret = []byte(secret)
	} else {
		m.secret = nil
	}
	m.epoch = epoch
}

func (m *SessionManager) currentEpochLocked() int64 {
	if m.epoch == nil {
		return 1
	}
	ep := m.epoch()
	if ep < 1 {
		return 1
	}
	return ep
}

// SetClock injects a fake clock for tests.
func (m *SessionManager) SetClock(now func() time.Time) {
	m.mu.Lock()
	m.now = now
	m.mu.Unlock()
}

// Create issues a new opaque browser-session token.
func (m *SessionManager) Create(username string) (Session, error) {
	return m.CreateWithMode(username, RememberSession)
}

// CreateWithMode issues a session according to the requested RememberMode.
func (m *SessionManager) CreateWithMode(username string, mode RememberMode) (Session, error) {
	if mode == "" {
		mode = RememberSession
	}
	ttl := RememberTTL(mode, m.ttl)
	persistent := mode != RememberSession

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()

	if persistent && len(m.secret) > 0 {
		id, err := randomToken(16)
		if err != nil {
			return Session{}, err
		}
		csrf := deriveCSRF(m.secret, id)
		exp := now.Add(ttl)
		tok, err := signToken(m.secret, signedPayload{
			ID:        id,
			Username:  username,
			Epoch:     m.currentEpochLocked(),
			Mode:      mode,
			IssuedAt:  now.Unix(),
			ExpiresAt: exp.Unix(),
			TTLSec:    int64(ttl.Seconds()),
		})
		if err != nil {
			return Session{}, err
		}
		s := &Session{
			ID: id, Token: tok, CSRF: csrf, Username: username,
			Remember: mode, Persistent: true,
			Created: now, LastSeen: now, Expires: exp, ttl: ttl,
		}
		m.sessions[id] = s
		m.gcLocked(now)
		return *s, nil
	}

	token, err := randomToken(32)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return Session{}, err
	}
	s := &Session{
		ID: token, Token: token, CSRF: csrf, Username: username,
		Remember: mode, Persistent: persistent,
		Created: now, LastSeen: now, Expires: now.Add(ttl), ttl: ttl,
	}
	m.sessions[token] = s
	m.gcLocked(now)
	return *s, nil
}

// Get validates a token and slides its expiry.  A revoked/expired token yields
// ok=false.  The returned Session does not include the raw token.
func (m *SessionManager) Get(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	s, ok := m.lookupLocked(token, now)
	if !ok {
		return Session{}, false
	}
	s.LastSeen = now
	// Guard against no-RTC router boots where wall time may briefly be earlier
	// than Created: never shorten an existing persistent expiry backwards.
	if s.ttl > 0 {
		candidate := now.Add(s.ttl)
		if !s.Persistent || candidate.After(s.Expires) {
			s.Expires = candidate
		}
	}
	cp := *s
	cp.Token = ""
	return cp, true
}

func (m *SessionManager) lookupLocked(token string, now time.Time) (*Session, bool) {
	if strings.HasPrefix(token, signedTokenPrefix) {
		p, ok := verifyToken(m.secret, token)
		if !ok {
			return nil, false
		}
		if p.Epoch != m.currentEpochLocked() {
			delete(m.sessions, p.ID)
			return nil, false
		}
		if _, isRevoked := m.revoked[p.ID]; isRevoked {
			delete(m.sessions, p.ID)
			return nil, false
		}
		exp := time.Unix(p.ExpiresAt, 0)
		if !now.Before(exp) {
			delete(m.sessions, p.ID)
			return nil, false
		}
		if s, exists := m.sessions[p.ID]; exists {
			if !now.Before(s.Expires) {
				delete(m.sessions, p.ID)
				return nil, false
			}
			return s, true
		}
		// Hydrate across router reboot / daemon restart with zero flash I/O.
		ttl := time.Duration(p.TTLSec) * time.Second
		if ttl <= 0 {
			ttl = RememberTTL(p.Mode, m.ttl)
		}
		s := &Session{
			ID:         p.ID,
			Token:      token,
			CSRF:       deriveCSRF(m.secret, p.ID),
			Username:   p.Username,
			Remember:   p.Mode,
			Persistent: true,
			Created:    time.Unix(p.IssuedAt, 0),
			LastSeen:   now,
			Expires:    exp,
			ttl:        ttl,
		}
		m.sessions[p.ID] = s
		m.gcLocked(now)
		return s, true
	}

	s, ok := m.sessions[token]
	if !ok {
		return nil, false
	}
	if !now.Before(s.Expires) {
		delete(m.sessions, token)
		return nil, false
	}
	return s, true
}

// Delete logs out one session.
func (m *SessionManager) Delete(token string) {
	if token == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.HasPrefix(token, signedTokenPrefix) {
		if p, ok := verifyToken(m.secret, token); ok {
			delete(m.sessions, p.ID)
			m.revoked[p.ID] = time.Unix(p.ExpiresAt, 0)
			if len(m.revoked) > 512 {
				m.gcLocked(m.now())
			}
			return
		}
	}
	delete(m.sessions, token)
}

// Slide re-issues the sliding expiry and resets the issued timestamp so the
// HTTP layer can refresh a long-lived cookie at most once per hour.
func (m *SessionManager) Slide(token string) (Session, bool) {
	s, _, ok := m.SlideToken(token)
	return s, ok
}

// SlideToken refreshes the sliding expiry and returns the updated cookie value
// (re-signed for persistent cookies, unchanged for opaque cookies).
func (m *SessionManager) SlideToken(token string) (Session, string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	s, ok := m.lookupLocked(token, now)
	if !ok {
		return Session{}, "", false
	}
	ttl := s.ttl
	if ttl <= 0 {
		ttl = m.ttl
	}
	s.Created = now
	s.LastSeen = now
	s.Expires = now.Add(ttl)

	cookieToken := token
	if s.Persistent && len(m.secret) > 0 && strings.HasPrefix(token, signedTokenPrefix) {
		if signed, err := signToken(m.secret, signedPayload{
			ID:        s.ID,
			Username:  s.Username,
			Epoch:     m.currentEpochLocked(),
			Mode:      s.Remember,
			IssuedAt:  now.Unix(),
			ExpiresAt: s.Expires.Unix(),
			TTLSec:    int64(ttl.Seconds()),
		}); err == nil {
			s.Token = signed
			cookieToken = signed
		}
	}
	cp := *s
	cp.Token = ""
	return cp, cookieToken, true
}

// ReissueForCurrentEpoch re-signs the caller's session for the latest epoch
// (used right after a password change so the active browser stays signed in
// while all other devices are invalidated) and evicts all other RAM sessions.
func (m *SessionManager) ReissueForCurrentEpoch(token string) (Session, string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var s *Session
	if strings.HasPrefix(token, signedTokenPrefix) {
		p, ok := verifyToken(m.secret, token)
		if !ok {
			return Session{}, "", false
		}
		if _, isRevoked := m.revoked[p.ID]; isRevoked {
			return Session{}, "", false
		}
		exp := time.Unix(p.ExpiresAt, 0)
		if !now.Before(exp) {
			return Session{}, "", false
		}
		ttl := time.Duration(p.TTLSec) * time.Second
		if ttl <= 0 {
			ttl = RememberTTL(p.Mode, m.ttl)
		}
		s = &Session{
			ID:         p.ID,
			CSRF:       deriveCSRF(m.secret, p.ID),
			Username:   p.Username,
			Remember:   p.Mode,
			Persistent: true,
			Created:    now,
			LastSeen:   now,
			Expires:    now.Add(ttl),
			ttl:        ttl,
		}
		signed, err := signToken(m.secret, signedPayload{
			ID:        s.ID,
			Username:  s.Username,
			Epoch:     m.currentEpochLocked(),
			Mode:      s.Remember,
			IssuedAt:  now.Unix(),
			ExpiresAt: s.Expires.Unix(),
			TTLSec:    int64(ttl.Seconds()),
		})
		if err != nil {
			return Session{}, "", false
		}
		s.Token = signed
		m.sessions = map[string]*Session{s.ID: s}
		cp := *s
		cp.Token = ""
		return cp, signed, true
	}

	cur, ok := m.sessions[token]
	if !ok || !now.Before(cur.Expires) {
		return Session{}, "", false
	}
	m.sessions = map[string]*Session{token: cur}
	cp := *cur
	cp.Token = ""
	return cp, token, true
}

// DeleteAll logs out every session (password reset / logout-all).
func (m *SessionManager) DeleteAll() {
	m.mu.Lock()
	m.sessions = map[string]*Session{}
	m.revoked = map[string]time.Time{}
	m.mu.Unlock()
}

// DeleteOthers logs out every session except token.
func (m *SessionManager) DeleteOthers(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keepID := token
	if strings.HasPrefix(token, signedTokenPrefix) {
		if p, ok := verifyToken(m.secret, token); ok {
			keepID = p.ID
		}
	}
	for k := range m.sessions {
		if k != keepID {
			delete(m.sessions, k)
		}
	}
}

// Count reports the number of live sessions.
func (m *SessionManager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked(m.now())
	return len(m.sessions)
}

// ValidateCSRF compares the header to the session's CSRF token.
func (m *SessionManager) ValidateCSRF(token, csrf string) bool {
	if token == "" || csrf == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.lookupLocked(token, m.now())
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.CSRF), []byte(csrf)) == 1
}

func (m *SessionManager) gcLocked(now time.Time) {
	for k, s := range m.sessions {
		if !now.Before(s.Expires) {
			delete(m.sessions, k)
		}
	}
	for k, exp := range m.revoked {
		if !now.Before(exp) {
			delete(m.revoked, k)
		}
	}
}

func deriveCSRF(secret []byte, id string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("zteplus-csrf:"))
	mac.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signToken(secret []byte, p signedPayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	body := signedTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, nil
}

func verifyToken(secret []byte, token string) (signedPayload, bool) {
	if len(secret) == 0 || !strings.HasPrefix(token, signedTokenPrefix) {
		return signedPayload{}, false
	}
	rest := token[len(signedTokenPrefix):]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot >= len(rest)-1 {
		return signedPayload{}, false
	}
	payloadB64 := rest[:dot]
	sigB64 := rest[dot+1:]
	if strings.ContainsRune(sigB64, '.') {
		return signedPayload{}, false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(gotSig) != sha256.Size {
		return signedPayload{}, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signedTokenPrefix))
	mac.Write([]byte(payloadB64))
	wantSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return signedPayload{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return signedPayload{}, false
	}
	var p signedPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return signedPayload{}, false
	}
	if p.ID == "" || p.Username == "" || p.Epoch < 1 || p.ExpiresAt <= 0 {
		return signedPayload{}, false
	}
	return p, true
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ErrRateLimited is returned by Limiter.Allow with a retry delay.
var ErrRateLimited = errors.New("auth: too many failed attempts")

// Limiter is a per-IP sliding-window failure limiter.  Successful login clears
// the counter; lockout is enforced after maxFailures inside window.
type Limiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	lockout     time.Duration
	now         func() time.Time
	entries     map[string]*limitEntry
}

type limitEntry struct {
	failures    []time.Time
	lockedUntil time.Time
}

// NewLimiter creates a limiter.  Sensible defaults are used for zero values.
func NewLimiter(maxFailures int, window, lockout time.Duration) *Limiter {
	if maxFailures < 1 {
		maxFailures = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	if lockout <= 0 {
		lockout = 5 * time.Minute
	}
	return &Limiter{maxFailures: maxFailures, window: window, lockout: lockout, now: time.Now, entries: map[string]*limitEntry{}}
}

// SetClock injects a fake clock for tests.
func (l *Limiter) SetClock(now func() time.Time) {
	l.mu.Lock()
	l.now = now
	l.mu.Unlock()
}

// Allow checks whether key may attempt a login.  retryAfter is only meaningful
// when allowed=false.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[key]
	if e == nil {
		return true, 0
	}
	if now.Before(e.lockedUntil) {
		return false, e.lockedUntil.Sub(now)
	}
	// Lockout elapsed: start a fresh window.
	if !e.lockedUntil.IsZero() {
		e.failures = nil
		e.lockedUntil = time.Time{}
	}
	e.failures = prune(e.failures, now.Add(-l.window))
	if len(e.failures) >= l.maxFailures {
		e.lockedUntil = now.Add(l.lockout)
		return false, l.lockout
	}
	return true, 0
}

// Failure records a failed attempt.
func (l *Limiter) Failure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[key]
	if e == nil {
		e = &limitEntry{}
		l.entries[key] = e
	}
	e.failures = prune(append(e.failures, now), now.Add(-l.window))
	if len(e.failures) >= l.maxFailures {
		e.lockedUntil = now.Add(l.lockout)
	}
	if len(l.entries) > 4096 {
		l.gcLocked(now)
	}
}

// Success clears all failures for key.
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// Reset clears all failure and lockout state (used on out-of-band password reset).
func (l *Limiter) Reset() {
	l.mu.Lock()
	l.entries = map[string]*limitEntry{}
	l.mu.Unlock()
}

func (l *Limiter) gcLocked(now time.Time) {
	for k, e := range l.entries {
		if now.After(e.lockedUntil) && len(prune(e.failures, now.Add(-l.window))) == 0 {
			delete(l.entries, k)
		}
	}
}

func prune(in []time.Time, cutoff time.Time) []time.Time {
	out := in[:0]
	for _, t := range in {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}
