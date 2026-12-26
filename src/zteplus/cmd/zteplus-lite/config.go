package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"zteplus/internal/flashguard"
)

// Version is stamped at release build time via -ldflags="-X main.Version=...".
var Version = "0.2.1-beta"

// BuildEpochUnix can be stamped at release build time via -ldflags="-X main.BuildEpochUnix=...".
var BuildEpochUnix = "1767225600"

// BuildEpoch is the minimum trusted wall-clock epoch (default 2026-01-01T00:00:00Z)
// so routers without an RTC (booting at 1970-01-01 before NTP sync) can verify
// TLS certificates instead of failing NotBefore checks.
var BuildEpoch int64 = buildEpoch()

func buildEpoch() int64 {
	const fallback int64 = 1767225600
	v, err := strconv.ParseInt(strings.TrimSpace(BuildEpochUnix), 10, 64)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func clampedNow() time.Time {
	now := time.Now()
	if now.Unix() < BuildEpoch {
		return time.Unix(BuildEpoch, 0)
	}
	return now
}

const (
	DefaultConfigPath = "/status/zteplus-lite/config.json"
	DefaultRunDir     = "/tmp/zteplus-lite"
	DefaultHTTPAddr   = "0.0.0.0:9099"
	DefaultDNSAddr    = "0.0.0.0:1055"
	DefaultDNSPort    = 1055
	DefaultHTTPPort   = 9099
	DefaultAdblockURL = ""

	// FlashFloorBytes enforces the hard /status free-space floor (2.50 MiB).
	FlashFloorBytes int64 = 2621440

	sessionTTL         = 24 * time.Hour
	maxSessions        = 16
	minPasswordLen     = 8
	loginWindow        = 60 * time.Second
	maxLoginFails      = 5
	maxFailKeys        = 256
	maxListEntries     = 2000
	maxHostEntries     = 500
	maxSplitDNSEntries = 128
	maxBypassMACs      = 64
	maxWOLPresets      = 32 // stricter than 64 upper bound, preserves config contract
	maxAdblockURL      = 1024
)

var (
	DefaultMaxRules  = maxRulesCapFor(runtime.GOARCH)
	DefaultCacheSize = cacheSizeCapFor(runtime.GOARCH)
	HardMaxRulesCap  = maxRulesCapFor(runtime.GOARCH)
	HardCacheSizeCap = cacheSizeCapFor(runtime.GOARCH)

	// ErrInsufficientFlash is returned when a persistent write would leave less
	// than FlashFloorBytes free on flash storage.
	ErrInsufficientFlash = errors.New("insufficient flash space: must keep at least 2.50 MiB free")
	statFreeBytesFn      = dirFreeBytes
)

func maxRulesCapFor(goarch string) int {
	if goarch == "arm64" {
		return 100000
	}
	return 35000
}

func cacheSizeCapFor(goarch string) int {
	if goarch == "arm64" {
		return 4096
	}
	return 2048
}

func maxCacheBytesFor(goarch string) int {
	if goarch == "arm64" {
		return 2_000_000
	}
	return 1_500_000
}

func maxFeedBytesFor(goarch string) int {
	if goarch == "arm64" {
		return 8 << 20
	}
	return 4 << 20
}

type SplitDNSRule struct {
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
}

type WOLPreset struct {
	Name string `json:"name"`
	MAC  string `json:"mac"`
}

type Config struct {
	ListenHTTP          string            `json:"listen_http"`
	ListenDNS           string            `json:"listen_dns"`
	DNSHijack           bool              `json:"dns_hijack"`
	IPv6DNSGuard        bool              `json:"ipv6_dns_guard"`
	AdblockEnabled      bool              `json:"adblock_enabled"`
	AdblockRefreshHours int               `json:"adblock_refresh_hours"`
	UpstreamPreset      string            `json:"upstream_preset"`
	CustomUpstream      string            `json:"custom_upstream"`
	BlockMode           string            `json:"block_mode"` // "zero" or "nxdomain"
	AllowUDPFallbk      bool              `json:"allow_udp_fallback"`
	MaxRules            int               `json:"max_rules"`
	CacheSize           int               `json:"cache_size"`
	AdblockURL          string            `json:"adblock_url"`
	Whitelist           []string          `json:"whitelist"`
	Blacklist           []string          `json:"blacklist"`
	Hosts               map[string]string `json:"hosts"`
	SplitDNS            []SplitDNSRule    `json:"split_dns"`
	BypassMACs          []string          `json:"bypass_macs"`
	PausedMACs          []string          `json:"paused_macs"`
	WOLPresets          []WOLPreset       `json:"wol_presets"`
	LANInterface        string            `json:"lan_interface"`
	PasswordSalt        string            `json:"password_salt,omitempty"`
	PasswordHash        string            `json:"password_hash,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		ListenHTTP:     DefaultHTTPAddr,
		ListenDNS:      DefaultDNSAddr,
		DNSHijack:      true,
		IPv6DNSGuard:   true,
		AdblockEnabled: true,
		UpstreamPreset: "alidns-dot",
		BlockMode:      "zero",
		AllowUDPFallbk: true,
		MaxRules:       DefaultMaxRules,
		CacheSize:      DefaultCacheSize,
		AdblockURL:     DefaultAdblockURL,
		Whitelist:      []string{},
		Blacklist:      []string{},
		Hosts:          map[string]string{},
		SplitDNS:       []SplitDNSRule{},
		BypassMACs:     []string{},
		PausedMACs:     []string{},
		WOLPresets:     []WOLPreset{},
		LANInterface:   "br0",
	}
}

func (c Config) Clone() Config {
	out := c
	out.Whitelist = append([]string{}, c.Whitelist...)
	out.Blacklist = append([]string{}, c.Blacklist...)
	out.SplitDNS = append([]SplitDNSRule{}, c.SplitDNS...)
	out.BypassMACs = append([]string{}, c.BypassMACs...)
	out.PausedMACs = append([]string{}, c.PausedMACs...)
	out.WOLPresets = append([]WOLPreset{}, c.WOLPresets...)
	out.Hosts = make(map[string]string, len(c.Hosts))
	for k, v := range c.Hosts {
		out.Hosts[k] = v
	}
	return out
}

func (c *Config) Normalize() error {
	if c.ListenHTTP == "" {
		c.ListenHTTP = DefaultHTTPAddr
	}
	if c.ListenDNS == "" {
		c.ListenDNS = DefaultDNSAddr
	}
	if c.LANInterface == "" {
		c.LANInterface = "br0"
	}
	if !isValidIfaceName(c.LANInterface) {
		return errors.New("invalid lan_interface")
	}
	if c.UpstreamPreset == "" {
		c.UpstreamPreset = "alidns-dot"
	}
	switch c.UpstreamPreset {
	case "alidns-dot", "dnspod-dot", "alidns-doh", "dnspod-doh", "alidns-udp", "custom":
	default:
		return errors.New("unknown upstream_preset")
	}
	if c.UpstreamPreset == "custom" {
		upstreams, err := parseCustomUpstreams(c.CustomUpstream)
		if err != nil {
			return err
		}
		if err := rejectSelfUpstreams(upstreams, c.ListenDNS); err != nil {
			return err
		}
	}
	if c.BlockMode == "" {
		c.BlockMode = "zero"
	}
	if c.BlockMode != "zero" && c.BlockMode != "nxdomain" {
		return errors.New("invalid block_mode")
	}
	if c.MaxRules <= 0 || c.MaxRules > HardMaxRulesCap {
		c.MaxRules = DefaultMaxRules
	}
	if c.CacheSize <= 0 || c.CacheSize > HardCacheSizeCap {
		c.CacheSize = DefaultCacheSize
	}
	if len(c.Whitelist) > maxListEntries || len(c.Blacklist) > maxListEntries {
		return errors.New("list exceeds 2000 entries")
	}
	c.Whitelist = normalizeDomainList(c.Whitelist)
	c.Blacklist = normalizeDomainList(c.Blacklist)
	if len(c.Hosts) > maxHostEntries {
		return errors.New("hosts exceeds 500 entries")
	}
	if c.Hosts == nil {
		c.Hosts = map[string]string{}
	}
	cleanHosts := make(map[string]string, len(c.Hosts))
	for rawDomain, rawIP := range c.Hosts {
		d, ok := normalizeDomain(rawDomain)
		if !ok {
			return errors.New("invalid host domain")
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			return errors.New("invalid host IP")
		}
		cleanHosts[d] = addr.Unmap().String()
	}
	c.Hosts = cleanHosts

	switch c.AdblockRefreshHours {
	case 0, 6, 12, 24, 72:
	default:
		return errors.New("invalid adblock_refresh_hours (allowed: 0, 6, 12, 24, 72)")
	}
	if len(c.SplitDNS) > maxSplitDNSEntries {
		return errors.New("too many split_dns rules (max 128)")
	}
	splitByDom := make(map[string]string, len(c.SplitDNS))
	for _, r := range c.SplitDNS {
		d, ok := normalizeDomain(strings.Trim(strings.TrimSpace(strings.ToLower(r.Domain)), "."))
		if !ok {
			return errors.New("invalid split_dns domain")
		}
		target, canon, err := parseSplitDNSUpstream(r.Upstream)
		if err != nil {
			return err
		}
		if err := rejectSelfUpstreams([]UpstreamTarget{target}, c.ListenDNS); err != nil {
			return err
		}
		splitByDom[d] = canon
	}
	cleanSplit := make([]SplitDNSRule, 0, len(splitByDom))
	if len(splitByDom) > 0 {
		keys := make([]string, 0, len(splitByDom))
		for d := range splitByDom {
			keys = append(keys, d)
		}
		sortStrings(keys)
		for _, d := range keys {
			cleanSplit = append(cleanSplit, SplitDNSRule{Domain: d, Upstream: splitByDom[d]})
		}
	}
	c.SplitDNS = cleanSplit

	cleanBypass, err := normalizeMACList(c.BypassMACs, "bypass_macs")
	if err != nil {
		return err
	}
	c.BypassMACs = cleanBypass

	cleanPaused, err := normalizeMACList(c.PausedMACs, "paused_macs")
	if err != nil {
		return err
	}
	c.PausedMACs = cleanPaused

	if len(c.WOLPresets) > maxWOLPresets {
		return errors.New("too many wol_presets (max 32)")
	}
	cleanWOL := make([]WOLPreset, 0, len(c.WOLPresets))
	for _, p := range c.WOLPresets {
		mac, err := normalizeMAC(p.MAC)
		if err != nil {
			return err
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = mac
		}
		name = truncateRunes(name, 48)
		cleanWOL = append(cleanWOL, WOLPreset{Name: name, MAC: mac})
	}
	c.WOLPresets = cleanWOL

	c.AdblockURL = strings.TrimSpace(c.AdblockURL)
	if len(c.AdblockURL) > maxAdblockURL {
		return errors.New("adblock_url too long")
	}
	if c.AdblockURL != "" {
		if _, err := parseHTTPURL(c.AdblockURL); err != nil {
			return err
		}
	}
	return nil
}

func normalizeMACList(in []string, field string) ([]string, error) {
	if len(in) > maxBypassMACs {
		return nil, errors.New("too many " + field + " (max 64)")
	}
	seenMAC := make(map[string]struct{}, len(in))
	clean := make([]string, 0, len(in))
	for _, raw := range in {
		mac, err := normalizeMAC(raw)
		if err != nil {
			return nil, err
		}
		if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			return nil, errors.New("disallowed MAC in " + field)
		}
		if _, dup := seenMAC[mac]; dup {
			continue
		}
		seenMAC[mac] = struct{}{}
		clean = append(clean, mac)
	}
	sortStrings(clean)
	return clean, nil
}

func truncateRunes(s string, maxRunes int) string {
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func isValidIfaceName(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'
		if !ok {
			return false
		}
	}
	return true
}

func normalizeDomainList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d, ok := normalizeDomain(raw)
		if !ok {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sortStrings(out)
	return out
}

// The installer provisions a complete config even on first boot. Missing
// files are not permission to re-open setup or take over DNS.
func loadBootConfig(path string) (Config, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return Config{}, errors.New("config file missing or invalid")
	}
	return readConfig(path, true)
}
func readConfig(path string, boot bool) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if !boot && errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if boot && !utf8.Valid(data) {
		return Config{}, errSlotStore
	}
	obj, err := parseJSONObject(data)
	if err != nil {
		return cfg, errors.New("parse config: " + err.Error())
	}
	if boot && (obj["listen_http"].s == "" || obj["listen_dns"].s == "" || obj["dns_hijack"].t != 'b' || obj["ipv6_dns_guard"].t != 'b' || obj["upstream_preset"].s == "") {
		return Config{}, errSlotStore
	}
	if err := applyConfigObj(&cfg, obj, true); err != nil {
		return cfg, errors.New("parse config: " + err.Error())
	}
	if boot && !cfg.validAuthRecord() {
		return Config{}, errSlotStore
	}
	if err := cfg.Normalize(); err != nil {
		return cfg, errors.New("invalid config: " + err.Error())
	}
	return cfg, nil
}

func (c Config) validAuthRecord() bool {
	if c.PasswordSalt == "" || c.PasswordHash == "" {
		return c.PasswordSalt == "" && c.PasswordHash == ""
	}
	salt, err := hex.DecodeString(c.PasswordSalt)
	if err != nil || len(salt) == 0 {
		return false
	}
	if !strings.HasPrefix(c.PasswordHash, pbkdf2Prefix) {
		return slotHex(c.PasswordHash, 64)
	}
	parts := strings.Split(c.PasswordHash, "$")
	if len(parts) != 4 {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 1<<20 {
		return false
	}
	embedded, e := base64.RawStdEncoding.DecodeString(parts[2])
	if e != nil || !bytes.Equal(embedded, salt) {
		return false
	}
	hash, e := base64.RawStdEncoding.DecodeString(parts[3])
	return e == nil && len(hash) == sha256.Size
}

// SaveConfigAtomic writes config.json atomically with 0600 permissions.
func SaveConfigAtomic(path string, cfg Config) error {
	if err := cfg.Normalize(); err != nil {
		return err
	}
	return writeConfigAtomic(path, cfg)
}

func dirFreeBytes(dir string) (int64, error) {
	target := dir
	for {
		if _, err := os.Stat(target); err == nil {
			break
		}
		parent := filepath.Dir(target)
		if parent == target {
			return 0, errors.New("cannot resolve directory for flash space check")
		}
		target = parent
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("statfs returned invalid block size")
	}
	const maxInt64 = uint64(^uint64(0) >> 1)
	bsize := uint64(st.Bsize)
	bavail := uint64(st.Bavail)
	if bavail > maxInt64/bsize {
		return int64(maxInt64), nil
	}
	return int64(bavail * bsize), nil
}

func checkFlashFloor(dir string, pendingBytes int64) error {
	freeBytes, err := statFreeBytesFn(dir)
	if err != nil {
		return fmt.Errorf("check flash free space: %w", err)
	}
	if pendingBytes < 0 {
		pendingBytes = 0
	}
	if freeBytes < FlashFloorBytes || freeBytes-FlashFloorBytes < pendingBytes {
		return fmt.Errorf("%w (free=%dB pending=%dB floor=%dB)", ErrInsufficientFlash, freeBytes, pendingBytes, FlashFloorBytes)
	}
	return nil
}

func writeConfigAtomic(path string, cfg Config) error {
	data := marshalConfigFile(cfg)
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	dir := filepath.Dir(path)
	if err := checkFlashFloor(dir, int64(len(data))); err != nil {
		return err
	}
	return writeFileAtomicChecked(path, ".config.tmp.", data, func() error {
		return checkFlashFloor(dir, 0)
	})
}

func writeFileAtomic(path, tmpPrefix string, data []byte) error {
	return writeFileAtomicChecked(path, tmpPrefix, data, nil)
}

func writeFileAtomicChecked(path, tmpPrefix string, data []byte, beforeCommit func() error) error {
	dir := filepath.Dir(path)
	release, err := flashguard.Guard(path, int64(len(data)))
	if err != nil {
		return err
	}
	defer release()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, tmpPrefix+strconv.FormatInt(time.Now().UnixNano(), 10))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		if serr != nil {
			return serr
		}
		return cerr
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func cleanupTempFiles(dir string, prefixes ...string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return
	}
	for _, name := range names {
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				full := filepath.Join(dir, name)
				if st, serr := os.Lstat(full); serr == nil && !st.IsDir() {
					_ = os.Remove(full)
				}
				break
			}
		}
	}
}

const (
	pbkdf2Prefix = "pbkdf2-sha256$"
	pbkdf2Rounds = 32768
)

func HashPassword(password string) (saltHex, hashStr string, err error) {
	if len(password) < minPasswordLen {
		return "", "", errors.New("password must be at least 8 characters")
	}
	if len(password) > 128 {
		return "", "", errors.New("password too long")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Rounds, sha256.Size)
	saltHex = hex.EncodeToString(salt)
	hashStr = pbkdf2Prefix + strconv.Itoa(pbkdf2Rounds) + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(dk)
	return saltHex, hashStr, nil
}

func VerifyPassword(saltHex, hashStr, password string) bool {
	if hashStr == "" || password == "" {
		return false
	}
	if strings.HasPrefix(hashStr, pbkdf2Prefix) {
		parts := strings.Split(hashStr, "$")
		if len(parts) != 4 {
			return false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 1000 || iter > 1<<20 {
			return false
		}
		salt, err := base64.RawStdEncoding.DecodeString(parts[2])
		if err != nil || len(salt) == 0 {
			return false
		}
		want, err := base64.RawStdEncoding.DecodeString(parts[3])
		if err != nil || len(want) != sha256.Size {
			return false
		}
		got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	if saltHex == "" {
		return false
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := hex.DecodeString(hashStr)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	gotHex := computePasswordHash(salt, password)
	got, err := hex.DecodeString(gotHex)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using stdlib crypto/hmac.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

// computePasswordHash verifies legacy 4,096-round iterated SHA-256 hashes.
func computePasswordHash(salt []byte, password string) string {
	const rounds = 4096
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte{':'})
	h.Write([]byte(password))
	sum := h.Sum(nil)
	for i := 1; i < rounds; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	return hex.EncodeToString(sum)
}

type sessionEntry struct {
	token   string
	expires time.Time
}

type AuthManager struct {
	mu        sync.Mutex
	sessions  []sessionEntry
	failTimes map[string][]time.Time
}

func NewAuthManager() *AuthManager {
	return &AuthManager{
		failTimes: make(map[string][]time.Time),
	}
}

func (a *AuthManager) NewSession() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := a.sessions[:0]
	for _, s := range a.sessions {
		if now.Before(s.expires) {
			kept = append(kept, s)
		}
	}
	if len(kept) >= maxSessions {
		kept = kept[len(kept)-(maxSessions-1):]
	}
	a.sessions = append(kept, sessionEntry{token: tok, expires: now.Add(sessionTTL)})
	return tok, nil
}

func (a *AuthManager) Valid(token string) bool {
	if len(token) != 64 {
		return false
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	matched := 0
	for _, s := range a.sessions {
		if now.Before(s.expires) {
			if subtle.ConstantTimeCompare([]byte(s.token), []byte(token)) == 1 {
				matched = 1
			}
		}
	}
	return matched == 1
}

func (a *AuthManager) Revoke(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := a.sessions[:0]
	for _, s := range a.sessions {
		if subtle.ConstantTimeCompare([]byte(s.token), []byte(token)) != 1 {
			kept = append(kept, s)
		}
	}
	a.sessions = kept
}

func (a *AuthManager) ClearAll() {
	a.mu.Lock()
	a.sessions = nil
	a.mu.Unlock()
}

func (a *AuthManager) IsLocked(key string) bool {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	list := pruneTimes(a.failTimes[key], now.Add(-loginWindow))
	if len(list) == 0 {
		delete(a.failTimes, key)
		return false
	}
	a.failTimes[key] = list
	return len(list) >= maxLoginFails
}

func (a *AuthManager) RecordFail(key string) {
	now := time.Now()
	cutoff := now.Add(-loginWindow)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.failTimes) >= 64 {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range a.failTimes {
			p := pruneTimes(v, cutoff)
			if len(p) == 0 {
				delete(a.failTimes, k)
				continue
			}
			a.failTimes[k] = p
			if oldestKey == "" || p[len(p)-1].Before(oldestTime) {
				oldestKey, oldestTime = k, p[len(p)-1]
			}
		}
		if _, exists := a.failTimes[key]; !exists && len(a.failTimes) >= maxFailKeys && oldestKey != "" {
			delete(a.failTimes, oldestKey)
		}
	}
	a.failTimes[key] = append(pruneTimes(a.failTimes[key], cutoff), now)
}

func (a *AuthManager) ResetFails(key string) {
	a.mu.Lock()
	delete(a.failTimes, key)
	a.mu.Unlock()
}

func pruneTimes(in []time.Time, cutoff time.Time) []time.Time {
	out := in[:0]
	for _, t := range in {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func extractPort(addr string, fallback int) int {
	idx := strings.LastIndexByte(addr, ':')
	if idx < 0 || idx+1 >= len(addr) {
		return fallback
	}
	p := 0
	for i := idx + 1; i < len(addr); i++ {
		c := addr[i]
		if c < '0' || c > '9' {
			return fallback
		}
		p = p*10 + int(c-'0')
		if p > 65535 {
			return fallback
		}
	}
	if p == 0 {
		return fallback
	}
	return p
}
