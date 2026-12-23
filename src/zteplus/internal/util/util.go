// Package util provides small, dependency-free helpers shared by zteplus.
package util

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"zteplus/internal/flashguard"
)

// AtomicWriteFile writes data to path through a same-directory temporary file,
// fsyncs it, then renames it over the destination.  On ext4/jffs2 this gives a
// crash-safe "old or new, never partial" replacement as long as the caller only
// uses whole-file configs.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	return atomicWrite(path, perm, int64(len(data)), func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// ErrTooLarge indicates that AtomicCopy rejected a stream before publication.
var ErrTooLarge = errors.New("stream exceeds size limit")

// AtomicCopy streams at most limit bytes to a sibling temp file, publishing
// only after the reader reaches EOF. An extra byte rejects the whole update.
func AtomicCopy(path string, src io.Reader, limit int64, perm os.FileMode) error {
	if limit < 0 {
		return ErrTooLarge
	}
	// Narrow both the reservation and the copy bound together. A growing
	// source must not consume unreserved space.
	if f, ok := src.(*os.File); ok {
		if fi, e := f.Stat(); e == nil && fi.Mode().IsRegular() && fi.Size() < limit {
			limit = fi.Size()
		}
	}
	return atomicWrite(path, perm, limit, func(f *os.File) error {
		r := &io.LimitedReader{R: src, N: limit}
		if _, err := io.Copy(f, r); err != nil {
			return err
		}
		if r.N == 0 {
			var extra [1]byte
			if _, err := io.ReadFull(src, extra[:]); err == nil {
				return ErrTooLarge
			} else if err != io.EOF {
				return err
			}
		}
		return nil
	})
}

func atomicWrite(path string, perm os.FileMode, size int64, write func(*os.File) error) error {
	release, err := flashguard.Guard(path, size)
	if err != nil {
		return err
	}
	defer release()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		_ = os.Remove(tmp)
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := write(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	return closeErr
}

// DirSizeBytes returns the sum of regular file sizes under root (0 on error).
func DirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, e := d.Info(); e == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// ParseCPUOnlineList parses a Linux cpulist string (e.g. "0-3" or "0,2-3")
// from /sys/devices/system/cpu/online into a deduplicated CPU count (0..1024).
func ParseCPUOnlineList(raw string) int {
	var seen [16]uint64
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, isRange := strings.Cut(part, "-"); isRange {
			if strings.Contains(hiStr, "-") {
				return 0
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo {
				return 0
			}
			if lo >= 1024 {
				continue
			}
			if hi > 1023 {
				hi = 1023
			}
			for cpu := lo; cpu <= hi; cpu++ {
				seen[cpu/64] |= uint64(1) << uint(cpu%64)
			}
			continue
		}
		cpu, err := strconv.Atoi(part)
		if err != nil || cpu < 0 {
			return 0
		}
		if cpu <= 1023 {
			seen[cpu/64] |= uint64(1) << uint(cpu%64)
		}
	}
	n := 0
	for _, w := range seen {
		n += bits.OnesCount64(w)
	}
	return n
}

// ParseProcCPUInfoCount counts logical processors in /proc/cpuinfo output.
func ParseProcCPUInfoCount(raw string) int {
	n := 0
	for _, line := range strings.Split(raw, "\n") {
		key, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) == "processor" {
			n++
		}
	}
	return n
}

// SHA256File returns the lowercase hex SHA-256 of a file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256Hex hashes bytes.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RandomToken returns n random bytes encoded as unpadded URL-safe base64.
func RandomToken(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("util: token length must be positive")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NormalizeMAC accepts aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff and aabbccddeeff
// and returns the canonical lowercase colon form.  It rejects multicast and
// all-zero MACs.
func NormalizeMAC(s string) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	raw = strings.ReplaceAll(raw, "-", "")
	raw = strings.ReplaceAll(raw, ":", "")
	raw = strings.ReplaceAll(raw, ".", "")
	if len(raw) != 12 {
		return "", fmt.Errorf("invalid MAC %q", s)
	}
	for _, c := range raw {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("invalid MAC %q", s)
		}
	}
	if raw == "000000000000" {
		return "", errors.New("invalid all-zero MAC")
	}
	var first uint64
	if _, err := fmt.Sscanf(raw[:2], "%02x", &first); err != nil {
		return "", fmt.Errorf("invalid MAC %q", s)
	}
	if first&1 == 1 { // multicast bit of the first octet
		return "", errors.New("invalid multicast MAC")
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(raw[i : i+2])
	}
	return b.String(), nil
}

// HumanBytes formats a byte count with binary units.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// MinuteFloor truncates t to the start of its minute (local time zone).
func MinuteFloor(t time.Time) time.Time {
	return t.Truncate(time.Minute)
}

// DayFloor truncates t to local midnight.
func DayFloor(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

// ClampRatio returns numerator/denominator, or 0 when denominator is zero.
func ClampRatio(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

// LimitString truncates s to at most n runes and appends an ellipsis.
func LimitString(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 1 {
		return ""
	}
	return string(r[:n]) + "…"
}

// Ring is a fixed-capacity FIFO ring buffer.  It is safe for concurrent use.
type Ring[T any] struct {
	mu   sync.Mutex
	buf  []T
	head int // next write position
	n    int
}

// NewRing creates a ring with the given capacity.
func NewRing[T any](capacity int) *Ring[T] {
	if capacity < 1 {
		capacity = 1
	}
	return &Ring[T]{buf: make([]T, capacity)}
}

// Add appends v, overwriting the oldest element when full.
func (r *Ring[T]) Add(v T) {
	r.mu.Lock()
	r.buf[r.head] = v
	r.head = (r.head + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
	r.mu.Unlock()
}

// Snapshot returns the contents oldest-first.
func (r *Ring[T]) Snapshot() []T {
	return r.Tail(0)
}

// Tail returns at most the newest n elements oldest-first.
func (r *Ring[T]) Tail(n int) []T {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > r.n {
		n = r.n
	}
	out := make([]T, n)
	start := (r.head - n + len(r.buf)) % len(r.buf)
	copied := copy(out, r.buf[start:])
	copy(out[copied:], r.buf[:n-copied])
	return out
}

// ForEach visits entries without allocating a snapshot. The callback runs
// under the ring lock and must not block or call back into this ring.
func (r *Ring[T]) ForEach(visit func(T)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.buf[r.head:r.n] {
		visit(v)
	}
	for _, v := range r.buf[:r.head] {
		visit(v)
	}
}

// Len reports the number of stored elements.
func (r *Ring[T]) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// Reset clears the ring.
func (r *Ring[T]) Reset() {
	r.mu.Lock()
	clear(r.buf[:r.n])
	r.head = 0
	r.n = 0
	r.mu.Unlock()
}
