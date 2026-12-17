package dnsguard

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// bigAnswer builds a NOERROR answer padded with a large TXT record so its wire
// size can be tuned for the byte-budget tests.
func bigAnswer(t *testing.T, query []byte, pad int) []byte {
	t.Helper()
	q, err := ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 12)
	copy(out[0:2], query[0:2])
	binary.BigEndian.PutUint16(out[2:4], 0x8180)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 2) // A + TXT
	out = append(out, q.Question...)
	// A record whose owner points at the question name.
	out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
	out = append(out, net.ParseIP(realIP).To4()...)
	// TXT record with one string of `pad` bytes.
	out = append(out, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 30)
	var rdlen [2]byte
	binary.BigEndian.PutUint16(rdlen[:], uint16(pad+1))
	out = append(out, rdlen[:]...)
	out = append(out, byte(pad))
	for i := 0; i < pad; i++ {
		out = append(out, 'x')
	}
	return out
}

// TestCacheSkipsOversizedMessages proves responses larger than 4 KiB are never
// cached: one such hit would dominate the byte budget.
func TestCacheSkipsOversizedMessages(t *testing.T) {
	c := NewCache(8, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("huge.example", typeA, 1)
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	msg := bigAnswer(t, q, maxCacheMsgBytes)
	if len(msg) <= maxCacheMsgBytes {
		t.Fatalf("test message only %d bytes", len(msg))
	}
	c.Put(cacheKey(parsed), msg, now)
	if got := c.Len(); got != 0 {
		t.Fatalf("oversized message was cached: %d entries", got)
	}
	if got := c.Bytes(); got != 0 {
		t.Fatalf("oversized message counted %d bytes", got)
	}
	// A comfortably in-budget message is still accepted and accounted.
	ok := bigAnswer(t, q, 100)
	if len(ok) > maxCacheMsgBytes {
		t.Fatalf("baseline message too large: %d", len(ok))
	}
	c.Put(cacheKey(parsed), ok, now)
	if got := c.Len(); got != 1 {
		t.Fatalf("in-budget message not cached: %d", got)
	}
	if got, want := c.Bytes(), len(ok); got != want {
		t.Fatalf("bytes=%d want %d", got, want)
	}
}

// TestCacheEvictsOnByteBudget proves the LRU evicts by total bytes even while
// the entry count is still below capacity.
func TestCacheEvictsOnByteBudget(t *testing.T) {
	names := []string{"a.example", "b.example", "c.example", "d.example"}
	msgs := make([][]byte, len(names))
	keys := make([]string, len(names))
	for i, name := range names {
		q := makeQuery(name, typeA, uint16(i+1))
		parsed, err := ParseQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = cacheKey(parsed)
		msgs[i] = bigAnswer(t, q, 200)
	}
	// A budget that fits exactly two of these messages.
	c := newCache(64, 0, 600, 2*len(msgs[0])+len(msgs[0])/2)
	now := time.Unix(1_700_000_000, 0)
	for i := range msgs {
		c.Put(keys[i], msgs[i], now)
		if got := c.Bytes(); got > c.maxBytes {
			t.Fatalf("byte budget exceeded after put %d: %d > %d", i, got, c.maxBytes)
		}
		if got := c.Len(); got > c.capacity {
			t.Fatalf("entry capacity exceeded after put %d: %d > %d", i, got, c.capacity)
		}
	}
	if got := c.Len(); got != 2 {
		t.Fatalf("entries=%d want 2", got)
	}
	if _, ok := c.Get(keys[0], 1, now); ok {
		t.Fatal("oldest entry survived byte eviction")
	}
	if _, ok := c.Get(keys[3], 4, now); !ok {
		t.Fatal("newest entry was evicted")
	}
	if got := c.Bytes(); got > c.maxBytes {
		t.Fatalf("byte budget exceeded after reads: %d", got)
	}
}

// TestCacheDefaultByteLimit proves the production constructor installs the
// 4 MiB budget.
func TestCacheDefaultByteLimit(t *testing.T) {
	c := NewCache(4, 0, 600)
	if got := c.maxBytes; got != maxCacheBytes {
		t.Fatalf("maxBytes=%d want %d", got, maxCacheBytes)
	}
	if maxCacheBytes != 4<<20 || maxCacheMsgBytes != 4096 {
		t.Fatalf("limits changed: msg=%d total=%d", maxCacheMsgBytes, maxCacheBytes)
	}
}

// TestCacheClearResetsBytes proves Clear drops the byte accounting too.
func TestCacheClearResetsBytes(t *testing.T) {
	c := NewCache(8, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("clear.example", typeA, 1)
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	c.Put(cacheKey(parsed), answerFor(q, net.ParseIP(realIP)), now)
	if c.Bytes() == 0 {
		t.Fatal("bytes not tracked")
	}
	if n := c.Clear(); n != 1 {
		t.Fatalf("cleared %d", n)
	}
	if got := c.Bytes(); got != 0 {
		t.Fatalf("Clear left %d bytes", got)
	}
	if got := c.Len(); got != 0 {
		t.Fatalf("Clear left %d entries", got)
	}
}

// TestCacheBytesShrinkOnReplacement proves overwriting a key does not leak its
// old byte count.
func TestCacheBytesShrinkOnReplacement(t *testing.T) {
	c := NewCache(8, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("replace.example", typeA, 1)
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey(parsed)
	c.Put(key, bigAnswer(t, q, 500), now)
	first := c.Bytes()
	small := answerFor(q, net.ParseIP(realIP))
	c.Put(key, small, now)
	second := c.Bytes()
	if second >= first {
		t.Fatalf("replacement leaked bytes: %d -> %d", first, second)
	}
	if want := len(small); second != want {
		t.Fatalf("bytes=%d want %d", second, want)
	}
	if got := c.Len(); got != 1 {
		t.Fatalf("entries=%d", got)
	}
}

// TestCacheExpiryReleasesBytes proves a lazily removed expired entry gives its
// bytes back.
func TestCacheExpiryReleasesBytes(t *testing.T) {
	c := NewCache(8, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("expirebytes.example", typeA, 1)
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	c.Put(cacheKey(parsed), answerWithTTL(q, net.ParseIP(realIP), 30), now)
	if c.Bytes() == 0 {
		t.Fatal("bytes not tracked")
	}
	if _, ok := c.Get(cacheKey(parsed), 1, now.Add(time.Minute)); ok {
		t.Fatal("expired entry served")
	}
	if got := c.Bytes(); got != 0 {
		t.Fatalf("expired entry kept %d bytes", got)
	}
}
