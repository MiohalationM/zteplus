package dnsguard

import (
	"container/list"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// CacheStats is the read-only cache view served by GET /api/v1/dns.
type CacheStats struct {
	Entries  int     `json:"entries"`
	Capacity int     `json:"capacity"`
	Hits     int64   `json:"hits"`
	Misses   int64   `json:"misses"`
	HitRate  float64 `json:"hit_rate"`
}

type cacheEntry struct {
	key     string
	msg     []byte
	offsets []int // 32-bit TTL field offsets inside msg
	ttl     int   // clamped lifetime in seconds
	expire  time.Time
}

// Cache is a bounded, concurrency-safe LRU of DNS responses.  It is pure
// memory: nothing here ever touches flash, and the whole map is dropped on
// reload.
type Cache struct {
	mu       sync.Mutex
	capacity int
	ll       *list.List
	items    map[string]*list.Element
	hits     int64
	misses   int64
	minTTL   int
	maxTTL   int
	// bytes is the total wire size of every cached message.  The entry count
	// alone is a poor memory bound: one EDNS0 answer can be 60x a plain A.
	bytes    int
	maxBytes int
}

const (
	// maxCacheMsgBytes skips responses larger than 4 KiB: they are rare, costly
	// to copy per hit, and usually the ones an upstream already truncated.
	maxCacheMsgBytes = 4096
	// maxCacheBytes caps the whole cache at 4 MiB of wire data, sized for
	// BE5100's 422 MiB RAM and the 8,192-entry DNS cache ceiling.
	maxCacheBytes = 4 << 20
)

// NewCache builds an LRU bounded to capacity entries and maxCacheBytes bytes.
func NewCache(capacity, minTTL, maxTTL int) *Cache {
	return newCache(capacity, minTTL, maxTTL, maxCacheBytes)
}

// newCache is NewCache with an explicit byte budget (tests).
func newCache(capacity, minTTL, maxTTL, maxBytes int) *Cache {
	if capacity < 1 {
		capacity = 1
	}
	if minTTL < 0 {
		minTTL = 0
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	if maxBytes <= 0 {
		maxBytes = maxCacheBytes
	}
	return &Cache{
		capacity: capacity,
		ll:       list.New(),
		items:    make(map[string]*list.Element, capacity),
		minTTL:   minTTL,
		maxTTL:   maxTTL,
		maxBytes: maxBytes,
	}
}

// Len returns the number of live entries.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// Stats snapshots counters.
func (c *Cache) Stats() CacheStats {
	if c == nil {
		return CacheStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.hits + c.misses
	rate := 0.0
	if total > 0 {
		rate = float64(c.hits) / float64(total)
	}
	return CacheStats{Entries: len(c.items), Capacity: c.capacity, Hits: c.hits, Misses: c.misses, HitRate: rate}
}

// Bytes reports the total wire bytes currently cached.
func (c *Cache) Bytes() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// Clear drops every entry and returns how many were removed.
func (c *Cache) Clear() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.items)
	c.ll.Init()
	c.items = make(map[string]*list.Element, c.capacity)
	c.bytes = 0
	return n
}

// Get returns a fresh copy of a cached response with the caller's transaction
// ID and decremented TTLs.  Expired entries are removed and reported as a
// miss.
func (c *Cache) Get(key string, id uint16, now time.Time) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		c.misses++
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	remaining := e.expire.Sub(now)
	if remaining < time.Second {
		c.removeLocked(el)
		c.misses++
		return nil, false
	}
	c.hits++
	c.ll.MoveToFront(el)
	out := append([]byte(nil), e.msg...)
	binary.BigEndian.PutUint16(out[0:2], id)
	ttl := uint32(remaining / time.Second)
	if ttl < 1 {
		ttl = 1
	}
	for _, off := range e.offsets {
		if off+4 <= len(out) {
			binary.BigEndian.PutUint32(out[off:off+4], ttl)
		}
	}
	return out, true
}

// Put stores a NOERROR/NXDOMAIN, non-truncated response.  TTLs are clamped per
// the configured bounds; responses without any cacheable record are skipped.
func (c *Cache) Put(key string, msg []byte, now time.Time) {
	if c == nil || len(msg) < 12 {
		return
	}
	if len(msg) > maxCacheMsgBytes {
		// Oversized answers would dominate the byte budget for one hit.
		return
	}
	rcode := ResponseRCode(msg)
	if rcode != rcodeNoError && rcode != rcodeNXDomain {
		return
	}
	if ResponseTruncated(msg) {
		return
	}
	offsets, smallest, err := ttlFields(msg)
	if err != nil || len(offsets) == 0 {
		return
	}
	lo, hi := c.minTTL, c.maxTTL
	if rcode == rcodeNXDomain {
		// Negative answers must never be pinned for long: a stale NXDOMAIN
		// would keep a brand new host offline.
		lo = builtinMin(c.minTTL, 60)
		hi = builtinMin(c.maxTTL, 60)
	}
	if hi < lo {
		hi = lo
	}
	ttl := smallest
	if ttl < lo {
		ttl = lo
	}
	if ttl > hi {
		ttl = hi
	}
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeLocked(el)
	}
	stored := append([]byte(nil), msg...)
	e := &cacheEntry{key: key, msg: stored, offsets: offsets, ttl: ttl, expire: now.Add(time.Duration(ttl) * time.Second)}
	c.items[key] = c.ll.PushFront(e)
	c.bytes += len(stored)
	for len(c.items) > c.capacity || c.bytes > c.maxBytes {
		back := c.ll.Back()
		if back == nil {
			break
		}
		c.removeLocked(back)
	}
}

func (c *Cache) removeLocked(el *list.Element) {
	e := el.Value.(*cacheEntry)
	c.ll.Remove(el)
	delete(c.items, e.key)
	c.bytes -= len(e.msg)
	if c.bytes < 0 {
		c.bytes = 0
	}
}

// ttlFields walks the Answer and Authority sections and returns the offset of
// every 32-bit TTL field together with the smallest TTL.  OPT pseudo-records
// (type 41) carry flags in that slot and are skipped.
func ttlFields(msg []byte) ([]int, int, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("dns: short message")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil, 0, errors.New("dns: truncated question")
		}
		off = next + 4
	}
	offsets := make([]int, 0, an+ns)
	smallest := -1
	for i := 0; i < an+ns; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+10 > len(msg) {
			return nil, 0, errors.New("dns: truncated record")
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := int(binary.BigEndian.Uint32(msg[next+4 : next+8]))
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		end := next + 10 + rdlen
		if end > len(msg) {
			return nil, 0, errors.New("dns: truncated rdata")
		}
		if typ != typeOPT {
			offsets = append(offsets, next+4)
			if smallest < 0 || ttl < smallest {
				smallest = ttl
			}
		}
		off = end
	}
	if smallest < 0 {
		smallest = 0
	}
	return offsets, smallest, nil
}

// builtinMin keeps the pre-Go1.21 builtin name out of the way of local
// variables named min.
func builtinMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// cacheKey builds the (lowercase qname, qtype, qclass, query-semantic flags)
// key so DNSSEC (DO=1), CD=1, AD=1, RD=1 and plain queries never pollute each
// other's cache entries.
func cacheKey(q Query) string {
	var b [5]byte
	binary.BigEndian.PutUint16(b[0:2], q.QType)
	binary.BigEndian.PutUint16(b[2:4], q.QClass)
	var flags byte
	if q.DO {
		flags |= 1 << 0
	}
	if q.CD || q.Flags&flagCD != 0 {
		flags |= 1 << 1
	}
	if q.AD || q.Flags&flagAD != 0 {
		flags |= 1 << 2
	}
	if q.RD || q.Flags&flagRD != 0 {
		flags |= 1 << 3
	}
	b[4] = flags
	return q.Name + "\x00" + string(b[:])
}
