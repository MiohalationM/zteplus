package dnsguard

import (
	"bufio"
	"bytes"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxImportDomains is the empirically verified deduplicated rule ceiling for
// BE5100 (2x Cortex-A53 @ 1 GHz, 422 MiB RAM, ~20 MiB /Plugin JFFS2).
// At 800,000 domains the front-coded store uses ~9.1 MiB live heap (~12.2 B/dom)
// with zero GC pointers and ~18.5 MiB peak during zero-downtime atomic reload.
const MaxImportDomains = 800000

const (
	fcBlockSize       = 16
	fcShrinkThreshold = 64 * 1024
	revFormatHeader   = "# zteplus-rev-v1"
	revExactMarker    = "---EXACT---"
	revAllowMarker    = "---ALLOW---"
	revAllowExMarker  = "---ALLOW-EXACT---"
)

// CompactSet is a read-only, zero-pointer domain matcher supporting both
// parent-domain suffix rules and exact-only hosts rules.
//
// Suffix entries are stored in reversed-label NUL-separated lexicographical
// order ("sub.ads.example.com" -> "com\x00example\x00ads\x00sub") and
// parent-pruned into a prefix-free antichain. Because '\x00' (0x00) sorts
// before every legal hostname byte ('-'=0x2d .. 'z'=0x7a), every subdomain of
// a blocked parent forms a contiguous range right after parent+'\x00', and a
// single binary search + LCP-accelerated in-block scan resolves any exact or
// parent-domain suffix match with zero heap allocations.
type CompactSet struct {
	suffix frontCodedList
	exact  frontCodedList
}

// Len returns the total number of stored suffix and exact entries.
func (s *CompactSet) Len() int {
	if s == nil {
		return 0
	}
	return s.suffix.count + s.exact.count
}

// DataBytes returns the approximate live backing-slice byte footprint.
func (s *CompactSet) DataBytes() int {
	if s == nil {
		return 0
	}
	return s.suffix.dataBytes() + s.exact.dataBytes()
}

// Has reports whether name or any parent suffix is in the set.
func (s *CompactSet) Has(name string) bool {
	if s == nil || s.Len() == 0 {
		return false
	}
	return s.hasNormalized(strings.TrimSuffix(strings.ToLower(name), "."))
}

// hasNormalized checks an already-lowercased, dot-trimmed domain name with zero
// heap allocations.
func (s *CompactSet) hasNormalized(name string) bool {
	if s == nil || name == "" || len(name) > 253 || s.Len() == 0 {
		return false
	}
	var buf [256]byte
	n := revKeyInto(buf[:], name)
	rk := buf[:n]
	if s.suffix.count > 0 && s.suffix.matchKeyLCP(rk, true) {
		return true
	}
	if s.exact.count > 0 && s.exact.matchKeyLCP(rk, false) {
		return true
	}
	return false
}

// frontCodedList stores sorted NUL-separated reversed-label keys in contiguous
// front-coded blocks of fcBlockSize entries with zero Go pointers.
//
// Block layout inside data:
//
//	entry 0 (anchor): [len: u8][full key bytes]
//	entry 1..B-1:     [shared: u8][remLen: u8][rem bytes]
//
// blockOffsets holds len = numBlocks+1 byte offsets into data (sentinel at end).
type frontCodedList struct {
	data         []byte
	blockOffsets []uint32
	count        int
}

func (fc *frontCodedList) dataBytes() int {
	if fc == nil {
		return 0
	}
	return len(fc.data) + len(fc.blockOffsets)*4
}

func revKeyInto(dst []byte, name string) int {
	n := len(name)
	pos := 0
	end := n
	for i := n - 1; i >= 0; i-- {
		if name[i] == '.' {
			if pos > 0 {
				dst[pos] = 0
				pos++
			}
			copy(dst[pos:], name[i+1:end])
			pos += end - (i + 1)
			end = i
		}
	}
	if pos > 0 {
		dst[pos] = 0
		pos++
	}
	copy(dst[pos:], name[0:end])
	pos += end
	return pos
}

func revKeyBytesInto(dst, name []byte) int {
	n := len(name)
	pos := 0
	end := n
	for i := n - 1; i >= 0; i-- {
		if name[i] == '.' {
			if pos > 0 {
				dst[pos] = 0
				pos++
			}
			copy(dst[pos:], name[i+1:end])
			pos += end - (i + 1)
			end = i
		}
	}
	if pos > 0 {
		dst[pos] = 0
		pos++
	}
	copy(dst[pos:], name[0:end])
	pos += end
	return pos
}

// isLabelPrefix reports whether a == b or a is a parent label prefix of b.
func isLabelPrefix(a, b []byte) bool {
	if len(b) < len(a) {
		return false
	}
	if !bytes.Equal(a, b[:len(a)]) {
		return false
	}
	return len(b) == len(a) || b[len(a)] == 0
}

func commonPrefixLen(a, b []byte) int {
	m := len(a)
	if len(b) < m {
		m = len(b)
	}
	i := 0
	for i < m && a[i] == b[i] {
		i++
	}
	return i
}

// matchKeyLCP performs a single binary search on block anchors followed by an
// LCP-accelerated in-block scan. Zero heap allocations.
func (fc *frontCodedList) matchKeyLCP(rk []byte, suffixMode bool) bool {
	numBlocks := len(fc.blockOffsets) - 1
	if numBlocks <= 0 {
		return false
	}
	// Find first block whose anchor > rk.
	lo, hi := 0, numBlocks
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		off := fc.blockOffsets[mid]
		alen := int(fc.data[off])
		anchor := fc.data[off+1 : off+1+uint32(alen)]
		if bytes.Compare(anchor, rk) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return false
	}
	bi := lo - 1
	pos := int(fc.blockOffsets[bi])
	end := int(fc.blockOffsets[bi+1])

	var cur [256]byte
	alen := int(fc.data[pos])
	pos++
	copy(cur[:alen], fc.data[pos:pos+alen])
	pos += alen
	curLen := alen

	// Anchor is guaranteed <= rk.
	lcp := commonPrefixLen(cur[:curLen], rk)
	if lcp == curLen {
		if curLen == len(rk) {
			return true
		}
		if suffixMode && rk[curLen] == 0 {
			return true
		}
	}

	for pos < end {
		shared := int(fc.data[pos])
		remLen := int(fc.data[pos+1])
		pos += 2
		rem := fc.data[pos : pos+remLen]
		pos += remLen

		if shared < lcp {
			// Strictly sorted entries => next[shared] > cur[shared] == rk[shared],
			// so next > rk and cur already held the largest entry <= rk.
			return false
		}
		if shared > lcp {
			// next agrees with cur through lcp where cur[lcp] < rk[lcp], so next < rk.
			copy(cur[shared:shared+remLen], rem)
			curLen = shared + remLen
			continue
		}
		// shared == lcp: compare rem against rk[lcp:].
		rkTail := rk[lcp:]
		add := commonPrefixLen(rem, rkTail)
		if add < len(rem) && add < len(rkTail) {
			if rem[add] > rkTail[add] {
				return false
			}
			lcp += add
			copy(cur[shared:shared+remLen], rem)
			curLen = shared + remLen
			continue
		}
		if len(rem) > len(rkTail) {
			return false
		}
		if len(rem) == len(rkTail) {
			return true
		}
		newLen := shared + remLen
		if suffixMode && rk[newLen] == 0 {
			return true
		}
		lcp = newLen
		copy(cur[shared:shared+remLen], rem)
		curLen = newLen
	}
	return false
}

// fcBuilder streams strictly non-decreasing revKeys into a frontCodedList,
// deduplicating and optionally parent-pruning in O(1) extra memory.
type fcBuilder struct {
	data         []byte
	blockOffsets []uint32
	count        int
	inBlock      int
	prevBuf      [256]byte
	prevLen      int
	pruneParents bool
}

func newFCBuilder(pruneParents bool, capHintBytes int) fcBuilder {
	b := fcBuilder{pruneParents: pruneParents}
	if capHintBytes > 0 {
		b.data = make([]byte, 0, capHintBytes)
		estBlocks := capHintBytes/(12*fcBlockSize) + 8
		b.blockOffsets = make([]uint32, 0, estBlocks)
	}
	return b
}

func (b *fcBuilder) addSortedKey(k []byte) bool {
	if b.count > 0 {
		prev := b.prevBuf[:b.prevLen]
		if bytes.Equal(prev, k) {
			return false
		}
		if b.pruneParents && isLabelPrefix(prev, k) {
			return false
		}
	}
	if b.inBlock == 0 {
		b.blockOffsets = append(b.blockOffsets, uint32(len(b.data)))
		b.data = append(b.data, byte(len(k)))
		b.data = append(b.data, k...)
	} else {
		shared := commonPrefixLen(b.prevBuf[:b.prevLen], k)
		rem := k[shared:]
		b.data = append(b.data, byte(shared), byte(len(rem)))
		b.data = append(b.data, rem...)
	}
	copy(b.prevBuf[:], k)
	b.prevLen = len(k)
	b.count++
	b.inBlock++
	if b.inBlock == fcBlockSize {
		b.inBlock = 0
	}
	return true
}

func (b *fcBuilder) finish() frontCodedList {
	if b.count == 0 {
		return frontCodedList{}
	}
	b.blockOffsets = append(b.blockOffsets, uint32(len(b.data)))
	data := b.data
	if cap(data)-len(data) > max(fcShrinkThreshold, len(data)/16) {
		data = bytes.Clone(data)
	}
	offs := b.blockOffsets
	if (cap(offs)-len(offs))*4 > max(fcShrinkThreshold, len(offs)/4) {
		offs = slices.Clone(offs)
	}
	return frontCodedList{
		data:         data,
		blockOffsets: offs,
		count:        b.count,
	}
}

// fcIter iterates entries of a frontCodedList in sorted order with zero heap allocs.
type fcIter struct {
	fc      *frontCodedList
	bi      int
	pos     int
	end     int
	inBlock int
	cur     [256]byte
	curLen  int
	valid   bool
}

func newFCIter(fc *frontCodedList) fcIter {
	it := fcIter{fc: fc}
	if fc != nil && len(fc.blockOffsets) > 1 {
		it.end = int(fc.blockOffsets[1])
		it.next()
	}
	return it
}

func (it *fcIter) key() []byte { return it.cur[:it.curLen] }

func (it *fcIter) next() {
	fc := it.fc
	numBlocks := len(fc.blockOffsets) - 1
	for {
		if it.bi >= numBlocks {
			it.valid = false
			return
		}
		if it.pos >= it.end {
			it.bi++
			if it.bi >= numBlocks {
				it.valid = false
				return
			}
			it.pos = int(fc.blockOffsets[it.bi])
			it.end = int(fc.blockOffsets[it.bi+1])
			it.inBlock = 0
		}
		if it.inBlock == 0 {
			alen := int(fc.data[it.pos])
			it.pos++
			copy(it.cur[:alen], fc.data[it.pos:it.pos+alen])
			it.pos += alen
			it.curLen = alen
		} else {
			shared := int(fc.data[it.pos])
			remLen := int(fc.data[it.pos+1])
			it.pos += 2
			copy(it.cur[shared:shared+remLen], fc.data[it.pos:it.pos+remLen])
			it.pos += remLen
			it.curLen = shared + remLen
		}
		it.inBlock++
		it.valid = true
		return
	}
}

func countCommonFC(prev, next *frontCodedList) int {
	if prev == nil || next == nil || prev.count == 0 || next.count == 0 {
		return 0
	}
	a := newFCIter(prev)
	b := newFCIter(next)
	common := 0
	for a.valid && b.valid {
		cmp := bytes.Compare(a.key(), b.key())
		switch {
		case cmp == 0:
			common++
			a.next()
			b.next()
		case cmp < 0:
			a.next()
		default:
			b.next()
		}
	}
	return common
}

func mergeFrontCodedLists(a, b *frontCodedList, pruneParents bool, capHintBytes int, maxEntries int) (frontCodedList, error) {
	if a == nil || a.count == 0 {
		if b == nil || b.count == 0 {
			return frontCodedList{}, nil
		}
		if maxEntries > 0 && b.count > maxEntries {
			return frontCodedList{}, maxDomainsError(maxEntries)
		}
		return frontCodedList{
			data:         bytes.Clone(b.data),
			blockOffsets: slices.Clone(b.blockOffsets),
			count:        b.count,
		}, nil
	}
	if b == nil || b.count == 0 {
		if maxEntries > 0 && a.count > maxEntries {
			return frontCodedList{}, maxDomainsError(maxEntries)
		}
		return *a, nil
	}

	hint := capHintBytes
	if est := len(a.data) + len(b.data); hint <= 0 || est < hint {
		hint = est
	}
	out := newFCBuilder(pruneParents, hint)
	ia := newFCIter(a)
	ib := newFCIter(b)
	for ia.valid && ib.valid {
		cmp := bytes.Compare(ia.key(), ib.key())
		if cmp <= 0 {
			out.addSortedKey(ia.key())
			ia.next()
			if cmp == 0 {
				ib.next()
			}
		} else {
			out.addSortedKey(ib.key())
			ib.next()
		}
		if maxEntries > 0 && out.count > maxEntries {
			return frontCodedList{}, maxDomainsError(maxEntries)
		}
	}
	for ia.valid {
		out.addSortedKey(ia.key())
		ia.next()
		if maxEntries > 0 && out.count > maxEntries {
			return frontCodedList{}, maxDomainsError(maxEntries)
		}
	}
	for ib.valid {
		out.addSortedKey(ib.key())
		ib.next()
		if maxEntries > 0 && out.count > maxEntries {
			return frontCodedList{}, maxDomainsError(maxEntries)
		}
	}
	return out.finish(), nil
}

// --- Zero-map packed arena sort for unsorted raw or legacy inputs ---

type keyArena struct {
	data []byte
	off  []uint32
}

func (a *keyArena) add(rk []byte) {
	a.off = append(a.off, uint32(len(a.data)))
	a.data = append(a.data, rk...)
}

func (a *keyArena) len() int { return len(a.off) }

// buildFrontCoded sorts the arena in-place without Go maps and encodes it into
// a compact frontCodedList. When len(data) < 16 MiB, offsets and lengths are
// packed into a single []uint32 (start<<8 | len) so sorting allocates zero
// auxiliary index slice; larger arenas fall back to an index slice.
func (a *keyArena) buildFrontCoded(pruneParents bool, capHintBytes int, maxEntries int) (frontCodedList, error) {
	n := len(a.off)
	if n == 0 {
		return frontCodedList{}, nil
	}
	data := a.data
	off := append(a.off, uint32(len(data)))
	hint := capHintBytes
	if hint <= 0 {
		hint = len(data) * 2 / 3
	}
	fb := newFCBuilder(pruneParents, hint)

	if len(data) < (1 << 24) {
		packed := off[:n]
		for i := 0; i < n; i++ {
			l := off[i+1] - off[i]
			packed[i] = (off[i] << 8) | (l & 0xFF)
		}
		slices.SortFunc(packed, func(x, y uint32) int {
			sx := data[x>>8 : (x>>8)+(x&0xFF)]
			sy := data[y>>8 : (y>>8)+(y&0xFF)]
			return bytes.Compare(sx, sy)
		})
		for _, p := range packed {
			fb.addSortedKey(data[p>>8 : (p>>8)+(p&0xFF)])
			if maxEntries > 0 && fb.count > maxEntries {
				return frontCodedList{}, maxDomainsError(maxEntries)
			}
		}
	} else {
		idx := make([]uint32, n)
		for i := range idx {
			idx[i] = uint32(i)
		}
		slices.SortFunc(idx, func(x, y uint32) int {
			return bytes.Compare(data[off[x]:off[x+1]], data[off[y]:off[y+1]])
		})
		for _, i := range idx {
			fb.addSortedKey(data[off[i]:off[i+1]])
			if maxEntries > 0 && fb.count > maxEntries {
				return frontCodedList{}, maxDomainsError(maxEntries)
			}
		}
	}
	return fb.finish(), nil
}

// --- Zero-alloc byte-slice rule parser matching sets.go addRule semantics ---

type ruleKind uint8

const (
	ruleBlockSuffix ruleKind = iota
	ruleBlockExact
	ruleAllowSuffix
	ruleAllowExact
)

func trimSpaceBytes(b []byte) []byte {
	return bytes.TrimSpace(b)
}

func isHostsIPBytes(b []byte) bool {
	switch string(b) {
	case "0.0.0.0", "127.0.0.1", "::", "::1":
		return true
	}
	return false
}

// normalizeDomainBytes lowercases, strips ||...^ / trailing dot / *. / +. into
// dst (len >= 256) and validates labels with zero heap allocations.
func normalizeDomainBytes(dst, raw []byte) (int, bool) {
	b := trimSpaceBytes(raw)
	if len(b) == 0 {
		return 0, false
	}
	for _, c := range b {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			return 0, false
		}
	}
	if len(b) >= 2 && b[0] == '|' && b[1] == '|' {
		if b[len(b)-1] != '^' {
			return 0, false
		}
		b = b[2 : len(b)-1]
	}
	if len(b) > 0 && b[len(b)-1] == '.' {
		b = b[:len(b)-1]
	}
	if len(b) >= 2 && (b[0] == '*' || b[0] == '+') && b[1] == '.' {
		b = b[2:]
	}
	if len(b) == 0 || len(b) > 253 {
		return 0, false
	}
	labelLen := 0
	var prev byte
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' {
			if labelLen == 0 || labelLen > 63 || prev == '-' {
				return 0, false
			}
			dst[i] = '.'
			labelLen = 0
			prev = '.'
			continue
		}
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' {
			return 0, false
		}
		if labelLen == 0 && c == '-' {
			return 0, false
		}
		dst[i] = c
		labelLen++
		prev = c
	}
	if labelLen == 0 || labelLen > 63 || prev == '-' {
		return 0, false
	}
	return len(b), true
}

func parseRuleBytes(line []byte, normBuf []byte) (int, ruleKind, bool) {
	if len(line) > 1024 {
		return 0, 0, false
	}
	for _, c := range line {
		switch c {
		case '/', '$', '?', '=', ',', '~', '%':
			return 0, 0, false
		}
	}
	allow := false
	exact := false
	if len(line) >= 2 && line[0] == '@' && line[1] == '@' {
		if len(line) < 4 || line[2] != '|' || line[3] != '|' {
			return 0, 0, false
		}
		line = line[2:]
		allow = true
	}
	if bytes.IndexAny(line, " \t") >= 0 {
		if idx := bytes.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		// Extract exactly 2 whitespace-separated fields with zero allocs.
		s := trimSpaceBytes(line)
		sp := bytes.IndexAny(s, " \t")
		if sp < 0 {
			return 0, 0, false
		}
		f0 := s[:sp]
		if !isHostsIPBytes(f0) {
			return 0, 0, false
		}
		rest := trimSpaceBytes(s[sp:])
		if len(rest) == 0 || bytes.IndexAny(rest, " \t") >= 0 {
			return 0, 0, false
		}
		line = rest
		exact = true
	}
	if len(line) == 0 || line[0] == '.' {
		return 0, 0, false
	}
	for _, c := range line {
		if c == '*' || c == '+' || c == '_' || (exact && c == '|') {
			return 0, 0, false
		}
	}
	n, ok := normalizeDomainBytes(normBuf, line)
	if !ok {
		return 0, 0, false
	}
	norm := normBuf[:n]
	if bytes.IndexByte(norm, '.') < 0 {
		return 0, 0, false
	}
	// Only attempt netip.ParseAddr when the normalized domain looks numeric/IP-like.
	if (norm[0] >= '0' && norm[0] <= '9') || bytes.IndexByte(norm, ':') >= 0 {
		if _, err := netip.ParseAddr(string(norm)); err == nil {
			return 0, 0, false
		}
	}
	switch {
	case allow && exact:
		return n, ruleAllowExact, true
	case allow:
		return n, ruleAllowSuffix, true
	case exact:
		return n, ruleBlockExact, true
	default:
		return n, ruleBlockSuffix, true
	}
}

// parseRevLineInto validates a reversed-label dot-separated domain line from a
// "# zteplus-rev-v1" stream and converts '.' -> '\x00' into dst.
func parseRevLineInto(dst, line []byte) (int, bool) {
	if len(line) == 0 || len(line) > 253 {
		return 0, false
	}
	dots := 0
	labelLen := 0
	var prev byte
	for i, c := range line {
		if c == '.' {
			if labelLen == 0 || labelLen > 63 || prev == '-' {
				return 0, false
			}
			dst[i] = 0
			dots++
			labelLen = 0
			prev = '.'
			continue
		}
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' {
			return 0, false
		}
		if labelLen == 0 && c == '-' {
			return 0, false
		}
		dst[i] = c
		labelLen++
		prev = c
	}
	if dots == 0 || labelLen == 0 || labelLen > 63 || prev == '-' {
		return 0, false
	}
	return len(line), true
}

func formatIntCommas(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func maxDomainsError(limit int) error {
	return fmt.Errorf("合并后超过 %s 条，请精简规则", formatIntCommas(limit))
}

func singleLimitError(limit int) error {
	return fmt.Errorf("单份规则最多 %s 个域名", formatIntCommas(limit))
}

// readLineNoAlloc reads one line up to '\n' using a fixed-size bufio.Reader.
// Lines exceeding the reader buffer are drained without heap allocation and
// marked tooLong=true (still checking for embedded NUL bytes when checkNul is set).
func readLineNoAlloc(br *bufio.Reader, checkNul bool) (line []byte, tooLong, hasNul, eof bool, err error) {
	chunk, rerr := br.ReadSlice('\n')
	if rerr == nil {
		if checkNul && bytes.IndexByte(chunk, 0) >= 0 {
			hasNul = true
		}
		return chunk, false, hasNul, false, nil
	}
	if errors.Is(rerr, io.EOF) {
		if checkNul && bytes.IndexByte(chunk, 0) >= 0 {
			hasNul = true
		}
		if len(chunk) == 0 {
			return nil, false, hasNul, true, nil
		}
		return chunk, false, hasNul, true, nil
	}
	if errors.Is(rerr, bufio.ErrBufferFull) {
		var head [8]byte
		headLen := copy(head[:], chunk)
		if checkNul && bytes.IndexByte(chunk, 0) >= 0 {
			hasNul = true
		}
		for errors.Is(rerr, bufio.ErrBufferFull) {
			chunk, rerr = br.ReadSlice('\n')
			if checkNul && bytes.IndexByte(chunk, 0) >= 0 {
				hasNul = true
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return nil, true, hasNul, false, rerr
		}
		return head[:headLen], true, hasNul, errors.Is(rerr, io.EOF), nil
	}
	return nil, false, false, false, rerr
}

// ImportBuilder streams raw text lists, pre-sorted normalized lists, legacy
// normalized lists, or existing *Import stores into a single compact zero-pointer
// *Import while bounding peak memory and enforcing maxDomains.
type ImportBuilder struct {
	maxDomains   int
	capHintBytes int
	blockSuffix  frontCodedList
	blockExact   frontCodedList
	allowSuffix  frontCodedList
	allowExact   frontCodedList
	skipped      int
	singleErr    bool
}

// NewImportBuilder creates a streaming builder bounded to maxDomains total
// deduplicated entries (<= 0 disables the cap).
func NewImportBuilder(maxDomains int) *ImportBuilder {
	return &ImportBuilder{maxDomains: maxDomains}
}

// WithCapHint provides an approximate target byte capacity for the final
// frontCodedList buffer (e.g. old.DataBytes() + 64<<10 on hot reload), avoiding
// slice-doubling spikes during atomic reloads.
func (b *ImportBuilder) WithCapHint(bytes int) *ImportBuilder {
	if bytes > 0 {
		b.capHintBytes = bytes
	}
	return b
}

// Len returns the current number of merged block + allow entries.
func (b *ImportBuilder) Len() int {
	return b.blockSuffix.count + b.blockExact.count + b.allowSuffix.count + b.allowExact.count
}

func (b *ImportBuilder) checkTotalLimit() error {
	if b.maxDomains > 0 && b.Len() > b.maxDomains {
		if b.singleErr {
			return singleLimitError(b.maxDomains)
		}
		return maxDomainsError(b.maxDomains)
	}
	return nil
}

// AddRaw parses a raw ABP/hosts/domain text stream without Go maps or full-body
// buffering, deduplicating and merging it into the builder.
func (b *ImportBuilder) AddRaw(r io.Reader) (blockCount, allowCount, skipped int, err error) {
	br := bufio.NewReaderSize(r, 32*1024)
	var sufA, exA, alA, alExA keyArena
	var normBuf [256]byte
	var rkBuf [256]byte
	first := true

	for {
		line, tooLong, hasNul, eof, rerr := readLineNoAlloc(br, true)
		if rerr != nil {
			return 0, 0, 0, rerr
		}
		if hasNul {
			return 0, 0, 0, errors.New("请导入纯文本域名规则")
		}
		if len(line) > 0 {
			if first {
				line = bytes.TrimPrefix(line, []byte{0xEF, 0xBB, 0xBF})
				first = false
			}
			trimmed := trimSpaceBytes(line)
			if len(trimmed) > 0 && trimmed[0] != '!' && trimmed[0] != '#' && trimmed[0] != '[' {
				if tooLong {
					skipped++
				} else if n, kind, ok := parseRuleBytes(trimmed, normBuf[:]); !ok {
					skipped++
				} else {
					rn := revKeyBytesInto(rkBuf[:], normBuf[:n])
					switch kind {
					case ruleBlockSuffix:
						sufA.add(rkBuf[:rn])
					case ruleBlockExact:
						exA.add(rkBuf[:rn])
					case ruleAllowSuffix:
						alA.add(rkBuf[:rn])
					case ruleAllowExact:
						alExA.add(rkBuf[:rn])
					}
				}
			}
		} else {
			first = false
		}
		if eof {
			break
		}
	}

	limit := b.maxDomains
	limitErr := func(e error) error {
		if b.singleErr && limit > 0 {
			return singleLimitError(limit)
		}
		return e
	}

	sufFC, err := sufA.buildFrontCoded(true, b.capHintBytes, limit)
	sufA = keyArena{}
	if err != nil {
		return 0, 0, skipped, limitErr(err)
	}
	exFC, err := exA.buildFrontCoded(false, 0, limit)
	exA = keyArena{}
	if err != nil {
		return 0, 0, skipped, limitErr(err)
	}
	// Prune exact entries already covered by this raw list's suffix set so
	// blockCount matches the effective stored rules for this list.
	if exFC.count > 0 && sufFC.count > 0 {
		exFC = pruneExactAgainstSuffix(&exFC, &sufFC)
	}
	alFC, err := alA.buildFrontCoded(true, 0, limit)
	alA = keyArena{}
	if err != nil {
		return 0, 0, skipped, limitErr(err)
	}
	alExFC, err := alExA.buildFrontCoded(false, 0, limit)
	alExA = keyArena{}
	if err != nil {
		return 0, 0, skipped, limitErr(err)
	}
	if alExFC.count > 0 && alFC.count > 0 {
		alExFC = pruneExactAgainstSuffix(&alExFC, &alFC)
	}

	blockCount = sufFC.count + exFC.count
	allowCount = alFC.count + alExFC.count
	b.skipped += skipped

	if limit > 0 && blockCount+allowCount > limit {
		return 0, 0, skipped, limitErr(maxDomainsError(limit))
	}

	if err := b.mergeFrontCoded(&sufFC, &exFC, &alFC, &alExFC); err != nil {
		return 0, 0, skipped, limitErr(err)
	}
	return blockCount, allowCount, skipped, nil
}

func pruneExactAgainstSuffix(exact, suffix *frontCodedList) frontCodedList {
	if exact == nil || exact.count == 0 || suffix == nil || suffix.count == 0 {
		if exact == nil {
			return frontCodedList{}
		}
		return *exact
	}
	fb := newFCBuilder(false, len(exact.data))
	it := newFCIter(exact)
	for it.valid {
		k := it.key()
		if !suffix.matchKeyLCP(k, true) {
			fb.addSortedKey(k)
		}
		it.next()
	}
	return fb.finish()
}

func (b *ImportBuilder) mergeFrontCoded(suf, ex, al, alEx *frontCodedList) error {
	nextSuf, err := mergeFrontCodedLists(&b.blockSuffix, suf, true, b.capHintBytes, b.maxDomains)
	if err != nil {
		return err
	}
	b.blockSuffix = nextSuf

	nextEx, err := mergeFrontCodedLists(&b.blockExact, ex, false, 0, b.maxDomains)
	if err != nil {
		return err
	}
	if nextEx.count > 0 && b.blockSuffix.count > 0 {
		nextEx = pruneExactAgainstSuffix(&nextEx, &b.blockSuffix)
	}
	b.blockExact = nextEx

	nextAl, err := mergeFrontCodedLists(&b.allowSuffix, al, true, 0, b.maxDomains)
	if err != nil {
		return err
	}
	b.allowSuffix = nextAl

	nextAlEx, err := mergeFrontCodedLists(&b.allowExact, alEx, false, 0, b.maxDomains)
	if err != nil {
		return err
	}
	if nextAlEx.count > 0 && b.allowSuffix.count > 0 {
		nextAlEx = pruneExactAgainstSuffix(&nextAlEx, &b.allowSuffix)
	}
	b.allowExact = nextAlEx

	return b.checkTotalLimit()
}

// AddImport merges an existing compact *Import into the builder in O(N+M) via
// zero-alloc sorted iterators.
func (b *ImportBuilder) AddImport(imp *Import) error {
	if imp == nil {
		return nil
	}
	var suf, ex, al, alEx *frontCodedList
	if imp.Block != nil {
		suf = &imp.Block.suffix
		ex = &imp.Block.exact
	}
	if imp.Allow != nil {
		al = &imp.Allow.suffix
		alEx = &imp.Allow.exact
	}
	return b.mergeFrontCoded(suf, ex, al, alEx)
}

// AddNormalized reads a normalized rule stream and merges it into the builder.
// It streams pre-sorted "# zteplus-rev-v1" files directly via 2-way merge with
// zero sorting or maps, and transparently detects and handles legacy v1
// unsorted (":: ", "@@||...^", bare forward-domain) streams for migration.
func (b *ImportBuilder) AddNormalized(r io.Reader) error {
	br := bufio.NewReaderSize(r, 32*1024)
	for {
		line, tooLong, _, eof, err := readLineNoAlloc(br, false)
		if err != nil {
			return err
		}
		if tooLong {
			return errors.New("过滤缓存异常")
		}
		trimmed := trimSpaceBytes(line)
		if len(trimmed) == 0 {
			if eof {
				return nil
			}
			continue
		}
		if bytes.Equal(trimmed, []byte(revFormatHeader)) {
			if eof {
				return nil
			}
			return b.addSortedRevStream(br)
		}
		// Legacy v1 normalized stream (unsorted forward domains).
		return b.addLegacyNormalizedStream(trimmed, eof, br)
	}
}

// addSortedRevStream streams a "# zteplus-rev-v1" reader directly into the
// builder's frontCodedLists via 2-way streaming merge (zero sort, zero map).
func (b *ImportBuilder) addSortedRevStream(br *bufio.Reader) error {
	// Section order in stream is strictly: 0 (block suffix), 1 (block exact),
	// 2 (allow suffix), 3 (allow exact). Each section streams directly into a
	// 2-way merge against the corresponding existing frontCodedList!
	type secTarget struct {
		dst   *frontCodedList
		prune bool
		hint  int
	}
	targets := [4]secTarget{
		{dst: &b.blockSuffix, prune: true, hint: b.capHintBytes},
		{dst: &b.blockExact, prune: false, hint: 0},
		{dst: &b.allowSuffix, prune: true, hint: 0},
		{dst: &b.allowExact, prune: false, hint: 0},
	}

	section := 0
	otherCount := 0
	var out fcBuilder
	var existing fcIter
	started := false
	var prevStream [256]byte
	prevStreamLen := 0
	hasPrevStream := false

	startSection := func(sec int) {
		t := targets[sec]
		otherCount = b.Len() - t.dst.count
		hint := t.hint
		if t.dst.count > 0 && len(t.dst.data) > hint {
			hint = len(t.dst.data) + 32*1024
		}
		out = newFCBuilder(t.prune, hint)
		existing = newFCIter(t.dst)
		started = true
		hasPrevStream = false
		prevStreamLen = 0
	}

	finishSection := func(sec int) error {
		if !started {
			return nil
		}
		for existing.valid {
			out.addSortedKey(existing.key())
			existing.next()
			if b.maxDomains > 0 && otherCount+out.count > b.maxDomains {
				return maxDomainsError(b.maxDomains)
			}
		}
		*targets[sec].dst = out.finish()
		started = false
		return b.checkTotalLimit()
	}

	var keyBuf [256]byte
	for {
		line, tooLong, _, eof, err := readLineNoAlloc(br, false)
		if err != nil {
			return err
		}
		if tooLong {
			return errors.New("过滤缓存异常")
		}
		trimmed := trimSpaceBytes(line)
		if len(trimmed) > 0 {
			if trimmed[0] == '-' {
				nextSec := -1
				switch {
				case bytes.Equal(trimmed, []byte(revExactMarker)):
					nextSec = 1
				case bytes.Equal(trimmed, []byte(revAllowMarker)):
					nextSec = 2
				case bytes.Equal(trimmed, []byte(revAllowExMarker)):
					nextSec = 3
				}
				if nextSec >= 0 {
					if nextSec <= section && (started || nextSec < section) {
						return errors.New("过滤缓存异常")
					}
					if err := finishSection(section); err != nil {
						return err
					}
					section = nextSec
					if eof {
						break
					}
					continue
				}
			}
			kn, ok := parseRevLineInto(keyBuf[:], trimmed)
			if !ok {
				return errors.New("过滤缓存异常")
			}
			k := keyBuf[:kn]
			if !started {
				startSection(section)
			}
			if hasPrevStream && bytes.Compare(prevStream[:prevStreamLen], k) > 0 {
				return errors.New("过滤缓存异常")
			}
			copy(prevStream[:], k)
			prevStreamLen = kn
			hasPrevStream = true

			for existing.valid {
				cmp := bytes.Compare(existing.key(), k)
				if cmp > 0 {
					break
				}
				out.addSortedKey(existing.key())
				existing.next()
				if b.maxDomains > 0 && otherCount+out.count > b.maxDomains {
					return maxDomainsError(b.maxDomains)
				}
				if cmp == 0 {
					k = nil
					break
				}
			}
			if k != nil {
				out.addSortedKey(k)
				if b.maxDomains > 0 && otherCount+out.count > b.maxDomains {
					return maxDomainsError(b.maxDomains)
				}
			}
		}
		if eof {
			break
		}
	}

	if err := finishSection(section); err != nil {
		return err
	}
	if b.blockExact.count > 0 && b.blockSuffix.count > 0 {
		b.blockExact = pruneExactAgainstSuffix(&b.blockExact, &b.blockSuffix)
	}
	if b.allowExact.count > 0 && b.allowSuffix.count > 0 {
		b.allowExact = pruneExactAgainstSuffix(&b.allowExact, &b.allowSuffix)
	}
	return b.checkTotalLimit()
}

func (b *ImportBuilder) addLegacyNormalizedStream(firstLine []byte, firstEOF bool, br *bufio.Reader) error {
	var sufA, exA, alA keyArena
	var normBuf [256]byte
	var rkBuf [256]byte

	addLine := func(line []byte) error {
		if len(line) == 0 {
			return nil
		}
		dest := &sufA
		if bytes.HasPrefix(line, []byte(":: ")) {
			dest = &exA
			line = line[3:]
		} else if bytes.HasPrefix(line, []byte("@@||")) {
			dest = &alA
			line = line[2:]
		}
		n, ok := normalizeDomainBytes(normBuf[:], line)
		if !ok || bytes.IndexByte(normBuf[:n], '.') < 0 {
			return errors.New("过滤缓存异常")
		}
		rn := revKeyBytesInto(rkBuf[:], normBuf[:n])
		dest.add(rkBuf[:rn])
		return nil
	}

	if err := addLine(firstLine); err != nil {
		return err
	}
	if !firstEOF {
		for {
			line, tooLong, _, eof, err := readLineNoAlloc(br, false)
			if err != nil {
				return err
			}
			if tooLong {
				return errors.New("过滤缓存异常")
			}
			if err := addLine(trimSpaceBytes(line)); err != nil {
				return err
			}
			if eof {
				break
			}
		}
	}

	sufFC, err := sufA.buildFrontCoded(true, b.capHintBytes, b.maxDomains)
	sufA = keyArena{}
	if err != nil {
		return err
	}
	exFC, err := exA.buildFrontCoded(false, 0, b.maxDomains)
	exA = keyArena{}
	if err != nil {
		return err
	}
	alFC, err := alA.buildFrontCoded(true, 0, b.maxDomains)
	alA = keyArena{}
	if err != nil {
		return err
	}
	return b.mergeFrontCoded(&sufFC, &exFC, &alFC, nil)
}

// Build finalizes and returns the immutable zero-pointer *Import.
func (b *ImportBuilder) Build() (*Import, error) {
	if err := b.checkTotalLimit(); err != nil {
		return nil, err
	}
	if b.blockExact.count > 0 && b.blockSuffix.count > 0 {
		b.blockExact = pruneExactAgainstSuffix(&b.blockExact, &b.blockSuffix)
	}
	if b.allowExact.count > 0 && b.allowSuffix.count > 0 {
		b.allowExact = pruneExactAgainstSuffix(&b.allowExact, &b.allowSuffix)
	}
	return &Import{
		Block: &CompactSet{
			suffix: b.blockSuffix,
			exact:  b.blockExact,
		},
		Allow: &CompactSet{
			suffix: b.allowSuffix,
			exact:  b.allowExact,
		},
		Skipped: b.skipped,
	}, nil
}

// --- K-way streaming merge helper for callers holding open sorted readers ---

type revStreamCursor struct {
	br      *bufio.Reader
	section uint8
	key     []byte
	hasKey  bool
	eof     bool
	err     error
}

func openRevStreamCursor(r io.Reader) (*revStreamCursor, bool, error) {
	br := bufio.NewReaderSize(r, 16*1024)
	for {
		line, tooLong, _, eof, err := readLineNoAlloc(br, false)
		if err != nil {
			return nil, false, err
		}
		if tooLong {
			return nil, false, errors.New("过滤缓存异常")
		}
		trimmed := trimSpaceBytes(line)
		if len(trimmed) == 0 {
			if eof {
				return &revStreamCursor{eof: true}, true, nil
			}
			continue
		}
		if !bytes.Equal(trimmed, []byte(revFormatHeader)) {
			return nil, false, nil
		}
		c := &revStreamCursor{br: br}
		if eof {
			c.eof = true
		} else {
			c.advance()
		}
		return c, true, c.err
	}
}

func (c *revStreamCursor) advance() {
	var keyBuf [256]byte
	for {
		line, tooLong, _, eof, err := readLineNoAlloc(c.br, false)
		if err != nil {
			c.err = err
			c.eof = true
			return
		}
		if tooLong {
			c.err = errors.New("过滤缓存异常")
			c.eof = true
			return
		}
		trimmed := trimSpaceBytes(line)
		if len(trimmed) > 0 {
			if trimmed[0] == '-' {
				switch {
				case bytes.Equal(trimmed, []byte(revExactMarker)):
					if c.section >= 1 {
						c.err = errors.New("过滤缓存异常")
						c.eof = true
						return
					}
					c.section = 1
					c.hasKey = false
					if eof {
						c.eof = true
						return
					}
					continue
				case bytes.Equal(trimmed, []byte(revAllowMarker)):
					if c.section >= 2 {
						c.err = errors.New("过滤缓存异常")
						c.eof = true
						return
					}
					c.section = 2
					c.hasKey = false
					if eof {
						c.eof = true
						return
					}
					continue
				case bytes.Equal(trimmed, []byte(revAllowExMarker)):
					if c.section >= 3 {
						c.err = errors.New("过滤缓存异常")
						c.eof = true
						return
					}
					c.section = 3
					c.hasKey = false
					if eof {
						c.eof = true
						return
					}
					continue
				}
			}
			kn, ok := parseRevLineInto(keyBuf[:], trimmed)
			if !ok {
				c.err = errors.New("过滤缓存异常")
				c.eof = true
				return
			}
			if c.hasKey && bytes.Compare(c.key, keyBuf[:kn]) > 0 {
				c.err = errors.New("过滤缓存异常")
				c.eof = true
				return
			}
			c.key = append(c.key[:0], keyBuf[:kn]...)
			c.hasKey = true
			return
		}
		if eof {
			c.eof = true
			return
		}
	}
}

type revCursorHeap []*revStreamCursor

func (h revCursorHeap) Len() int { return len(h) }
func (h revCursorHeap) Less(i, j int) bool {
	if h[i].section != h[j].section {
		return h[i].section < h[j].section
	}
	return bytes.Compare(h[i].key, h[j].key) < 0
}
func (h revCursorHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *revCursorHeap) Push(x any)   { *h = append(*h, x.(*revStreamCursor)) }
func (h *revCursorHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// MergeNormalizedReaders performs a true single-pass K-way streaming merge over
// pre-sorted "# zteplus-rev-v1" readers directly into a single compact *Import.
// If any reader uses the legacy v1 unsorted format, that reader is seamlessly
// folded via ImportBuilder.
func MergeNormalizedReaders(readers []io.Reader, maxDomains int, capHintBytes int) (*Import, error) {
	if len(readers) == 0 {
		return NewImportBuilder(maxDomains).Build()
	}
	h := make(revCursorHeap, 0, len(readers))
	var legacy *ImportBuilder
	for _, r := range readers {
		br := bufio.NewReaderSize(r, 16*1024)
		peek, _ := br.Peek(len(revFormatHeader) + 2)
		if len(peek) == 0 {
			continue
		}
		trimmedPeek := trimSpaceBytes(peek)
		if bytes.HasPrefix(trimmedPeek, []byte(revFormatHeader)) {
			c, isRev, err := openRevStreamCursor(br)
			if err != nil {
				return nil, err
			}
			if isRev {
				if !c.eof {
					h = append(h, c)
				}
				continue
			}
		}
		if legacy == nil {
			legacy = NewImportBuilder(maxDomains)
		}
		if err := legacy.AddNormalized(br); err != nil {
			return nil, err
		}
	}
	heap.Init(&h)

	sufB := newFCBuilder(true, capHintBytes)
	exB := newFCBuilder(false, 0)
	alB := newFCBuilder(true, 0)
	alExB := newFCBuilder(false, 0)
	var sufFinished frontCodedList
	sufDone := false
	var alFinished frontCodedList
	alDone := false

	for len(h) > 0 {
		top := h[0]
		switch top.section {
		case 0:
			sufB.addSortedKey(top.key)
		case 1:
			if !sufDone {
				sufFinished = sufB.finish()
				sufDone = true
			}
			if !sufFinished.matchKeyLCP(top.key, true) {
				exB.addSortedKey(top.key)
			}
		case 2:
			if !sufDone {
				sufFinished = sufB.finish()
				sufDone = true
			}
			alB.addSortedKey(top.key)
		case 3:
			if !sufDone {
				sufFinished = sufB.finish()
				sufDone = true
			}
			if !alDone {
				alFinished = alB.finish()
				alDone = true
			}
			if !alFinished.matchKeyLCP(top.key, true) {
				alExB.addSortedKey(top.key)
			}
		}
		sufCount := sufB.count
		if sufDone {
			sufCount = sufFinished.count
		}
		alCount := alB.count
		if alDone {
			alCount = alFinished.count
		}
		if maxDomains > 0 && sufCount+exB.count+alCount+alExB.count > maxDomains {
			return nil, maxDomainsError(maxDomains)
		}
		top.advance()
		if top.err != nil {
			return nil, top.err
		}
		if top.eof {
			heap.Pop(&h)
		} else {
			heap.Fix(&h, 0)
		}
	}
	if !sufDone {
		sufFinished = sufB.finish()
	}
	if !alDone {
		alFinished = alB.finish()
	}
	imp := &Import{
		Block: &CompactSet{suffix: sufFinished, exact: exB.finish()},
		Allow: &CompactSet{suffix: alFinished, exact: alExB.finish()},
	}
	if maxDomains > 0 && imp.TotalLen() > maxDomains {
		return nil, maxDomainsError(maxDomains)
	}
	if legacy == nil {
		return imp, nil
	}
	if err := legacy.AddImport(imp); err != nil {
		return nil, err
	}
	return legacy.Build()
}

// MatchNormalizedRules streams a single normalized rule list (supporting both
// "# zteplus-rev-v1" with early exit and legacy v1 format) and reports whether
// normalizedDomain is matched by a block rule and/or an allow exception, using
// zero persistent RAM.
func MatchNormalizedRules(r io.Reader, normalizedDomain string) (blocked, allowed bool, err error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(normalizedDomain)), ".")
	if domain == "" || len(domain) > 253 {
		return false, false, nil
	}
	var rkBuf [256]byte
	rn := revKeyInto(rkBuf[:], domain)
	rk := rkBuf[:rn]

	br := bufio.NewReaderSize(r, 16*1024)
	var firstLine []byte
	var firstEOF bool
	for {
		line, tooLong, _, eof, rerr := readLineNoAlloc(br, false)
		if rerr != nil {
			return false, false, rerr
		}
		if tooLong {
			return false, false, errors.New("过滤缓存异常")
		}
		trimmed := trimSpaceBytes(line)
		if len(trimmed) == 0 {
			if eof {
				return false, false, nil
			}
			continue
		}
		firstLine = trimmed
		firstEOF = eof
		break
	}

	if bytes.Equal(firstLine, []byte(revFormatHeader)) {
		if firstEOF {
			return false, false, nil
		}
		section := uint8(0) // 0=block_suffix, 1=block_exact, 2=allow_suffix, 3=allow_exact
		pastSection := false
		var keyBuf [256]byte
		for {
			line, tooLong, _, eof, rerr := readLineNoAlloc(br, false)
			if rerr != nil {
				return false, false, rerr
			}
			if tooLong {
				return false, false, errors.New("过滤缓存异常")
			}
			trimmed := trimSpaceBytes(line)
			if len(trimmed) > 0 {
				if trimmed[0] == '-' {
					switch {
					case bytes.Equal(trimmed, []byte(revExactMarker)):
						section = 1
						pastSection = blocked
						if eof {
							return blocked, allowed, nil
						}
						continue
					case bytes.Equal(trimmed, []byte(revAllowMarker)):
						section = 2
						pastSection = false
						if eof {
							return blocked, allowed, nil
						}
						continue
					case bytes.Equal(trimmed, []byte(revAllowExMarker)):
						section = 3
						pastSection = allowed
						if eof {
							return blocked, allowed, nil
						}
						continue
					}
				}
				if !pastSection {
					kn, ok := parseRevLineInto(keyBuf[:], trimmed)
					if !ok {
						return false, false, errors.New("过滤缓存异常")
					}
					k := keyBuf[:kn]
					switch section {
					case 0:
						if isLabelPrefix(k, rk) {
							blocked = true
							pastSection = true
						} else if bytes.Compare(k, rk) > 0 {
							pastSection = true
						}
					case 1:
						cmp := bytes.Compare(k, rk)
						if cmp == 0 {
							blocked = true
							pastSection = true
						} else if cmp > 0 {
							pastSection = true
						}
					case 2:
						if isLabelPrefix(k, rk) {
							allowed = true
							return blocked, allowed, nil
						}
						if bytes.Compare(k, rk) > 0 {
							pastSection = true
						}
					case 3:
						cmp := bytes.Compare(k, rk)
						if cmp == 0 {
							allowed = true
							return blocked, allowed, nil
						}
						if cmp > 0 {
							return blocked, allowed, nil
						}
					}
				}
			}
			if eof {
				return blocked, allowed, nil
			}
		}
	}

	// Legacy v1 unsorted format: ":: exact", "@@||allow^", or "suffix".
	var normBuf [256]byte
	var keyBuf [256]byte
	checkLegacy := func(line []byte) error {
		if len(line) == 0 {
			return nil
		}
		isExact := false
		isAllow := false
		if bytes.HasPrefix(line, []byte(":: ")) {
			isExact = true
			line = line[3:]
		} else if bytes.HasPrefix(line, []byte("@@||")) {
			isAllow = true
			line = line[2:]
		}
		n, ok := normalizeDomainBytes(normBuf[:], line)
		if !ok || bytes.IndexByte(normBuf[:n], '.') < 0 {
			return errors.New("过滤缓存异常")
		}
		kn := revKeyBytesInto(keyBuf[:], normBuf[:n])
		k := keyBuf[:kn]
		switch {
		case isAllow:
			if isLabelPrefix(k, rk) {
				allowed = true
			}
		case isExact:
			if bytes.Equal(k, rk) {
				blocked = true
			}
		default:
			if isLabelPrefix(k, rk) {
				blocked = true
			}
		}
		return nil
	}
	if err := checkLegacy(firstLine); err != nil {
		return false, false, err
	}
	if firstEOF {
		return blocked, allowed, nil
	}
	for {
		line, tooLong, _, eof, rerr := readLineNoAlloc(br, false)
		if rerr != nil {
			return false, false, rerr
		}
		if tooLong {
			return false, false, errors.New("过滤缓存异常")
		}
		if err := checkLegacy(trimSpaceBytes(line)); err != nil {
			return false, false, err
		}
		if blocked && allowed {
			return true, true, nil
		}
		if eof {
			return blocked, allowed, nil
		}
	}
}
