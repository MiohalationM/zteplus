package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// Minimal pure-Go RFC 1952 (gzip) + RFC 1951 (DEFLATE inflate-only) decoder.
// Avoids linking compress/gzip + compress/flate (compressor+decompressor+hash/crc32)
// to stay comfortably under the armv5 .xz flash budget.

const (
	deflateWindowBytes = 32768
	deflateFlushBytes  = 65536
	maxGzipHeaderSkip  = 64 << 10
)

var (
	lenBase  = [29]uint16{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lenExtra = [29]uint8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	dstBase  = [30]uint16{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	dstExtra = [30]uint8{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	clOrder  = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

	crc32Tab  [256]uint32
	crc32Once sync.Once
)

func initCRC32() {
	for i := uint32(0); i < 256; i++ {
		c := i
		for j := 0; j < 8; j++ {
			if c&1 != 0 {
				c = (c >> 1) ^ 0xedb88320
			} else {
				c >>= 1
			}
		}
		crc32Tab[i] = c
	}
}

func crc32Update(crc uint32, data []byte) uint32 {
	crc32Once.Do(initCRC32)
	for _, b := range data {
		crc = crc32Tab[byte(crc)^b] ^ (crc >> 8)
	}
	return crc
}

type bitReader struct {
	r    io.Reader
	data []byte
	pos  int
	buf  uint32
	nb   uint8
	eof  bool
}

func (b *bitReader) nextByte() (byte, bool) {
	if b.pos < len(b.data) {
		v := b.data[b.pos]
		b.pos++
		return v, true
	}
	if b.r == nil || b.eof {
		return 0, false
	}
	if cap(b.data) < 4096 {
		b.data = make([]byte, 4096)
	} else {
		b.data = b.data[:4096]
	}
	for {
		n, err := b.r.Read(b.data)
		if n > 0 {
			b.data = b.data[:n]
			b.pos = 1
			return b.data[0], true
		}
		if err != nil {
			b.eof = true
			return 0, false
		}
	}
}

func (b *bitReader) need(n uint8) bool {
	for b.nb < n {
		v, ok := b.nextByte()
		if !ok {
			return false
		}
		b.buf |= uint32(v) << b.nb
		b.nb += 8
	}
	return true
}

func (b *bitReader) bits(n uint8) (uint32, bool) {
	if n == 0 {
		return 0, true
	}
	if !b.need(n) {
		return 0, false
	}
	v := b.buf & ((1 << n) - 1)
	b.buf >>= n
	b.nb -= n
	return v, true
}

func (b *bitReader) align() {
	rem := b.nb & 7
	b.buf >>= rem
	b.nb -= rem
}

func (b *bitReader) readBytes(out []byte) bool {
	b.align()
	for i := range out {
		if b.nb >= 8 {
			out[i] = byte(b.buf)
			b.buf >>= 8
			b.nb -= 8
		} else {
			v, ok := b.nextByte()
			if !ok {
				return false
			}
			out[i] = v
		}
	}
	return true
}

type huffTable struct {
	counts  [16]int
	symbols []uint16
}

func buildHuff(lengths []uint8) (huffTable, error) {
	var t huffTable
	for _, l := range lengths {
		if l > 15 {
			return t, errors.New("huffman code too long")
		}
		if l > 0 {
			t.counts[l]++
		}
	}
	var offs [16]int
	left := 1
	for i := 1; i <= 15; i++ {
		left <<= 1
		left -= t.counts[i]
		if left < 0 {
			return t, errors.New("oversubscribed huffman tree")
		}
		if i < 15 {
			offs[i+1] = offs[i] + t.counts[i]
		}
	}
	t.symbols = make([]uint16, offs[15]+t.counts[15])
	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = uint16(sym)
			offs[l]++
		}
	}
	return t, nil
}

func (t *huffTable) decode(br *bitReader) (uint16, error) {
	code, first, idx := 0, 0, 0
	for l := 1; l <= 15; l++ {
		bit, ok := br.bits(1)
		if !ok {
			return 0, errors.New("unexpected EOF in huffman")
		}
		code |= int(bit)
		cnt := t.counts[l]
		if code-cnt < first {
			return t.symbols[idx+code-first], nil
		}
		idx += cnt
		first = (first + cnt) << 1
		code <<= 1
	}
	return 0, errors.New("invalid huffman code")
}

func gunzipBytes(src []byte, maxOut int) ([]byte, error) {
	if len(src) < 18 {
		return nil, errors.New("invalid gzip header")
	}
	var out bytes.Buffer
	if _, err := gunzipStream(bytes.NewReader(src), &out, maxOut); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// gunzipStream decompresses a gzip stream to w using at most ~64 KiB of window memory.
func gunzipStream(r io.Reader, w io.Writer, maxOut int) (int, error) {
	br := bitReader{r: r}
	var hdr [10]byte
	if !br.readBytes(hdr[:]) || hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 8 {
		return 0, errors.New("invalid gzip header")
	}
	flg := hdr[3]
	if flg&4 != 0 { // FEXTRA
		var xb [2]byte
		if !br.readBytes(xb[:]) {
			return 0, errors.New("truncated gzip extra")
		}
		xlen := int(binary.LittleEndian.Uint16(xb[:]))
		for i := 0; i < xlen; i++ {
			if _, ok := br.nextByte(); !ok {
				return 0, errors.New("truncated gzip extra data")
			}
		}
	}
	if flg&8 != 0 { // FNAME
		if !skipCString(&br, maxGzipHeaderSkip) {
			return 0, errors.New("truncated gzip fname")
		}
	}
	if flg&16 != 0 { // FCOMMENT
		if !skipCString(&br, maxGzipHeaderSkip) {
			return 0, errors.New("truncated gzip fcomment")
		}
	}
	if flg&2 != 0 { // FHCRC
		var hb [2]byte
		if !br.readBytes(hb[:]) {
			return 0, errors.New("truncated gzip header")
		}
	}

	out := make([]byte, 0, 4096)
	total := 0
	crc := uint32(0xffffffff)
	flush := func(buf []byte, keep int) ([]byte, error) {
		if len(buf) <= keep {
			return buf, nil
		}
		n := len(buf) - keep
		crc = crc32Update(crc, buf[:n])
		if _, err := w.Write(buf[:n]); err != nil {
			return buf, err
		}
		if keep > 0 {
			copy(buf, buf[n:])
		}
		return buf[:keep], nil
	}

	for {
		bfinal, ok := br.bits(1)
		if !ok {
			return 0, errors.New("truncated deflate block")
		}
		btype, ok := br.bits(2)
		if !ok {
			return 0, errors.New("truncated deflate type")
		}
		switch btype {
		case 0:
			var sh [4]byte
			if !br.readBytes(sh[:]) {
				return 0, errors.New("truncated stored block")
			}
			n := int(binary.LittleEndian.Uint16(sh[0:2]))
			nlen := int(binary.LittleEndian.Uint16(sh[2:4]))
			if n != (^nlen & 0xffff) {
				return 0, errors.New("bad stored length")
			}
			if total+n > maxOut {
				return 0, errors.New("gzip output exceeds limit")
			}
			rem := n
			for rem > 0 {
				step := rem
				if step > 4096 {
					step = 4096
				}
				start := len(out)
				out = append(out, make([]byte, step)...)
				if !br.readBytes(out[start:]) {
					return 0, errors.New("truncated stored data")
				}
				total += step
				rem -= step
				if len(out) >= deflateFlushBytes {
					var ferr error
					out, ferr = flush(out, deflateWindowBytes)
					if ferr != nil {
						return 0, ferr
					}
				}
			}
		case 1, 2:
			var litLen, distT huffTable
			var err error
			if btype == 1 {
				var ll [288]uint8
				for i := 0; i <= 143; i++ {
					ll[i] = 8
				}
				for i := 144; i <= 255; i++ {
					ll[i] = 9
				}
				for i := 256; i <= 279; i++ {
					ll[i] = 7
				}
				for i := 280; i <= 287; i++ {
					ll[i] = 8
				}
				var dl [32]uint8
				for i := range dl {
					dl[i] = 5
				}
				litLen, err = buildHuff(ll[:])
				if err == nil {
					distT, err = buildHuff(dl[:])
				}
			} else {
				litLen, distT, err = readDynTables(&br)
			}
			if err != nil {
				return 0, err
			}
			out, total, err = decodeBlock(&br, &litLen, &distT, out, total, maxOut, flush)
			if err != nil {
				return 0, err
			}
		default:
			return 0, errors.New("invalid deflate block type")
		}
		if bfinal != 0 {
			break
		}
	}
	var trl [8]byte
	if !br.readBytes(trl[:]) {
		return 0, errors.New("truncated gzip trailer")
	}
	var ferr error
	out, ferr = flush(out, 0)
	if ferr != nil {
		return 0, ferr
	}
	wantCRC := binary.LittleEndian.Uint32(trl[0:4])
	wantSize := binary.LittleEndian.Uint32(trl[4:8])
	if ^crc != wantCRC {
		return 0, errors.New("gzip crc32 mismatch")
	}
	if uint32(total) != wantSize {
		return 0, errors.New("gzip size mismatch")
	}
	return total, nil
}

func skipCString(br *bitReader, limit int) bool {
	for i := 0; i < limit; i++ {
		v, ok := br.nextByte()
		if !ok {
			return false
		}
		if v == 0 {
			return true
		}
	}
	return false
}

func readDynTables(br *bitReader) (huffTable, huffTable, error) {
	hlitV, ok1 := br.bits(5)
	hdistV, ok2 := br.bits(5)
	hclenV, ok3 := br.bits(4)
	if !ok1 || !ok2 || !ok3 {
		return huffTable{}, huffTable{}, errors.New("truncated dynamic header")
	}
	hlit, hdist, hclen := int(hlitV)+257, int(hdistV)+1, int(hclenV)+4
	if hlit > 286 || hdist > 30 {
		return huffTable{}, huffTable{}, errors.New("invalid dynamic counts")
	}
	var clLens [19]uint8
	for i := 0; i < hclen; i++ {
		v, ok := br.bits(3)
		if !ok {
			return huffTable{}, huffTable{}, errors.New("truncated codelen")
		}
		clLens[clOrder[i]] = uint8(v)
	}
	clTab, err := buildHuff(clLens[:])
	if err != nil {
		return huffTable{}, huffTable{}, err
	}
	total := hlit + hdist
	lens := make([]uint8, total)
	for i := 0; i < total; {
		sym, err := clTab.decode(br)
		if err != nil {
			return huffTable{}, huffTable{}, err
		}
		switch {
		case sym < 16:
			lens[i] = uint8(sym)
			i++
		case sym == 16:
			if i == 0 {
				return huffTable{}, huffTable{}, errors.New("bad repeat")
			}
			rep, ok := br.bits(2)
			if !ok {
				return huffTable{}, huffTable{}, errors.New("truncated repeat")
			}
			run := int(rep) + 3
			if i+run > total {
				return huffTable{}, huffTable{}, errors.New("repeat overflow")
			}
			prev := lens[i-1]
			for j := 0; j < run; j++ {
				lens[i] = prev
				i++
			}
		case sym == 17:
			rep, ok := br.bits(3)
			if !ok {
				return huffTable{}, huffTable{}, errors.New("truncated repeat")
			}
			run := int(rep) + 3
			if i+run > total {
				return huffTable{}, huffTable{}, errors.New("repeat overflow")
			}
			i += run
		case sym == 18:
			rep, ok := br.bits(7)
			if !ok {
				return huffTable{}, huffTable{}, errors.New("truncated repeat")
			}
			run := int(rep) + 11
			if i+run > total {
				return huffTable{}, huffTable{}, errors.New("repeat overflow")
			}
			i += run
		}
	}
	ll, err := buildHuff(lens[:hlit])
	if err != nil {
		return huffTable{}, huffTable{}, err
	}
	dt, err := buildHuff(lens[hlit:])
	return ll, dt, err
}

func decodeBlock(br *bitReader, ll, dt *huffTable, out []byte, total, maxOut int, flush func([]byte, int) ([]byte, error)) ([]byte, int, error) {
	for {
		sym, err := ll.decode(br)
		if err != nil {
			return out, total, err
		}
		if sym < 256 {
			if total >= maxOut {
				return out, total, errors.New("gzip output exceeds limit")
			}
			out = append(out, byte(sym))
			total++
			if len(out) >= deflateFlushBytes {
				out, err = flush(out, deflateWindowBytes)
				if err != nil {
					return out, total, err
				}
			}
			continue
		}
		if sym == 256 {
			return out, total, nil
		}
		lidx := int(sym) - 257
		if lidx < 0 || lidx >= len(lenBase) {
			return out, total, errors.New("invalid length symbol")
		}
		extra, ok := br.bits(lenExtra[lidx])
		if !ok {
			return out, total, errors.New("truncated length extra")
		}
		length := int(lenBase[lidx]) + int(extra)
		dsym, err := dt.decode(br)
		if err != nil {
			return out, total, err
		}
		if int(dsym) >= len(dstBase) {
			return out, total, errors.New("invalid distance symbol")
		}
		dextra, ok := br.bits(dstExtra[dsym])
		if !ok {
			return out, total, errors.New("truncated dist extra")
		}
		dist := int(dstBase[dsym]) + int(dextra)
		if dist <= 0 || dist > len(out) {
			return out, total, errors.New("invalid back reference")
		}
		if total+length > maxOut {
			return out, total, errors.New("gzip output exceeds limit")
		}
		for i := 0; i < length; i++ {
			out = append(out, out[len(out)-dist])
		}
		total += length
		if len(out) >= deflateFlushBytes {
			out, err = flush(out, deflateWindowBytes)
			if err != nil {
				return out, total, err
			}
		}
	}
}
