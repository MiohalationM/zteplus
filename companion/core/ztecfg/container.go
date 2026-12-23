// Package ztecfg implements the ZTE Type-4 `config.bin` container used by the
// 4B8+ stock firmware (BE5100 / ZXSLC SR7100 and siblings).
//
// Wire format (byte-exact, mirrors tools/zte_cfg.py):
//
//	0..60    outer payload header: 15x uint32 BE (magic 0x01020304, type=4, ...)
//	60..72   3x uint32 BE: plain_size, cipher_size, more(=0)
//	72..     AES-256-CBC ciphertext, key=sha256(KEY_STR), iv=sha256(IV_STR)[:16]
//
// The decrypted plaintext is:
//
//	0..24    6x uint32 BE (magic, 0, xml_size, cumulative, chunk_size, crc32)
//	24..28   crc32 of the first 24 bytes
//	28..60   32 bytes of zero padding
//	60..     12-byte chunk headers + zlib streams; the last chunk flags 0
//
// # IMPORTANT — re-encode fidelity
//
// The stock encoder is zlib level 9. Go's compress/flate is not bit-identical to
// zlib for arbitrary input, so Encode() produces a *valid but not necessarily
// byte-identical* container. Use EncodeLike(), which reuses the original
// compressed frames for every unchanged chunk and only recompresses the chunks
// whose plaintext actually changed. That keeps untouched configs byte-identical
// and keeps the edited config as close to stock as possible.
package ztecfg

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Magic is the container signature at the head of every Type-4 file.
	Magic uint32 = 0x01020304
	// Type4 is the only supported container type.
	Type4 uint32 = 4
	// OuterHeaderLen is the fixed outer header size in bytes.
	OuterHeaderLen = 72
	// InnerHeaderLen is the fixed inner (decrypted) header size in bytes.
	InnerHeaderLen = 60

	// MaxXML is an independent absolute ceiling for the decompressed XML.
	// Header size fields are attacker-controlled in a restored backup, so they
	// are never trusted on their own.
	MaxXML = 16 * 1024 * 1024
	// MaxContainer bounds the accepted ciphertext size.
	MaxContainer = 64 * 1024 * 1024
)

var (
	// ErrNotType4 reports a blob that is not a raw Type-4 container.
	ErrNotType4 = errors.New("ztecfg: not a raw Type-4 container")
	// ErrTruncated reports a container whose declared sizes disagree with len.
	ErrTruncated = errors.New("ztecfg: truncated or over-long container")
	// ErrNoKey reports that no candidate key could open the container.
	ErrNoKey = errors.New("ztecfg: no candidate key matched; add the model key to the profile registry")
	// ErrCorrupt reports a structural failure inside the container.
	ErrCorrupt = errors.New("ztecfg: corrupt container")
)

// KeyPair is one model-wide key/iv string pair. These are public format
// constants published upstream (mkst/zte-config-utility), not device secrets.
type KeyPair struct {
	Key string
	IV  string
}

// Container is a decoded Type-4 config: the XML plus everything needed to
// re-encode it with maximum fidelity.
type Container struct {
	// XML is the decompressed configuration document.
	XML []byte
	// ChunkSize is the plaintext chunk size declared by the header.
	ChunkSize uint32
	// PlainSize is the unpadded plaintext length recorded in the outer header.
	PlainSize uint32
	// Key and IV are the candidate strings that opened this container.
	Key string
	IV  string

	// Blob is the exact source container bytes.
	Blob []byte

	// raw holds the decompressed bytes of each chunk (same split as raws).
	raws [][]byte
	// frames holds the compressed zlib stream of each chunk.
	frames [][]byte
}

// SplitHeader parses and validates the outer container header.
func SplitHeader(blob []byte) (plainSize, cipherSize uint32, cipher []byte, err error) {
	if len(blob) < OuterHeaderLen {
		return 0, 0, nil, fmt.Errorf("%w: %d bytes", ErrTruncated, len(blob))
	}
	if len(blob) > MaxContainer {
		return 0, 0, nil, fmt.Errorf("%w: %d bytes exceeds the %d byte ceiling", ErrCorrupt, len(blob), MaxContainer)
	}
	if binary.BigEndian.Uint32(blob[0:4]) != Magic || binary.BigEndian.Uint32(blob[4:8]) != Type4 {
		return 0, 0, nil, ErrNotType4
	}
	plainSize = binary.BigEndian.Uint32(blob[60:64])
	cipherSize = binary.BigEndian.Uint32(blob[64:68])
	more := binary.BigEndian.Uint32(blob[68:72])
	if more != 0 || cipherSize%aes.BlockSize != 0 {
		return 0, 0, nil, fmt.Errorf("%w: unexpected segment layout (more=%d cipher=%d)", ErrCorrupt, more, cipherSize)
	}
	if uint64(len(blob)) != uint64(OuterHeaderLen)+uint64(cipherSize) {
		return 0, 0, nil, fmt.Errorf("%w: header says %d cipher bytes, blob has %d", ErrTruncated, cipherSize, len(blob)-OuterHeaderLen)
	}
	if plainSize > uint32(MaxXML)+InnerHeaderLen {
		return 0, 0, nil, fmt.Errorf("%w: plain size %d above ceiling", ErrCorrupt, plainSize)
	}
	return plainSize, cipherSize, blob[OuterHeaderLen:], nil
}

func deriveKey(keyStr, ivStr string) (key, iv []byte) {
	k := sha256.Sum256([]byte(keyStr))
	i := sha256.Sum256([]byte(ivStr))
	return k[:], i[:16]
}

func newCBC(keyStr, ivStr string) (cipher.BlockMode, cipher.BlockMode, error) {
	key, iv := deriveKey(keyStr, ivStr)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	return cipher.NewCBCDecrypter(block, iv), cipher.NewCBCEncrypter(block, iv), nil
}

// FirstBlockOK is the cheap key test: decrypt only the first AES block and look
// for the inner magic plus the zero type word.
func FirstBlockOK(blob []byte, kp KeyPair) bool {
	_, _, ciphertext, err := SplitHeader(blob)
	if err != nil || len(ciphertext) < aes.BlockSize {
		return false
	}
	dec, _, err := newCBC(kp.Key, kp.IV)
	if err != nil {
		return false
	}
	out := make([]byte, aes.BlockSize)
	dec.CryptBlocks(out, ciphertext[:aes.BlockSize])
	return binary.BigEndian.Uint32(out[0:4]) == Magic && binary.BigEndian.Uint32(out[4:8]) == 0
}

// DiscoverKey returns the first candidate key that opens the container.
// Candidates come from DefaultProfiles() in registry order.
func DiscoverKey(blob []byte) (KeyPair, error) {
	if _, _, _, err := SplitHeader(blob); err != nil {
		return KeyPair{}, err
	}
	for _, kp := range CandidateKeys() {
		if FirstBlockOK(blob, kp) {
			return kp, nil
		}
	}
	return KeyPair{}, ErrNoKey
}

// Decode decrypts and decompresses a container, validating every CRC and bound.
func Decode(blob []byte, kp KeyPair) (*Container, error) {
	plainSize, _, ciphertext, err := SplitHeader(blob)
	if err != nil {
		return nil, err
	}
	dec, _, err := newCBC(kp.Key, kp.IV)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	dec.CryptBlocks(plain, ciphertext)
	if uint64(plainSize) > uint64(len(plain)) {
		return nil, fmt.Errorf("%w: plain size %d exceeds decrypted length %d", ErrCorrupt, plainSize, len(plain))
	}
	plain = plain[:plainSize]

	xml, chunkSize, raws, frames, err := decompress(plain)
	if err != nil {
		return nil, err
	}
	return &Container{
		XML:       xml,
		ChunkSize: chunkSize,
		PlainSize: plainSize,
		Key:       kp.Key,
		IV:        kp.IV,
		Blob:      append([]byte(nil), blob...),
		raws:      raws,
		frames:    frames,
	}, nil
}

// DecodeAuto discovers the key and decodes in one step.
func DecodeAuto(blob []byte) (*Container, error) {
	kp, err := DiscoverKey(blob)
	if err != nil {
		return nil, err
	}
	return Decode(blob, kp)
}

func decompress(plain []byte) (xml []byte, chunkSize uint32, raws, frames [][]byte, err error) {
	if len(plain) < InnerHeaderLen {
		return nil, 0, nil, nil, fmt.Errorf("%w: plaintext shorter than the inner header", ErrTruncated)
	}
	if binary.BigEndian.Uint32(plain[0:4]) != Magic || binary.BigEndian.Uint32(plain[4:8]) != 0 {
		return nil, 0, nil, nil, fmt.Errorf("%w: bad inner header magic/type", ErrCorrupt)
	}
	if crc32Sum(plain[:24]) != binary.BigEndian.Uint32(plain[24:28]) {
		return nil, 0, nil, nil, fmt.Errorf("%w: inner header crc mismatch", ErrCorrupt)
	}
	xmlSize := binary.BigEndian.Uint32(plain[8:12])
	chunkSize = binary.BigEndian.Uint32(plain[16:20])
	wantPayloadCRC := binary.BigEndian.Uint32(plain[20:24])
	if xmlSize > MaxXML {
		return nil, 0, nil, nil, fmt.Errorf("%w: declared xml size %d exceeds the %d byte ceiling", ErrCorrupt, xmlSize, MaxXML)
	}
	if chunkSize == 0 || chunkSize > MaxXML {
		return nil, 0, nil, nil, fmt.Errorf("%w: bad chunk length %d", ErrCorrupt, chunkSize)
	}

	position := InnerHeaderLen
	total := uint32(0)
	var crc uint32
	for {
		if position+12 > len(plain) {
			return nil, 0, nil, nil, fmt.Errorf("%w: truncated chunk header at %d", ErrTruncated, position)
		}
		size := binary.BigEndian.Uint32(plain[position : position+4])
		compSize := binary.BigEndian.Uint32(plain[position+4 : position+8])
		following := binary.BigEndian.Uint32(plain[position+8 : position+12])
		position += 12
		if size == 0 || size > chunkSize {
			return nil, 0, nil, nil, fmt.Errorf("%w: bad chunk length %d", ErrCorrupt, size)
		}
		if uint64(compSize) > uint64(len(plain)-position) {
			return nil, 0, nil, nil, fmt.Errorf("%w: truncated chunk payload", ErrTruncated)
		}
		frame := plain[position : position+int(compSize)]
		position += int(compSize)

		raw, err := inflateExact(frame, size, MaxXML-total)
		if err != nil {
			return nil, 0, nil, nil, err
		}
		total += size
		if total > MaxXML {
			return nil, 0, nil, nil, fmt.Errorf("%w: decompressed xml exceeds the %d byte ceiling", ErrCorrupt, MaxXML)
		}
		raws = append(raws, raw)
		frames = append(frames, frame)
		crc = crc32Update(crc, frame)
		if following == 0 {
			break
		}
	}
	if position != len(plain) {
		return nil, 0, nil, nil, fmt.Errorf("%w: %d trailing bytes in container", ErrCorrupt, len(plain)-position)
	}
	out := make([]byte, 0, total)
	for _, raw := range raws {
		out = append(out, raw...)
	}
	if uint32(len(out)) != xmlSize {
		return nil, 0, nil, nil, fmt.Errorf("%w: xml size mismatch (got %d want %d)", ErrCorrupt, len(out), xmlSize)
	}
	if total != xmlSize {
		return nil, 0, nil, nil, fmt.Errorf("%w: decompressed size mismatch", ErrCorrupt)
	}
	if crc != wantPayloadCRC {
		return nil, 0, nil, nil, fmt.Errorf("%w: payload crc mismatch", ErrCorrupt)
	}
	return out, chunkSize, raws, frames, nil
}

// inflateExact inflates one zlib frame and enforces an exact output size, an
// absolute ceiling and the absence of trailing bytes inside the frame.
func inflateExact(frame []byte, want, remaining uint32) ([]byte, error) {
	src := bytes.NewReader(frame)
	zr, err := zlib.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("%w: bad zlib header: %v", ErrCorrupt, err)
	}
	defer zr.Close()
	limit := int64(want) + 1
	if int64(remaining)+1 < limit {
		limit = int64(remaining) + 1
	}
	data, err := io.ReadAll(io.LimitReader(zr, limit))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("%w: bad zlib stream: %v", ErrCorrupt, err)
	}
	if uint32(len(data)) != want {
		return nil, fmt.Errorf("%w: chunk inflated to %d bytes, header says %d", ErrCorrupt, len(data), want)
	}
	// bytes.Reader implements io.ByteReader, so compress/flate never reads
	// ahead; anything left is genuine trailing garbage inside the frame.
	if src.Len() != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes in zlib frame", ErrCorrupt, src.Len())
	}
	return data, nil
}

// Encode re-encodes XML into a fresh container using Go's zlib level 9.
// The result decodes back to exactly xml, but is not guaranteed to be
// byte-identical to what the stock encoder would emit. Prefer EncodeLike when
// you have the original container.
func Encode(xml []byte, kp KeyPair, chunkSize uint32) ([]byte, error) {
	if chunkSize == 0 || chunkSize > MaxXML {
		return nil, fmt.Errorf("ztecfg: invalid chunk size %d", chunkSize)
	}
	if len(xml) == 0 {
		// A zero-length chunk cannot be represented: the format requires
		// 0 < size <= chunk_size, so an empty document is not encodable.
		return nil, errors.New("ztecfg: refusing to encode an empty xml document")
	}
	if len(xml) > MaxXML {
		return nil, fmt.Errorf("ztecfg: xml size %d exceeds the %d byte ceiling", len(xml), MaxXML)
	}
	raws := splitChunks(xml, chunkSize)
	frames := make([][]byte, len(raws))
	for i, raw := range raws {
		frame, err := deflate(raw)
		if err != nil {
			return nil, err
		}
		frames[i] = frame
	}
	return buildContainer(raws, frames, chunkSize, kp)
}

// EncodeLike re-encodes newXML reusing the original compressed frames for every
// chunk whose plaintext is unchanged. When newXML equals the original XML the
// returned blob is byte-identical to the source container.
func EncodeLike(original *Container, newXML []byte) ([]byte, error) {
	if original == nil {
		return nil, errors.New("ztecfg: nil container")
	}
	if bytes.Equal(newXML, original.XML) && len(original.Blob) > 0 {
		return append([]byte(nil), original.Blob...), nil
	}
	if len(newXML) == 0 {
		return nil, errors.New("ztecfg: refusing to encode an empty xml document")
	}
	if len(newXML) > MaxXML {
		return nil, fmt.Errorf("ztecfg: xml size %d exceeds the %d byte ceiling", len(newXML), MaxXML)
	}
	chunkSize := original.ChunkSize
	if chunkSize == 0 {
		return nil, errors.New("ztecfg: original container has no chunk size")
	}
	raws := splitChunks(newXML, chunkSize)
	frames := make([][]byte, len(raws))
	for i, raw := range raws {
		if i < len(original.raws) && bytes.Equal(raw, original.raws[i]) && len(original.frames[i]) > 0 {
			frames[i] = original.frames[i]
			continue
		}
		frame, err := deflate(raw)
		if err != nil {
			return nil, err
		}
		frames[i] = frame
	}
	return buildContainer(raws, frames, chunkSize, KeyPair{Key: original.Key, IV: original.IV})
}

func splitChunks(xml []byte, chunkSize uint32) [][]byte {
	if len(xml) == 0 {
		return [][]byte{{}}
	}
	var out [][]byte
	for off := 0; off < len(xml); off += int(chunkSize) {
		end := off + int(chunkSize)
		if end > len(xml) {
			end = len(xml)
		}
		out = append(out, xml[off:end])
	}
	return out
}

func deflate(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildContainer(raws, frames [][]byte, chunkSize uint32, kp KeyPair) ([]byte, error) {
	if len(raws) != len(frames) || len(raws) == 0 {
		return nil, errors.New("ztecfg: chunk bookkeeping mismatch")
	}
	var xmlSize uint64
	for _, raw := range raws {
		xmlSize += uint64(len(raw))
	}
	if xmlSize > MaxXML {
		return nil, fmt.Errorf("ztecfg: xml size %d exceeds the %d byte ceiling", xmlSize, MaxXML)
	}
	var payloadCRC uint32
	cumulative := uint64(InnerHeaderLen)
	blocks := make([]byte, 0, len(frames)*16)
	for i, frame := range frames {
		following := i != len(frames)-1
		if following {
			cumulative += uint64(len(frame)) + 12
		}
		var head [12]byte
		binary.BigEndian.PutUint32(head[0:4], uint32(len(raws[i])))
		binary.BigEndian.PutUint32(head[4:8], uint32(len(frame)))
		if following {
			binary.BigEndian.PutUint32(head[8:12], uint32(cumulative))
		}
		blocks = append(blocks, head[:]...)
		blocks = append(blocks, frame...)
		payloadCRC = crc32Update(payloadCRC, frame)
	}

	var header [24]byte
	binary.BigEndian.PutUint32(header[0:4], Magic)
	binary.BigEndian.PutUint32(header[4:8], 0)
	binary.BigEndian.PutUint32(header[8:12], uint32(xmlSize))
	binary.BigEndian.PutUint32(header[12:16], uint32(cumulative))
	binary.BigEndian.PutUint32(header[16:20], chunkSize)
	binary.BigEndian.PutUint32(header[20:24], payloadCRC)

	plain := make([]byte, 0, InnerHeaderLen+len(blocks))
	plain = append(plain, header[:]...)
	var hcrc [4]byte
	binary.BigEndian.PutUint32(hcrc[:], crc32Sum(header[:]))
	plain = append(plain, hcrc[:]...)
	plain = append(plain, make([]byte, 32)...)
	plain = append(plain, blocks...)
	plainSize := len(plain)
	// ZTE stock cspd Type-4 encoder always appends 1..16 zero bytes (including
	// a full 16-byte zero block when plainSize%16 == 0, verified byte-identically
	// on ZXSLC SR7110 4B8 virgin stock backups).
	pad := aes.BlockSize - (plainSize % aes.BlockSize)
	plain = append(plain, make([]byte, pad)...)

	_, enc, err := newCBC(kp.Key, kp.IV)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(plain))
	enc.CryptBlocks(ciphertext, plain)

	out := make([]byte, OuterHeaderLen+len(ciphertext))
	for i := 0; i < 15; i++ {
		binary.BigEndian.PutUint32(out[i*4:], 0)
	}
	binary.BigEndian.PutUint32(out[0:4], Magic)
	binary.BigEndian.PutUint32(out[4:8], Type4)
	binary.BigEndian.PutUint32(out[60:64], uint32(plainSize))
	binary.BigEndian.PutUint32(out[64:68], uint32(len(ciphertext)))
	binary.BigEndian.PutUint32(out[68:72], 0)
	copy(out[OuterHeaderLen:], ciphertext)
	return out, nil
}

// RoundTripVerify proves that a container survives decode -> re-encode
// unchanged. It fails loudly instead of ever letting a damaged config reach a
// device.
func RoundTripVerify(blob []byte, kp KeyPair) error {
	c, err := Decode(blob, kp)
	if err != nil {
		return err
	}
	// Bypass EncodeLike’s unchanged-XML shortcut. Only reuse compressed frames.
	rebuilt, err := buildContainer(c.raws, c.frames, c.ChunkSize, kp)
	if err != nil {
		return err
	}
	if !bytes.Equal(rebuilt, c.Blob) {
		return fmt.Errorf("%w: re-encoded container is not byte-identical (%d vs %d bytes)", ErrCorrupt, len(rebuilt), len(blob))
	}
	again, err := Decode(rebuilt, kp)
	if err != nil {
		return err
	}
	if !bytes.Equal(again.XML, c.XML) {
		return fmt.Errorf("%w: round-trip xml mismatch", ErrCorrupt)
	}
	return nil
}

// VerifyRoundTripAfterEdit re-encodes newXML, decodes the result and requires
// byte-exact equality with newXML. This is the mandatory pre-upload gate.
func VerifyRoundTripAfterEdit(original *Container, newXML []byte) ([]byte, error) {
	blob, err := EncodeLike(original, newXML)
	if err != nil {
		return nil, err
	}
	check, err := Decode(blob, KeyPair{Key: original.Key, IV: original.IV})
	if err != nil {
		return nil, fmt.Errorf("ztecfg: re-encoded container failed to decode: %w", err)
	}
	if !bytes.Equal(check.XML, newXML) {
		return nil, fmt.Errorf("%w: re-encoded container does not decode to the edited xml", ErrCorrupt)
	}
	if check.ChunkSize != original.ChunkSize {
		return nil, fmt.Errorf("%w: chunk size drifted from %d to %d", ErrCorrupt, original.ChunkSize, check.ChunkSize)
	}
	return blob, nil
}
