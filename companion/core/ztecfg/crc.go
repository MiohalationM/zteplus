package ztecfg

import (
	"encoding/binary"
	"hash/crc32"
)

// ieee is the CRC-32 variant used by both zlib and the ZTE container headers.
var ieee = crc32.MakeTable(crc32.IEEE)

// crc32Sum returns the IEEE CRC-32 of data.
func crc32Sum(data []byte) uint32 { return crc32.Checksum(data, ieee) }

// crc32Update continues an IEEE CRC-32 running value (mirrors zlib.crc32).
func crc32Update(prev uint32, data []byte) uint32 { return crc32.Update(prev, ieee, data) }

// be32 is a tiny helper used by the XML patcher for tests and diagnostics.
func be32(v uint32) [4]byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b
}
