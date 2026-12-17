package plugins

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ELF constants.
const (
	elfMagic  = 0x7f454c46
	emAArch64 = 183
	ptInterp  = 3
	etExec    = 2
	etDyn     = 3
)

// ELFInfo is the parsed subset needed by the architecture gate.
type ELFInfo struct {
	Class       int
	Data        int
	Type        uint16
	Machine     uint16
	InterpCount int
	Size        int64
}

// InspectELF validates a static aarch64 executable and counts PT_INTERP.
func InspectELF(r io.ReaderAt, size int64) (ELFInfo, error) {
	info := ELFInfo{Size: size}
	if size < 64 {
		return info, errors.New("plugins: payload is too small to be an ELF64")
	}
	hdr := make([]byte, 64)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return info, err
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != elfMagic {
		return info, errors.New("plugins: payload is not an ELF file")
	}
	info.Class = int(hdr[4])
	info.Data = int(hdr[5])
	if info.Class != 2 {
		return info, errors.New("plugins: payload is not ELF64")
	}
	if info.Data != 1 {
		return info, errors.New("plugins: payload is not little-endian")
	}
	info.Type = binary.LittleEndian.Uint16(hdr[16:18])
	info.Machine = binary.LittleEndian.Uint16(hdr[18:20])
	if info.Type != etExec && info.Type != etDyn {
		return info, fmt.Errorf("plugins: ELF type %d is not executable", info.Type)
	}
	if info.Machine != emAArch64 {
		return info, fmt.Errorf("plugins: ELF machine %d is not AArch64", info.Machine)
	}
	phoff := binary.LittleEndian.Uint64(hdr[32:40])
	phentsize := binary.LittleEndian.Uint16(hdr[54:56])
	phnum := binary.LittleEndian.Uint16(hdr[56:58])
	if phnum == 0 || phentsize < 56 {
		return info, errors.New("plugins: ELF has no program headers")
	}
	if phoff > uint64(size) || uint64(phnum)*uint64(phentsize) > uint64(size)-phoff {
		return info, errors.New("plugins: ELF program headers out of range")
	}
	ph := make([]byte, phentsize)
	for i := 0; i < int(phnum); i++ {
		if _, err := r.ReadAt(ph, int64(phoff)+int64(i)*int64(phentsize)); err != nil {
			return info, err
		}
		if binary.LittleEndian.Uint32(ph[0:4]) == ptInterp {
			info.InterpCount++
		}
	}
	return info, nil
}

// StaticAArch64 is the architecture gate helper.
func StaticAArch64(info ELFInfo) error {
	if info.Class != 2 || info.Machine != emAArch64 {
		return errors.New("plugins: gate arch: not aarch64 ELF64")
	}
	if info.InterpCount != 0 {
		return errors.New("plugins: gate arch: PT_INTERP present (dynamic binary forbidden)")
	}
	return nil
}
