package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Decompressor writes a decompressed .xz stream to dst. The caller supplies a
// size-limited writer so an oversized stream cannot exhaust tmpfs.
type Decompressor interface {
	Decompress(ctx context.Context, src string, dst io.Writer) error
}

// BusyboxPayloadDecompressor uses the ROM BusyBox xzcat, falling back to
// /bin/busybox xzcat and finally to a system xz for PC-side development.
type BusyboxPayloadDecompressor struct {
	Busybox string
}

// Decompress implements Decompressor.
func (b BusyboxPayloadDecompressor) Decompress(ctx context.Context, src string, dst io.Writer) error {
	candidates := []string{b.Busybox}
	if b.Busybox == "" {
		candidates = []string{"/lxc/lxclower/bin/busybox", "/bin/busybox"}
	}
	for _, bb := range candidates {
		if bb == "" {
			continue
		}
		if err := runXZStream(ctx, bb, []string{"xzcat", src}, dst); err == nil {
			return nil
		}
	}
	if err := runXZStream(ctx, "xz", []string{"-dc", src}, dst); err != nil {
		return fmt.Errorf("payload decompression failed: %w", err)
	}
	return nil
}

func runXZStream(ctx context.Context, bin string, args []string, dst io.Writer) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = dst
	var errb strings.Builder
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return nil
}

var weakEd25519Keys = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
}

// DecodeEd25519PublicKey parses a raw base64 32-byte key or an OpenSSH
// "ssh-ed25519 <base64> [comment]" line, rejecting canonical weak points.
func DecodeEd25519PublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "ssh-ed25519 ") {
		fields := strings.Fields(s)
		if len(fields) < 2 {
			return nil, errors.New("invalid OpenSSH Ed25519 key line")
		}
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, err
		}
		const wireLen = 4 + 11 + 4 + ed25519.PublicKeySize
		if len(blob) != wireLen || string(blob[4:15]) != "ssh-ed25519" ||
			int(blob[15])<<24|int(blob[16])<<16|int(blob[17])<<8|int(blob[18]) != ed25519.PublicKeySize {
			return nil, errors.New("invalid OpenSSH Ed25519 key blob")
		}
		raw := make([]byte, ed25519.PublicKeySize)
		copy(raw, blob[19:])
		return checkEd25519Key(raw)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return checkEd25519Key(raw)
}

func checkEd25519Key(raw []byte) (ed25519.PublicKey, error) {
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 key length")
	}
	if weakEd25519Keys[hex.EncodeToString(raw)] {
		return nil, errors.New("refusing weak Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// ELFInfo holds the ELF64 header subset needed by self-update binary verification.
type ELFInfo struct {
	Class       int
	Data        int
	Type        uint16
	Machine     uint16
	InterpCount int
	Size        int64
}

// InspectELF validates a little-endian AArch64 ELF64 executable and counts PT_INTERP.
func InspectELF(r io.ReaderAt, size int64) (ELFInfo, error) {
	const (
		elfMagic  = 0x7f454c46
		emAArch64 = 183
		ptInterp  = 3
		etExec    = 2
		etDyn     = 3
	)
	info := ELFInfo{Size: size}
	if size < 64 {
		return info, errors.New("payload is too small to be an ELF64")
	}
	hdr := make([]byte, 64)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return info, err
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != elfMagic {
		return info, errors.New("payload is not an ELF file")
	}
	info.Class = int(hdr[4])
	info.Data = int(hdr[5])
	if info.Class != 2 {
		return info, errors.New("payload is not ELF64")
	}
	if info.Data != 1 {
		return info, errors.New("payload is not little-endian")
	}
	info.Type = binary.LittleEndian.Uint16(hdr[16:18])
	info.Machine = binary.LittleEndian.Uint16(hdr[18:20])
	if info.Type != etExec && info.Type != etDyn {
		return info, fmt.Errorf("ELF type %d is not executable", info.Type)
	}
	if info.Machine != emAArch64 {
		return info, fmt.Errorf("ELF machine %d is not AArch64", info.Machine)
	}
	phoff := binary.LittleEndian.Uint64(hdr[32:40])
	phentsize := binary.LittleEndian.Uint16(hdr[54:56])
	phnum := binary.LittleEndian.Uint16(hdr[56:58])
	if phnum == 0 || phentsize < 56 {
		return info, errors.New("ELF has no program headers")
	}
	if phoff > uint64(size) || uint64(phnum)*uint64(phentsize) > uint64(size)-phoff {
		return info, errors.New("ELF program headers out of range")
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

// StaticAArch64 verifies that an ELFInfo represents a static AArch64 ELF64 binary.
func StaticAArch64(info ELFInfo) error {
	if info.Class != 2 || info.Machine != 183 {
		return errors.New("gate arch: not aarch64 ELF64")
	}
	if info.InterpCount != 0 {
		return errors.New("gate arch: PT_INTERP present (dynamic binary forbidden)")
	}
	return nil
}
