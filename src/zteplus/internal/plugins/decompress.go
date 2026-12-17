package plugins

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Decompressor writes the decompressed payload.xz stream to dst.  The caller
// supplies a size-limited writer, so a malicious xz bomb cannot fill tmpfs.
type Decompressor interface {
	Decompress(ctx context.Context, src string, dst io.Writer) error
}

// BusyboxPayloadDecompressor uses the ROM BusyBox xzcat and falls back to a
// system xz for PC-side development.
type BusyboxPayloadDecompressor struct {
	Busybox string
}

// Decompress implements Decompressor.
func (b BusyboxPayloadDecompressor) Decompress(ctx context.Context, src string, dst io.Writer) error {
	busybox := b.Busybox
	if busybox == "" {
		busybox = "/lxc/lxclower/bin/busybox"
	}
	if err := runXZStream(ctx, busybox, []string{"xzcat", src}, dst); err == nil {
		return nil
	}
	if err := runXZStream(ctx, "xz", []string{"-dc", src}, dst); err != nil {
		return fmt.Errorf("plugins: payload decompression failed: %w", err)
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
