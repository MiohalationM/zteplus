//go:build linux

package netcap

import (
	"context"
	"errors"
	"io"
	"testing"
)

type blockingPacketSource struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingPacketSource) Next(ctx context.Context) (RawPacket, error) {
	select {
	case <-b.started:
	default:
		close(b.started)
	}
	select {
	case <-b.release:
		return RawPacket{}, io.EOF
	case <-ctx.Done():
		return RawPacket{}, ctx.Err()
	}
}

func (b *blockingPacketSource) Close() error { return nil }

func TestLinuxCaptureSingleFlightAndLinkMapping(t *testing.T) {
	if !Supported() {
		t.Fatal("Supported() must be true on Linux")
	}
	if got := linkTypeForHatype(arphrdEther, 6); got != LinkEthernet {
		t.Fatalf("ARPHRD_ETHER=%v", got)
	}
	if got := linkTypeForHatype(arphrdLoopback, 6); got != LinkEthernet {
		t.Fatalf("ARPHRD_LOOPBACK=%v", got)
	}
	if got := linkTypeForHatype(arphrdPPP, 0); got != LinkRawIP {
		t.Fatalf("ARPHRD_PPP=%v", got)
	}
	if got := linkTypeForHatype(arphrdNone, 0); got != LinkRawIP {
		t.Fatalf("ARPHRD_NONE=%v", got)
	}
	if got := directionForPkttype(packetHost); got != "in" {
		t.Fatalf("packetHost=%q", got)
	}
	if got := directionForPkttype(packetOutgoing); got != "out" {
		t.Fatalf("packetOutgoing=%q", got)
	}
	if got := directionForPkttype(packetBroadcast); got != "bcast" {
		t.Fatalf("packetBroadcast=%q", got)
	}

	// Single-flight enforcement via openPacketSource seam.
	orig := openPacketSource
	t.Cleanup(func() { openPacketSource = orig })

	blk := &blockingPacketSource{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	openPacketSource = func(iface string) (PacketSource, error) {
		return blk, nil
	}

	done := make(chan error, 1)
	go func() {
		_, err := Capture(context.Background(), CaptureOpts{Iface: "br0"})
		done <- err
	}()
	<-blk.started

	if _, err := Capture(context.Background(), CaptureOpts{Iface: "br0"}); !errors.Is(err, ErrCaptureBusy) {
		t.Fatalf("second concurrent Capture err=%v, want ErrCaptureBusy", err)
	}
	close(blk.release)
	if err := <-done; err != nil {
		t.Fatalf("first Capture failed: %v", err)
	}
}
