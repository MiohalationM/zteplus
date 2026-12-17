//go:build linux

package stewards

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	sideStoreSupported = true
	tunSetIFF          = 0x400454ca
	iffTun             = 0x0001
	iffNoPI            = 0x1000
)

type ifReq struct {
	name  [16]byte
	flags uint16
	_     [22]byte
}

func openSideStoreTUN(name string) (io.ReadWriteCloser, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("sidestore: 无法打开 /dev/net/tun: %w", err)
	}
	var req ifReq
	copy(req.name[:], name)
	req.flags = iffTun | iffNoPI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("sidestore: 创建 TUN 接口失败: %w", errno)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

func (s *SideStoreReflector) startLocked(ctx context.Context) error {
	if s.r == nil {
		return errors.New("sidestore: 缺少命令执行器")
	}
	opener := s.openTUN
	if opener == nil {
		opener = openSideStoreTUN
	}
	f, err := opener(SideStoreIface)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = f.Close()
		s.removeForwardRules(context.Background())
		s.restoreForwardSysctl()
		_, _, _ = s.r.Run(context.Background(), "ip", "link", "del", SideStoreIface)
	}
	if _, stderr, err := s.r.Run(ctx, "ip", "addr", "replace", SideStoreLocalIP, "peer", SideStorePeerIP, "dev", SideStoreIface); err != nil {
		cleanup()
		return fmt.Errorf("sidestore: 配置 10.7.0.1 地址失败: %s (%w)", strings.TrimSpace(string(stderr)), err)
	}
	if _, stderr, err := s.r.Run(ctx, "ip", "link", "set", SideStoreIface, "up"); err != nil {
		cleanup()
		return fmt.Errorf("sidestore: 启动 sidestore 接口失败: %s (%w)", strings.TrimSpace(string(stderr)), err)
	}
	s.configureForwardSysctl()
	if err := s.ensureForwardRules(ctx); err != nil {
		cleanup()
		return err
	}

	stopping := &atomic.Bool{}
	done := make(chan struct{})
	s.tunFile = f
	s.stopping = stopping
	s.done = done
	go s.reflectLoop(f, stopping, done)
	return nil
}

func (s *SideStoreReflector) reflectLoop(f io.ReadWriteCloser, stopping *atomic.Bool, done chan struct{}) {
	defer close(done)
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if err != nil {
			if stopping.Load() || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
				return
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.EAGAIN) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			// Record unexpected read failure unless Stop() is already tearing down.
			for !stopping.Load() {
				if s.mu.TryLock() {
					if !stopping.Load() && s.tunFile == f {
						s.lastErr = err.Error()
						s.running = false
					}
					s.mu.Unlock()
					break
				}
				time.Sleep(time.Millisecond)
			}
			return
		}
		if n < 20 {
			continue
		}
		pkt := buf[:n]
		if !ReflectSideStorePacket(pkt) {
			continue
		}
		if _, err := f.Write(pkt); err == nil {
			s.packets.Add(1)
			s.bytes.Add(uint64(n))
			s.lastActive.Store(time.Now().Unix())
		}
	}
}

func (s *SideStoreReflector) stopLocked(ctx context.Context) error {
	f := s.tunFile
	stopping := s.stopping
	done := s.done
	s.tunFile = nil
	s.stopping = nil
	s.done = nil
	if stopping != nil {
		stopping.Store(true)
	}
	if f != nil {
		_ = f.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	s.removeForwardRules(ctx)
	s.restoreForwardSysctl()
	if s.r != nil {
		delCtx := ctx
		var cancel context.CancelFunc
		if delCtx == nil || delCtx.Err() != nil {
			delCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
		}
		_, _, _ = s.r.Run(delCtx, "ip", "link", "del", SideStoreIface)
	}
	return nil
}

func (s *SideStoreReflector) reconcileLocked(ctx context.Context) error {
	s.configureForwardSysctl()
	return s.ensureForwardRules(ctx)
}
