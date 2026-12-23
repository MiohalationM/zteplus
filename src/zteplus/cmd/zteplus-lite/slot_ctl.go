package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// controlClient talks to the live Lite daemon over /tmp/zteplus-lite/.ctl/plugins.
func controlClient(dir string, args []string) error {
	c, err := net.DialTimeout("unix", filepath.Join(dir, ".ctl", "plugins"), 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = io.WriteString(c, strings.Join(args, " ")); err != nil {
		return err
	}
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	b, err := io.ReadAll(io.LimitReader(c, 4096))
	if err != nil || len(b) < 2 || b[0] != '{' || b[len(b)-1] != '}' {
		return errSlotGuard
	}
	_, err = os.Stdout.Write(b)
	return err
}

func (a *App) startControl() {
	dir := filepath.Join(a.runDir, ".ctl")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	path := filepath.Join(dir, "plugins")
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return
	}
	a.wg.Add(2)
	go func() { defer a.wg.Done(); <-a.stopCh; _ = ln.Close() }()
	go func() {
		defer a.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			req, err := io.ReadAll(io.LimitReader(c, 256))
			if err == nil && len(req) < 256 {
				ctx, cancel := a.stopContext(12 * time.Second)
				if out, cerr := a.slot.control(ctx, a.configPath+".plugins-disabled", strings.Fields(string(req))); cerr == nil {
					_, _ = c.Write(out)
				}
				cancel()
			}
			_ = c.Close()
		}
	}()
}

// control implements Companion's Lite plugin rescue contract:
// inventory | disable | recover | stop <id> <etag> | revoke <id> <etag> | remove <id> <etag> | rollback <id> <etag>
func (h *slotHost) control(ctx context.Context, marker string, args []string) ([]byte, error) {
	if !h.TryLock() {
		return nil, errSlotGuard
	}
	defer h.Unlock()
	if ctx.Err() != nil || len(args) == 0 {
		return nil, errSlotGuard
	}
	_, me := os.Lstat(marker)
	disabled := !os.IsNotExist(me)
	op := args[0]

	if len(args) == 1 {
		switch op {
		case "inventory":
			if h.broken {
				return nil, errSlotGuard
			}
		case "disable":
			if !disabled {
				if err := writeFileAtomicChecked(marker, ".config.tmp.", []byte("1"), func() error {
					return checkFlashFloor(filepath.Dir(marker), 4096)
				}); err != nil {
					return nil, errSlotSpace
				}
			}
			h.disabled = true
			h.stopWithContext(ctx)
			disabled = true
		case "recover":
			if h.broken || !disabled {
				return nil, errSlotGuard
			}
			h.stopWithContext(ctx)
			if h.meta != nil && h.meta.autostart {
				h.meta.autostart = false
				if err := h.saveLocked(); err != nil {
					return nil, err
				}
			}
			if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			_ = syncDir(filepath.Dir(marker))
			h.disabled = false
			disabled = false
		default:
			return nil, errSlotGuard
		}
	} else {
		if len(args) != 3 || h.meta == nil || args[1] != h.meta.id || args[2] != h.etag || h.broken {
			return nil, errSlotGuard
		}
		switch op {
		case "stop", "revoke":
			h.meta.autostart = false
			_ = h.saveLocked()
			h.stopWithContext(ctx)
		case "remove":
			if err := h.removeLocked(); err != nil {
				return nil, err
			}
		case "rollback":
			if err := h.rollbackLocked(); err != nil {
				return nil, err
			}
		default:
			return nil, errSlotGuard
		}
	}

	var j jsonW
	j.o()
	j.bv("disabled", disabled)
	j.bv("ready", h.ready())
	if h.meta != nil {
		j.k("item")
		j.o()
		j.sv("id", h.meta.id)
		j.sv("version", h.meta.version)
		j.sv("state", h.state)
		j.sv("etag", h.etag)
		j.bv("trial", false)
		j.iv("failures", int64(len(h.crashes)))
		j.bv("authorized", !disabled && h.meta.autostart)
		j.bv("autostart", !disabled && h.meta.autostart)
		j.bv("running", h.proc != nil && h.proc.alive())
		_, prevErr := os.Stat(h.prevDir())
		canRb := prevErr == nil && h.meta.prevVersion != ""
		j.bv("can_rollback", canRb)
		if canRb {
			j.sv("previous", h.meta.prevVersion)
			j.sv("previous_id", h.meta.prevID)
		}
		j.e()
	}
	j.e()
	return j.b.Bytes(), nil
}
