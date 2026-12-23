//go:build devmock

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
)

// devMockPassword is the documented --dev-mock console password.
const devMockPassword = "zteplus-dev-mock"

func runDevMock(logger *log.Logger, listen string) error {
	if listen == "" {
		listen = "127.0.0.1:9099"
	}
	be, err := devmock.New()
	if err != nil {
		return err
	}
	defer be.Close()
	hash, err := auth.HashPassword(devMockPassword)
	if err != nil {
		return err
	}
	if err := be.SetPasswordHash(hash); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	root, err := os.MkdirTemp("", "zteplus-dev-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	host, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(root, "store"),
		Runtime:       filepath.Join(root, "run"),
		MemoryCapMB:   32,
		Guard:         func() error { return ctx.Err() },
		DisableCgroup: true,
	})
	if err != nil {
		return err
	}
	defer host.StopAll(context.Background())
	router := &devmock.SignedRouter{Backend: be, Host: host}
	router.Events.Append("system.start", "success")
	st := router.Status()
	srv := server.New(router, server.Config{
		Listen:      listen,
		PanelDir:    devPanelDir(),
		SessionTTL:  12 * time.Hour,
		MaxFailures: 10,
		DevMock:     true,
		Logger:      logger,
	})
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				be.Tick()
				host.Tick(ctx)
			}
		}
	}()
	logger.Printf("zteplus %s DEV-MOCK on http://%s  (mode=%s, devices=%d, plugins=%d)",
		buildVersion, listen, st.Mode, st.Devices.Total, st.Plugins.Installed)
	logger.Printf("dev-mock password is documented in docs/design/API-CONTRACT.md; never deploy this build")
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx) }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func devPanelDir() string {
	if p := os.Getenv("ZTEPLUS_PANEL_DIR"); p != "" {
		return p
	}
	candidate := filepath.Join("work", "panel")
	if st, err := os.Stat(candidate); err == nil && st.IsDir() {
		return candidate
	}
	return ""
}
