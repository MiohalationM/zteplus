package app

import (
	"context"
	"errors"
	"slices"

	"zteplus/internal/config"
	"zteplus/internal/server"
	"zteplus/internal/stockweb"
)

// StockWebSupported reports whether the host supports ZTE stock :80 web admin bridging.
func (a *App) StockWebSupported() bool {
	if a.plat != nil && !a.plat.SupportsStockTuning() {
		return false
	}
	return a.stockWeb != nil
}

// StockWebStatus returns the secret-free status view for Web UI and GET /api/v1/ai.
func (a *App) StockWebStatus() stockweb.StatusView {
	supported := a.StockWebSupported()
	if !supported {
		return stockweb.StatusView{Supported: false}
	}
	meta := a.stockWeb.CredMeta()
	ai := a.store.Get().AI
	return stockweb.StatusView{
		Supported:       true,
		Enabled:         ai.AllowStockWeb && meta.Saved,
		CredentialSaved: meta.Saved,
		VerifiedAt:      meta.VerifiedAt,
		Model:           meta.Model,
		Firmware:        meta.Firmware,
		LastError:       a.stockWeb.LastError(),
	}
}

// VerifyStockWeb verifies password (or saved credential when useSaved=true) against
// local 127.0.0.1:80, saves it atomically in 0600 stock-web.cred, and optionally enables AllowStockWeb.
func (a *App) VerifyStockWeb(ctx context.Context, password string, useSaved, enable bool) (server.AIStatus, error) {
	if !a.StockWebSupported() {
		return server.AIStatus{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	a.stockWebMu.Lock()
	defer a.stockWebMu.Unlock()

	if _, err := a.stockWeb.VerifyAndSave(ctx, password, useSaved); err != nil {
		return server.AIStatus{}, err
	}
	if enable {
		if err := a.store.Update(func(c *config.Config) error {
			c.AI.AllowStockWeb = true
			return nil
		}); err != nil {
			return server.AIStatus{}, err
		}
	}
	return a.AIStatus(), nil
}

// ClearStockWebCredential deletes stock-web.cred and disables AllowStockWeb.
func (a *App) ClearStockWebCredential() (server.AIStatus, error) {
	a.stockWebMu.Lock()
	defer a.stockWebMu.Unlock()

	if a.stockWeb != nil {
		if err := a.stockWeb.ClearCredential(); err != nil {
			return server.AIStatus{}, err
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.AllowStockWeb = false
		return nil
	}); err != nil {
		return server.AIStatus{}, err
	}
	return a.AIStatus(), nil
}

func (a *App) authorizeStockWebLive(write bool) error {
	ai := a.store.Get().AI
	if !ai.Enabled {
		return errors.New("AI MCP 接口已关闭，已中止原厂网页接口操作")
	}
	if !ai.AllowStockWeb {
		return errors.New("原厂网页接口（:80）已关闭，已中止本次操作")
	}
	if write {
		if !ai.AllowWriteEnabled() {
			return errors.New("当前为只读诊断模式，已中止原厂网页修改操作")
		}
		if slices.Contains(ai.DisabledTools, "stock_web_manage") {
			return errors.New("工具「stock_web_manage」已被关闭，已中止本次操作")
		}
		return nil
	}
	if slices.Contains(ai.DisabledTools, "stock_web_status") {
		return errors.New("工具「stock_web_status」已被关闭，已中止本次操作")
	}
	return nil
}

// ReadStockWeb performs an on-demand Login -> Read -> Logout query across whitelisted stock :80 pages.
func (a *App) ReadStockWeb(ctx context.Context, sections []string) (stockweb.Snapshot, error) {
	if !a.StockWebSupported() {
		return stockweb.Snapshot{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	return a.stockWeb.ReadStatusWithCheck(ctx, sections, func() error {
		return a.authorizeStockWebLive(false)
	})
}

// ManageStockWeb previews or applies a whitelisted stock :80 configuration change.
func (a *App) ManageStockWeb(ctx context.Context, req stockweb.ManageRequest) (stockweb.ManageResult, error) {
	if !a.StockWebSupported() {
		return stockweb.ManageResult{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	return a.stockWeb.ManageWithCheck(ctx, req, func() error {
		return a.authorizeStockWebLive(true)
	})
}
