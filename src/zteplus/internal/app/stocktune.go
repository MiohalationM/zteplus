package app

import (
	"context"
	"errors"

	"zteplus/internal/stocktune"
)

func (a *App) ensureStockEngine() error {
	if a.stock == nil {
		return errors.New("原厂底层调优引擎未初始化")
	}
	return nil
}

// StockTuningSupported reports whether the host stock tuning engine is available.
func (a *App) StockTuningSupported() bool {
	return a.stock != nil && (a.plat == nil || a.plat.SupportsStockTuning())
}

// StockTuningStatus implements server.Backend.
func (a *App) StockTuningStatus() stocktune.Status {
	if a.stock == nil {
		return stocktune.Status{
			Capabilities:  stocktune.Capabilities{WiFiApplyMode: "unsupported", ReadinessMode: "none", CSPTables: map[string]bool{}},
			RecentEntries: []stocktune.JournalEntry{},
		}
	}
	return a.stock.Status()
}

func (a *App) InspectStockNetwork(ctx context.Context) (stocktune.NetworkSummary, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.NetworkSummary{}, err
	}
	n := a.stock.InspectNetwork(ctx)
	c := a.clockStatus()
	n.Clock = &stocktune.ClockSummary{BeforeBuild: c.Suspect, Clamped: c.Clamped, SNTPApplied: c.SNTPOK}
	return n, nil
}

// InspectStockWiFi implements server.Backend (Level 1 read-only).
func (a *App) InspectStockWiFi(ctx context.Context) (stocktune.WiFiStatusReport, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.WiFiStatusReport{}, err
	}
	return a.stock.InspectWiFi(ctx, a.Hardware())
}

// InspectStockHardwarePerf implements server.Backend (Level 1 read-only).
func (a *App) InspectStockHardwarePerf(ctx context.Context) (stocktune.HardwarePerfReport, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.HardwarePerfReport{}, err
	}
	return a.stock.InspectHardwarePerf(ctx)
}

// InspectStockCSP implements server.Backend (Level 1 read-only).
func (a *App) InspectStockCSP(ctx context.Context, table string) (stocktune.CSPInspectReport, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.CSPInspectReport{}, err
	}
	return a.stock.InspectCSP(ctx, table)
}

// StockRuntimeTune implements server.Backend (Level 3).
func (a *App) StockRuntimeTune(ctx context.Context, req stocktune.RuntimeTuneRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.RuntimeTune(ctx, req)
}

// StockWiFiTune implements server.Backend (Level 3).
func (a *App) StockWiFiTune(ctx context.Context, req stocktune.WiFiTuneRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.WiFiTune(ctx, req)
}

// StockDHCPLeases implements server.Backend (Level 3).
func (a *App) StockDHCPLeases(ctx context.Context, req stocktune.DHCPLeaseRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.DHCPLeases(ctx, req)
}

// StockPortForward implements server.Backend (Level 3).
func (a *App) StockPortForward(ctx context.Context, req stocktune.PortForwardRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.PortForward(ctx, req)
}

// StockSystemPrefs implements server.Backend (Level 3).
func (a *App) StockSystemPrefs(ctx context.Context, req stocktune.SystemPrefsRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.SystemPrefs(ctx, req)
}

// StockTuningConfirm implements server.Backend.
func (a *App) StockTuningConfirm(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.Confirm(ctx, txID)
}

// StockTuningCancel implements server.Backend.
func (a *App) StockTuningCancel(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.Cancel(ctx, txID)
}

// StockTuningRollbackAll implements server.Backend.
func (a *App) StockTuningRollbackAll(ctx context.Context) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.RollbackAll(ctx)
}
