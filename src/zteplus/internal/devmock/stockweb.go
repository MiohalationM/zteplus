package devmock

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"zteplus/internal/server"
	"zteplus/internal/stockweb"
)

func (b *Backend) stockWebStatusLocked() stockweb.StatusView {
	return stockweb.StatusView{
		Supported:       true,
		Enabled:         b.cfg.AI.AllowStockWeb && b.stockWebSaved,
		CredentialSaved: b.stockWebSaved,
		VerifiedAt:      b.stockWebVerifiedAt,
		Model:           "ZXSLC SR7100",
		Firmware:        "V1.0.0.4B8.8000",
	}
}

func (b *Backend) StockWebStatus() stockweb.StatusView {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stockWebStatusLocked()
}

func (b *Backend) VerifyStockWeb(_ context.Context, password string, useSaved, enable bool) (server.AIStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if useSaved && password == "" {
		if !b.stockWebSaved {
			return server.AIStatus{}, errors.New("尚未保存原厂后台密码，请先输入原厂密码验证")
		}
	} else {
		if strings.TrimSpace(password) == "" {
			return server.AIStatus{}, errors.New("请输入路由器原厂管理后台密码")
		}
		if strings.EqualFold(strings.TrimSpace(password), "wrong") {
			return server.AIStatus{}, stockweb.ErrLoginRejected
		}
		b.stockWebSaved = true
	}
	b.stockWebVerifiedAt = b.now().UTC().Format(time.RFC3339)
	if enable {
		b.cfg.AI.AllowStockWeb = true
	}
	return b.aiStatusLocked(), nil
}

func (b *Backend) ClearStockWebCredential() (server.AIStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stockWebSaved = false
	b.stockWebVerifiedAt = ""
	b.cfg.AI.AllowStockWeb = false
	return b.aiStatusLocked(), nil
}

func (b *Backend) ReadStockWeb(_ context.Context, sections []string) (stockweb.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.stockWebSaved {
		return stockweb.Snapshot{}, errors.New("尚未验证并保存原厂后台密码")
	}
	mode := b.stockWebNATMode
	if mode == "" {
		mode = "port_restricted"
	}
	r24, r5 := b.stockWebRoam24, b.stockWebRoam5
	if r24 == 0 {
		r24 = -75
	}
	if r5 == 0 {
		r5 = -72
	}
	tm := b.stockWebRebootTime
	if tm == "" {
		tm = "04:00"
	}
	return stockweb.Snapshot{
		Sections: stockweb.AllSections,
		NATMode:  &stockweb.NATModeState{Available: true, Mode: mode, RawValue: map[string]string{"fullcone": "1"}[mode]},
		Firewall: &stockweb.FirewallState{
			Available:  true,
			AntiAttack: b.stockWebAntiAttack,
			DualStack:  true,
			IPv4Enable: true,
			IPv6Enable: true,
			IPv4Level:  "High",
			IPv6Level:  "High",
		},
		SmartReboot: &stockweb.SmartRebootState{
			Available: true,
			Enable:    b.stockWebRebootEn,
			Days:      []string{"sun"},
			DayMask:   64,
			Time:      tm,
			Minutes:   240,
		},
		MeshRoam: &stockweb.MeshRoamState{
			Available: true,
			RSSI24G:   r24,
			RSSI5G:    r5,
		},
		DMZ: &stockweb.DMZState{
			Available: true,
			InstID:    "IGD",
			Enable:    b.stockWebDMZEnable,
			IP:        b.stockWebDMZIP,
		},
		MACRateLimits: &stockweb.MACRateLimitsState{
			Available:  true,
			QoSEnabled: b.stockWebQoSEn,
			Rules:      []stockweb.MACRateLimitRule{},
		},
		Samba: &stockweb.SambaState{
			Available: true,
			Enable:    b.stockWebSambaEn,
		},
	}, nil
}

func (b *Backend) ManageStockWeb(_ context.Context, req stockweb.ManageRequest) (stockweb.ManageResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.stockWebSaved {
		return stockweb.ManageResult{}, errors.New("尚未验证并保存原厂后台密码")
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	switch target {
	case "nat_mode":
		want := strings.ToLower(strings.TrimSpace(req.NATMode))
		if want != "fullcone" && want != "port_restricted" {
			return stockweb.ManageResult{}, errors.New("nat_mode 必须为 fullcone 或 port_restricted")
		}
		cur := b.stockWebNATMode
		if cur == "" {
			cur = "port_restricted"
		}
		res := stockweb.ManageResult{
			OK:      true,
			Target:  target,
			DryRun:  req.DryRun,
			Changes: []stockweb.Change{{Field: "nat_mode", Before: cur, After: want}},
		}
		if cur == want {
			res.NoChange = true
			res.Changes = nil
			res.Summary = "NAT 类型未变化"
			return res, nil
		}
		if req.DryRun {
			res.Summary = fmt.Sprintf("dry_run: NAT 类型将由 %s 改为 %s", cur, want)
			return res, nil
		}
		b.stockWebNATMode = want
		res.Applied = true
		res.Summary = fmt.Sprintf("已将 NAT 类型切换为 %s", want)
		return res, nil
	default:
		res := stockweb.ManageResult{
			OK:      true,
			Target:  target,
			DryRun:  req.DryRun,
			Applied: !req.DryRun,
			Summary: fmt.Sprintf("%s: %s", map[bool]string{true: "dry_run", false: "applied"}[req.DryRun], target),
		}
		return res, nil
	}
}
