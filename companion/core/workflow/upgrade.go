package workflow

import (
	"context"
	"fmt"
)

// LockUpgradeResult reports what LockUpgradeSwitches did.
type LockUpgradeResult struct {
	Locked           []string          `json:"locked"`
	OriginalSwitches map[string]string `json:"original_switches,omitempty"`
	AlreadyClosed    int               `json:"already_closed"`
	Changed          int               `json:"changed"`
	Total            int               `json:"total"`
}

// LockUpgradeSwitches disables the four vendor silent-upgrade switches over SSH
// without redeploying dropbear or touching any other configuration.
func LockUpgradeSwitches(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*LockUpgradeResult, error) {
	if _, err := resolveProfile(req.ProfileID); err != nil {
		return nil, err
	}
	Emit(emit, StepPreflight, TotalSteps, "连接 SSH 检查原厂升级开关", req.HostOrDefault(), LevelInfo, 15)
	tr, err := deps.openSSH(ctx, req)
	if err != nil || tr == nil {
		return nil, fmt.Errorf("workflow: 关闭原厂自动升级需要可用的 SSH（请先开启 SSH）: %v", err)
	}
	defer func() { _ = tr.Close() }()

	before, err := readUpgradeSwitches(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取原厂升级开关失败: %w", err)
	}
	alreadyClosed := 0
	for _, sw := range UpgradeSwitches {
		table, field, want := sw[0], sw[2], sw[3]
		if cur, ok := before[table+"."+field]; ok && cur == want {
			alreadyClosed++
		}
	}

	Emit(emit, StepSSH, TotalSteps, "关闭原厂静默升级开关", fmt.Sprintf("共 %d 项", len(UpgradeSwitches)), LevelInfo, 60)
	locked, originalSwitches, err := lockUpgradeSwitches(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 关闭原厂升级开关失败: %w", err)
	}
	changed := len(locked) - alreadyClosed
	if changed < 0 {
		changed = 0
	}
	res := &LockUpgradeResult{
		Locked:           locked,
		OriginalSwitches: originalSwitches,
		AlreadyClosed:    alreadyClosed,
		Changed:          changed,
		Total:            len(locked),
	}
	detail := fmt.Sprintf("已关闭 %d 项（本次修改 %d 项）", res.Total, res.Changed)
	if res.Changed == 0 {
		detail = fmt.Sprintf("全部 %d 项均已处于关闭状态", res.Total)
	}
	Emit(emit, StepDone, TotalSteps, "原厂自动升级已关闭", detail, LevelDone, 100)
	return res, nil
}
