package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"zteplus-companion/core/sshclient"
)

// LockUpgradeResult reports what LockUpgradeSwitches did.
type LockUpgradeResult struct {
	Locked           []string          `json:"locked"`
	OriginalSwitches map[string]string `json:"original_switches,omitempty"`
	AlreadyClosed    int               `json:"already_closed"`
	Changed          int               `json:"changed"`
	Total            int               `json:"total"`
}

// savedUpgradeSwitches persists pre-lock vendor silent-upgrade switch values
// locally when LockUpgradeSwitches runs standalone (without InstallZTEPlus).
// It intentionally does NOT record SSH ownership so S1 stays conservative.
type savedUpgradeSwitches struct {
	SchemaVersion    int               `json:"schema_version"`
	CreatedAt        string            `json:"created_at"`
	Host             string            `json:"host"`
	OriginalSwitches map[string]string `json:"original_switches"`
}

func sanitizeHostFilename(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "default"
	}
	var b strings.Builder
	b.Grow(len(h))
	for _, r := range h {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "default"
	}
	return out
}

func upgradeSwitchesOrigPath(workDir, host string) string {
	return filepath.Join(workDir, "upgrade-switches-orig-"+sanitizeHostFilename(host)+".json")
}

// readLocalUpgradeSwitchesFallback loads previously saved pre-lock upgrade
// switch values from <workDir>/upgrade-switches-orig-<host>.json.
func readLocalUpgradeSwitchesFallback(workDir, host string) map[string]string {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(upgradeSwitchesOrigPath(workDir, host))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var rec savedUpgradeSwitches
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil
	}
	if rec.SchemaVersion <= 0 {
		return nil
	}
	return extractUpgradeSwitches(rec.OriginalSwitches)
}

// saveLocalUpgradeSwitchesOriginal persists the first observed pre-lock switch
// snapshot to disk without overwriting an already saved snapshot.
func saveLocalUpgradeSwitchesOriginal(workDir, host string, orig map[string]string) (map[string]string, error) {
	if existing := readLocalUpgradeSwitchesFallback(workDir, host); len(existing) > 0 {
		return existing, nil
	}
	filtered := extractUpgradeSwitches(orig)
	if len(filtered) == 0 || strings.TrimSpace(workDir) == "" {
		return filtered, nil
	}
	rec := savedUpgradeSwitches{
		SchemaVersion:    1,
		CreatedAt:        timestamp(),
		Host:             strings.TrimSpace(host),
		OriginalSwitches: filtered,
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(upgradeSwitchesOrigPath(workDir, host), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	return filtered, nil
}

// mergeOriginalSwitchesIntoSSHMeta opportunistically mirrors original switch
// values into /Plugin/ssh32/companion-meta.json when /Plugin/ssh32 exists.
//
// It preserves any existing PreExistingSSH and OriginalSwitches; if
// companion-meta.json does not yet exist, it records PreExistingSSH=true so
// standalone switch locking never misclassifies pre-existing SSH as owned.
func mergeOriginalSwitchesIntoSSHMeta(ctx context.Context, tr Transport, orig map[string]string) {
	if len(orig) == 0 {
		return
	}
	dirOut, _, dirCode, dirErr := tr.Run(ctx, "test -d "+SSH32Dir+" && echo yes || echo no")
	if dirErr != nil || dirCode != 0 || strings.TrimSpace(dirOut) != "yes" {
		return
	}
	if existing, metaErr := readSSHCompanionMeta(ctx, tr); metaErr == nil && existing != nil {
		if len(existing.OriginalSwitches) > 0 {
			return
		}
		updated := *existing
		updated.OriginalSwitches = cloneStringMap(orig)
		_ = writeSSHCompanionMeta(ctx, tr, updated)
		return
	}
	existsOut, _, existsCode, existsErr := tr.Run(ctx, fmt.Sprintf("test -e %s && echo yes || echo no", shellQuote(SSHMetaPath)))
	if existsErr != nil || existsCode != 0 || strings.TrimSpace(existsOut) != "no" {
		// File exists (unreadable/corrupt) or probe failed: do not clobber it.
		return
	}
	meta := sshCompanionMeta{
		SchemaVersion:    1,
		CreatedAt:        timestamp(),
		PreExistingSSH:   true,
		PreExistingDir:   true,
		OriginalSwitches: cloneStringMap(orig),
	}
	_ = writeSSHCompanionMeta(ctx, tr, meta)
}

// LockUpgradeSwitches disables the four vendor silent-upgrade switches over SSH
// (or an already-open LAN Telnet session when SSH is unavailable) without
// redeploying dropbear or touching any other configuration.
func LockUpgradeSwitches(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*LockUpgradeResult, error) {
	if _, err := resolveProfile(req.ProfileID); err != nil {
		return nil, err
	}
	host := req.HostOrDefault()
	Emit(emit, StepPreflight, TotalSteps, "连接 SSH 检查原厂升级开关", host, LevelInfo, 15)
	tr, err := deps.openSSH(ctx, req)
	if err != nil || tr == nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，拒绝回退到明文 Telnet: %w", err)
		}
		if telTr, ok := tryReuseOpenTelnet(ctx, req, deps, nil, emit); ok {
			tr = telTr
		} else {
			return nil, fmt.Errorf("workflow: 关闭原厂自动升级需要可用的 SSH 或已开启的 LAN Telnet（请先开启 SSH）: %v", err)
		}
	}
	defer func() { _ = tr.Close() }()

	before, err := readUpgradeSwitches(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取原厂升级开关失败: %w", err)
	}
	orig := extractUpgradeSwitches(before)
	savedOrig, err := saveLocalUpgradeSwitchesOriginal(req.WorkDirOrDefault(), host, orig)
	if err != nil {
		return nil, fmt.Errorf("workflow: 持久化原厂升级开关原值失败，已中止修改: %w", err)
	}
	mergeOriginalSwitchesIntoSSHMeta(ctx, tr, savedOrig)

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
	if len(savedOrig) > 0 {
		originalSwitches = cloneStringMap(savedOrig)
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
