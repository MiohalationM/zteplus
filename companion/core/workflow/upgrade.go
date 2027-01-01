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
	"zteplus-companion/core/ztecfg"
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
// It binds snapshots to SSH host key fingerprint, profile, and firmware (host
// IP is only a lookup hint) and intentionally does NOT record SSH ownership so
// S1 stays conservative.
type savedUpgradeSwitches struct {
	SchemaVersion         int               `json:"schema_version"`
	CreatedAt             string            `json:"created_at"`
	Host                  string            `json:"host"`
	ProfileID             string            `json:"profile_id,omitempty"`
	Firmware              string            `json:"firmware,omitempty"`
	SSHHostKeyFingerprint string            `json:"ssh_host_key_fingerprint,omitempty"`
	OriginalSwitches      map[string]string `json:"original_switches"`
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

func liveFingerprint(tr Transport) string {
	if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
		return strings.TrimSpace(hk.HostKeyFingerprint())
	}
	return ""
}

func liveFirmware(ctx context.Context, tr Transport) string {
	out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

// deviceIdentityMatches reports whether a locally persisted record (bound to
// SSH host-key fingerprint, profile, and firmware) matches the live router
// target. IP address is only used as a file-lookup hint, never as identity proof.
func deviceIdentityMatches(recHostKeyFP, recProfileID, recFirmware, liveHostKeyFP, liveProfileID, liveFirmware string, requireHostKey bool) bool {
	wantFP := strings.TrimSpace(liveHostKeyFP)
	gotFP := strings.TrimSpace(recHostKeyFP)
	if requireHostKey {
		if wantFP == "" || gotFP == "" || wantFP != gotFP {
			return false
		}
	} else if wantFP != "" && gotFP != "" && wantFP != gotFP {
		return false
	} else if wantFP != "" && gotFP == "" {
		return false
	}
	wantProf := strings.TrimSpace(liveProfileID)
	gotProf := strings.TrimSpace(recProfileID)
	if wantProf != "" && !isAutoProfileID(wantProf) && gotProf != "" && !isAutoProfileID(gotProf) && !strings.EqualFold(wantProf, gotProf) {
		return false
	}
	wantFW := strings.TrimSpace(liveFirmware)
	gotFW := strings.TrimSpace(recFirmware)
	if gotFW != "" && (requireHostKey || wantFW != "") && !strings.EqualFold(wantFW, gotFW) {
		return false
	}
	return true
}

func loadUpgradeSwitches(workDir, host string) *savedUpgradeSwitches {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(upgradeSwitchesOrigPath(workDir, host))
	var rec savedUpgradeSwitches
	if err != nil || json.Unmarshal(raw, &rec) != nil || rec.SchemaVersion != 1 {
		return nil
	}
	return &rec
}

func readLocalUpgradeSwitchesFallbackForIdentity(workDir, host, hostKeyFP, profileID, firmware string) map[string]string {
	rec := loadUpgradeSwitches(workDir, host)
	if rec == nil {
		return nil
	}
	if !deviceIdentityMatches(rec.SSHHostKeyFingerprint, rec.ProfileID, rec.Firmware, hostKeyFP, profileID, firmware, true) {
		return nil
	}
	return extractUpgradeSwitches(rec.OriginalSwitches)
}

// Only this verified OTA pair preserves the old locks. Carry forward the
// first value of switches still locked on the same device, never the new
// table. Direct restore continues to require a matching firmware record.
func priorSR7420Locks(workDir, host, fp, profile, fw string, live map[string]string) map[string]string {
	if profile != "sr7420" || fw != sr7420Firmware3B6 || strings.TrimSpace(fp) == "" {
		return nil
	}
	var saved map[string]string
	if rec := loadUpgradeSwitches(workDir, host); rec != nil && rec.ProfileID == profile && rec.Firmware == sr7420Firmware2B4 && rec.SSHHostKeyFingerprint == fp {
		saved = rec.OriginalSwitches
	}
	// A standard uninstall may leave only the identity-bound install receipt.
	if rec := readLocalInstallRecordFallbackForIdentity(workDir, host, fp, profile, sr7420Firmware2B4, true); rec != nil && rec.ProfileID == profile && rec.Firmware == sr7420Firmware2B4 {
		saved = mergeSwitchOriginals(rec.OriginalSwitches, saved)
	}
	prior := make(map[string]string)
	for _, sw := range allUpgradeSwitches() {
		key := sw[0] + "." + sw[2]
		v := saved[key]
		if sw[0] != zlinkUpgradeTable && live[key] == sw[3] && (v == "0" || v == "1") {
			prior[key] = v
		}
	}
	return prior
}

// mergeSwitchOriginals fills missing keys in priority order. A new firmware
// may add a switch after an older snapshot has already recorded the others.
// Never replace a recorded pre-lock value with a later read of the locked DB.
func mergeSwitchOriginals(sources ...map[string]string) map[string]string {
	var out map[string]string
	for _, src := range sources {
		for key, value := range src {
			if _, ok := out[key]; ok {
				continue
			}
			if out == nil {
				out = make(map[string]string)
			}
			out[key] = value
		}
	}
	return out
}

func saveLocalUpgradeSwitchesOriginalForIdentity(workDir, host, hostKeyFP, profileID, firmware string, orig map[string]string) (map[string]string, error) {
	if strings.TrimSpace(firmware) == "" {
		rec := loadUpgradeSwitches(workDir, host)
		if profileID == "sr7420" || (rec != nil && rec.Firmware != "") {
			return nil, errors.New("无法确认固件版本，保留已有升级开关记录")
		}
	}
	existing := readLocalUpgradeSwitchesFallbackForIdentity(workDir, host, hostKeyFP, profileID, firmware)
	prior := priorSR7420Locks(workDir, host, hostKeyFP, profileID, firmware, orig)
	filtered := mergeSwitchOriginals(existing, prior, extractUpgradeSwitches(orig))
	if len(filtered) == len(existing) {
		return existing, nil
	}
	if len(filtered) == 0 || strings.TrimSpace(workDir) == "" {
		return filtered, nil
	}
	rec := savedUpgradeSwitches{
		SchemaVersion:         1,
		CreatedAt:             timestamp(),
		Host:                  strings.TrimSpace(host),
		ProfileID:             strings.TrimSpace(profileID),
		Firmware:              strings.TrimSpace(firmware),
		SSHHostKeyFingerprint: strings.TrimSpace(hostKeyFP),
		OriginalSwitches:      filtered,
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
	mergeOriginalSwitchesIntoSSHMetaForProfile(ctx, tr, "", ztecfg.DefaultProfiles()[0], orig)
}

func mergeOriginalSwitchesIntoSSHMetaForProfile(ctx context.Context, tr Transport, host string, profile ztecfg.DeviceProfile, orig map[string]string) {
	if len(orig) == 0 {
		return
	}
	dirOut, _, dirCode, dirErr := tr.Run(ctx, "test -d "+SSH32Dir+" && echo yes || echo no")
	if dirErr != nil || dirCode != 0 || strings.TrimSpace(dirOut) != "yes" {
		return
	}
	readMeta := readSSHCompanionMeta
	writeMeta := func(ctx context.Context, tr Transport, m sshCompanionMeta) error {
		return writeSSHCompanionMeta(ctx, tr, m)
	}
	if profile.UsesQDUUAutostart() {
		readMeta = readSSHCompanionMetaLite
		writeMeta = func(ctx context.Context, tr Transport, m sshCompanionMeta) error {
			return writeSSHCompanionMetaLite(ctx, tr, host, m)
		}
	}
	if existing, metaErr := readMeta(ctx, tr); metaErr == nil && existing != nil {
		merged := mergeSwitchOriginals(existing.OriginalSwitches, orig)
		if len(merged) == len(existing.OriginalSwitches) {
			return
		}
		updated := *existing
		updated.OriginalSwitches = merged
		_ = writeMeta(ctx, tr, updated)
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
	_ = writeMeta(ctx, tr, meta)
}

func mergeOriginalSwitchesIntoLiteMeta(ctx context.Context, tr Transport, host string, orig map[string]string) {
	mergeOriginalSwitchesIntoLiteMetaForLayout(ctx, tr, host, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}), orig)
}

func mergeOriginalSwitchesIntoLiteMetaForLayout(ctx context.Context, tr Transport, host string, layout liteLayout, orig map[string]string) {
	if len(orig) == 0 {
		return
	}
	dirOut, _, dirCode, dirErr := tr.Run(ctx, "test -d "+layout.SSHDir+" && echo yes || echo no")
	if dirErr != nil || dirCode != 0 || strings.TrimSpace(dirOut) != "yes" {
		return
	}
	if existing, metaErr := readLiteCompanionMetaFor(ctx, tr, layout); metaErr == nil && existing != nil {
		merged := mergeSwitchOriginals(existing.OriginalSwitches, orig)
		if len(merged) == len(existing.OriginalSwitches) {
			return
		}
		updated := *existing
		updated.OriginalSwitches = merged
		_ = writeLiteCompanionMetaFor(ctx, tr, host, layout, updated)
		return
	}
	existsOut, _, existsCode, existsErr := tr.Run(ctx, fmt.Sprintf("test -e %s && echo yes || echo no", shellQuote(layout.MetaPath)))
	if existsErr != nil || existsCode != 0 || strings.TrimSpace(existsOut) != "no" {
		return
	}
	meta := liteCompanionMeta{
		SchemaVersion:    1,
		CreatedAt:        timestamp(),
		PreExistingSSH:   true,
		OriginalSwitches: cloneStringMap(orig),
	}
	_ = writeLiteCompanionMetaFor(ctx, tr, host, layout, meta)
}

// LockUpgradeSwitches disables the available silent-upgrade switches over SSH
// (or an already-open LAN Telnet session when SSH is unavailable) without
// redeploying dropbear or touching any other configuration.
func LockUpgradeSwitches(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*LockUpgradeResult, error) {
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanLockUpgrade {
		return nil, pluginPlatformUnsupportedErr(profile, "锁定静默升级开关")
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

	if autoProfile {
		if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			if matched, ok := probeTransportProfile(ctx, tr, strings.TrimSpace(btOut)); ok {
				profile = matched
			}
		}
	}
	if !profile.Capabilities().CanLockUpgrade {
		return nil, pluginPlatformUnsupportedErr(profile, "锁定静默升级开关")
	}

	before, err := readUpgradeSwitches(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取原厂升级开关失败: %w", err)
	}
	liveFW := liveFirmware(ctx, tr)
	liveHostKey := liveFingerprint(tr)
	orig := extractUpgradeSwitches(before)
	savedOrig, err := saveLocalUpgradeSwitchesOriginalForIdentity(req.WorkDirOrDefault(), host, liveHostKey, profile.ID, liveFW, orig)
	if err != nil {
		return nil, fmt.Errorf("workflow: 持久化原厂升级开关原值失败，已中止修改: %w", err)
	}
	if profile.SupportsLitePlatform() {
		mergeOriginalSwitchesIntoLiteMetaForLayout(ctx, tr, host, liteLayoutFor(profile), savedOrig)
	} else {
		mergeOriginalSwitchesIntoSSHMetaForProfile(ctx, tr, host, profile, savedOrig)
	}

	totalCount := 0
	alreadyClosed := 0
	for _, sw := range allUpgradeSwitches() {
		table, field, want := sw[0], sw[2], sw[3]
		if cur, ok := before[table+"."+field]; ok {
			totalCount++
			if cur == want {
				alreadyClosed++
			}
		}
	}

	Emit(emit, StepSSH, TotalSteps, "关闭原厂静默升级开关", fmt.Sprintf("共 %d 项", totalCount), LevelInfo, 60)
	locked, originalSwitches, err := lockReadSwitches(ctx, tr, before)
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
