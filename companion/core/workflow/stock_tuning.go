package workflow

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

// StockTuningAttestation mirrors src/zteplus/internal/stocktune.Attestation.
// It is written exclusively by ZTEPlus-Tool over SSH after verifying a matching
// stock config.bin cold backup and live recovery channels.
type StockTuningAttestation struct {
	SchemaVersion    int    `json:"schema_version"`
	AttestedBy       string `json:"attested_by"`
	AttestedAt       string `json:"attested_at"`
	Host             string `json:"host,omitempty"`
	ProfileID        string `json:"profile_id,omitempty"`
	Firmware         string `json:"firmware"`
	BackupSHA256     string `json:"backup_sha256"`
	CleanStock       bool   `json:"clean_stock"`
	BackupCleanStock *bool  `json:"backup_clean_stock,omitempty"`
	ExternalExported bool   `json:"external_exported"`
	SSHVerified      bool   `json:"ssh_verified"`
}

// StockTuningBaselineEntry mirrors stocktune.BaselineEntry.
type StockTuningBaselineEntry struct {
	Kind       string            `json:"kind"` // csp_set | csp_row_added | csp_row_deleted | sysctl | sysfs
	Table      string            `json:"table,omitempty"`
	Row        int               `json:"row,omitempty"`
	Field      string            `json:"field,omitempty"`
	Path       string            `json:"path,omitempty"`
	OrigValue  string            `json:"orig_value,omitempty"`
	OrigRow    map[string]string `json:"orig_row,omitempty"`
	RecordedAt string            `json:"recorded_at"`
}

// StockTuningJournalEntry mirrors stocktune.JournalEntry.
type StockTuningJournalEntry struct {
	Time    string `json:"time"`
	TxID    string `json:"tx_id"`
	Tool    string `json:"tool"`
	Domain  string `json:"domain"`
	Summary string `json:"summary"`
	Status  string `json:"status"`
}

// StockTuningJournal mirrors stocktune.Journal.
type StockTuningJournal struct {
	SchemaVersion int                                 `json:"schema_version"`
	UpdatedAt     string                              `json:"updated_at,omitempty"`
	ProfileID     string                              `json:"profile_id,omitempty"`
	Firmware      string                              `json:"firmware,omitempty"`
	Baseline      map[string]StockTuningBaselineEntry `json:"baseline"`
	Entries       []StockTuningJournalEntry           `json:"entries"`
}

// AuthorizeStockTuningOptions configures AuthorizeStockTuning.
type AuthorizeStockTuningOptions struct {
	ToolVersion      string `json:"tool_version,omitempty"`
	Platform         string `json:"platform,omitempty"` // darwin | windows | linux | android
	ExternalExported bool   `json:"external_exported,omitempty"`
	AllowFreshBackup bool   `json:"allow_fresh_backup,omitempty"`
}

// AuthorizeStockTuningResult reports the signed attestation and verified gates.
type AuthorizeStockTuningResult struct {
	Attestation       StockTuningAttestation `json:"attestation"`
	BackupDir         string                 `json:"backup_dir"`
	BackupCreated     bool                   `json:"backup_created,omitempty"`
	BackupCleanStock  bool                   `json:"backup_clean_stock"`
	StockWebOK        bool                   `json:"stock_web_ok"`
	JournalMirroredTo string                 `json:"journal_mirrored_to,omitempty"`
	RemotePath        string                 `json:"remote_path"`
}

// RollbackStockTuningOptions configures SSH rescue rollback of Level-3 stock tuning.
type RollbackStockTuningOptions struct {
	DryRun           bool   `json:"dry_run,omitempty"`
	LocalJournalPath string `json:"local_journal_path,omitempty"`
}

// RollbackStockTuningResult reports what SSH rescue rollback restored.
type RollbackStockTuningResult struct {
	DryRun          bool     `json:"dry_run,omitempty"`
	JournalSource   string   `json:"journal_source"` // router | local_mirror | none
	RestoredCount   int      `json:"restored_count"`
	RestoredKeys    []string `json:"restored_keys,omitempty"`
	ChangedItems    []string `json:"changed_items,omitempty"`
	HumanItems      []string `json:"human_items,omitempty"`
	ReloadedRadios  []int    `json:"reloaded_radios,omitempty"`
	DBSaved         bool     `json:"db_saved"`
	LocalMirrorPath string   `json:"local_mirror_path,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Summary         string   `json:"summary"`
}

var allowedRescueCSPTables = map[string]bool{
	"WLANBase":         true,
	"DHCP4sStaticAddr": true,
	"NatPtMapping":     true,
	"FWPM":             true,
	"UPnPCfg":          true,
	"LEDCfg":           true,
	"dynQoS":           true,
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func safeIdentifier(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

var allowedRescueSysctlPaths = map[string]bool{
	"/proc/sys/net/netfilter/nf_conntrack_max":                     true,
	"/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established": true,
	"/proc/sys/net/netfilter/nf_conntrack_udp_timeout":             true,
}

func safeRescueIfaceName(iface string) bool {
	if iface == "" || len(iface) > 32 || iface == "." || iface == ".." {
		return false
	}
	for _, r := range iface {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func safeRescueSysPath(kind, p string) bool {
	p = strings.TrimSpace(p)
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n;|$`\"'") {
		return false
	}
	switch kind {
	case "sysctl":
		return allowedRescueSysctlPaths[p]
	case "sysfs":
		const prefix = "/sys/class/net/"
		const suffix = "/queues/rx-0/rps_cpus"
		if !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, suffix) || len(p) <= len(prefix)+len(suffix) {
			return false
		}
		iface := p[len(prefix) : len(p)-len(suffix)]
		return safeRescueIfaceName(iface)
	default:
		return false
	}
}

func safeRescueSysValue(kind, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 16 {
		return false
	}
	switch kind {
	case "sysctl":
		if len(v) > 10 {
			return false
		}
		for _, r := range v {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	case "sysfs":
		for _, r := range v {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == ',') {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func localJournalMirrorPath(workDir, host string) string {
	safeHost := strings.NewReplacer(":", "_", "/", "_", "\\", "_", " ", "_").Replace(strings.TrimSpace(host))
	if safeHost == "" {
		safeHost = "router"
	}
	return filepath.Join(workDir, "stock-tuning-journals", safeHost+"-journal.json")
}

type verifiedBackupCandidate struct {
	Dir        string
	ConfigPath string
	SHA256     string
	ProfileID  string
	Firmware   string
	CleanStock bool
	CreatedAt  time.Time
}

func findVerifiedBackupForStockTuning(workDir, host, profileID, liveFW string, live ...Transport) (*verifiedBackupCandidate, error) {
	backupsRoot := filepath.Join(workDir, "backups")
	entries, err := os.ReadDir(backupsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var candidates []verifiedBackupCandidate
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(backupsRoot, ent.Name())
		m, blob, err := VerifiedBackupConfig(dir)
		if err != nil {
			continue
		}
		if len(live) > 0 && !m.MatchesDevice("", hostFP(live[0])) {
			continue
		}
		// Match firmware strictly (never fail-open on empty firmware when liveFW is known).
		candFW := strings.TrimSpace(m.Firmware)
		if candFW == "" {
			if devRaw, devErr := readBackupSibling(dir, "device.json", 1<<20); devErr == nil && manifestCovers(m, "device.json", devRaw) {
				var dev struct {
					Firmware string `json:"firmware"`
				}
				if json.Unmarshal(devRaw, &dev) == nil {
					candFW = strings.TrimSpace(dev.Firmware)
				}
			}
		}
		if liveFW != "" {
			if candFW == "" || !strings.EqualFold(candFW, strings.TrimSpace(liveFW)) {
				continue
			}
		}
		if len(live) == 0 && host != "" && m.Host != "" && !strings.EqualFold(strings.TrimSpace(m.Host), strings.TrimSpace(host)) {
			continue
		}
		cfgPath := filepath.Join(dir, "config.bin")
		container, err := ztecfg.DecodeAuto(blob)
		if err != nil {
			continue
		}
		if err := ztecfg.RoundTripVerify(blob, ztecfg.KeyPair{Key: container.Key, IV: container.IV}); err != nil {
			continue
		}
		candProfileID := ""
		if matched, ok, _ := ResolveContainerProfile(m.ProfileID, container); ok {
			candProfileID = matched.ID
		}
		if !isAutoProfileID(profileID) && (candProfileID == "" || !strings.EqualFold(candProfileID, strings.TrimSpace(profileID))) {
			continue
		}
		var sha string
		for _, f := range m.Files {
			if f.Path == "config.bin" {
				sha = f.SHA256
				break
			}
		}
		clean := false
		if m.CleanStock != nil {
			clean = *m.CleanStock
		} else if strings.HasSuffix(ent.Name(), "-stock") {
			clean = true
		}
		candidates = append(candidates, verifiedBackupCandidate{
			Dir:        dir,
			ConfigPath: cfgPath,
			SHA256:     sha,
			ProfileID:  candProfileID,
			Firmware:   candFW,
			CleanStock: clean,
			CreatedAt:  m.CreatedAt,
		})
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	// Prefer: 1) CleanStock, 2) explicit firmware match, 3) newest CreatedAt.
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].CleanStock != candidates[j].CleanStock {
			return candidates[i].CleanStock
		}
		iFW := candidates[i].Firmware != "" && strings.EqualFold(candidates[i].Firmware, liveFW)
		jFW := candidates[j].Firmware != "" && strings.EqualFold(candidates[j].Firmware, liveFW)
		if iFW != jFW {
			return iFW
		}
		return candidates[i].CreatedAt.After(candidates[j].CreatedAt)
	})
	best := candidates[0]
	return &best, nil
}

// AuthorizeStockTuning verifies all recovery prerequisites (live SSH, stock Web
// reachability, matching verified config.bin cold backup, Android SAF export
// gate, and /Plugin >= 2.5 MiB floor) and writes the firmware-bound
// stock-tuning-attestation.json to the router over SSH.
func AuthorizeStockTuning(ctx context.Context, req Request, deps Deps, opts AuthorizeStockTuningOptions, emit ProgressFunc) (*AuthorizeStockTuningResult, error) {
	host := req.HostOrDefault()
	workDir := req.WorkDirOrDefault()
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanStockTuning {
		return nil, pluginPlatformUnsupportedErr(profile, "原厂底层调优授权")
	}

	platformLower := strings.ToLower(strings.TrimSpace(opts.Platform))
	isMobile := platformLower == "android" || platformLower == "ios"
	externalExported := opts.ExternalExported
	if !isMobile {
		// Desktop / CLI stores backups in the user's filesystem outside the router.
		externalExported = true
	}
	if isMobile && !externalExported {
		return nil, errors.New("workflow: 手机端解锁原厂底层联合调优前，请先将原厂冷备 config.bin 导出至外部存储或云盘，避免卸载应用后丢失冷备")
	}

	Emit(emit, StepSSH, TotalSteps, "核验 SSH 救援通道", host, LevelInfo, 15)
	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，已中止原厂底层调优授权: %w", err)
		}
		return nil, fmt.Errorf("workflow: 解锁原厂底层调优前必须具备可用 SSH 救援通道: %w", err)
	}
	if tr == nil {
		return nil, errors.New("workflow: 解锁原厂底层调优前必须具备可用 SSH 救援通道")
	}
	defer func() { _ = tr.Close() }()

	detectedProfile := ""
	if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
		bt := strings.TrimSpace(btOut)
		if matched, ok := ztecfg.ProfileByBoardOrModel("", bt); ok {
			if !autoProfile && !strings.EqualFold(matched.ID, profile.ID) {
				return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但路由器 boardtype=%s 属于机型档案 %s，拒绝签发解锁凭证", profile.ID, bt, matched.ID)
			}
			profile = matched
			detectedProfile = matched.ID
		}
	}
	if !profile.Capabilities().CanStockTuning {
		return nil, pluginPlatformUnsupportedErr(profile, "原厂底层调优授权")
	}

	// Verify ZTEPlus config dir exists and read live firmware version.
	out, _, code, err := tr.Run(ctx, "test -d "+ConfigDir+" && echo yes || echo no")
	if err != nil || code != 0 || strings.TrimSpace(out) != "yes" {
		return nil, fmt.Errorf("workflow: 未检测到 %s，请先在路由器安装 ZTEPlus", ConfigDir)
	}
	fwOut, _, fwCode, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null")
	if err != nil || fwCode != 0 || strings.TrimSpace(fwOut) == "" {
		return nil, errors.New("workflow: 无法读取路由器当前固件版本 (/proc/zte/verinfo/softVersion)")
	}
	liveFW := strings.TrimSpace(fwOut)

	// Enforce /Plugin >= 2.5 MiB floor before writing attestation.
	free, err := dfBytes(ctx, tr, PluginRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: 无法读取 /Plugin 剩余空间: %w", ErrFlashFloor, err)
	}
	if free < FlashFloorBytes+64*1024 {
		return nil, fmt.Errorf("%w: /Plugin 剩余 %s，不足 2.5 MiB 安全底线，拒绝写入解锁凭证", ErrFlashFloor, humanBytes(free))
	}

	Emit(emit, StepPreflight, TotalSteps, "核验原厂 Web 恢复通道", fmt.Sprintf("%s:%d", host, WebPort), LevelInfo, 30)
	stockWebOK := deps.probe(ctx, host, WebPort, 1500*time.Millisecond)
	if !stockWebOK {
		return nil, fmt.Errorf("workflow: 路由器原厂 Web 管理页 (%s:%d) 当前不可达，为确保兜底恢复通道可用已中止签发", host, WebPort)
	}

	Emit(emit, StepBackup, TotalSteps, "校验本机原厂 config.bin 冷备", liveFW, LevelInfo, 45)
	filterProfileID := ""
	if !autoProfile {
		filterProfileID = profile.ID
	} else if detectedProfile != "" {
		filterProfileID = detectedProfile
	}
	cand, err := findVerifiedBackupForStockTuning(workDir, host, filterProfileID, liveFW, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 扫描本机冷备目录失败: %w", err)
	}
	backupCreated := false
	if cand == nil {
		if opts.AllowFreshBackup && strings.TrimSpace(req.WebPassword) != "" {
			Emit(emit, StepBackup, TotalSteps, "未找到匹配当前固件的冷备，立即执行原厂冷备", liveFW, LevelInfo, 55)
			backupReq := req
			if filterProfileID != "" {
				backupReq.ProfileID = filterProfileID
			}
			bk, bkErr := BackupStock(ctx, backupReq, deps, emit)
			if bkErr != nil {
				return nil, fmt.Errorf("%w: 解锁原厂底层调优前冷备失败: %w", ErrBackupRequired, bkErr)
			}
			manifest, _, checkErr := VerifiedBackupConfig(bk.Dir)
			if checkErr != nil || !manifest.MatchesDevice("", hostFP(tr)) || !strings.EqualFold(manifest.Firmware, liveFW) || (filterProfileID != "" && manifest.ProfileID != filterProfileID) {
				return nil, fmt.Errorf("%w: 无法确认冷备属于当前设备，请检查 SSH 身份并重新备份", ErrBackupRequired)
			}
			cand = &verifiedBackupCandidate{
				Dir:        bk.Dir,
				ConfigPath: bk.ConfigPath,
				SHA256:     bk.SHA256,
				ProfileID:  bk.ProfileID,
				Firmware:   firstNonEmpty(bk.Firmware, liveFW),
				CleanStock: bk.CleanStock,
			}
			backupCreated = true
			if isMobile {
				return nil, fmt.Errorf("%w: 已为当前固件生成新的原厂冷备，请先在「配置备份」中点击「导出」另存到手机外部存储后再重新授权", ErrBackupRequired)
			}
		} else {
			return nil, fmt.Errorf("%w: 未在 %s 找到与固件 %s 匹配的已校验原厂 config.bin 冷备；请先执行一次原厂冷备（或提供原厂 Web 密码自动冷备）", ErrBackupRequired, filepath.Join(workDir, "backups"), liveFW)
		}
	}
	if autoProfile && detectedProfile == "" && cand != nil && cand.ProfileID != "" {
		if matched, ok := ztecfg.ProfileByID(cand.ProfileID); ok {
			profile = matched
		}
	}

	toolVer := strings.TrimSpace(opts.ToolVersion)
	if toolVer == "" {
		toolVer = "ZTEPlus-Tool"
	}
	if platformLower == "android" && !strings.Contains(strings.ToLower(toolVer), "android") {
		toolVer += " Android"
	} else if platformLower == "ios" && !strings.Contains(strings.ToLower(toolVer), "ios") {
		toolVer += " iOS"
	}

	cleanCopy := cand.CleanStock
	att := StockTuningAttestation{
		SchemaVersion:    1,
		AttestedBy:       toolVer,
		AttestedAt:       time.Now().UTC().Format(time.RFC3339),
		Host:             host,
		ProfileID:        profile.ID,
		Firmware:         liveFW,
		BackupSHA256:     cand.SHA256,
		CleanStock:       cleanCopy,
		BackupCleanStock: &cleanCopy,
		ExternalExported: externalExported,
		SSHVerified:      true,
	}
	payload, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	backupTypeLabel := "纯净原厂备份"
	if !cleanCopy {
		backupTypeLabel = "当前态备份"
	}
	Emit(emit, StepUpload, TotalSteps, "写入原厂设置授权记录", fmt.Sprintf("%s · %s", backupTypeLabel, StockTuningAttestationPath), LevelInfo, 75)
	tmpPath := StockTuningAttestationPath + ".tmp"
	if err := tr.UploadBytes(ctx, tmpPath, payload, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 上传授权记录失败: %w", err)
	}
	moveCmd := fmt.Sprintf("chmod 600 %s && mv -f %s %s && sync",
		shellSingleQuote(tmpPath), shellSingleQuote(tmpPath), shellSingleQuote(StockTuningAttestationPath))
	if _, errOut, rc, err := tr.Run(ctx, moveCmd); err != nil || rc != 0 {
		return nil, fmt.Errorf("workflow: 写入授权记录失败 (rc=%d): %s %v", rc, strings.TrimSpace(errOut), err)
	}

	// Opportunistically mirror existing stock-tuning-journal.json locally for offline rescue.
	mirrored := ""
	if jOut, _, jCode, jErr := tr.Run(ctx, "test -f "+shellSingleQuote(StockTuningJournalPath)+" && cat "+shellSingleQuote(StockTuningJournalPath)); jErr == nil && jCode == 0 && strings.TrimSpace(jOut) != "" {
		mirrorPath := localJournalMirrorPath(workDir, host)
		if mkErr := os.MkdirAll(filepath.Dir(mirrorPath), 0o700); mkErr == nil {
			if wrErr := os.WriteFile(mirrorPath, []byte(jOut), 0o600); wrErr == nil {
				mirrored = mirrorPath
			}
		}
	}

	Emit(emit, StepDone, TotalSteps, "原厂备份核验与授权已完成", fmt.Sprintf("固件 %s · %s · 请前往 ZTEPlus 控制台（:9099）开启开关", liveFW, backupTypeLabel), LevelDone, 100)
	return &AuthorizeStockTuningResult{
		Attestation:       att,
		BackupDir:         cand.Dir,
		BackupCreated:     backupCreated,
		BackupCleanStock:  cleanCopy,
		StockWebOK:        stockWebOK,
		JournalMirroredTo: mirrored,
		RemotePath:        StockTuningAttestationPath,
	}, nil
}

// RollbackStockTuning connects over SSH (working even when ZTEPlus :9099 is
// unreachable), reads stock-tuning-journal.json from the router or local
// mirror, and restores every recorded pre-tuning factory baseline entry.
func RollbackStockTuning(ctx context.Context, req Request, deps Deps, opts RollbackStockTuningOptions, emit ProgressFunc) (*RollbackStockTuningResult, error) {
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanStockTuning {
		return nil, pluginPlatformUnsupportedErr(profile, "原厂底层调优回滚")
	}
	host := req.HostOrDefault()
	workDir := req.WorkDirOrDefault()
	mirrorPath := opts.LocalJournalPath
	if strings.TrimSpace(mirrorPath) == "" {
		mirrorPath = localJournalMirrorPath(workDir, host)
	}

	Emit(emit, StepSSH, TotalSteps, "连接路由器 SSH 救援通道", host, LevelInfo, 15)
	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，已中止原厂底层调优回滚: %w", err)
		}
		return nil, fmt.Errorf("workflow: SSH 救援回滚无法连接路由器: %w", err)
	}
	if tr == nil {
		return nil, errors.New("workflow: SSH 救援回滚无法连接路由器")
	}
	defer func() { _ = tr.Close() }()

	if autoProfile {
		if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			if matched, ok := ztecfg.ProfileByBoardOrModel("", strings.TrimSpace(btOut)); ok {
				profile = matched
			}
		}
	}
	if !profile.Capabilities().CanStockTuning {
		return nil, pluginPlatformUnsupportedErr(profile, "原厂底层调优回滚")
	}

	// 1. Load journal from router first, falling back to local mirror only when
	// live device profile & firmware match the mirror record.
	Emit(emit, StepPreflight, TotalSteps, "读取 AI 原厂修改记录", StockTuningJournalPath, LevelInfo, 30)
	liveFW := ""
	if fwOut, _, fwCode, fwErr := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); fwErr == nil && fwCode == 0 {
		liveFW = strings.TrimSpace(fwOut)
	}
	var (
		journal       StockTuningJournal
		journalSource = "none"
		rawJournal    []byte
	)
	jOut, _, jCode, jErr := tr.Run(ctx, "test -f "+shellSingleQuote(StockTuningJournalPath)+" && cat "+shellSingleQuote(StockTuningJournalPath))
	if jErr == nil && jCode == 0 && strings.TrimSpace(jOut) != "" {
		if err := json.Unmarshal([]byte(jOut), &journal); err == nil {
			journalSource = "router"
			rawJournal = []byte(jOut)
		}
	}
	if journalSource == "none" || (len(journal.Baseline) == 0 && len(journal.Entries) == 0) {
		if localRaw, readErr := os.ReadFile(mirrorPath); readErr == nil && len(localRaw) > 0 {
			var localJ StockTuningJournal
			if err := json.Unmarshal(localRaw, &localJ); err == nil && len(localJ.Baseline) > 0 {
				wantFW := strings.TrimSpace(localJ.Firmware)
				if wantFW == "" || liveFW == "" || !strings.EqualFold(wantFW, liveFW) {
					return nil, fmt.Errorf("workflow: 本机调优救援记录固件（%s）与目标路由器实时固件（%s）不一致或无法核验，已拒绝跨固件回灌",
						firstNonEmpty(wantFW, "未知"), firstNonEmpty(liveFW, "未知"))
				}
				if wantProf := strings.TrimSpace(localJ.ProfileID); wantProf != "" && !isAutoProfileID(wantProf) && !strings.EqualFold(wantProf, profile.ID) {
					return nil, fmt.Errorf("workflow: 本机调优救援记录机型档案（%s）与目标路由器（%s）不一致，已拒绝回灌", wantProf, profile.ID)
				}
				journal = localJ
				journalSource = "local_mirror"
				rawJournal = localRaw
			}
		}
	}
	if journalSource == "none" || len(journal.Baseline) == 0 {
		Emit(emit, StepDone, TotalSteps, "无需撤销", "当前没有需要撤销的 AI 原厂修改", LevelDone, 100)
		return &RollbackStockTuningResult{
			DryRun:        opts.DryRun,
			JournalSource: journalSource,
			RestoredCount: 0,
			Summary:       "当前没有需要撤销的 AI 原厂修改",
		}, nil
	}

	// Save a fresh local mirror copy before mutating anything on router.
	savedMirror := ""
	if len(rawJournal) > 0 && !opts.DryRun {
		if err := os.MkdirAll(filepath.Dir(mirrorPath), 0o700); err == nil {
			if err := os.WriteFile(mirrorPath, rawJournal, 0o600); err == nil {
				savedMirror = mirrorPath
			}
		}
	}

	keys := make([]string, 0, len(journal.Baseline))
	for k := range journal.Baseline {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	changedItems, humanItems := describeStockTuningBaseline(journal.Baseline)

	if opts.DryRun {
		Emit(emit, StepDone, TotalSteps, "已检查待撤销的原厂修改", fmt.Sprintf("共 %d 项待恢复", len(keys)), LevelDone, 100)
		return &RollbackStockTuningResult{
			DryRun:        true,
			JournalSource: journalSource,
			RestoredCount: len(keys),
			RestoredKeys:  keys,
			ChangedItems:  changedItems,
			HumanItems:    humanItems,
			Summary:       fmt.Sprintf("检测到 %d 项 AI 修改过的原厂设置，可一键撤销并恢复", len(keys)),
		}, nil
	}

	Emit(emit, StepPatch, TotalSteps, "正在撤销 AI 做过的原厂修改", fmt.Sprintf("%d 项", len(keys)), LevelInfo, 55)
	res := &RollbackStockTuningResult{
		JournalSource:   journalSource,
		ChangedItems:    changedItems,
		HumanItems:      humanItems,
		LocalMirrorPath: savedMirror,
	}
	reloadedSet := map[int]bool{}
	needDBSave := false

	// Partition entries so csp_set / csp_row_updated run BEFORE csp_row_added deletions
	// (preventing row-index shifts on untouched tables), followed by csp_row_deleted
	// restorations (removing any conflicting primary-key row first) and sysctl/sysfs.
	addedByTable := map[string][]struct {
		key   string
		entry StockTuningBaselineEntry
	}{}
	var setKeys []string
	var deletedKeys []string
	var sysKeys []string
	for _, k := range keys {
		b := journal.Baseline[k]
		switch b.Kind {
		case "csp_row_added":
			addedByTable[b.Table] = append(addedByTable[b.Table], struct {
				key   string
				entry StockTuningBaselineEntry
			}{key: k, entry: b})
		case "csp_set", "csp_row_updated":
			setKeys = append(setKeys, k)
		case "csp_row_deleted":
			deletedKeys = append(deletedKeys, k)
		case "sysctl", "sysfs":
			sysKeys = append(sysKeys, k)
		}
	}

	// 2. Restore csp_set / csp_row_updated entries before deleting added rows.
	for _, k := range setKeys {
		b := journal.Baseline[k]
		if !allowedRescueCSPTables[b.Table] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非白名单 CSP 表 %s", k))
			continue
		}
		if b.Kind == "csp_row_updated" {
			if len(b.OrigRow) == 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("跳过空 CSP 行恢复项 %s", k))
				continue
			}
			out, _, rc, err := tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(b.Table)+" 2>/dev/null")
			if err != nil || rc != 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("读取表 %s 失败: %v", b.Table, err))
				continue
			}
			targetRow := findMatchingCSPRow(parseGenericCSPRows(out), b.Table, b.OrigRow)
			if targetRow < 0 && b.Table != "DHCP4sStaticAddr" && b.Table != "FWPM" && b.Table != "NatPtMapping" {
				targetRow = b.Row
			}
			if targetRow < 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("未找到待还原的行 %s（已跳过避免误改其他行）", k))
				continue
			}
			fKeys := make([]string, 0, len(b.OrigRow))
			for fk := range b.OrigRow {
				fKeys = append(fKeys, fk)
			}
			sort.Strings(fKeys)
			rowOK := true
			for _, fk := range fKeys {
				val := strings.TrimSpace(b.OrigRow[fk])
				if !safeIdentifier(fk) || fk == "ViewName" || val == "" {
					continue
				}
				cmd := fmt.Sprintf("sendcmd 1 DB set %s %d %s %s",
					shellSingleQuote(b.Table), targetRow, shellSingleQuote(fk), shellSingleQuote(val))
				if _, errOut, rc, err := tr.Run(ctx, cmd); err != nil || rc != 0 {
					rowOK = false
					res.Warnings = append(res.Warnings, fmt.Sprintf("还原 %s 字段 %s 失败: %s %v", k, fk, strings.TrimSpace(errOut), err))
				}
			}
			needDBSave = true
			if rowOK {
				res.RestoredCount++
				res.RestoredKeys = append(res.RestoredKeys, k)
			}
			continue
		}

		if !safeIdentifier(b.Field) || b.Row < 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非法 CSP 项 %s", k))
			continue
		}
		targetRow := b.Row
		if (b.Table == "DHCP4sStaticAddr" || b.Table == "FWPM" || b.Table == "NatPtMapping") && len(b.OrigRow) > 0 {
			if out, _, rc, err := tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(b.Table)+" 2>/dev/null"); err == nil && rc == 0 {
				if matched := findMatchingCSPRow(parseGenericCSPRows(out), b.Table, b.OrigRow); matched >= 0 {
					targetRow = matched
				}
			}
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set %s %d %s %s",
			shellSingleQuote(b.Table), targetRow, shellSingleQuote(b.Field), shellSingleQuote(b.OrigValue))
		if _, errOut, rc, err := tr.Run(ctx, cmd); err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("还原 %s 失败: %s %v", k, strings.TrimSpace(errOut), err))
			continue
		}
		needDBSave = true
		if b.Table == "WLANBase" {
			reloadedSet[targetRow] = true
		}
		res.RestoredCount++
		res.RestoredKeys = append(res.RestoredKeys, k)
	}

	// 3. Delete added rows (DHCP4sStaticAddr / FWPM) from highest row index downward.
	addedTables := make([]string, 0, len(addedByTable))
	for tbl := range addedByTable {
		addedTables = append(addedTables, tbl)
	}
	sort.Strings(addedTables)
	for _, tbl := range addedTables {
		items := addedByTable[tbl]
		if !allowedRescueCSPTables[tbl] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非白名单表 %s", tbl))
			continue
		}
		out, _, rc, err := tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(tbl)+" 2>/dev/null")
		if err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("读取表 %s 失败: %v", tbl, err))
			continue
		}
		rows := parseGenericCSPRows(out)
		var delRows []int
		for _, item := range items {
			matched := findMatchingCSPRowLast(rows, tbl, item.entry.OrigRow)
			if matched >= 0 {
				delRows = append(delRows, matched)
			} else {
				// Row is already absent (e.g. removed manually); treat as restored so
				// journal cleanup is not permanently blocked by stale warnings.
				res.RestoredCount++
				res.RestoredKeys = append(res.RestoredKeys, item.key)
			}
		}
		sort.Sort(sort.Reverse(sort.IntSlice(delRows)))
		seenRow := map[int]bool{}
		for _, rIdx := range delRows {
			if seenRow[rIdx] {
				continue
			}
			seenRow[rIdx] = true
			cmd := fmt.Sprintf("sendcmd 1 DB delr %s %d", shellSingleQuote(tbl), rIdx)
			if _, errOut, rc, err := tr.Run(ctx, cmd); err != nil || rc != 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("删除 %s 行 %d 失败: %s %v", tbl, rIdx, strings.TrimSpace(errOut), err))
				continue
			}
			needDBSave = true
			res.RestoredCount++
			res.RestoredKeys = append(res.RestoredKeys, fmt.Sprintf("del:%s:%d", tbl, rIdx))
		}
	}

	// 4. Restore deleted rows (removing any duplicate primary-key row first).
	for _, k := range deletedKeys {
		b := journal.Baseline[k]
		if !allowedRescueCSPTables[b.Table] || len(b.OrigRow) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非法 CSP 行恢复项 %s", k))
			continue
		}
		beforeOut, beforeErrOut, beforeRC, beforeErr := tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(b.Table)+" 2>/dev/null")
		if beforeErr != nil || beforeRC != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 前读取表 %s 失败: %s %v", k, b.Table, strings.TrimSpace(beforeErrOut), beforeErr))
			continue
		}
		beforeRows := parseGenericCSPRows(beforeOut)
		if existing := findMatchingCSPRow(beforeRows, b.Table, b.OrigRow); existing >= 0 {
			if _, delErrOut, delRC, delErr := tr.Run(ctx, fmt.Sprintf("sendcmd 1 DB delr %s %d", shellSingleQuote(b.Table), existing)); delErr != nil || delRC != 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 前清理冲突行 %s[%d] 失败: %s %v", k, b.Table, existing, strings.TrimSpace(delErrOut), delErr))
				continue
			}
			beforeOut, beforeErrOut, beforeRC, beforeErr = tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(b.Table)+" 2>/dev/null")
			if beforeErr != nil || beforeRC != 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 清理冲突行后重读表 %s 失败: %s %v", k, b.Table, strings.TrimSpace(beforeErrOut), beforeErr))
				continue
			}
			beforeRows = parseGenericCSPRows(beforeOut)
		}
		beforeSet := make(map[int]bool, len(beforeRows))
		for _, r := range beforeRows {
			beforeSet[r.Row] = true
		}
		if _, errOut, rc, err := tr.Run(ctx, "sendcmd 1 DB addr "+shellSingleQuote(b.Table)); err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 失败: %s %v", k, strings.TrimSpace(errOut), err))
			continue
		}
		afterOut, afterErrOut, afterRC, afterErr := tr.Run(ctx, "sendcmd 1 DB p "+shellSingleQuote(b.Table)+" 2>/dev/null")
		if afterErr != nil || afterRC != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 后读取表 %s 确认新行号失败: %s %v", k, b.Table, strings.TrimSpace(afterErrOut), afterErr))
			continue
		}
		newIdx := -1
		for _, r := range parseGenericCSPRows(afterOut) {
			if !beforeSet[r.Row] {
				newIdx = r.Row
				break
			}
		}
		if newIdx < 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 时未能确认新分配的行号，已跳过写入避免覆盖现有行", k))
			continue
		}
		fKeys := make([]string, 0, len(b.OrigRow))
		for fk := range b.OrigRow {
			fKeys = append(fKeys, fk)
		}
		sort.Strings(fKeys)
		rowOK := true
		for _, fk := range fKeys {
			val := strings.TrimSpace(b.OrigRow[fk])
			if !safeIdentifier(fk) || fk == "ViewName" || val == "" {
				continue
			}
			cmd := fmt.Sprintf("sendcmd 1 DB set %s %d %s %s",
				shellSingleQuote(b.Table), newIdx, shellSingleQuote(fk), shellSingleQuote(val))
			if _, errOut, rc, err := tr.Run(ctx, cmd); err != nil || rc != 0 {
				rowOK = false
				res.Warnings = append(res.Warnings, fmt.Sprintf("恢复 %s 字段 %s 失败: %s %v", k, fk, strings.TrimSpace(errOut), err))
			}
		}
		needDBSave = true
		if rowOK {
			res.RestoredCount++
			res.RestoredKeys = append(res.RestoredKeys, k)
		}
	}

	// 5. Restore sysctl / sysfs runtime parameters with strict path & value checks.
	for _, k := range sysKeys {
		b := journal.Baseline[k]
		sysPath := strings.TrimSpace(b.Path)
		val := strings.TrimSpace(b.OrigValue)
		if !safeRescueSysPath(b.Kind, sysPath) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非白名单系统路径 %s", sysPath))
			continue
		}
		if !safeRescueSysValue(b.Kind, val) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("跳过非法系统参数值 %s=%q", sysPath, val))
			continue
		}
		cmd := fmt.Sprintf("printf '%%s\\n' %s > %s", shellSingleQuote(val), shellSingleQuote(sysPath))
		if _, errOut, rc, err := tr.Run(ctx, cmd); err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("还原 %s 失败: %s %v", sysPath, strings.TrimSpace(errOut), err))
			continue
		}
		res.RestoredCount++
		res.RestoredKeys = append(res.RestoredKeys, k)
	}

	// 4. Reload touched Wi-Fi radios and persist CSP DB.
	Emit(emit, StepVerify, TotalSteps, "刷新射频并固化还原后的原厂配置", "", LevelInfo, 80)
	for cardIdx := range reloadedSet {
		res.ReloadedRadios = append(res.ReloadedRadios, cardIdx)
	}
	sort.Ints(res.ReloadedRadios)
	for _, cardIdx := range res.ReloadedRadios {
		// Wait briefly if stock wlan_mgr is mid-reload so wlansetall isn't dropped.
		for wait := 0; wait < 7; wait++ {
			if stOut, _, stRC, stErr := tr.Run(ctx, "sendcmd 1 wlan_mgr status 2>/dev/null"); stErr != nil || stRC != 0 || !isWlanMgrBusyOutput(stOut) {
				break
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(2 * time.Second):
			}
		}
		if _, errOut, rc, err := tr.Run(ctx, fmt.Sprintf("sendcmd 1 wlan_mgr wlansetall %d", cardIdx)); err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("重载射频 %d 失败: %s %v", cardIdx, strings.TrimSpace(errOut), err))
		}
	}
	if needDBSave {
		if _, errOut, rc, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil || rc != 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("sendcmd 1 DB save 失败: %s %v", strings.TrimSpace(errOut), err))
		} else {
			res.DBSaved = true
		}
	}

	// 5. Update remote & local journal only when rollback had no warnings AND
	// the remote journal update actually succeeded so partial/sync failures
	// never wipe the local baseline mirror.
	if len(res.Warnings) == 0 {
		journal.Baseline = map[string]StockTuningBaselineEntry{}
		journal.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		if journal.ProfileID == "" {
			journal.ProfileID = profile.ID
		}
		if journal.Firmware == "" && liveFW != "" {
			journal.Firmware = liveFW
		}
		journal.Entries = append(journal.Entries, StockTuningJournalEntry{
			Time:    journal.UpdatedAt,
			TxID:    fmt.Sprintf("rescue-%d", time.Now().Unix()),
			Tool:    "zteplus-tool-rescue",
			Domain:  "rollback",
			Summary: fmt.Sprintf("ZTEPlus-Tool SSH 救援回滚全部基线（%d 项）", res.RestoredCount),
			Status:  "rolled_back",
		})
		if len(journal.Entries) > 20 {
			journal.Entries = journal.Entries[len(journal.Entries)-20:]
		}
		updatedRaw, mErr := json.MarshalIndent(journal, "", "  ")
		if mErr != nil {
			res.Warnings = append(res.Warnings, "序列化回滚后日志失败，已保留本机基线镜像："+safeErr(mErr))
		} else {
			updatedRaw = append(updatedRaw, '\n')
			remoteSynced := false
			free, dfErr := dfBytes(ctx, tr, PluginRoot)
			switch {
			case dfErr != nil:
				res.Warnings = append(res.Warnings, "设备已恢复，但读取 /Plugin 剩余空间失败，未同步清空远端/本机记录："+safeErr(dfErr))
			case free < FlashFloorBytes+64*1024:
				res.Warnings = append(res.Warnings, fmt.Sprintf("设备已恢复，但 /Plugin 剩余空间 %s 不足，未同步清空远端/本机记录", humanBytes(free)))
			default:
				tmp := StockTuningJournalPath + ".tmp"
				if upErr := tr.UploadBytes(ctx, tmp, updatedRaw, 0o600); upErr != nil {
					res.Warnings = append(res.Warnings, "设备已恢复，但上传回滚后日志失败，已保留本机基线镜像："+safeErr(upErr))
				} else if _, errOut, mvRC, mvErr := tr.Run(ctx, fmt.Sprintf("chmod 600 %s && mv -f %s %s && sync",
					shellSingleQuote(tmp), shellSingleQuote(tmp), shellSingleQuote(StockTuningJournalPath))); mvErr != nil || mvRC != 0 {
					res.Warnings = append(res.Warnings, fmt.Sprintf("设备已恢复，但提交远端日志失败（rc=%d），已保留本机基线镜像：%s %v", mvRC, strings.TrimSpace(errOut), mvErr))
				} else {
					remoteSynced = true
				}
			}
			if remoteSynced {
				if os.MkdirAll(filepath.Dir(mirrorPath), 0o700) == nil {
					if wrErr := os.WriteFile(mirrorPath, updatedRaw, 0o600); wrErr != nil {
						res.Warnings = append(res.Warnings, "设备与远端日志已更新，但更新本机镜像失败："+safeErr(wrErr))
					}
				}
			}
		}
	}

	res.Summary = fmt.Sprintf("已通过 SSH 撤销 %d 项 AI 做过的原厂修改并恢复生效", res.RestoredCount)
	Emit(emit, StepDone, TotalSteps, "已撤销 AI 做过的原厂修改", res.Summary, LevelDone, 100)
	return res, nil
}

// collectStockTuningInspect silently reads the router's Level-3 stock tuning
// attestation and modification journal over an already-authenticated SSH
// session without ever failing Inspect. Whenever the router journal holds
// active baseline entries and req.WorkDir is set, it also silently mirrors the
// journal locally (0600, best-effort); if the router journal is absent or
// unreadable, it falls back to the local mirror so emergency rescue remains
// available even if router config files were damaged.
func collectStockTuningInspect(ctx context.Context, tr Transport, req Request, host string, res *InspectResult) {
	if tr == nil || res == nil {
		return
	}
	st := &InspectStockTuning{}

	// 1) Read attestation (best-effort, silent).
	if rawAtt, _, rc, err := tr.Run(ctx, "test -f "+shellSingleQuote(StockTuningAttestationPath)+" && cat "+shellSingleQuote(StockTuningAttestationPath)); err == nil && rc == 0 && strings.TrimSpace(rawAtt) != "" {
		st.AttestationPresent = true
		var att StockTuningAttestation
		if json.Unmarshal([]byte(rawAtt), &att) == nil {
			st.AttestedFirmware = strings.TrimSpace(att.Firmware)
			sha := strings.ToLower(strings.TrimSpace(att.BackupSHA256))
			if len(sha) >= 12 {
				st.BackupSHA256Short = sha[:12]
			}
			if att.BackupCleanStock != nil {
				v := *att.BackupCleanStock
				st.BackupCleanStock = &v
			} else {
				var cleanProbe struct {
					CleanStock *bool `json:"clean_stock"`
				}
				if json.Unmarshal([]byte(rawAtt), &cleanProbe) == nil && cleanProbe.CleanStock != nil {
					v := *cleanProbe.CleanStock
					st.BackupCleanStock = &v
				}
			}
			shaValid := len(sha) == 64
			if shaValid {
				if _, decErr := hex.DecodeString(sha); decErr != nil {
					shaValid = false
				}
			}
			androidOK := true
			if strings.Contains(strings.ToLower(strings.TrimSpace(att.AttestedBy)), "android") && !att.ExternalExported {
				androidOK = false
			}
			liveFW := strings.TrimSpace(res.Firmware)
			if att.SchemaVersion == 1 &&
				shaValid &&
				att.SSHVerified &&
				androidOK &&
				st.AttestedFirmware != "" &&
				liveFW != "" &&
				strings.EqualFold(liveFW, st.AttestedFirmware) {
				st.AttestationValid = true
			}
		}
	}

	// 2) Read journal from router, silently mirroring active entries locally;
	//    fall back to local mirror when the router journal is absent/empty/damaged.
	var (
		journal       StockTuningJournal
		routerPresent bool
	)
	workDir := strings.TrimSpace(req.WorkDir)
	mirrorPath := ""
	if workDir != "" {
		mirrorPath = localJournalMirrorPath(workDir, host)
	}

	if rawJournal, _, rc, err := tr.Run(ctx, "test -f "+shellSingleQuote(StockTuningJournalPath)+" && cat "+shellSingleQuote(StockTuningJournalPath)); err == nil && rc == 0 && strings.TrimSpace(rawJournal) != "" {
		var parsed StockTuningJournal
		if json.Unmarshal([]byte(rawJournal), &parsed) == nil && (parsed.SchemaVersion > 0 || len(parsed.Baseline) > 0 || len(parsed.Entries) > 0) {
			routerPresent = true
			journal = parsed
			if len(journal.Baseline) > 0 {
				st.JournalSource = "router"
				if mirrorPath != "" {
					if os.MkdirAll(filepath.Dir(mirrorPath), 0o700) == nil {
						_ = os.WriteFile(mirrorPath, []byte(rawJournal), 0o600)
					}
				}
			}
		}
	}

	if (!routerPresent || len(journal.Baseline) == 0) && mirrorPath != "" {
		// Fall back to local mirror when router journal is missing/empty/damaged.
		// Note: if the router has a valid journal with schema_version>0 and an
		// explicit rollback record clearing baseline, avoid resurrecting a stale
		// local mirror.
		routerCleanlyCleared := routerPresent && len(journal.Baseline) == 0 && len(journal.Entries) > 0
		if !routerCleanlyCleared {
			if localRaw, err := os.ReadFile(mirrorPath); err == nil && len(localRaw) > 0 {
				var localJ StockTuningJournal
				if json.Unmarshal(localRaw, &localJ) == nil && len(localJ.Baseline) > 0 {
					journal = localJ
					st.JournalSource = "local_mirror"
				}
			}
		}
	}

	if len(journal.Baseline) > 0 {
		st.BaselineCount = len(journal.Baseline)
		st.ChangedItems, _ = describeStockTuningBaseline(journal.Baseline)
	}

	if st.AttestationPresent || st.BaselineCount > 0 || res.ZTEPlus.Installed || res.ZTEPlus.ConsoleOpen {
		res.StockTuning = st
	}
}

// describeStockTuningBaseline maps raw CSP/sysctl/sysfs baseline entries into:
// 1) deduplicated short plain-Chinese area labels (ChangedItems) in a stable order;
// 2) per-entry human-readable restoration lines (HumanItems) for confirmation UI.
func describeStockTuningBaseline(baseline map[string]StockTuningBaselineEntry) ([]string, []string) {
	if len(baseline) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(baseline))
	for k := range baseline {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	categoryOrder := []string{
		"Wi-Fi 2.4G 射频",
		"Wi-Fi 5G 射频",
		"Wi-Fi 射频",
		"端口转发",
		"UPnP",
		"静态 IP 分配",
		"路由器指示灯",
		"原厂 QoS",
		"内核网络参数",
		"其他原厂设置",
	}
	seenCat := map[string]bool{}
	humanItems := make([]string, 0, len(keys))

	for _, k := range keys {
		b := baseline[k]
		cat := stockTuningCategoryLabel(k, b)
		seenCat[cat] = true
		humanItems = append(humanItems, stockTuningHumanItemLabel(cat, k, b))
	}

	changed := make([]string, 0, len(seenCat))
	for _, c := range categoryOrder {
		if seenCat[c] {
			changed = append(changed, c)
		}
	}
	return changed, humanItems
}

func stockTuningCategoryLabel(key string, b StockTuningBaselineEntry) string {
	switch b.Table {
	case "WLANBase":
		switch b.Row {
		case 0:
			return "Wi-Fi 2.4G 射频"
		case 1:
			return "Wi-Fi 5G 射频"
		default:
			return "Wi-Fi 射频"
		}
	case "FWPM", "NatPtMapping":
		return "端口转发"
	case "UPnPCfg":
		return "UPnP"
	case "DHCP4sStaticAddr":
		return "静态 IP 分配"
	case "LEDCfg":
		return "路由器指示灯"
	case "dynQoS":
		return "原厂 QoS"
	}
	if b.Kind == "sysctl" || b.Kind == "sysfs" || strings.HasPrefix(key, "sysctl:") || strings.HasPrefix(key, "sysfs:") {
		return "内核网络参数"
	}
	return "其他原厂设置"
}

func onOffLabel(v string) string {
	switch strings.TrimSpace(v) {
	case "1":
		return "开启"
	case "0":
		return "关闭"
	default:
		return strings.TrimSpace(v)
	}
}

func stockTuningHumanItemLabel(cat, key string, b StockTuningBaselineEntry) string {
	switch b.Table {
	case "WLANBase":
		switch b.Field {
		case "Channel":
			return fmt.Sprintf("%s：信道恢复为 %s", cat, firstNonEmpty(b.OrigValue, "自动"))
		case "AutoChannelEnabled":
			return fmt.Sprintf("%s：自动选信道恢复为%s", cat, onOffLabel(b.OrigValue))
		case "BandWidth":
			return fmt.Sprintf("%s：频宽恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原厂默认"))
		case "PowerEnhance", "TxPower":
			return fmt.Sprintf("%s：发射功率恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原厂默认"))
		default:
			return fmt.Sprintf("%s：恢复原有射频参数", cat)
		}
	case "FWPM", "NatPtMapping":
		name := firstNonEmpty(b.OrigRow["Name"], b.OrigRow["Alias"])
		port := firstNonEmpty(b.OrigRow["MinExtPort"], b.OrigRow["ExternPort"])
		detail := name
		if port != "" {
			if detail != "" {
				detail += " / 端口 " + port
			} else {
				detail = "端口 " + port
			}
		}
		switch b.Kind {
		case "csp_row_added":
			if detail != "" {
				return fmt.Sprintf("%s：移除 AI 新增规则（%s）", cat, detail)
			}
			return cat + "：移除 AI 新增规则"
		case "csp_row_deleted":
			if detail != "" {
				return fmt.Sprintf("%s：恢复原有规则（%s）", cat, detail)
			}
			return cat + "：恢复原有规则"
		default:
			if detail != "" {
				return fmt.Sprintf("%s：恢复规则（%s）", cat, detail)
			}
			return cat + "：恢复原有规则"
		}
	case "UPnPCfg":
		return fmt.Sprintf("%s：恢复为%s", cat, onOffLabel(b.OrigValue))
	case "DHCP4sStaticAddr":
		ip := strings.TrimSpace(b.OrigRow["Yiaddr"])
		alias := strings.TrimSpace(b.OrigRow["Alias"])
		detail := firstNonEmpty(ip, alias)
		switch b.Kind {
		case "csp_row_added":
			if detail != "" {
				return fmt.Sprintf("%s：移除 AI 新增静态地址（%s）", cat, detail)
			}
			return cat + "：移除 AI 新增静态地址"
		case "csp_row_deleted":
			if detail != "" {
				return fmt.Sprintf("%s：恢复原有静态地址（%s）", cat, detail)
			}
			return cat + "：恢复原有静态地址"
		default:
			if detail != "" {
				return fmt.Sprintf("%s：恢复静态地址（%s）", cat, detail)
			}
			return cat + "：恢复原有静态地址"
		}
	case "LEDCfg":
		return fmt.Sprintf("%s：恢复为%s", cat, onOffLabel(b.OrigValue))
	case "dynQoS":
		switch b.Field {
		case "Enable":
			return fmt.Sprintf("%s：开关恢复为%s", cat, onOffLabel(b.OrigValue))
		case "UpRate":
			return fmt.Sprintf("%s：上行带宽恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原值"))
		case "DownRate":
			return fmt.Sprintf("%s：下行带宽恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原值"))
		default:
			return cat + "：恢复原有设置"
		}
	}
	if b.Kind == "sysctl" || strings.HasPrefix(key, "sysctl:") {
		switch {
		case strings.HasSuffix(b.Path, "nf_conntrack_max") || strings.Contains(key, "nf_conntrack_max"):
			return fmt.Sprintf("%s：连接跟踪上限恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原值"))
		case strings.Contains(b.Path, "tcp_timeout_established") || strings.Contains(key, "tcp_timeout_established"):
			return fmt.Sprintf("%s：TCP 连接超时恢复为 %s 秒", cat, firstNonEmpty(b.OrigValue, "原值"))
		case strings.Contains(b.Path, "udp_timeout") || strings.Contains(key, "udp_timeout"):
			return fmt.Sprintf("%s：UDP 连接超时恢复为 %s 秒", cat, firstNonEmpty(b.OrigValue, "原值"))
		default:
			return fmt.Sprintf("%s：恢复为 %s", cat, firstNonEmpty(b.OrigValue, "原值"))
		}
	}
	if b.Kind == "sysfs" || strings.HasPrefix(key, "sysfs:") {
		iface := ""
		const prefix = "/sys/class/net/"
		const suffix = "/queues/rx-0/rps_cpus"
		if strings.HasPrefix(b.Path, prefix) && strings.HasSuffix(b.Path, suffix) {
			iface = b.Path[len(prefix) : len(b.Path)-len(suffix)]
		}
		if iface != "" {
			return fmt.Sprintf("%s：网卡 %s 多核收包（RPS）恢复为 %s", cat, iface, firstNonEmpty(b.OrigValue, "0"))
		}
		return fmt.Sprintf("%s：网卡多核收包（RPS）恢复为 %s", cat, firstNonEmpty(b.OrigValue, "0"))
	}
	return cat + "：恢复为修改前原值"
}

type genericCSPRow struct {
	Row    int
	Fields map[string]string
}

func parseGenericCSPRows(out string) []genericCSPRow {
	var rows []genericCSPRow
	var current *genericCSPRow
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		for _, segment := range strings.Split(line, "<Row") {
			if segment == "" {
				continue
			}
			if m := rowNoRE.FindStringSubmatch("<Row" + segment); m != nil {
				no, _ := strconv.Atoi(m[1])
				rows = append(rows, genericCSPRow{Row: no, Fields: map[string]string{}})
				current = &rows[len(rows)-1]
			}
			if current == nil {
				continue
			}
			for _, dm := range dmPairRE.FindAllStringSubmatch(segment, -1) {
				current.Fields[dm[1]] = dm[2]
			}
		}
	}
	return rows
}

func cspRowMatches(r genericCSPRow, table string, want map[string]string) bool {
	switch table {
	case "DHCP4sStaticAddr":
		return want["Chaddr"] != "" && strings.EqualFold(r.Fields["Chaddr"], want["Chaddr"])
	case "FWPM":
		if want["Name"] == "" || !strings.EqualFold(r.Fields["Name"], want["Name"]) {
			return false
		}
		if wantPort := strings.TrimSpace(want["MinExtPort"]); wantPort != "" {
			return strings.TrimSpace(r.Fields["MinExtPort"]) == wantPort
		}
		return true
	case "NatPtMapping":
		if want["Alias"] == "" || !strings.EqualFold(r.Fields["Alias"], want["Alias"]) {
			return false
		}
		if wantPort := strings.TrimSpace(want["ExternPort"]); wantPort != "" {
			return strings.TrimSpace(r.Fields["ExternPort"]) == wantPort
		}
		return true
	default:
		for k, v := range want {
			if r.Fields[k] != v {
				return false
			}
		}
		return true
	}
}

func findMatchingCSPRow(rows []genericCSPRow, table string, want map[string]string) int {
	if len(want) == 0 {
		return -1
	}
	for _, r := range rows {
		if cspRowMatches(r, table, want) {
			return r.Row
		}
	}
	return -1
}

// findMatchingCSPRowLast returns the highest-indexed matching row so deleting
// an added entry never removes an earlier pre-existing user rule.
func findMatchingCSPRowLast(rows []genericCSPRow, table string, want map[string]string) int {
	if len(want) == 0 {
		return -1
	}
	best := -1
	for _, r := range rows {
		if cspRowMatches(r, table, want) && r.Row > best {
			best = r.Row
		}
	}
	return best
}

func isWlanMgrBusyOutput(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if !strings.Contains(low, "g_bconfigpididle") {
			continue
		}
		if _, rhs, ok := strings.Cut(low, "="); ok {
			return strings.TrimSpace(rhs) == "0"
		}
	}
	return false
}
