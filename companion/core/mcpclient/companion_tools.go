package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"zteplus-companion/core/localui"
	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// CompanionToolConfig configures the 6 local companion_* MCP tools registered
// in zteplus-tool mcp.
type CompanionToolConfig struct {
	// WorkDir optionally overrides the companion data directory (<workDir>/backups, keys).
	WorkDir string
	// ProfileDir optionally overrides the companion profile directory (profile.json).
	ProfileDir string
	// DefaultHost optionally overrides the router host when neither tool args
	// nor saved profile specify one.
	DefaultHost string
	// Deps optionally substitutes workflow transports (test seam). When nil,
	// webadapter.DefaultDeps() is used.
	Deps func(workflow.Request) workflow.Deps
}

// CompanionToolNames lists the 6 companion-local MCP tools in registration order.
var CompanionToolNames = []string{
	"companion_backups_list",
	"companion_inspect",
	"companion_backup_stock",
	"companion_install",
	"companion_restore_stock",
	"companion_rollback_stock_tuning",
}

func boolPtr(v bool) *bool { return &v }

// CompanionTools constructs the 6 companion-local MCP tools that work even when
// the router HTTP MCP endpoint (/api/v1/mcp) is offline or not yet installed.
func CompanionTools(cfg CompanionToolConfig) []LocalTool {
	r := &companionRunner{cfg: cfg}
	return []LocalTool{
		{
			Definition: Tool{
				Name:        "companion_backups_list",
				Description: "List all locally saved factory config.bin cold backups in the companion backup vault (<workDir>/backups/), sorted newest first (path, created_at, size, model, firmware, verified). Runs completely offline.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "List Saved Factory Cold Backups",
					ReadOnlyHint:    boolPtr(true),
					DestructiveHint: boolPtr(false),
					IdempotentHint:  boolPtr(true),
					OpenWorldHint:   boolPtr(false),
				},
			},
			Handler: r.handleBackupsList,
		},
		{
			Definition: Tool{
				Name:        "companion_inspect",
				Description: "Read-only inspection of the router using local companion transports (TCP port probes + stock Web admin API + SSH). Reports stock web reachability, model, firmware, Telnet/SSH state, ZTEPlus state, /Plugin free space, NAND bad blocks, and silent-upgrade switches.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"host": {"type": "string", "description": "Router IP or hostname (default from saved profile or 192.168.5.1)."},
						"web_password": {"type": "string", "description": "Stock router admin password (default from saved encrypted profile or ROUTER_PW)."},
						"ssh_key_path": {"type": "string", "description": "Path to local Ed25519 SSH private key (default from saved profile or <workDir>/keys/zteplus_ed25519)."},
						"ssh_user": {"type": "string", "description": "Optional SSH username override."},
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."},
						"profile_id": {"type": "string", "description": "Device profile ID (optional: auto, be5100, sr7410; empty auto-detects device model)."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "Inspect Router (Companion Local)",
					ReadOnlyHint:    boolPtr(true),
					DestructiveHint: boolPtr(false),
					IdempotentHint:  boolPtr(true),
					OpenWorldHint:   boolPtr(true),
				},
			},
			Handler: r.handleInspect,
		},
		{
			Definition: Tool{
				Name:        "companion_backup_stock",
				Description: "Download and round-trip verify a fresh factory config.bin cold backup from the router's stock web admin UI into <workDir>/backups/<timestamp>-stock/ with manifest.sha256.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"host": {"type": "string", "description": "Router IP or hostname (default from saved profile or 192.168.5.1)."},
						"web_password": {"type": "string", "description": "Stock router admin password (default from saved encrypted profile or ROUTER_PW)."},
						"ssh_key_path": {"type": "string", "description": "Optional SSH private key path to also capture device.json."},
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."},
						"profile_id": {"type": "string", "description": "Device profile ID (optional: auto, be5100, sr7410; empty auto-detects device model)."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "Create Factory Cold Backup",
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtr(false),
					IdempotentHint:  boolPtr(false),
					OpenWorldHint:   boolPtr(true),
				},
			},
			Handler: r.handleBackupStock,
		},
		{
			Definition: Tool{
				Name:        "companion_install",
				Description: "Idempotently install or re-flash ZTEPlus onto the router with mandatory cold backup gate, built-in Dropbear 2026.94 SSH bootstrap, firmware/bad-block/flash-budget safety gates, and optional local zteplus_xz/core_xz or GitHub Releases manifest_url.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"host": {"type": "string", "description": "Router IP or hostname (default from saved profile or 192.168.5.1)."},
						"web_password": {"type": "string", "description": "Stock router admin password (required for mandatory cold backup and Telnet/SSH bootstrap)."},
						"ssh_key_path": {"type": "string", "description": "Optional local Ed25519 SSH private key path."},
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."},
						"profile_id": {"type": "string", "description": "Device profile ID (optional: auto, be5100, sr7410; empty auto-detects device model)."},
						"zteplus_xz": {"type": "string", "description": "Local path to zteplus.xz (if omitted, fetched from manifest_url)."},
						"core_xz": {"type": "string", "description": "Local path to proxy core .xz (e.g. meow-rs.xz)."},
						"core_name": {"type": "string", "description": "Proxy core driver name (default meow-rs)."},
						"manifest_url": {"type": "string", "description": "Release manifest.json URL (defaults to official latest release when local artifacts are omitted)."},
						"auto_ssh": {"type": "boolean", "description": "Automatically bootstrap persistent SSH with built-in Dropbear if SSH is unavailable (default true)."},
						"lock_upgrade": {"type": "boolean", "description": "Lock the 4 stock silent-upgrade switches (default true)."},
						"keep_telnet": {"type": "boolean", "description": "Keep plaintext Telnet open after SSH verification (debug only, default false)."},
						"force_key": {"type": "boolean", "description": "Regenerate SSH key (old key is archived automatically, default false)."},
						"dropbear_path": {"type": "string", "description": "Optional local dropbear binary/directory override (leave empty to use built-in Dropbear 2026.94)."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "Install or Reflash ZTEPlus",
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtr(true),
					IdempotentHint:  boolPtr(true),
					OpenWorldHint:   boolPtr(true),
				},
			},
			Handler: r.handleInstall,
		},
		{
			Definition: Tool{
				Name:        "companion_restore_stock",
				Description: "Uninstall ZTEPlus and optionally restore a verified factory config.bin cold backup (tier='standard' keeps SSH and WAN/Wi-Fi; tier='full' with confirm_full=true also removes ssh32 and closes Telnet). Supports dry_run=true to verify the target backup and preview planned steps without mutating the router.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"tier": {"type": "string", "enum": ["standard", "full"], "description": "Recovery tier: standard (default, keeps SSH) or full (removes ssh32 and closes Telnet)."},
						"confirm_full": {"type": "boolean", "description": "Must be true to execute tier='full'."},
						"restore_config_bin": {"type": "boolean", "description": "When true with tier='full', also upload config_bin_path through stock web UI (reboots router)."},
						"config_bin_path": {"type": "string", "description": "Path or backup folder name of a verified config.bin cold backup to restore."},
						"keep_ssh": {"type": "boolean", "description": "Keep ssh32 even during full restore (debug escape hatch, default false)."},
						"delete_pre_existing_ssh": {"type": "boolean", "description": "Explicitly allow tier='full' to remove pre-existing or unknown-ownership ssh32 (default false; use with caution)."},
						"dry_run": {"type": "boolean", "description": "Preview mode: verifies target config.bin backup locally and reports planned steps without connecting to or mutating the router."},
						"host": {"type": "string", "description": "Router IP or hostname (default from saved profile or 192.168.5.1)."},
						"web_password": {"type": "string", "description": "Stock router admin password (needed when restore_config_bin=true)."},
						"ssh_key_path": {"type": "string", "description": "Path to local Ed25519 SSH private key."},
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."},
						"profile_id": {"type": "string", "description": "Device profile ID (optional: auto, be5100, sr7410; empty auto-detects device model)."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "Restore Router to Stock",
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtr(true),
					IdempotentHint:  boolPtr(false),
					OpenWorldHint:   boolPtr(true),
				},
			},
			Handler: r.handleRestoreStock,
		},
		{
			Definition: Tool{
				Name:        "companion_rollback_stock_tuning",
				Description: "SSH rescue rollback for Level-3 stock system tuning: connects over SSH (works even when ZTEPlus :9099 is down), reads stock-tuning-journal.json from router or local mirror, and restores every tuned stock CSP/sysctl/RPS setting back to its original pre-tuning baseline. Supports dry_run=true.",
				InputSchema: json.RawMessage(`{
					"type": "object",
					"properties": {
						"dry_run": {"type": "boolean", "description": "Preview planned restoration keys without mutating the router (default true; pass dry_run=false to execute live SSH rollback)."},
						"host": {"type": "string", "description": "Router IP or hostname (default from saved profile or 192.168.5.1)."},
						"ssh_key_path": {"type": "string", "description": "Path to local Ed25519 SSH private key."},
						"ssh_user": {"type": "string", "description": "Optional SSH username override."},
						"work_dir": {"type": "string", "description": "Optional override for the local companion data directory."},
						"profile_id": {"type": "string", "description": "Device profile ID (optional: auto, be5100, sr7410; empty auto-detects device model)."}
					},
					"additionalProperties": false
				}`),
				Annotations: &ToolAnnotations{
					Title:           "SSH Rescue Rollback Stock Tuning",
					ReadOnlyHint:    boolPtr(false),
					DestructiveHint: boolPtr(true),
					IdempotentHint:  boolPtr(true),
					OpenWorldHint:   boolPtr(true),
				},
			},
			Handler: r.handleRollbackStockTuning,
		},
	}
}

type companionRunner struct {
	cfg CompanionToolConfig
}

func decodeToolArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("参数格式错误: %w", err)
	}
	return nil
}

func (r *companionRunner) resolveBaseRequest(host, webPassword, sshKeyPath, sshUser, workDir, profileID string) (workflow.Request, localui.SavedCredentials) {
	saved := localui.LoadSavedCredentials(r.cfg.ProfileDir)
	effWorkDir := localui.DefaultWorkDir(firstNonEmptyStr(workDir, r.cfg.WorkDir, saved.WorkDir))
	effHost := firstNonEmptyStr(host, r.cfg.DefaultHost, saved.Host, "192.168.5.1")
	effPassword := firstNonEmptyStr(webPassword, os.Getenv("ROUTER_PW"), saved.WebPassword)
	effSSHKey := strings.TrimSpace(sshKeyPath)
	if effSSHKey == "" && strings.TrimSpace(workDir) != "" {
		if cand := webadapter.DefaultKeyPath(workflow.Request{WorkDir: effWorkDir}); cand != "" {
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				effSSHKey = cand
			}
		}
	}
	if effSSHKey == "" {
		effSSHKey = saved.SSHKeyPath
	}
	savedProfile := ""
	if strings.TrimSpace(host) == "" || strings.EqualFold(effHost, saved.Host) {
		savedProfile = saved.ProfileID
	}
	effProfile := firstNonEmptyStr(profileID, savedProfile)
	if strings.EqualFold(effProfile, "auto") {
		effProfile = ""
	}
	req := workflow.Request{
		Host:        effHost,
		WebPassword: effPassword,
		WorkDir:     effWorkDir,
		SSHKeyPath:  effSSHKey,
		SSHHostKey:  saved.SSHHostKey,
		SSHUser:     strings.TrimSpace(sshUser),
		ProfileID:   effProfile,
	}
	if req.SSHKeyPath == "" {
		if cand := webadapter.DefaultKeyPath(req); cand != "" {
			if _, err := os.Stat(cand); err == nil {
				req.SSHKeyPath = cand
			}
		}
	}
	return req, saved
}

func (r *companionRunner) depsFor(req workflow.Request) workflow.Deps {
	if r.cfg.Deps != nil {
		return r.cfg.Deps(req)
	}
	return webadapter.DefaultDeps()
}

func (r *companionRunner) handleBackupsList(_ context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		WorkDir string `json:"work_dir"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	saved := localui.LoadSavedCredentials(r.cfg.ProfileDir)
	wd := localui.DefaultWorkDir(firstNonEmptyStr(args.WorkDir, r.cfg.WorkDir, saved.WorkDir))
	entries, err := localui.ListBackups(wd)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}

	type backupView struct {
		ID            string `json:"id"`
		RelPath       string `json:"rel_path"`
		DirName       string `json:"dir_name,omitempty"`
		Path          string `json:"path"`
		ConfigBinPath string `json:"config_bin_path"`
		Host          string `json:"host,omitempty"`
		Model         string `json:"model,omitempty"`
		Firmware      string `json:"firmware,omitempty"`
		CreatedAt     string `json:"created_at"`
		Size          int64  `json:"size"`
		SizeBytes     int64  `json:"size_bytes"`
		Verified      bool   `json:"verified"`
		SHA256        string `json:"sha256,omitempty"`
	}
	out := make([]backupView, 0, len(entries))
	for _, e := range entries {
		out = append(out, backupView{
			ID:            e.ID,
			RelPath:       e.RelPath,
			DirName:       e.DirName,
			Path:          e.ConfigBinPath,
			ConfigBinPath: e.ConfigBinPath,
			Host:          e.Host,
			Model:         e.Model,
			Firmware:      e.Firmware,
			CreatedAt:     e.CreatedAt,
			Size:          e.SizeBytes,
			SizeBytes:     e.SizeBytes,
			Verified:      e.Verified,
			SHA256:        e.SHA256,
		})
	}
	return map[string]any{
		"work_dir":    wd,
		"backups_dir": filepath.Join(wd, "backups"),
		"count":       len(out),
		"backups":     out,
	}, nil
}

func (r *companionRunner) handleInspect(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		Host        string `json:"host"`
		WebPassword string `json:"web_password"`
		SSHKeyPath  string `json:"ssh_key_path"`
		SSHUser     string `json:"ssh_user"`
		WorkDir     string `json:"work_dir"`
		ProfileID   string `json:"profile_id"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	req, _ := r.resolveBaseRequest(args.Host, args.WebPassword, args.SSHKeyPath, args.SSHUser, args.WorkDir, args.ProfileID)
	res, err := workflow.Inspect(ctx, req, r.depsFor(req), nil)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}
	return res, nil
}

func (r *companionRunner) handleBackupStock(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		Host        string `json:"host"`
		WebPassword string `json:"web_password"`
		SSHKeyPath  string `json:"ssh_key_path"`
		WorkDir     string `json:"work_dir"`
		ProfileID   string `json:"profile_id"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	req, _ := r.resolveBaseRequest(args.Host, args.WebPassword, args.SSHKeyPath, "", args.WorkDir, args.ProfileID)
	localui.EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.BackupStock(ctx, req, r.depsFor(req), nil)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}
	return res, nil
}

func (r *companionRunner) handleInstall(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		Host         string `json:"host"`
		WebPassword  string `json:"web_password"`
		SSHKeyPath   string `json:"ssh_key_path"`
		WorkDir      string `json:"work_dir"`
		ProfileID    string `json:"profile_id"`
		ZteplusXZ    string `json:"zteplus_xz"`
		CoreXZ       string `json:"core_xz"`
		CoreName     string `json:"core_name"`
		ManifestURL  string `json:"manifest_url"`
		AutoSSH      *bool  `json:"auto_ssh"`
		LockUpgrade  *bool  `json:"lock_upgrade"`
		KeepTelnet   bool   `json:"keep_telnet"`
		ForceKey     bool   `json:"force_key"`
		DropbearPath string `json:"dropbear_path"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	req, saved := r.resolveBaseRequest(args.Host, args.WebPassword, args.SSHKeyPath, "", args.WorkDir, args.ProfileID)
	localui.EnsureDataDirNotice(req.WorkDir)

	autoSSH := true
	if args.AutoSSH != nil {
		autoSSH = *args.AutoSSH
	}
	lockUpgrade := true
	if args.LockUpgrade != nil {
		lockUpgrade = *args.LockUpgrade
	}
	manifestURL := strings.TrimSpace(args.ManifestURL)
	if (strings.TrimSpace(args.ZteplusXZ) == "" || strings.TrimSpace(args.CoreXZ) == "") && manifestURL == "" {
		manifestURL = workflow.DefaultManifestURL
	}
	opts := workflow.InstallOptions{
		ZteplusXZPath:    strings.TrimSpace(args.ZteplusXZ),
		CoreXZPath:       strings.TrimSpace(args.CoreXZ),
		CoreName:         firstNonEmptyStr(args.CoreName, "meow-rs"),
		ManifestURL:      manifestURL,
		SetupSSHIfNeeded: autoSSH,
		SSHOptions: workflow.SetupSSHOptions{
			LockUpgrade:  lockUpgrade,
			KeepTelnet:   args.KeepTelnet,
			ForceKey:     args.ForceKey,
			DropbearPath: firstNonEmptyStr(args.DropbearPath, saved.Dropbear),
		},
	}

	res, err := workflow.InstallZTEPlus(ctx, req, r.depsFor(req), opts, nil)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}
	// Red line 6: never expose newly generated tokens into AI transcripts.
	haTokenSet := res.HAToken != ""
	sanitized := *res
	sanitized.HAToken = ""
	return struct {
		*workflow.InstallResult
		HATokenSet bool `json:"ha_token_set"`
	}{
		InstallResult: &sanitized,
		HATokenSet:    haTokenSet,
	}, nil
}

func (r *companionRunner) handleRestoreStock(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		Tier                 string `json:"tier"`
		ConfirmFull          bool   `json:"confirm_full"`
		RestoreConfigBin     bool   `json:"restore_config_bin"`
		ConfigBinPath        string `json:"config_bin_path"`
		KeepSSH              bool   `json:"keep_ssh"`
		DeletePreExistingSSH bool   `json:"delete_pre_existing_ssh"`
		DryRun               bool   `json:"dry_run"`
		Host                 string `json:"host"`
		WebPassword          string `json:"web_password"`
		SSHKeyPath           string `json:"ssh_key_path"`
		WorkDir              string `json:"work_dir"`
		ProfileID            string `json:"profile_id"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	tier := workflow.RestoreTier(firstNonEmptyStr(args.Tier, string(workflow.RestoreStandard)))
	if tier != workflow.RestoreStandard && tier != workflow.RestoreFull {
		return nil, fmt.Errorf("未知的恢复档位 %q（仅支持 standard 或 full）", args.Tier)
	}

	req, _ := r.resolveBaseRequest(args.Host, args.WebPassword, args.SSHKeyPath, "", args.WorkDir, args.ProfileID)
	restoreBin := args.RestoreConfigBin
	resolvedConfigPath := ""
	if strings.TrimSpace(args.ConfigBinPath) != "" {
		p, err := resolveConfigBinPath(req.WorkDir, args.ConfigBinPath)
		if err != nil {
			return nil, err
		}
		resolvedConfigPath = p
	}

	if args.DryRun {
		return previewRestoreStock(req, tier, args.ConfirmFull, restoreBin, resolvedConfigPath, args.KeepSSH, args.DeletePreExistingSSH)
	}

	opts := workflow.RestoreOptions{
		Tier:                 tier,
		ConfirmFull:          args.ConfirmFull,
		RestoreConfigBin:     restoreBin,
		ConfigBinPath:        resolvedConfigPath,
		KeepSSH:              args.KeepSSH,
		DeletePreExistingSSH: args.DeletePreExistingSSH,
	}
	res, err := workflow.RestoreStock(ctx, req, r.depsFor(req), opts, nil)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}
	return res, nil
}

func previewRestoreStock(
	req workflow.Request,
	tier workflow.RestoreTier,
	confirmFull bool,
	restoreConfigBin bool,
	configBinPath string,
	keepSSH bool,
	deletePreExistingSSH bool,
) (map[string]any, error) {
	steps := []string{
		"停止 ZTEPlus 守护进程与代理核心并执行 watchdog 清理",
		"清理全部 ZTEPLUS_* 防火墙链与 SideStore 规则",
		"卸载 /var/run/zteplus tmpfs、清理 cgroup 并删除 /Plugin/zteplus 与 /Plugin/apps/zteplus",
		"删除 zteplus 的 PluginInfo 注册行（保留原厂 uu / wanchen 行）",
		"执行卸载后残留检查",
	}
	warnings := []string{}

	if tier == workflow.RestoreFull {
		if keepSSH {
			steps = append(steps, "按 keep_ssh=true 保留 ssh32 救援 SSH 通道")
		} else if deletePreExistingSSH {
			steps = append(steps, "按 delete_pre_existing_ssh=true 强制移除 ssh32（含已有或未知归属 SSH）并在最后停止 dropbear")
		} else {
			steps = append(steps, "删除本工具创建的 ssh32 PluginInfo 行与 /Plugin/ssh32 目录（已有/未知归属 SSH 默认保留），并在最后停止 dropbear")
		}
		steps = append(steps, "关闭 TelnetCfg 与 PortControl 中的 Telnet 开关并停止 telnetd")
		if !confirmFull {
			warnings = append(warnings, "tier=full 实际执行时必须传入 confirm_full=true")
		}
	} else if restoreConfigBin {
		warnings = append(warnings, "导入原厂 config.bin 覆盖网络设置仅在 tier=full 时生效")
	}

	out := map[string]any{
		"dry_run":                 true,
		"host":                    req.HostOrDefault(),
		"tier":                    string(tier),
		"confirm_full":            confirmFull,
		"keep_ssh":                keepSSH || tier == workflow.RestoreStandard,
		"delete_pre_existing_ssh": deletePreExistingSSH,
		"restore_config_bin":      restoreConfigBin,
		"config_bin_path":         configBinPath,
	}

	if restoreConfigBin || configBinPath != "" {
		if configBinPath == "" {
			return nil, errors.New("勾选了 restore_config_bin 但未提供 config_bin_path")
		}
		blob, err := os.ReadFile(configBinPath)
		if err != nil {
			return nil, fmt.Errorf("无法读取冷备文件 %s: %w", configBinPath, err)
		}
		container, err := ztecfg.DecodeAuto(blob)
		if err != nil {
			return nil, fmt.Errorf("冷备文件 %s 无法解码: %w", configBinPath, err)
		}
		if err := ztecfg.RoundTripVerify(blob, ztecfg.KeyPair{Key: container.Key, IV: container.IV}); err != nil {
			return nil, fmt.Errorf("冷备文件 %s 往返校验失败: %w", configBinPath, err)
		}
		manifestVerified := workflow.VerifyManifest(filepath.Dir(configBinPath)) == nil
		out["backup_verified"] = true
		out["manifest_verified"] = manifestVerified
		out["backup_size_bytes"] = len(blob)
		out["backup_xml_bytes"] = len(container.XML)
		out["backup_key"] = container.Key
		if tier == workflow.RestoreFull && restoreConfigBin {
			steps = append(steps, fmt.Sprintf("通过原厂 Web 导入已校验的原厂备份 %s 并等待路由器重启（约 1-2 分钟）", filepath.Base(configBinPath)))
			if req.WebPassword == "" {
				warnings = append(warnings, "导入 config.bin 覆盖网络设置需要提供原厂管理员密码（web_password 或已保存凭据）")
			}
		}
	}

	out["planned_steps"] = steps
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
}

func (r *companionRunner) handleRollbackStockTuning(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		DryRun     *bool  `json:"dry_run"`
		Host       string `json:"host"`
		SSHKeyPath string `json:"ssh_key_path"`
		SSHUser    string `json:"ssh_user"`
		WorkDir    string `json:"work_dir"`
		ProfileID  string `json:"profile_id"`
	}
	if err := decodeToolArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	dryRun := true
	if args.DryRun != nil {
		dryRun = *args.DryRun
	}
	req, _ := r.resolveBaseRequest(args.Host, "", args.SSHKeyPath, args.SSHUser, args.WorkDir, args.ProfileID)
	deps := r.depsFor(req)
	res, err := workflow.RollbackStockTuning(ctx, req, deps, workflow.RollbackStockTuningOptions{
		DryRun: dryRun,
	}, nil)
	if err != nil {
		return nil, errors.New(workflow.Redact(err.Error()))
	}
	return res, nil
}

func resolveConfigBinPath(workDir, raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !filepath.IsAbs(p) {
		slash := strings.ReplaceAll(p, "\\", "/")
		hasTraversal := false
		for _, seg := range strings.Split(slash, "/") {
			if seg == ".." {
				hasTraversal = true
				break
			}
		}
		if !hasTraversal {
			inVault := filepath.Join(localui.DefaultWorkDir(workDir), "backups", filepath.FromSlash(slash))
			if fi, err := os.Stat(inVault); err == nil {
				if fi.IsDir() {
					return filepath.Join(inVault, "config.bin"), nil
				}
				return inVault, nil
			}
		}
	}
	if fi, err := os.Stat(p); err == nil && fi.IsDir() {
		return filepath.Join(p, "config.bin"), nil
	}
	return p, nil
}

func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
