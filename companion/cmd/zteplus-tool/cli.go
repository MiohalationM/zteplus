package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"

	"zteplus-companion/core/localui"
	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// cliOptions carries the parsed command line.
type cliOptions struct {
	Command              string
	Host                 string
	WebPassword          string
	WorkDir              string
	SSHKey               string
	SSHUser              string
	BindAddr             string
	ProfileID            string
	TelnetEnable         bool
	Tier                 string
	ConfirmFull          bool
	RestoreBin           string
	DeletePreExistingSSH bool
	ZteplusXZ            string
	ManifestURL          string
	MirrorMode           string
	MirrorPrefix         string
	DropbearPath         string
	KeepTelnet           bool
	LockUpgrade          bool
	ForceKey             bool
	ChainStockUU         bool
	AutoSSH              bool
	PanelPassword        string
	ClearPanelPassword   bool
	DryRun               bool
	JSON                 bool
}

// cliDeps builds the production transports. It is a variable so tests can
// substitute offline fakes.
var cliDeps = productionDeps

// productionDeps wires the real web/SSH/Telnet/HTTPS clients.
func productionDeps(_ workflow.Request) workflow.Deps {
	return webadapter.DefaultDeps()
}

// defaultKeyPath prefers <workDir>/keys/zteplus_ed25519, then the legacy
// keys/be5100_ed25519 next to the executable.
func defaultKeyPath(req workflow.Request) string {
	return webadapter.DefaultKeyPath(req)
}

// runCLI dispatches one CLI subcommand.
func runCLI(stdout io.Writer, opts cliOptions, stderr io.Writer) error {
	if opts.Command == "" {
		return usageError()
	}
	req := workflow.Request{
		Host:        opts.Host,
		WebPassword: opts.WebPassword,
		WorkDir:     localui.DefaultWorkDir(opts.WorkDir),
		SSHKeyPath:  opts.SSHKey,
		SSHUser:     opts.SSHUser,
		SSHBindAddr: opts.BindAddr,
		ProfileID:   opts.ProfileID,
	}
	deps := cliDeps(req)

	emit := func(e workflow.Event) {
		if opts.JSON {
			data, err := json.Marshal(e)
			if err == nil {
				fmt.Fprintln(stdout, string(data))
			}
			return
		}
		prefix := fmt.Sprintf("[%3d%%] ", e.Percent)
		fmt.Fprintf(stdout, "%s%s", prefix, e.Title)
		if e.Detail != "" {
			fmt.Fprintf(stdout, " — %s", e.Detail)
		}
		fmt.Fprintln(stdout)
	}

	ctx := context.Background()
	var (
		result any
		err    error
	)
	switch opts.Command {
	case "plugins-status", "plugins-disable-all", "plugins-recover":
		if opts.DryRun && opts.Command != "plugins-status" {
			return errors.New("插件维护只读预览请使用 plugins-status")
		}
		action := workflow.PluginAction(strings.TrimPrefix(opts.Command, "plugins-"))
		result, err = workflow.RescuePlugins(ctx, req, deps, action, emit)
	case "inspect":
		result, err = workflow.Inspect(ctx, req, deps, emit)
	case "backup":
		result, err = workflow.BackupStock(ctx, req, deps, emit)
	case "telnet":
		result, err = workflow.SetTelnet(ctx, req, deps, opts.TelnetEnable, emit)
	case "ssh":
		localui.EnsureDataDirNotice(req.WorkDir)
		result, err = workflow.SetupSSH(ctx, req, deps, workflow.SetupSSHOptions{
			LockUpgrade:  opts.LockUpgrade,
			KeepTelnet:   opts.KeepTelnet,
			ForceKey:     opts.ForceKey,
			ChainStockUU: opts.ChainStockUU,
			DropbearPath: opts.DropbearPath,
		}, emit)
	case "lock-upgrade":
		result, err = workflow.LockUpgradeSwitches(ctx, req, deps, emit)
	case "install":
		localui.EnsureDataDirNotice(req.WorkDir)
		manifest := opts.ManifestURL
		if strings.TrimSpace(opts.ZteplusXZ) == "" && manifest == "" {
			manifest = workflow.DefaultManifestURL
		}
		result, err = workflow.InstallZTEPlus(ctx, req, deps, workflow.InstallOptions{
			ZteplusXZPath:    opts.ZteplusXZ,
			ManifestURL:      manifest,
			MirrorMode:       opts.MirrorMode,
			MirrorPrefix:     opts.MirrorPrefix,
			SetupSSHIfNeeded: opts.AutoSSH,
			ChainStockUU:     opts.ChainStockUU,
			SSHOptions: workflow.SetupSSHOptions{
				LockUpgrade:  opts.LockUpgrade,
				KeepTelnet:   opts.KeepTelnet,
				ForceKey:     opts.ForceKey,
				ChainStockUU: opts.ChainStockUU,
				DropbearPath: opts.DropbearPath,
			},
		}, emit)
	case "restore":
		result, err = workflow.RestoreStock(ctx, req, deps, workflow.RestoreOptions{
			Tier:                 workflow.RestoreTier(opts.Tier),
			ConfirmFull:          opts.ConfirmFull,
			RestoreConfigBin:     opts.RestoreBin != "",
			ConfigBinPath:        opts.RestoreBin,
			DeletePreExistingSSH: opts.DeletePreExistingSSH,
			AllowTelnetFallback:  opts.WebPassword != "",
		}, emit)
	case "reset-panel-password":
		result, err = workflow.ResetPanelPassword(ctx, req, deps, workflow.ResetPanelPasswordOptions{
			NewPassword: opts.PanelPassword,
			Clear:       opts.ClearPanelPassword,
		}, emit)
	case "unlock-stock-tuning":
		result, err = workflow.AuthorizeStockTuning(ctx, req, deps, workflow.AuthorizeStockTuningOptions{
			ToolVersion:      "ZTEPlus-Tool " + effectiveVersion(),
			Platform:         runtime.GOOS,
			ExternalExported: true,
			AllowFreshBackup: true,
		}, emit)
	case "rollback-stock-tuning":
		result, err = workflow.RollbackStockTuning(ctx, req, deps, workflow.RollbackStockTuningOptions{
			DryRun: opts.DryRun,
		}, emit)
	case "keygen":
		kp, keyErr := sshclient.GenerateEd25519Keypair("zteplus-companion")
		if keyErr != nil {
			return keyErr
		}
		path := firstNonEmpty(opts.SSHKey, filepath.Join(req.WorkDirOrDefault(), "keys", "zteplus_ed25519"))
		if writeErr := sshclient.WriteKeyFile(path, kp.PrivateKeyPEM); writeErr != nil {
			return writeErr
		}
		result = map[string]string{"key_path": path, "public_key": kp.PublicKeyLine, "fingerprint": kp.Fingerprint}
	case "ssh-keys":
		result, err = workflow.ListAuthorizedKeys(ctx, req, deps)
	case "check-update":
		result, err = workflow.CheckUpdates(ctx, deps, workflow.UpdateCheckOptions{
			ManifestURL:        opts.ManifestURL,
			MirrorMode:         opts.MirrorMode,
			MirrorPrefix:       opts.MirrorPrefix,
			CurrentToolVersion: effectiveVersion(),
		})
	case "profiles":
		type cliProfileView struct {
			workflow.ProfileOption
			Model            string `json:"model,omitempty"`
			NoPluginPlatform bool   `json:"no_plugin_platform,omitempty"`
			LitePlatform     bool   `json:"lite_platform,omitempty"`
		}
		opts := workflow.ProfileOptions()
		out := make([]cliProfileView, 0, len(opts))
		for _, opt := range opts {
			view := cliProfileView{ProfileOption: opt}
			if p, ok := ztecfg.ProfileByID(opt.ID); ok {
				view.Model = p.Model
				view.NoPluginPlatform = p.NoPluginPlatform
				view.LitePlatform = p.LitePlatform
			}
			out = append(out, view)
		}
		result = out
	default:
		return usageError()
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		data, marshalErr := json.MarshalIndent(map[string]any{"ok": true, "data": result}, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		fmt.Fprintln(stdout, string(data))
		return nil
	}
	data, marshalErr := json.MarshalIndent(result, "", "  ")
	if marshalErr != nil {
		return marshalErr
	}
	fmt.Fprintln(stdout, string(data))
	return nil
}

func usageError() error {
	return errors.New(`用法:
  zteplus-tool                       打开本地图形界面（独立应用窗口）
  zteplus-tool --browser             使用默认浏览器标签页打开本地界面
  zteplus-tool --cli inspect         只读体检
  zteplus-tool --cli plugins-status       通过已有 SSH 查询插件和停用标记（Lite 加 --profile e2631 / e2633 / sr6105 / sr6110 / sr6211）
  zteplus-tool --cli plugins-disable-all  停用全部插件，主程序失联时禁止下次自启（需 --host）
  zteplus-tool --cli plugins-recover      仅恢复插件管理，需主程序在线（需 --host）
  zteplus-tool --cli backup          冷备原厂 config.bin
  zteplus-tool --cli telnet          开启 LAN Telnet（--enable=false 关闭）
  zteplus-tool --cli ssh             一键固化 SSH（--force-key 重新生成密钥；--chain-stock-uu 启用 UU 链式共存 Beta）
  zteplus-tool --cli ssh-keys        查看路由器已授权的 SSH 公钥列表
  zteplus-tool --cli lock-upgrade    单独关闭原厂 4 项静默升级开关
  zteplus-tool --cli install         安装 ZTEPlus（支持 --mirror-mode、--mirror-prefix 与 --chain-stock-uu）
  zteplus-tool --cli check-update    检查 GitHub Releases 签名更新（支持镜像加速回退）
  zteplus-tool --cli restore               恢复原厂（--tier full 需 --confirm-full）
  zteplus-tool --cli reset-panel-password  重置 ZTEPlus 面板密码（--panel-password 或 --clear-panel-password）
  zteplus-tool --cli unlock-stock-tuning   核验冷备与 SSH 通道，签发原厂底层联合调优解锁凭证
  zteplus-tool --cli rollback-stock-tuning 通过 SSH 救援回滚全部原厂底层调优至出厂基线（支持 --dry-run）
  zteplus-tool --cli keygen                只生成一对新的 Ed25519 密钥
  zteplus-tool --cli profiles              列出支持的机型档案（注：e2631 / e2633 / sr6105 / sr6110 / sr6211 为 Beta 轻量增强模式）
  zteplus-tool mcp [--url URL] [--token T] 启动 Stdio MCP 桥接（供 AI 客户端调用）
  zteplus-tool ctl <子命令> [参数]         通过 MCP 接口远程诊断与控制路由器（ctl --help 查看子命令）`)
}
