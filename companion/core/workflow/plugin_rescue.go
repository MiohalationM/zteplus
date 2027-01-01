package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

type PluginAction string

const (
	PluginStatus     PluginAction = "status"
	PluginDisableAll PluginAction = "disable-all"
	PluginRecover    PluginAction = "recover"
	// Matches a.store.Path()+".plugins-disabled" in the full daemon. The
	// emergency latch must remain independent of the installation registry.
	pluginMarker = ConfigPath + ".plugins-disabled"
)

type PluginRescueResult struct {
	Items       []RescueItem `json:"items,omitempty"`
	Quarantined int          `json:"quarantined,omitempty"`
	Action      PluginAction `json:"action"`
	Marker      bool         `json:"marker_present"`
	Online      bool         `json:"control_online"`
	Disabled    *bool        `json:"disabled,omitempty"`
	Ready       *bool        `json:"ready,omitempty"`
	Running     *int         `json:"running,omitempty"`
	Partial     bool         `json:"partial,omitempty"`
	Summary     string       `json:"summary"`
}

type pluginReply struct {
	Item        *RescueItem
	Items       []RescueItem
	Quarantined int
	Disabled    *bool `json:"disabled"`
	Ready       *bool `json:"ready"`
	Plugins     struct {
		Running *int `json:"running"`
	} `json:"plugins"`
	Error string `json:"error"`
}

// Use the standard Full or Lite installation layout. Reject links and special
// files rather than repairing, traversing or replacing them during rescue.
const pluginLayoutGuard = `for d in ` + PluginRoot + " " + PkgDir + " " + ConfigDir + `; do
  [ -d "$d" ] && [ ! -L "$d" ] || exit 40
done
[ ! -L ` + ConfigPath + ` ] && { [ ! -e ` + ConfigPath + ` ] || [ -f ` + ConfigPath + ` ]; } || exit 41
m=` + pluginMarker + `
[ ! -L "$m" ] || exit 42
[ ! -e "$m" ] || [ -f "$m" ] || exit 42
`

const markerProbe = pluginLayoutGuard + `if [ -f "$m" ]; then echo present; else echo absent; fi`

// The daemon uses Lstat: even a partially written regular marker inhibits
// autostart. Never truncate an existing marker. There is no SSH removal path.
const createMarker = pluginLayoutGuard + `if [ ! -e "$m" ]; then
  umask 077
  set -C || exit 43
  printf 'disabled\n' > "$m" || exit 44
  sync || exit 45
fi`

func markerCommand(cmd string, lite bool) string {
	return markerCommandFor(cmd, ztecfg.DeviceProfile{LitePlatform: lite})
}

func markerCommandFor(cmd string, profile ztecfg.DeviceProfile) string {
	if !profile.LitePlatform {
		return cmd
	}
	l := liteLayoutFor(profile)
	return strings.NewReplacer(ConfigPath, l.ConfigPath, ConfigDir, l.BinDir, PkgDir, l.BaseDir, PluginRoot, l.RootDir).Replace(cmd)
}

func pluginMarkerPresent(ctx context.Context, tr Transport, lite bool) (bool, error) {
	return pluginMarkerPresentFor(ctx, tr, ztecfg.DeviceProfile{LitePlatform: lite})
}

func pluginMarkerPresentFor(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile) (bool, error) {
	out, _, code, err := tr.Run(ctx, markerCommandFor(markerProbe, profile))
	if err == nil && code == 0 {
		switch strings.TrimSpace(out) {
		case "present":
			return true, nil
		case "absent":
			return false, nil
		}
	}
	return false, errors.New("无法核实 ZTEPlus 的安装目录和停用标记，请检查 SSH 和安装状态")
}

var errCtlOffline = errors.New("ZTEPlus 本机控制通道无响应")
var errCtlRejected = errors.New("主程序未确认操作，请检查插件状态和闪存余量")

func persistOfflineMarker(ctx context.Context, tr Transport, present, lite, direct bool) error {
	return persistOfflineMarkerFor(ctx, tr, present, ztecfg.DeviceProfile{LitePlatform: lite}, direct)
}

func persistOfflineMarkerFor(ctx context.Context, tr Transport, present bool, profile ztecfg.DeviceProfile, direct bool) error {
	if present {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root := PluginRoot
	if profile.LitePlatform {
		root = liteLayoutFor(profile).RootDir
	}
	free, err := dfBytes(ctx, tr, root)
	if err != nil || free < FlashFloorBytes+4096 {
		return ErrFlashFloor
	}
	cmd := createMarker
	if direct {
		cmd = strings.ReplaceAll(cmd, ".plugins-disabled", ".direct")
	}
	_, _, code, err := tr.Run(ctx, markerCommandFor(cmd, profile))
	if err != nil || code != 0 {
		return errors.New("停用标记写入或同步未获确认，请重新查询状态")
	}
	free, err = dfBytes(ctx, tr, root)
	if err != nil || free < FlashFloorBytes {
		return errors.New("已尝试写入停用标记，无法确认剩余空间达到 2.5 MiB，请检查闪存")
	}
	return nil
}

// RescuePlugins keeps the existing CLI entry for global operations.
func RescuePlugins(ctx context.Context, req Request, deps Deps, action PluginAction, emit ProgressFunc) (*PluginRescueResult, error) {
	return RescueSelection(ctx, req, deps, action, "", "", emit)
}
func RescueSelection(ctx context.Context, req Request, deps Deps, action PluginAction, id, etag string, emit ProgressFunc) (*PluginRescueResult, error) {
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	lite := profile.LitePlatform
	if !lite && profile.Capabilities().Tier != "full" {
		return nil, pluginPlatformUnsupportedErr(profile, "插件救援")
	}
	switch action {
	case PluginStatus, PluginDisableAll, PluginRecover, PluginDirect, PluginRestart:
		if id != "" || etag != "" {
			return nil, errCtlRejected
		}
	case PluginStop, PluginRevoke, PluginDelete, PluginRollback:
		if !validRescueTarget(lite, id, etag) {
			return nil, errCtlRejected
		}
	default:
		return nil, errors.New("未知的插件维护操作")
	}
	if strings.TrimSpace(req.Host) == "" {
		return nil, errors.New("请明确选择要维护的路由器")
	}
	Emit(emit, StepSSH, TotalSteps, "通过已有 SSH 检查插件状态", "", LevelInfo, 10)
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	tr, err := deps.openSSH(ctx, Request{
		Host: req.Host, ProfileID: req.ProfileID, WorkDir: req.WorkDir,
		SSHKeyPath: req.SSHKeyPath, SSHHostKey: req.SSHHostKey, SSHBindAddr: req.SSHBindAddr, SSHUser: req.SSHUser,
	})
	if err != nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("SSH 主机指纹已变更，已中止插件维护: %w", sshclient.ErrHostKeyChanged)
		}
		return nil, errors.New("插件救援需要已有且可用的 SSH 连接，请检查主机和私钥")
	}
	defer tr.Close()
	board, _, rc, probeErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null")
	bt := strings.TrimSpace(board)
	detected, known := ztecfg.ProfileByBoardOrModel("", bt)
	if probeErr != nil || rc != 0 || !known {
		if isAutoProfileID(req.ProfileID) {
			return nil, errors.New("无法识别主板，已中止插件救援")
		}
		if probeErr == nil && rc == 0 && bt != "" {
			if probed, ok := probeTransportProfile(ctx, tr, bt); !ok || !strings.EqualFold(probed.ID, profile.ID) {
				return nil, fmt.Errorf("主板 %s 无法确认为指定档案 %s，已中止插件救援", bt, profile.ID)
			}
		}
	} else if isAutoProfileID(req.ProfileID) {
		profile = detected
	} else if !profile.AcceptsBoardType(bt) {
		return nil, fmt.Errorf("主板档案 %s 与指定档案 %s 不一致，已中止插件救援", detected.ID, profile.ID)
	} else if isSharedBoardType(bt) {
		probed, ok := probeTransportProfile(ctx, tr, bt)
		if !ok || !strings.EqualFold(probed.ID, profile.ID) {
			return nil, fmt.Errorf("路由器实测型号 %s 与指定档案 %s 不一致，已中止插件救援", probed.ID, profile.ID)
		}
	}
	lite = profile.SupportsLitePlatform()
	if !lite && profile.SupportTier() != "full" {
		return nil, pluginPlatformUnsupportedErr(profile, "插件救援")
	}
	if id != "" && !validRescueTarget(lite, id, etag) {
		return nil, errCtlRejected
	}
	if action != PluginStatus {
		release, lockErr := acquireMaintenanceWithReconnect(ctx, tr, sshMaintenanceReconnect(req, tr, deps))
		if lockErr != nil {
			return nil, lockErr
		}
		defer release()
	}
	marker, err := pluginMarkerPresentFor(ctx, tr, profile)
	if err != nil && isAutoProfileID(req.ProfileID) && isSharedBoardType(bt) {
		if probed, ok := probeTransportProfile(ctx, tr, bt); ok && !strings.EqualFold(probed.ID, profile.ID) && probed.SupportsLitePlatform() {
			profile = probed
			lite = profile.SupportsLitePlatform()
			marker, err = pluginMarkerPresentFor(ctx, tr, profile)
		}
	}
	if err != nil {
		return nil, err
	}
	if action == PluginDirect || action == PluginRestart {
		return rescueDirect(ctx, tr, profile, action, marker)
	}
	if id != "" {
		after, summary, err := rescueOne(ctx, tr, lite, action, id, etag)
		if err != nil {
			return nil, err
		}
		return &PluginRescueResult{Action: action, Marker: marker, Online: true, Disabled: after.Disabled, Ready: after.Ready, Running: after.Plugins.Running, Items: after.Items, Quarantined: after.Quarantined, Summary: summary}, nil
	}
	first, err := rescueControl(ctx, tr, lite, action, "", "")
	if err != nil && (!errors.Is(err, errCtlOffline) || action == PluginRecover) {
		return nil, err
	}
	result := &PluginRescueResult{Action: action, Marker: marker}
	if first == nil {
		if action == PluginStatus && directMarkerFor(ctx, tr, profile) {
			result.Partial = true
			result.Summary = "存在直连保护标记。请核对原厂网络后再启动主程序。"
			if checkDirect(ctx, tr, lite) && verifyMainStopped(ctx, tr) == nil {
				result.Summary = "主程序已停，未发现网络接管残留。请用终端设备确认外网可用。"
				if marker {
					result.Summary += "插件已禁启，可重新启动主程序。"
				} else {
					result.Summary += "未确认插件禁启，请检查可用空间后再恢复直连。"
				}
			}
			return result, nil
		}
		if action == PluginDisableAll {
			if err := verifyMainStopped(ctx, tr); err != nil {
				return nil, err
			}
			if err := persistOfflineMarkerFor(ctx, tr, marker, profile, false); err != nil {
				return nil, err
			}
			result.Marker, err = pluginMarkerPresentFor(ctx, tr, profile)
			if err != nil || !result.Marker {
				return nil, errors.New("未核实停用标记，无法确认下次启动是否受保护")
			}
		}
		result.Partial = true
		if result.Marker {
			result.Summary = "已核实停用标记。支持该标记的 2.0 下次启动不会加载插件，当前进程状态未知。"
		} else {
			result.Summary = "主程序无响应，未发现停用标记。当前运行和自启状态未知。"
		}
		return result, nil
	}
	if action != PluginStatus {
		disabled := action == PluginDisableAll
		if *first.Disabled != disabled || *first.Plugins.Running != 0 {
			return nil, errCtlRejected
		}
		first, err = rescueControl(ctx, tr, lite, PluginStatus, "", "")
		if err != nil {
			return nil, errors.New("主程序已受理，请求后的状态复核失败，请重新查询")
		}
		result.Marker, err = pluginMarkerPresentFor(ctx, tr, profile)
		if err != nil {
			return nil, err
		}
		if result.Marker != disabled || *first.Disabled != disabled || *first.Plugins.Running != 0 || !disabled && !*first.Ready {
			return nil, errCtlRejected
		}
	}
	result.Items = first.Items
	result.Quarantined = first.Quarantined
	result.Online = true
	result.Disabled, result.Ready, result.Running = first.Disabled, first.Ready, first.Plugins.Running
	switch action {
	case PluginDisableAll:
		result.Summary = "已确认插件全部停止，停用标记已保留。"
	case PluginRecover:
		result.Summary = "已恢复插件管理，当前没有运行的插件。需要使用时请逐项核对权限并启用。"
	case PluginStatus:
		result.Summary = fmt.Sprintf("当前运行 %d 个插件。", *result.Running)
		if result.Marker != *result.Disabled {
			result.Partial = true
			result.Summary += "主程序状态与停用标记不一致，请复核。"
		} else if result.Marker {
			result.Summary += "已全局停用插件。"
		} else if *result.Ready {
			result.Summary += "插件管理可用。"
		} else {
			result.Summary += "插件管理暂不可用。"
		}
	}
	return result, nil
}
