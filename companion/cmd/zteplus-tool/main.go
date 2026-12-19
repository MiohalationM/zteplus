// Command zteplus-tool is the single-binary cross-platform companion front end
// for Windows, macOS, and Linux.
//
// Default mode (double-click): bind 127.0.0.1:<random>, mint a one-time session
// token, serve the embedded Chinese wizard from core/localui, and launch a
// chromeless standalone app window (--app=) with automatic default-browser
// fallback.
//
// CLI mode (--cli): the same workflow functions with no HTTP server.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"zteplus-companion/core/localui"
	"zteplus-companion/core/mobile"
	"zteplus-companion/core/webclient"
)

// Version is the default tool version reported by --version when buildVersion
// is not overridden at link time.
const Version = "1.1.0"

// buildVersion may be overridden via -ldflags "-s -w -X main.buildVersion=...".
var buildVersion = "1.1.0"

func effectiveVersion() string {
	if v := strings.TrimSpace(buildVersion); v != "" {
		return v
	}
	return Version
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return runWithIO(args, os.Stdin, stdout, stderr)
}

// stripMacOSLaunchArgs removes legacy/Finder Process Serial Number flags
// (e.g. -psn_0_123456) that macOS LaunchServices may pass when opening a .app
// bundle, preventing flag.FlagSet.Parse from failing on startup.
func stripMacOSLaunchArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if strings.HasPrefix(a, "-psn_") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	localui.CleanupStaleSelfUpdateFiles()
	args = stripMacOSLaunchArgs(args)
	// Intercept leading subcommands before top-level flag parsing so subcommand
	// flags work idiomatically without disturbing existing GUI / --cli behavior.
	if len(args) > 0 {
		switch args[0] {
		case "ctl":
			return runCtl(args[1:], stdin, stdout, stderr)
		case "mcp":
			return runMCP(args[1:], stdin, stdout, stderr)
		}
	}

	fs := flag.NewFlagSet("zteplus-tool", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listen := fs.String("listen", "127.0.0.1:0", "本地界面监听地址（仅允许回环地址）")
	addr := fs.String("addr", "", "本地界面监听地址别名（等同于 --listen）")
	noOpen := fs.Bool("no-open", false, "不自动打开界面窗口")
	forceBrowser := fs.Bool("browser", false, "强制使用默认浏览器标签页打开（而非独立应用窗口）")
	cli := fs.Bool("cli", false, "命令行模式")
	showVersion := fs.Bool("version", false, "打印版本")

	// CLI & shared flags.
	host := fs.String("host", "192.168.5.1", "路由器地址")
	webPassword := fs.String("password", "", "原厂管理员密码（也可用 ROUTER_PW 环境变量）")
	workDir := fs.String("work-dir", "", "备份与密钥目录（默认系统“文档”下的 ZTEPlus 目录）")
	sshKey := fs.String("ssh-key", "", "SSH 私钥路径")
	sshUser := fs.String("ssh-user", "", "SSH 用户名（默认自动尝试 Z500_w9bZ / root）")
	bindAddr := fs.String("bind-addr", "", "本机出口源地址")
	profileID := fs.String("profile", "", "机型档案 ID（留空自动识别，默认回退 be5100）")
	telnetEnable := fs.Bool("enable", true, "telnet 子命令：开启（默认）或关闭")
	tier := fs.String("tier", "standard", "restore 子命令：standard | full")
	confirmFull := fs.Bool("confirm-full", false, "restore 子命令：确认彻底还原")
	restoreConfig := fs.String("restore-config", "", "restore 子命令：可选导入原厂备份 config.bin 路径（留空则保留当前网络设置）")
	deletePreExistingSSH := fs.Bool("delete-pre-existing-ssh", false, "restore 子命令：彻底还原时同时移除已有/未知归属的 ssh32（谨慎）")
	zteplusXZ := fs.String("zteplus-xz", "", "install 子命令：本地 zteplus.xz")
	coreXZ := fs.String("core-xz", "", "install 子命令：本地 meow-rs.xz")
	manifestURL := fs.String("manifest", "", "install 子命令：GitHub Releases manifest.json")
	mirrorMode := fs.String("mirror-mode", "auto", "在线下载镜像模式：auto | mirror | direct")
	mirrorPrefix := fs.String("mirror-prefix", "", "可选自定义 GitHub 加速前缀（需 https://）")
	dropbearPath := fs.String("dropbear", "", "ssh 子命令：本地 dropbear 目录或二进制")
	keepTelnet := fs.Bool("keep-telnet", false, "ssh 子命令：保留明文 Telnet（调试）")
	noLockUpgrade := fs.Bool("no-lock-upgrade", false, "ssh 子命令：不锁定静默升级开关")
	forceKey := fs.Bool("force-key", false, "ssh 子命令：重新生成新的 SSH 私钥（旧密钥自动备份）")
	autoSSH := fs.Bool("auto-ssh", true, "install 子命令：SSH 不可用时自动固化")
	panelPassword := fs.String("panel-password", "", "reset-panel-password 子命令：新面板密码（也可用 ZTEPLUS_NEW_PW 环境变量）")
	clearPanelPassword := fs.Bool("clear-panel-password", false, "reset-panel-password 子命令：清空面板密码以便重新设置")
	dryRun := fs.Bool("dry-run", false, "rollback-stock-tuning 子命令：仅预演不执行修改")
	asJSON := fs.Bool("json", false, "以 JSON 输出结果")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Fprintf(stdout, "zteplus-tool %s (%s/%s)\n", effectiveVersion(), runtime.GOOS, runtime.GOARCH)
		return nil
	}
	if *cli {
		return runCLI(stdout, cliOptions{
			Command:              fs.Arg(0),
			Host:                 *host,
			WebPassword:          firstNonEmpty(*webPassword, os.Getenv("ROUTER_PW")),
			WorkDir:              *workDir,
			SSHKey:               *sshKey,
			SSHUser:              *sshUser,
			BindAddr:             *bindAddr,
			ProfileID:            *profileID,
			TelnetEnable:         *telnetEnable,
			Tier:                 *tier,
			ConfirmFull:          *confirmFull,
			RestoreBin:           *restoreConfig,
			DeletePreExistingSSH: *deletePreExistingSSH,
			ZteplusXZ:            *zteplusXZ,
			CoreXZ:               *coreXZ,
			ManifestURL:          *manifestURL,
			MirrorMode:           *mirrorMode,
			MirrorPrefix:         *mirrorPrefix,
			DropbearPath:         *dropbearPath,
			KeepTelnet:           *keepTelnet,
			LockUpgrade:          !*noLockUpgrade,
			ForceKey:             *forceKey,
			AutoSSH:              *autoSSH,
			PanelPassword:        firstNonEmpty(*panelPassword, os.Getenv("ZTEPLUS_NEW_PW")),
			ClearPanelPassword:   *clearPanelPassword,
			DryRun:               *dryRun,
			JSON:                 *asJSON,
		}, stderr)
	}
	listenAddr := firstNonEmpty(*addr, *listen, "127.0.0.1:0")
	return runGUI(listenAddr, *workDir, !*noOpen, *forceBrowser, stdout, stderr)
}

func desktopHooks() localui.HostHooks {
	var hooks localui.HostHooks
	if hasNativePicker() {
		hooks.PickFile = pickLocalFile
		hooks.PickDir = pickLocalDir
	}
	if hasNativeOpenDir() {
		hooks.OpenDir = openLocalDir
	}
	return hooks
}

// runGUI starts the shared localui server and opens the standalone app window
// (or default browser tab when forceBrowser is true).
func runGUI(listenAddr, workDir string, openUI, forceBrowser bool, stdout, stderr io.Writer) error {
	var (
		relaunchMu      sync.Mutex
		pendingRelaunch string
	)
	relaunchCh := make(chan struct{}, 1)

	hooks := desktopHooks()
	hooks.Relaunch = func(exePath string) error {
		relaunchMu.Lock()
		pendingRelaunch = exePath
		relaunchMu.Unlock()
		select {
		case relaunchCh <- struct{}{}:
		default:
		}
		return nil
	}

	inst, err := localui.Start(localui.Options{
		WorkDir:       workDir,
		ProfileDir:    localui.DefaultProfileDir(),
		LegacyWorkDir: localui.LegacyWorkDir(),
		ListenAddr:    listenAddr,
		Version:       effectiveVersion(),
		Platform:      runtime.GOOS,
		Hooks:         hooks,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "ZTEPlus 一键工具 %s\n", effectiveVersion())
	fmt.Fprintf(stdout, "本地界面: %s\n", inst.URL())
	fmt.Fprintf(stdout, "（仅监听本机回环地址；关闭此窗口即退出）\n")

	if openUI {
		if err := launchUI(inst.URL(), forceBrowser); err != nil {
			fmt.Fprintf(stderr, "无法自动打开界面，请手动访问上面的地址: %v\n", err)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case <-inst.Done():
		return inst.Err()
	case <-relaunchCh:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = inst.Close(ctx)
		cancel()

		relaunchMu.Lock()
		exePath := pendingRelaunch
		relaunchMu.Unlock()

		var relaunchArgs []string
		if addr := strings.TrimSpace(listenAddr); addr != "" && addr != "127.0.0.1:0" {
			relaunchArgs = append(relaunchArgs, "--listen", addr)
		}
		if wd := strings.TrimSpace(workDir); wd != "" {
			relaunchArgs = append(relaunchArgs, "--work-dir", wd)
		}
		if !openUI {
			relaunchArgs = append(relaunchArgs, "--no-open")
		}
		if forceBrowser {
			relaunchArgs = append(relaunchArgs, "--browser")
		}

		fmt.Fprintf(stdout, "\n正在重启新版 ZTEPlus 工具箱...\n")
		if err := relaunchSelf(exePath, relaunchArgs); err != nil {
			fmt.Fprintf(stderr, "自动重启失败，请重新打开程序: %v\n", err)
			return err
		}
		return nil
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = inst.Close(ctx)
		return nil
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ensure the webclient import is used (the CLI and GUI both construct it).
var _ = webclient.New

// ensure the mobile import stays referenced for gomobile parity checks.
var _ = mobile.Version
