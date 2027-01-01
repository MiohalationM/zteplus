package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zteplus-companion/core/ztecfg"
)

const (
	// LitePluginDaemonRoot is the writable 24 MiB JFFS2 partition used by
	// Venus Lite models (such as ZXHN E2633 V1.0.9) that lack
	// /status and /owdptsplugin/bin.
	LitePluginDaemonRoot     = "/tmpapp"
	LitePluginDaemonDir      = "/tmpapp/permanent/zteplus-lite"
	LitePluginDaemonHookDir  = "/tmpapp/net"
	LitePluginDaemonHookPath = "/tmpapp/net/pluginDaemon"
	LitePluginDaemonStockBin = "/bin/pluginDaemon"
	LitePluginDaemonHookTag  = "# zteplus-lite-hook"
)

// liteLayout resolves every flash storage and autostart path for a LitePlatform
// profile so both /status + owdpts (E2631/SR6110/SR6211/SR6105) and
// /tmpapp/permanent/zteplus-lite + pluginDaemon (E2633) share one workflow.
type liteLayout struct {
	RootDir          string
	BaseDir          string
	SSHDir           string
	BinDir           string
	RunDir           string
	ConfigPath       string
	PendingPath      string
	BinaryXZ         string
	BinMD5Path       string
	DropbearXZ       string
	AuthorizedKeys   string
	HostKeyPath      string
	SSHStartPath     string
	SSHStopPath      string
	MasterStartPath  string
	MasterStopPath   string
	BinStartPath     string
	BinStopPath      string
	MetaPath         string
	RecordPath       string
	AdsGZPath        string
	CAGZPath         string
	PluginDaemonMode bool
	HookPath         string
	StockTarget      string
}

func liteLayoutFor(profile ztecfg.DeviceProfile) liteLayout {
	if profile.UsesPluginDaemonAutostart() {
		base := LitePluginDaemonDir
		sshDir := base + "/ssh"
		binDir := base + "/bin"
		cfg := base + "/config.json"
		binXZ := binDir + "/zteplus-lite.xz"
		return liteLayout{
			RootDir:          LitePluginDaemonRoot,
			BaseDir:          base,
			SSHDir:           sshDir,
			BinDir:           binDir,
			RunDir:           LiteRunDir,
			ConfigPath:       cfg,
			PendingPath:      cfg + ".pending",
			BinaryXZ:         binXZ,
			BinMD5Path:       binXZ + ".md5",
			DropbearXZ:       sshDir + "/dropbear.xz",
			AuthorizedKeys:   sshDir + "/authorized_keys",
			HostKeyPath:      sshDir + "/host_ed25519",
			SSHStartPath:     sshDir + "/start.sh",
			SSHStopPath:      sshDir + "/stop.sh",
			MasterStartPath:  base + "/start.sh",
			MasterStopPath:   base + "/stop.sh",
			BinStartPath:     binDir + "/start.sh",
			BinStopPath:      binDir + "/stop.sh",
			MetaPath:         sshDir + "/companion-meta.json",
			RecordPath:       base + "/install-record.json",
			AdsGZPath:        base + "/ads.txt.gz",
			CAGZPath:         base + "/ca-certificates.crt.gz",
			PluginDaemonMode: true,
			HookPath:         LitePluginDaemonHookPath,
			StockTarget:      LitePluginDaemonStockBin,
		}
	}
	return liteLayout{
		RootDir:         LiteRoot,
		BaseDir:         LiteDir,
		SSHDir:          LiteSSHDir,
		BinDir:          LiteBinDir,
		RunDir:          LiteRunDir,
		ConfigPath:      LiteConfigPath,
		PendingPath:     litePendingPath,
		BinaryXZ:        LiteBinaryXZ,
		BinMD5Path:      liteBinMD5Path,
		DropbearXZ:      liteDropbearXZPath,
		AuthorizedKeys:  liteAuthorizedKeysPath,
		HostKeyPath:     liteHostKeyPath,
		SSHStartPath:    liteSSHStartPath,
		SSHStopPath:     liteSSHStopPath,
		MasterStartPath: liteMasterStartPath,
		MasterStopPath:  liteMasterStopPath,
		BinStartPath:    liteBinStartPath,
		BinStopPath:     liteBinStopPath,
		MetaPath:        LiteMetaPath,
		RecordPath:      LiteRecordPath,
		AdsGZPath:       LiteAdsGZPath,
		CAGZPath:        LiteCAGZPath,
		HookPath:        LiteHookDir,
	}
}

func isLiteAuthorizedKeysPath(authPath string) bool {
	return authPath == liteAuthorizedKeysPath || authPath == LitePluginDaemonDir+"/ssh/authorized_keys"
}

func (l liteLayout) rewriteScript(s string) string {
	if l.BaseDir == LiteDir {
		return s
	}
	return strings.ReplaceAll(s, LiteDir, l.BaseDir)
}

func (l liteLayout) masterStartScript() string { return l.rewriteScript(liteMasterStartScript) }
func (l liteLayout) masterStopScript() string  { return l.rewriteScript(liteMasterStopScript) }
func (l liteLayout) sshStartScript() string    { return l.rewriteScript(liteSSHStartScript) }
func (l liteLayout) sshStopScript() string     { return l.rewriteScript(liteSSHStopScript) }
func (l liteLayout) binStopScript() string     { return l.rewriteScript(liteBinStopScript) }

func (l liteLayout) binStartScript(profile ztecfg.DeviceProfile) string {
	return l.rewriteScript(liteBinStartScriptFor(profile))
}

func (l liteLayout) pluginDaemonHookScript() string {
	return "#!/bin/sh\n" +
		LitePluginDaemonHookTag + "\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"if [ -x " + l.MasterStartPath + " ]; then\n" +
		"    /bin/sh " + l.MasterStartPath + " </dev/null >/dev/null 2>&1\n" +
		"fi\n" +
		"exec " + l.StockTarget + " \"$@\"\n"
}

func (l liteLayout) hookProbeTarget() string {
	if l.PluginDaemonMode {
		return l.HookPath
	}
	return l.HookPath + "/start.sh"
}

func (l liteLayout) hookDisplayLabel() string {
	if l.PluginDaemonMode {
		return "pluginDaemon"
	}
	return "owdpts"
}

func (l liteLayout) stopDaemonBody() string {
	return l.rewriteScript(stopLiteDaemonBody())
}

func (l liteLayout) stopDaemonCmd() string {
	return l.stopDaemonBody() + "; " + liteStoppedCheck
}

func (l liteLayout) backupMasterScriptsCmd() string {
	return fmt.Sprintf(
		"rm -rf %s && mkdir -p %s && { if [ -e %s ]; then cp -a %s %s/start.sh; else : > %s/start.sh.absent; fi; } && { if [ -e %s ]; then cp -a %s %s/stop.sh; else : > %s/stop.sh.absent; fi; }",
		liteMasterPrevBackupDir, liteMasterPrevBackupDir,
		shellQuote(l.MasterStartPath), shellQuote(l.MasterStartPath), liteMasterPrevBackupDir, liteMasterPrevBackupDir,
		shellQuote(l.MasterStopPath), shellQuote(l.MasterStopPath), liteMasterPrevBackupDir, liteMasterPrevBackupDir,
	)
}

func (l liteLayout) restoreMasterScriptsCmd() string {
	return fmt.Sprintf(
		"if [ -d %s ]; then { if [ -e %s/start.sh ]; then rm -f %s && cp -a %s/start.sh %s; elif [ -e %s/start.sh.absent ]; then rm -f %s; else exit 2; fi; } && { if [ -e %s/stop.sh ]; then rm -f %s && cp -a %s/stop.sh %s; elif [ -e %s/stop.sh.absent ]; then rm -f %s; else exit 2; fi; } && rm -rf %s && sync; else exit 2; fi",
		liteMasterPrevBackupDir,
		liteMasterPrevBackupDir, shellQuote(l.MasterStartPath), liteMasterPrevBackupDir, shellQuote(l.MasterStartPath), liteMasterPrevBackupDir, shellQuote(l.MasterStartPath),
		liteMasterPrevBackupDir, shellQuote(l.MasterStopPath), liteMasterPrevBackupDir, shellQuote(l.MasterStopPath), liteMasterPrevBackupDir, shellQuote(l.MasterStopPath),
		liteMasterPrevBackupDir,
	)
}

func (l liteLayout) panelArtifactPaths() []string {
	return []string{
		l.BinDir,
		l.ConfigPath,
		l.RecordPath,
		l.AdsGZPath,
		l.CAGZPath,
		l.BaseDir + "/.previous",
		l.BaseDir + "/rpkg-v1",
		l.PendingPath,
		l.ConfigPath + ".direct",
	}
}

func (l liteLayout) panelResidueProbeCmd() string {
	if l.BaseDir == LiteDir {
		return litePanelResidueProbeCmd()
	}
	paths := l.panelArtifactPaths()
	rels := make([]string, 0, len(paths)+2)
	prefix := l.BaseDir + "/"
	binRel := strings.TrimPrefix(l.BinDir, prefix)
	for _, p := range paths {
		rel := strings.TrimPrefix(p, prefix)
		if rel == binRel {
			continue
		}
		rels = append(rels, rel)
	}
	rels = append(rels, binRel+"/*", binRel+"/.[!.]*", binRel+"/..?*")
	return "cd " + l.BaseDir + " 2>/dev/null||{ echo no;exit 0;};for p in " + strings.Join(rels, " ") +
		`;do [ -e "$p" ]||[ -L "$p" ]&&{ echo yes;exit 0;};done;[ -L ` + binRel + ` ]||{ [ -e ` + binRel + ` ]&&[ ! -d ` + binRel + ` ];}&&echo yes||echo no`
}

func (l liteLayout) residueCheckCmd() string {
	if l.BaseDir == LiteDir {
		return liteResidueCheckCommand()
	}
	return strings.ReplaceAll(liteResidueCheckCommand(), LiteBinDir, l.BinDir)
}

// inspectPluginDaemonHook classifies /tmpapp/net/pluginDaemon as:
//   - "absent" (safe: /bin/start.sh creates the stock symlink)
//   - "stock"  (safe: symlink pointing to /bin/pluginDaemon)
//   - "owned"  (safe: regular file carrying LitePluginDaemonHookTag)
//   - "foreign" (unsafe: third-party script or unexpected file; fail closed)
func inspectPluginDaemonHook(ctx context.Context, tr Transport, l liteLayout) (string, error) {
	cmd := fmt.Sprintf(
		`if [ ! -e %s ] && [ ! -L %s ]; then echo absent; `+
			`elif [ -L %s ]; then tgt=$(readlink %s 2>/dev/null || ls -ld %s 2>/dev/null | awk '{print $NF}'); `+
			`[ "$tgt" = %s ] && echo stock || echo foreign; `+
			`elif [ -f %s ] && grep -F %s %s >/dev/null 2>&1; then echo owned; `+
			`else echo foreign; fi`,
		shellQuote(l.HookPath), shellQuote(l.HookPath),
		shellQuote(l.HookPath), shellQuote(l.HookPath), shellQuote(l.HookPath),
		shellQuote(l.StockTarget),
		shellQuote(l.HookPath), shellQuote(LitePluginDaemonHookTag), shellQuote(l.HookPath),
	)
	out, _, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("检查 %s 挂钩状态失败（rc=%d）", l.HookPath, code)
	}
	state := strings.TrimSpace(lastNonEmptyLineLite(out))
	switch state {
	case "absent", "stock", "owned", "foreign":
		return state, nil
	default:
		return "", fmt.Errorf("无法确认 %s 挂钩状态（%q）", l.HookPath, truncate(state, 60))
	}
}

func preflightPluginDaemonHook(ctx context.Context, tr Transport, l liteLayout) (string, error) {
	binOut, _, binCode, binErr := runWithMinTimeout(ctx, tr, fmt.Sprintf("test -x %s && echo ok || echo missing", shellQuote(l.StockTarget)), liteTelnetWriteTimeout)
	if binErr != nil {
		return "", binErr
	}
	if binCode != 0 || strings.TrimSpace(lastNonEmptyLineLite(binOut)) != "ok" {
		return "", fmt.Errorf("workflow: 未检测到原厂 %s，拒绝配置 pluginDaemon 自启挂钩", l.StockTarget)
	}
	state, err := inspectPluginDaemonHook(ctx, tr, l)
	if err != nil {
		return "", err
	}
	if state == "foreign" {
		return state, fmt.Errorf("workflow: 检测到 %s 已被其他自定义脚本占用，已中止以防覆盖；如需由 ZTEPlus 工具箱接管，请先执行 ln -sfn %s %s 恢复原厂软链后重试",
			l.HookPath, l.StockTarget, l.HookPath)
	}
	return state, nil
}

func restoreStockPluginDaemonSymlink(ctx context.Context, tr Transport, l liteLayout) error {
	cmd := fmt.Sprintf("mkdir -p %s && ln -sfn %s %s && sync",
		shellQuote(LitePluginDaemonHookDir), shellQuote(l.StockTarget), shellQuote(l.HookPath))
	out, errOut, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("恢复原厂 %s 软链失败（rc=%d%s）", l.HookPath, code, remoteErrDetail(out, errOut))
	}
	state, chkErr := inspectPluginDaemonHook(ctx, tr, l)
	if chkErr != nil || state != "stock" {
		return fmt.Errorf("恢复原厂 %s 软链后回读未确认（state=%q, err=%v）", l.HookPath, state, chkErr)
	}
	return nil
}

func liteUploadSpaceCheckFor(ctx context.Context, tr Transport, l liteLayout, size int) error {
	free, err := dfBytes(ctx, tr, l.RootDir)
	if err != nil {
		return fmt.Errorf("Lite 写入前无法核对 %s 剩余空间: %w", l.RootDir, err)
	}
	if size < 0 || free-FlashFloorBytes < (int64(size)+4095)/4096*4096+16384 {
		return fmt.Errorf("%w: Lite 写入前 %s 可用空间不足", ErrFlashFloor, l.RootDir)
	}
	return nil
}

func liteCheckedUploadFor(ctx context.Context, tr Transport, l liteLayout, remotePath string, data []byte, perm uint32) error {
	if err := liteUploadSpaceCheckFor(ctx, tr, l, len(data)); err != nil {
		return err
	}
	return tr.UploadBytes(ctx, remotePath, data, perm)
}

func ensureNotEmptyLayoutErr(l liteLayout) error {
	if l.BaseDir == "" || l.RootDir == "" {
		return errors.New("workflow: invalid lite layout")
	}
	return nil
}
