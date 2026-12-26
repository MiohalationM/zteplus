package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Never move the SSH tree or the master start script. The latter is the
// stable boot selector and is installed atomically before staging. While
// pending, cold boot must leave DNS with stock and start SSH only.
const liteUpgradeFiles = "bin/zteplus-lite.xz bin/zteplus-lite.xz.md5 bin/start.sh bin/stop.sh ca-certificates.crt.gz ads.txt.gz config.json proxy-nodes.json install-record.json"

// All file names are fixed by the installer. Renames stay on /status. A
// missing original is journalled explicitly, so rollback is idempotent even
// after interruption between any two moves. Only changed files participate.
func liteStageCmd(files string) string {
	return "cd " + LiteDir +
		` && umask 077 && mkdir -p .previous/bin && echo 1 > config.json.pending && sync || exit 1; ` +
		`for f in ` + files + `; do ` +
		`if [ -f "$f" ] && [ ! -L "$f" ]; then mv "$f" ".previous/$f" || exit 1; ` +
		`elif [ ! -e "$f" ] && [ ! -L "$f" ]; then : > ".previous/$f.absent" || exit 1; ` +
		`else exit 1; fi; done; sync`
}

// Only retire direct mode after verifying the persistent plugin latch.
// A lost acknowledgment here must be reversible while .pending exists.
const liteRetireDirectCmd = `cd ` + LiteDir + ` && [ -f config.json.pending ] && [ -s config.json.plugins-disabled ] && mv config.json.direct .previous/config.json.direct && sync`

const liteUndoCmd = `cd ` + LiteDir +
	` && [ -f config.json.pending ] && [ -d .previous/bin ] || exit 1; ` +
	`for f in ` + liteUpgradeFiles + ` config.json.direct; do ` +
	`if [ -f ".previous/$f" ]; then mv -f ".previous/$f" "$f" || exit 1; ` +
	`elif [ -f ".previous/$f.absent" ]; then rm -f "$f" || exit 1; fi; ` +
	`rm -f "$f.tmp" || exit 1; done; sync && rm -f config.json.pending && sync && rm -rf .previous`

const liteCommitCmd = `cd ` + LiteDir + ` && [ -f config.json.pending ] && sync && rm -f config.json.pending && sync`

func liteRunChecked(ctx context.Context, tr Transport, cmd, label string) error {
	_, _, rc, err := tr.Run(ctx, cmd)
	if err != nil || rc != 0 {
		return fmt.Errorf("Lite %s未确认，请核对设备状态", label)
	}
	return nil
}

func liteRestorePending(ctx context.Context, tr Transport) error {
	if err := liteRunChecked(ctx, tr, stopLiteDaemonCmd(), "停止"); err != nil {
		return err
	}
	return liteRunChecked(ctx, tr, liteUndoCmd, "恢复原文件")
}

func checkLitePending(ctx context.Context, tr Transport) error {
	state, e := probeRemoteFileState(ctx, tr, litePendingPath)
	if e != nil {
		return errors.New("无法核对 Lite 上次更新状态")
	}
	if state == "absent" {
		return nil
	}
	if err := liteRestorePending(ctx, tr); err != nil {
		return err
	}
	return errors.New("上次 Lite 更新中断，已恢复原文件，保留 SSH 和原厂直连。请核对后重新发起安装")
}

func prepareLiteUpgrade(ctx context.Context, tr Transport, pf *litePreflightState, caChanged, reset bool) error {
	free, err := dfBytes(ctx, tr, LiteRoot)
	if err != nil || free-pf.actualPeak < FlashFloorBytes {
		return fmt.Errorf("%w: Lite 停服后可用空间不足", ErrFlashFloor)
	}
	if err := liteRunChecked(ctx, tr, "mkdir -p "+LiteBinDir+" && cd "+LiteDir+" && [ ! -e config.json.pending ] && rm -rf .previous", "准备更新"); err != nil {
		return err
	}
	if err := liteCheckedUpload(ctx, tr, liteMasterStartPath, []byte(liteMasterStartScript), 0755); err != nil {
		return err
	}
	if err := liteRunChecked(ctx, tr, "sync", "保存启动保护"); err != nil {
		return err
	}
	if !reset {
		state, e := probeRemoteFileState(ctx, tr, LiteConfigPath)
		if e != nil || (pf.preserveConfig && state != "exists") || (!pf.preserveConfig && state != "absent") {
			return errors.New("Lite 现有配置已变化，请重新检查")
		}
	}
	var files []string
	for _, f := range strings.Fields(liteUpgradeFiles) {
		if f == "config.json" && pf.preserveConfig || f == "ads.txt.gz" && pf.preserveAds || f == "ca-certificates.crt.gz" && !caChanged || f == "proxy-nodes.json" && !reset {
			continue
		}
		files = append(files, f)
	}
	if err := liteRunChecked(ctx, tr, liteStageCmd(strings.Join(files, " ")), "保留原文件"); err != nil {
		return err
	}
	return nil
}

// Re-measure immediately before staging each file. A prior estimate cannot
// cover unrelated changes to free space, or a stale .tmp file after a crash.
func liteCheckUploadSpace(ctx context.Context, tr Transport, size int) error {
	free, err := dfBytes(ctx, tr, LiteRoot)
	if err != nil {
		return fmt.Errorf("Lite 写入前无法核对 %s 剩余空间: %w", LiteRoot, err)
	}
	if size < 0 || free-FlashFloorBytes < (int64(size)+4095)/4096*4096+16384 {
		return fmt.Errorf("%w: Lite 写入前 /status 可用空间不足", ErrFlashFloor)
	}
	return nil
}

func liteCheckedUpload(ctx context.Context, tr Transport, path string, data []byte, perm uint32) error {
	if err := liteCheckUploadSpace(ctx, tr, len(data)); err != nil {
		return err
	}
	return tr.UploadBytes(ctx, path, data, perm)
}
