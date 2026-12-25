package workflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// All SSH maintenance clients use one device-local directory. Never steal
// an unknown owner's lock after a lost connection. /tmp clears at reboot.
func acquireMaintenance(ctx context.Context, tr Transport) (func(), error) {
	const path = "/tmp/.zteplus-maintenance"
	_, _, rc, err := tr.Run(ctx, "umask 077; mkdir "+path+" 2>/dev/null")
	if err != nil {
		return nil, fmt.Errorf("维护通道异常，未能取得维护锁: %w", err)
	}
	if rc != 0 {
		return nil, errors.New("无法取得维护锁，请先核对其他维护操作是否完成。若上次维护意外中断，请核对状态后重启设备再试")
	}
	return sync.OnceFunc(func() {
		c, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _, _, _ = tr.Run(c, "rmdir "+path)
	}), nil
}

func verifyMainStopped(ctx context.Context, tr Transport) error {
	_, _, rc, err := tr.Run(ctx, `test -r /proc/self/stat || exit 1
for f in /proc/[0-9]*/stat; do
 if ! read -r pid comm rest < "$f" 2>/dev/null; then [ ! -e "$f" ] || exit 1; continue; fi
 case "$comm" in "(zteplus)"|"(zteplus-lite)") exit 1;; esac
done`)
	if err != nil || rc != 0 {
		return errors.New("未能确认主程序已停止，请重新核对设备状态")
	}
	return nil
}
