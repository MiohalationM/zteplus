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
	if err := takeMaintenance(ctx, tr); err != nil {
		return nil, err
	}
	return sync.OnceFunc(func() { _ = releaseMaintenance(tr, nil) }), nil
}

const maintenancePath = "/tmp/.zteplus-maintenance"

func takeMaintenance(ctx context.Context, tr Transport) error {
	if tr == nil {
		return errors.New("无法取得维护锁：连接已关闭")
	}
	_, _, rc, err := tr.Run(ctx, "umask 077; mkdir "+maintenancePath+" 2>/dev/null")
	if err != nil {
		return fmt.Errorf("维护通道异常，未能取得维护锁: %w", err)
	}
	if rc != 0 {
		return errors.New("无法取得维护锁，请先核对其他维护操作是否完成。若上次维护意外中断，请核对状态后重启设备再试")
	}
	return nil
}

func releaseMaintenance(tr Transport, reconnect func(context.Context) (Transport, func(), error)) error {
	remove := func(t Transport) error {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _, rc, err := t.Run(ctx, "rmdir "+maintenancePath)
		if err != nil {
			return err
		}
		if rc != 0 {
			return fmt.Errorf("rmdir rc=%d", rc)
		}
		return nil
	}
	err := errors.New("维护连接已关闭")
	if tr != nil {
		err = remove(tr)
		if err == nil {
			return nil
		}
	}
	if reconnect != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fresh, closeTr, dialErr := reconnect(ctx)
		if closeTr != nil {
			defer closeTr()
		}
		if dialErr == nil && fresh != nil {
			if retryErr := remove(fresh); retryErr == nil {
				return nil
			} else {
				err = errors.Join(err, retryErr)
			}
		} else {
			err = errors.Join(err, dialErr)
		}
	}
	return fmt.Errorf("维护锁可能残留，请核对后重启设备: %w", err)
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
