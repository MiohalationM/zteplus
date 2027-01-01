package workflow

import (
	"context"
	"errors"
	"strings"
	"time"

	"zteplus-companion/core/ztecfg"
)

// Inspect each table independently. A failed read is unknown, never "empty".
// Check the plugin executables too: a missing daemon does not prove child exit.
const directProbe = directProcesses + directRules

const directProcesses = `[ -r /proc/self/stat ] || exit 1
for f in /proc/[0-9]*/exe; do
 [ -L "$f" ] || continue
 if command -v readlink >/dev/null; then target=$(readlink "$f" 2>/dev/null) || target=
 else
   entry=$(ls -l "$f" 2>/dev/null) || entry=
   case "$entry" in *" -> "*) target=${entry#* -> };; *) target=;; esac
 fi
 cmd=${f%/exe}/cmdline
 if [ -z "$target" ]; then
   # Kernel threads and zombies have an empty cmdline and no exe target.
   [ ! -e "$cmd" ] && continue
   [ "$(wc -c < "$cmd" 2>/dev/null)" = 0 ] && continue
   exit 1
 fi
 case "$target" in */rpkg-v1/*|/var/run/zteplus/rpkg-v1/*|/tmp/zteplus-lite/rpkg-v1/*|*/zteplus|*/zteplus-lite) exit 2;; esac
 pid=${f%/exe}; pid=${pid##*/}
 if [ "$pid" != "$$" ] && [ "$pid" != "$PPID" ] && [ -r "$cmd" ]; then
   if tr '\000' '\n' < "$cmd" 2>/dev/null | grep -qE '^/[^[:space:]]*/rpkg-v1/'; then exit 2; fi
 fi
done
`

const directRules = `check_rules() {
 rules=$("$@" -S 2>/dev/null) || return 1
 case "$rules" in
 *ZTEPLUS_DNS_REDIR*|*ZTEPLUS_TCP_REDIR*|*ZTEPLUS_UDP_MARK*|*ZTEPLUS_FWD_GUARD*|*ZTEPLUS_DNS6_GUARD*|*ZTEPLUS_LITE_GUARD*|*ZTEPLUS_PAUSED*|*ZTEPLUS_PLUG_*) return 1;;
 esac
}
check_rules iptables -t nat && check_rules iptables -t filter && check_rules ip6tables -t filter || exit 3
`

func checkDirect(ctx context.Context, tr Transport, lite bool) bool {
	return probeDirect(ctx, tr, lite, directProbe)
}

func probeDirect(ctx context.Context, tr Transport, lite bool, cmd string) bool {
	if !lite {
		cmd += "check_rules iptables -t mangle || exit 4\n"
		cmd += `if ip6tables -t nat -S PREROUTING >/dev/null 2>&1 || grep -q '^nat$' /proc/net/ip6_tables_names 2>/dev/null; then
 check_rules ip6tables -t nat || exit 5
fi
`
	}
	_, _, rc, err := tr.Run(ctx, cmd)
	return err == nil && rc == 0
}

func directMarker(ctx context.Context, tr Transport, lite bool) bool {
	return directMarkerFor(ctx, tr, ztecfg.DeviceProfile{LitePlatform: lite})
}

func directMarkerFor(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile) bool {
	cmd := strings.ReplaceAll(markerProbe, ".plugins-disabled", ".direct")
	out, _, rc, err := tr.Run(ctx, markerCommandFor(cmd, profile))
	return err == nil && rc == 0 && strings.TrimSpace(out) == "present"
}

func rescueDirect(ctx context.Context, tr Transport, p ztecfg.DeviceProfile, action PluginAction, marker bool) (*PluginRescueResult, error) {
	lite := p.LitePlatform
	layout := liteLayoutFor(p)
	direct := directMarkerFor(ctx, tr, p)
	if action == PluginRestart {
		if !direct || !marker {
			return nil, errors.New("请先完成恢复直连和禁启插件，再启动主程序")
		}
		if err := verifyMainStopped(ctx, tr); err != nil {
			return nil, err
		}
		config, start, launch := ConfigPath, AppDir+"/start.sh", startZTEPlusDetachedCmd(p)
		if lite {
			config, start, launch = layout.ConfigPath, layout.BinStartPath, "/bin/sh "+layout.BinStartPath+" </dev/null >/dev/null 2>&1 &"
		}
		// A stopped system with damaged files needs a repair installation.
		pending := config + ".installing"
		if lite {
			pending = config + ".pending"
		}
		guard := markerCommandFor(pluginLayoutGuard, p) + `[ -f "$m" ] || exit 1
[ ! -e ` + pending + ` ] && [ ! -L ` + pending + ` ] || exit 4
[ -f ` + config + ` ] && [ -s ` + config + ` ] && [ -f ` + start + ` ] && [ ! -L ` + start + ` ] || exit 2
rm -f ` + config + `.direct && sync || exit 3
`
		_, _, code, err := tr.Run(ctx, guard+launch)
		if code == 4 {
			return nil, errors.New("上次安装未完成，请先保留设置修复安装，直连保护仍保留")
		}
		if err != nil || code != 0 {
			return nil, errors.New("启动请求未获确认，请检查主程序文件，必要时保留设置修复安装")
		}
		for n := 0; n < 12; n++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second):
			}
			state, e := rescueControl(ctx, tr, lite, PluginStatus, "", "")
			if e != nil {
				continue
			}
			latch, e := pluginMarkerPresentFor(ctx, tr, p)
			if e != nil || !latch || !*state.Disabled || *state.Plugins.Running != 0 {
				return nil, errCtlRejected
			}
			return &PluginRescueResult{Action: action, Online: true, Marker: true, Disabled: state.Disabled, Ready: state.Ready, Running: state.Plugins.Running, Items: state.Items, Quarantined: state.Quarantined, Summary: "主程序维护通道已恢复，插件仍全部禁启。请先核对状态，再恢复插件管理。"}, nil
		}
		return nil, errors.New("未确认主程序恢复。请查询状态，必要时重新恢复直连并保留设置修复安装")
	}
	// Scope the shutdown to the enhancement, never the Lite master script
	// (which would terminate the separate SSH service).
	stop := `[ -f /Plugin/apps/zteplus/stop.sh ] && [ ! -L /Plugin/apps/zteplus/stop.sh ] || exit 1
/bin/sh /Plugin/apps/zteplus/stop.sh >/dev/null 2>&1`
	cleanup := `[ -f /Plugin/apps/zteplus/zteplus-watchdog-cleanup.sh ] && [ ! -L /Plugin/apps/zteplus/zteplus-watchdog-cleanup.sh ] && /bin/sh /Plugin/apps/zteplus/zteplus-watchdog-cleanup.sh >/dev/null 2>&1`
	if lite {
		stop, cleanup = layout.stopDaemonCmd(), flushLiteFirewallCmd()
	}
	if _, _, rc, err := tr.Run(ctx, stop); err != nil || rc != 0 {
		return nil, errors.New("停止主程序未获确认，请重新查询状态")
	}
	stopped := waitRescueStopped(ctx, tr) == nil
	_, _, code, err := tr.Run(ctx, cleanup)
	clean := err == nil && code == 0 && probeDirect(ctx, tr, lite, directRules)
	_, _, procCode, procErr := tr.Run(ctx, directProcesses)
	stopped = stopped && procErr == nil && procCode == 0
	// A timeout must not prevent the independent, space-checked boot latches.
	direct = persistOfflineMarkerFor(ctx, tr, direct, p, true) == nil && directMarkerFor(ctx, tr, p)
	marker = persistOfflineMarkerFor(ctx, tr, marker, p, false) == nil
	observed, e := pluginMarkerPresentFor(ctx, tr, p)
	marker = marker && e == nil && observed
	script := AppDir + "/init.sh"
	if lite {
		script = layout.BinStartPath
	}
	_, _, code, err = tr.Run(ctx, "grep -q -F '.direct' "+script+" 2>/dev/null")
	protected := direct && marker && code == 0 && err == nil
	summary := "进程停止未确认。"
	if stopped {
		summary = "已确认主程序和插件进程停止。"
	}
	if clean {
		summary += "已确认接管规则清零。"
	} else {
		summary += "规则清零未确认。"
	}
	if protected {
		summary += "已保留下次启动的直连保护和插件禁启标记。"
	} else {
		summary += "下次启动保护未确认，请核对版本及可用空间。"
	}
	return &PluginRescueResult{Action: action, Marker: marker, Partial: !stopped || !protected || !clean, Summary: summary}, nil
}

func waitRescueStopped(ctx context.Context, tr Transport) error {
	var err error
	for n := 0; n < 25; n++ {
		if err = verifyMainStopped(ctx, tr); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	return err
}
