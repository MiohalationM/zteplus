package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"zteplus-companion/core/ztecfg"
)

// Deps holds the pluggable device access used by the workflows.
//
// Production wires *webclient.Client and *sshclient.Client / *telnet.Client;
// tests substitute fakes, which is why every workflow is 100% offline testable.
type Deps struct {
	// NewWeb builds a stock web client for a request. May be nil in read-only
	// flows that do not need the web UI.
	NewWeb func(req Request) WebAPI
	// OpenSSH dials SSH with the request's key. It must return an error when the
	// device has no SSH or the key is not accepted.
	OpenSSH func(ctx context.Context, req Request) (Transport, error)
	// OpenTelnet dials LAN Telnet with the request's Telnet password.
	OpenTelnet func(ctx context.Context, req Request) (Transport, error)
	// Now is the clock (tests inject a fixed time).
	Now func() time.Time
	// Sleep is the reboot/backoff wait (tests inject a no-op).
	Sleep func(ctx context.Context, d time.Duration) error
	// DownloadArtifact fetches an online artifact (zteplus.xz, zteplus-lite,
	// dropbear). Tests inject a local provider; production uses HTTPS.
	DownloadArtifact func(ctx context.Context, url string, wantSHA256 string) ([]byte, error)
	// Probe reports whether host:port accepts a TCP connection. Tests inject a
	// fake so no workflow test ever opens a socket (and never a real router).
	Probe func(ctx context.Context, host string, port int, timeout time.Duration) bool
	// ProbeConsoleHTTP optionally verifies that the ZTEPlus console on
	// host:port responds to HTTP readiness checks (GET /api/v1/auth/state with
	// HTTP 200 JSON). When nil (such as in TCP-only fake tests), InstallZTEPlus
	// falls back to TCP Probe alone.
	ProbeConsoleHTTP func(ctx context.Context, host string, port int, timeout time.Duration) error
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// openSSH dials SSH, tolerating an unset provider and a nil transport.
func (d Deps) openSSH(ctx context.Context, req Request) (Transport, error) {
	if d.OpenSSH == nil {
		return nil, errors.New("workflow: 未配置 SSH 传输")
	}
	tr, err := d.OpenSSH(ctx, req)
	if err == nil && tr == nil {
		return nil, errors.New("workflow: SSH 传输不可用")
	}
	return tr, err
}

// openTelnet dials Telnet, tolerating an unset provider and a nil transport.
func (d Deps) openTelnet(ctx context.Context, req Request) (Transport, error) {
	if d.OpenTelnet == nil {
		return nil, errors.New("workflow: 未配置 Telnet 传输")
	}
	tr, err := d.OpenTelnet(ctx, req)
	if err == nil && tr == nil {
		return nil, errors.New("workflow: Telnet 传输不可用")
	}
	return tr, err
}

// newWeb builds the stock web client, tolerating an unset provider and a nil
// client.
func (d Deps) newWeb(req Request) (WebAPI, error) {
	if d.NewWeb == nil {
		return nil, errors.New("workflow: 未配置 Web 客户端")
	}
	web := d.NewWeb(req)
	if web == nil {
		return nil, errors.New("workflow: Web 客户端不可用")
	}
	return web, nil
}

// probe reports TCP reachability, using the injected probe when present.
func (d Deps) probe(ctx context.Context, host string, port int, timeout time.Duration) bool {
	if d.Probe != nil {
		return d.Probe(ctx, host, port, timeout)
	}
	return dialOK(ctx, host, port, timeout)
}

func (d Deps) sleep(ctx context.Context, dur time.Duration) error {
	if dur <= 0 {
		return nil
	}
	if d.Sleep != nil {
		return d.Sleep(ctx, dur)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(dur):
		return nil
	}
}

// isAutoProfileID reports whether id requests automatic device profile detection.
func isAutoProfileID(id string) bool {
	trimmed := strings.TrimSpace(id)
	return trimmed == "" || strings.EqualFold(trimmed, "auto")
}

// resolveProfile looks a device profile up by id, defaulting to the reference
// device when id is empty or "auto".
func resolveProfile(id string) (ztecfg.DeviceProfile, error) {
	if isAutoProfileID(id) {
		return ztecfg.DefaultProfiles()[0], nil
	}
	profile, ok := ztecfg.ProfileByID(id)
	if !ok {
		return ztecfg.DeviceProfile{}, fmt.Errorf("workflow: 未知机型档案 %q", id)
	}
	return profile, nil
}

// ErrBackupRequired is returned when a write was attempted without a verified
// backup. It is the enforcement point for red line 1.
var ErrBackupRequired = errors.New("workflow: 必须先完成并校验原厂配置冷备才能写入设备")

// ErrFlashFloor is returned when a write would cross the 2.5 MiB GC floor.
var ErrFlashFloor = errors.New("workflow: /Plugin 剩余空间不足 2.5 MiB，拒绝写入")

// ErrPluginPlatformUnsupported is returned when an operation requiring the
// ARM64 /Plugin + PluginInfo runtime (persistent Dropbear SSH or full ZTEPlus)
// is invoked against a legacy config/Telnet-only profile such as ZXHN E2631.
var ErrPluginPlatformUnsupported = errors.New("workflow: 该机型缺少原厂 /Plugin 分区与 PluginInfo 自启平台，不支持此操作")

func pluginPlatformUnsupportedErr(profile ztecfg.DeviceProfile, action string) error {
	name := firstNonEmpty(profile.DisplayName, profile.Model, profile.ID)
	if profile.SupportsLitePlatform() {
		return fmt.Errorf(
			"%w：%s 为 ZTEPlus-Lite（Beta）轻量增强平台，无完整 /Plugin 分区与 PluginInfo 自启机制，不支持「%s」",
			ErrPluginPlatformUnsupported, name, action,
		)
	}
	return fmt.Errorf(
		"%w：%s 仅支持 ZTEPlus 工具箱 Tier 1 基础能力（原厂 config.bin 冷备与往返校验、开关局域网 Telnet、导入纯净备份还原原厂），不支持「%s」",
		ErrPluginPlatformUnsupported, name, action,
	)
}
