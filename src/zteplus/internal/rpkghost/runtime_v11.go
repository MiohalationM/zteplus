package rpkghost

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"zteplus/internal/rpkg"
)

const (
	dynamicPortMin = 18000
	dynamicPortMax = 19999
)

type activePorts struct {
	adminPort   int
	adminSocket string
	dnsPort     int
	redirectTCP int
	redirectUDP int
}

func (m *Manager) execCacheRoot() string {
	return filepath.Join(m.o.Runtime, ".exec-cache")
}

// resolveEntryExecPath returns the runnable path for a plugin or runtime entry.
// Under entry_mode == "xz_runtime", <entry>.xz stays compressed on flash and is
// unpacked once by SHA-256 into tmpfs (.exec-cache) for zero-copy sharing.
func resolveEntryExecPath(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string) (string, error) {
	return resolveEntryExecPathWithExec(ctx, pkgDir, entry, entryMode, cacheRoot, true)
}

// resolveEntryExecPathWithExec extends resolveEntryExecPath for non-exec USB
// filesystems (e.g. exFAT/NTFS/vfat or noexec mounts) by staging a
// content-addressed executable copy into tmpfs (.exec-cache/<sha256>/).
func resolveEntryExecPathWithExec(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string, execCapable bool) (string, error) {
	if entry == "" {
		return "", nil
	}
	if entryMode != rpkg.EntryModeXZRuntime {
		p := filepath.Join(pkgDir, filepath.FromSlash(entry))
		fi, err := os.Stat(p)
		if err != nil {
			return "", fmt.Errorf("入口程序不存在: %w", err)
		}
		if execCapable {
			return p, nil
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("入口程序不是普通文件: %s", entry)
		}
		if fi.Size() > USBMaxExpanded {
			return "", fmt.Errorf("入口程序超过执行缓存大小上限: %d", fi.Size())
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return "", fmt.Errorf("读取入口程序失败: %w", err)
		}
		dir := filepath.Join(cacheRoot, sum)
		target := filepath.Join(dir, filepath.Base(entry))
		if cfi, err := os.Stat(target); err == nil && cfi.Mode().IsRegular() && cfi.Size() == fi.Size() {
			if cfi.Mode().Perm()&0o111 == 0 {
				_ = os.Chmod(target, 0o755)
			}
			return target, nil
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("创建执行缓存目录失败: %w", err)
		}
		tmpPath := target + ".tmp-" + newNonce()[:8]
		if err := copyExecFile(p, tmpPath, USBMaxExpanded); err != nil {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("复制入口至执行缓存失败: %w", err)
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			_ = os.Remove(tmpPath)
			return "", err
		}
		if err := os.Rename(tmpPath, target); err != nil {
			_ = os.Remove(tmpPath)
			if cfi, statErr := os.Stat(target); statErr == nil && cfi.Mode().IsRegular() {
				return target, nil
			}
			return "", err
		}
		return target, nil
	}
	xzPath := filepath.Join(pkgDir, filepath.FromSlash(entry+".xz"))
	sum, err := fileSHA256(xzPath)
	if err != nil {
		return "", fmt.Errorf("读取压缩入口失败: %w", err)
	}
	dir := filepath.Join(cacheRoot, sum)
	target := filepath.Join(dir, filepath.Base(entry))
	if fi, err := os.Stat(target); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
		if fi.Mode().Perm()&0o111 == 0 {
			_ = os.Chmod(target, 0o755)
		}
		return target, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建运行时缓存目录失败: %w", err)
	}
	tmpPath := target + ".tmp-" + newNonce()[:8]
	if err := rpkg.DecompressXZFile(ctx, xzPath, tmpPath, rpkg.MaxExpanded); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("运行时解压入口失败: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		// Another goroutine/plugin may have completed the identical content-addressed file.
		if fi, statErr := os.Stat(target); statErr == nil && fi.Mode().IsRegular() {
			return target, nil
		}
		return "", err
	}
	return target, nil
}

func copyExecFile(srcPath, dstPath string, limit int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, limit+1))
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		return errors.Join(copyErr, closeErr)
	}
	if n > limit {
		return rpkg.ErrTooLarge
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) dependedByLocked(runtimeID string) []string {
	var users []string
	for _, id := range m.order {
		p := m.plugins[id]
		if p != nil && p.rec.Manifest.RequiresPkg != nil && !p.rec.Manifest.RequiresPkg.Optional && p.rec.Manifest.RequiresPkg.ID == runtimeID {
			users = append(users, id)
		}
	}
	sort.Strings(users)
	return users
}

func (m *Manager) checkDependencyLocked(manifest rpkg.Manifest) (dep *managedPlugin, missing string) {
	req := manifest.RequiresPkg
	if req == nil {
		return nil, ""
	}
	miss := func(msg string) (*managedPlugin, string) {
		if req.Optional {
			return nil, ""
		}
		return nil, msg
	}
	cand := m.plugins[req.ID]
	if cand == nil {
		if req.MinVersion != "" {
			return miss(fmt.Sprintf("%s (>= %s)", req.ID, req.MinVersion))
		}
		return miss(req.ID)
	}
	if cand.rec.Manifest.Kind != rpkg.KindRuntime {
		return miss(fmt.Sprintf("%s (非共享运行时)", req.ID))
	}
	if req.MinVersion != "" {
		if cmp, ok := rpkg.CompareSemver(cand.rec.Manifest.Version, req.MinVersion); ok {
			if cmp < 0 {
				return miss(fmt.Sprintf("%s (>= %s, 当前 %s)", req.ID, req.MinVersion, cand.rec.Manifest.Version))
			}
		} else if cand.rec.Manifest.Version != req.MinVersion {
			return miss(fmt.Sprintf("%s (%s, 当前 %s)", req.ID, req.MinVersion, cand.rec.Manifest.Version))
		}
	}
	if isUSBRecord(cand.rec) {
		if _, _, _, ok := m.usbActiveForLocked(cand.rec); !ok {
			return miss(fmt.Sprintf("%s (USB 存储未挂载)", req.ID))
		}
	}
	return cand, ""
}

func (m *Manager) resolveDependencyVarsLocked(ctx context.Context, manifest rpkg.Manifest) (depDir, depBin string, err error) {
	if manifest.RequiresPkg == nil {
		return "", "", nil
	}
	dep, missing := m.checkDependencyLocked(manifest)
	if missing != "" {
		return "", "", fmt.Errorf("%w: %s", ErrDependencyMissing, missing)
	}
	if dep == nil {
		return "", "", nil
	}
	depDirs := m.pluginDirsLocked(dep.rec)
	if !depDirs.usbOK {
		if manifest.RequiresPkg.Optional {
			return "", "", nil
		}
		return "", "", fmt.Errorf("%w: %s (USB 存储未挂载)", ErrDependencyMissing, dep.rec.ID)
	}
	depDir = depDirs.pkgDir
	if dep.rec.Manifest.Entry != "" {
		depBin, err = resolveEntryExecPathWithExec(ctx, depDir, dep.rec.Manifest.Entry, dep.rec.Manifest.EntryMode, m.execCacheRoot(), depDirs.execCapable)
		if err != nil {
			if manifest.RequiresPkg.Optional {
				return "", "", nil
			}
			return "", "", fmt.Errorf("准备共享运行时 %s 失败: %w", dep.rec.ID, err)
		}
	}
	return depDir, depBin, nil
}

func (m *Manager) usedPortsLocked(excludeID string) map[int]string {
	used := map[int]string{}
	for id, p := range m.plugins {
		if id == excludeID || p == nil {
			continue
		}
		if p.proc == nil && p.startDone == nil {
			continue
		}
		for _, port := range []int{p.ports.adminPort, p.ports.dnsPort, p.ports.redirectTCP, p.ports.redirectUDP} {
			if port > 0 {
				used[port] = id
			}
		}
	}
	return used
}

func allocateFreePort(network, host string, reserved map[int]string) (int, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	span := dynamicPortMax - dynamicPortMin + 1
	var b [2]byte
	_, _ = rand.Read(b[:])
	start := int(binary.LittleEndian.Uint16(b[:])) % span
	for i := 0; i < span; i++ {
		port := dynamicPortMin + (start+i)%span
		if _, taken := reserved[port]; taken {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if network == "udp" {
			pc, err := net.ListenPacket("udp", addr)
			if err != nil {
				continue
			}
			_ = pc.Close()
			return port, nil
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port, nil
	}
	return 0, fmt.Errorf("无法在 %d-%d 范围内分配空闲 %s 端口", dynamicPortMin, dynamicPortMax, network)
}

func (m *Manager) allocatePluginPortsLocked(p *managedPlugin, lanIP string) (activePorts, error) {
	var ap activePorts
	used := m.usedPortsLocked(p.rec.ID)
	claimStatic := func(label string, port int) error {
		if port <= 0 {
			return nil
		}
		if owner, busy := used[port]; busy {
			return fmt.Errorf("%w: %s端口 %d 已被插件 %s 占用", ErrPortConflict, label, port, owner)
		}
		used[port] = p.rec.ID
		return nil
	}
	if ui := p.rec.Manifest.WebUI; ui != nil {
		switch {
		case ui.UnixSocket:
			ap.adminSocket = filepath.Join(m.runtimeDir(p.rec.ID), "ui.sock")
			_ = os.Remove(ap.adminSocket)
		case ui.AutoPort:
			port, err := allocateFreePort("tcp", "127.0.0.1", used)
			if err != nil {
				return activePorts{}, err
			}
			used[port] = p.rec.ID
			ap.adminPort = port
		case ui.Port > 0:
			if err := claimStatic("Web 界面", ui.Port); err != nil {
				return activePorts{}, err
			}
			ap.adminPort = ui.Port
		}
	}
	if netSpec := p.rec.Manifest.Network; netSpec != nil {
		if netSpec.AutoDNSPort {
			port, err := allocateFreePort("udp", "127.0.0.1", used)
			if err != nil {
				return activePorts{}, err
			}
			used[port] = p.rec.ID
			ap.dnsPort = port
		} else if netSpec.DNSPort > 0 {
			if err := claimStatic("DNS ", netSpec.DNSPort); err != nil {
				return activePorts{}, err
			}
			ap.dnsPort = netSpec.DNSPort
		}
		bindHost := lanIP
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		if netSpec.AutoRedirectTCP {
			port, err := allocateFreePort("tcp", bindHost, used)
			if err != nil {
				return activePorts{}, err
			}
			used[port] = p.rec.ID
			ap.redirectTCP = port
		} else if netSpec.RedirectTCPPort > 0 {
			if err := claimStatic("TCP 转发", netSpec.RedirectTCPPort); err != nil {
				return activePorts{}, err
			}
			ap.redirectTCP = netSpec.RedirectTCPPort
		}
		if netSpec.AutoRedirectUDP {
			port, err := allocateFreePort("udp", bindHost, used)
			if err != nil {
				return activePorts{}, err
			}
			used[port] = p.rec.ID
			ap.redirectUDP = port
		} else if netSpec.RedirectUDPPort > 0 {
			if err := claimStatic("UDP 转发", netSpec.RedirectUDPPort); err != nil {
				return activePorts{}, err
			}
			ap.redirectUDP = netSpec.RedirectUDPPort
		}
	}
	return ap, nil
}

func (m *Manager) checkNetworkScopeConflictsLocked(p *managedPlugin) error {
	netSpec := p.rec.Manifest.Network
	if netSpec == nil {
		return nil
	}
	nc := p.rec.Network
	wantsFullDNS := (netSpec.DNSPort > 0 || netSpec.AutoDNSPort) && nc.DNSScope == "lan"
	wantsFullRedir := (netSpec.RedirectTCPPort > 0 || netSpec.AutoRedirectTCP || netSpec.RedirectUDPPort > 0 || netSpec.AutoRedirectUDP) &&
		nc.RedirectScope == "lan" && len(netSpec.RedirectCIDRs) == 0
	if !wantsFullDNS && !wantsFullRedir {
		return nil
	}
	for id, other := range m.plugins {
		if id == p.rec.ID || other == nil || other.state != "running" || other.proc == nil || !other.proc.alive() {
			continue
		}
		ospec := other.rec.Manifest.Network
		if ospec == nil {
			continue
		}
		if wantsFullDNS && (ospec.DNSPort > 0 || ospec.AutoDNSPort) && other.rec.Network.DNSScope == "lan" {
			return fmt.Errorf("%w: 全屋 DNS 作用域已被运行中的插件 %s 占用，请改为按设备生效或先关闭前者", ErrNetworkConflict, id)
		}
		if wantsFullRedir && (ospec.RedirectTCPPort > 0 || ospec.AutoRedirectTCP || ospec.RedirectUDPPort > 0 || ospec.AutoRedirectUDP) &&
			other.rec.Network.RedirectScope == "lan" && len(ospec.RedirectCIDRs) == 0 {
			return fmt.Errorf("%w: 全屋透明转发已被运行中的插件 %s 占用，请改用按设备作用域或声明 redirect_cidrs", ErrNetworkConflict, id)
		}
	}
	return nil
}

func probeHealthcheck(ctx context.Context, hc *rpkg.HealthcheckSpec, ap activePorts) error {
	if hc == nil {
		return nil
	}
	timeout := time.Duration(hc.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if hc.HTTPPath != "" {
		var transport *http.Transport
		var targetURL string
		switch {
		case ap.adminSocket != "":
			sock := ap.adminSocket
			transport = &http.Transport{
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dctx, "unix", sock)
				},
			}
			targetURL = "http://unix" + hc.HTTPPath
		case ap.adminPort > 0:
			transport = &http.Transport{}
			targetURL = fmt.Sprintf("http://127.0.0.1:%d%s", ap.adminPort, hc.HTTPPath)
		default:
			return errors.New("healthcheck requires active web_ui listener")
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: timeout}
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("healthcheck HTTP %d", resp.StatusCode)
		}
		return nil
	}

	// Fallback: probe whichever primary listener is active.
	switch {
	case ap.adminSocket != "":
		return probeListener(probeCtx, "unix", ap.adminSocket)
	case ap.adminPort > 0:
		return probeListener(probeCtx, "tcp", fmt.Sprintf("127.0.0.1:%d", ap.adminPort))
	case ap.dnsPort > 0:
		return probeListener(probeCtx, "udp", fmt.Sprintf("127.0.0.1:%d", ap.dnsPort))
	default:
		return nil
	}
}
