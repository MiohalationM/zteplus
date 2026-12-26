package rpkghost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zteplus/internal/core"
	"zteplus/internal/rpkg"
)

const logBufferBytes = 64 << 10 // 64 KiB stdout+stderr ring per plugin

// logRing keeps the last N bytes of combined stdout/stderr in RAM.
type logRing struct {
	written, archived uint64
	mu                sync.Mutex
	buf               []byte
	max               int
}

func newLogRing(max int) *logRing {
	return &logRing{max: max}
}

func (l *logRing) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	l.written += uint64(n)
	if n >= l.max {
		l.buf = append(l.buf[:0], p[n-l.max:]...)
		return n, nil
	}
	if len(l.buf)+n > l.max {
		drop := len(l.buf) + n - l.max
		l.buf = append(l.buf[:0], l.buf[drop:]...)
	}
	l.buf = append(l.buf, p...)
	return n, nil
}

func (l *logRing) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.buf)
}

func (l *logRing) Reset() {
	l.mu.Lock()
	l.buf = l.buf[:0]
	l.archived = l.written
	l.mu.Unlock()
}

// applyCgroupLimit enforces a best-effort hardened cgroup v1 memory limit via
// internal/core. On non-Linux hosts or kernels without a mounted cgroup v1
// memory controller, it returns (nil, false) without creating files.
func applyCgroupLimit(pluginID string, pid, memoryMB int, disabled bool) (*core.Cgroup, bool) {
	if disabled || memoryMB <= 0 || pid <= 0 {
		return nil, false
	}
	mnt := core.MemoryCgroupMount()
	if mnt == "" {
		return nil, false
	}
	cg := core.NewCgroup(filepath.Join(mnt, "zteplus-plugins", pluginID))
	if err := cg.Create(memoryMB); err != nil {
		_ = cg.Remove()
		return nil, false
	}
	if err := cg.Attach(pid); err != nil {
		_ = cg.Remove()
		return nil, false
	}
	return cg, true
}

type runningProc struct {
	cmd      *exec.Cmd
	pid      int
	cgroup   *core.Cgroup
	cgActive bool
	started  time.Time
	done     chan error
	exitErr  error
	exited   bool
	mu       sync.Mutex
}

func (p *runningProc) alive() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.exited
}

func (p *runningProc) stop(ctx context.Context) error {
	if p == nil {
		return nil
	}
	defer func() {
		if p.cgroup != nil {
			_ = p.cgroup.Remove()
		}
	}()
	if !p.alive() {
		return nil
	}
	_ = killProcessGroup(p.pid, syscall.SIGTERM)
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-p.done:
		return nil
	case <-waitCtx.Done():
	}
	_ = killProcessGroup(p.pid, syscall.SIGKILL)
	killTimer := time.NewTimer(2 * time.Second)
	defer killTimer.Stop()
	select {
	case <-p.done:
		return nil
	case <-killTimer.C:
		return errors.New("进程退出超时")
	}
}

func expandPluginArgs(args []string, vars map[string]string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		for k, v := range vars {
			a = strings.ReplaceAll(a, "${"+k+"}", v)
		}
		out[i] = a
	}
	return out
}

func (host *Manager) pluginVars(m rpkg.Manifest) map[string]string {
	return host.pluginVarsFull(m, "", activePorts{}, "", "")
}

func (host *Manager) pluginVarsWithNotify(m rpkg.Manifest, notifyToken string) map[string]string {
	return host.pluginVarsFull(m, notifyToken, activePorts{}, "", "")
}

type pluginRuntimeDirs struct {
	pkgDir      string
	dataDir     string
	storageTier string // "flash" | "usb"
	usbDir      string // bound USB plugin root (for usb plugins) or active USB mountpoint (for flash plugins)
	execCapable bool
	usbOK       bool
}

func (host *Manager) pluginVarsFull(m rpkg.Manifest, notifyToken string, ap activePorts, depDir, depBin string) map[string]string {
	dirs := pluginRuntimeDirs{
		pkgDir:      host.pkgDir(m.ID),
		dataDir:     host.dataDir(m.ID),
		storageTier: "flash",
		execCapable: true,
		usbOK:       true,
	}
	if host.o.USBActiveVolume != nil {
		if mnt, _, _ := host.o.USBActiveVolume(); strings.TrimSpace(mnt) != "" {
			dirs.usbDir = filepath.Clean(mnt)
		}
	}
	return host.pluginVarsWithDirs(m, notifyToken, ap, depDir, depBin, dirs)
}

func (host *Manager) pluginVarsWithDirs(m rpkg.Manifest, notifyToken string, ap activePorts, depDir, depBin string, dirs pluginRuntimeDirs) map[string]string {
	lanIP := ""
	if host.o.LANIP.IsValid() {
		lanIP = host.o.LANIP.String()
	}
	upstreamDNS := ""
	if host.o.UpstreamDNS != nil {
		upstreamDNS = strings.TrimSpace(host.o.UpstreamDNS())
	}
	vendor := strings.TrimSpace(host.o.HostVendor)
	if vendor == "" {
		vendor = "zte"
	}
	hwTier := strings.TrimSpace(host.o.HWTier)
	if hwTier == "" {
		hwTier = "standard"
	}
	storageTier := dirs.storageTier
	if storageTier == "" {
		storageTier = "flash"
	}
	pkgDir := dirs.pkgDir
	if pkgDir == "" {
		pkgDir = host.pkgDir(m.ID)
	}
	dataDir := dirs.dataDir
	if dataDir == "" {
		dataDir = host.dataDir(m.ID)
	}
	vars := map[string]string{
		"RPKG_ID":           m.ID,
		"RPKG_INSTANCE":     m.ID + "-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"RPKG_VERSION":      m.Version,
		"RPKG_PKG_DIR":      pkgDir,
		"RPKG_CONFIG_DIR":   host.configDir(m.ID),
		"RPKG_DATA_DIR":     dataDir,
		"RPKG_RUNTIME_DIR":  host.runtimeDir(m.ID),
		"RPKG_LAN_IP":       lanIP,
		"RPKG_LAN_BRIDGE":   host.o.LANBridge,
		"RPKG_DNS_PORT":     strconv.Itoa(host.o.DNSPort),
		"RPKG_UPSTREAM_DNS": upstreamDNS,
		"RPKG_HOST_VENDOR":  vendor,
		"RPKG_HW_TIER":      hwTier,
		"RPKG_STORAGE_TIER": storageTier,
	}
	if dirs.usbDir != "" {
		vars["RPKG_USB_DIR"] = dirs.usbDir
	}
	if box := strings.TrimSpace(host.o.BuiltinBoxPath); box != "" {
		vars["RPKG_BUILTIN_BOX"] = box
	}
	if caFile := strings.TrimSpace(host.o.CAFile); caFile != "" {
		if st, err := os.Stat(caFile); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			vars["SSL_CERT_FILE"] = caFile
		}
	}
	if host.notify != nil && notifyToken != "" {
		vars["RPKG_NOTIFY_URL"] = host.notify.URL()
		vars["RPKG_NOTIFY_TOKEN"] = notifyToken
		vars["RPKG_HOST_API"] = host.notify.BaseURL()
		vars["RPKG_HOST_TOKEN"] = notifyToken
	}
	if depDir != "" {
		vars["RPKG_DEP_DIR"] = depDir
	}
	if depBin != "" {
		vars["RPKG_DEP_BIN"] = depBin
	}
	if ap.adminPort > 0 {
		vars["RPKG_ADMIN_PORT"] = strconv.Itoa(ap.adminPort)
	}
	if ap.adminSocket != "" {
		vars["RPKG_ADMIN_SOCKET"] = ap.adminSocket
	}
	if ap.dnsPort > 0 {
		vars["RPKG_PLUGIN_DNS_PORT"] = strconv.Itoa(ap.dnsPort)
	}
	if ap.redirectTCP > 0 {
		vars["RPKG_REDIRECT_TCP_PORT"] = strconv.Itoa(ap.redirectTCP)
	}
	if ap.redirectUDP > 0 {
		vars["RPKG_REDIRECT_UDP_PORT"] = strconv.Itoa(ap.redirectUDP)
	}
	return vars
}

func buildPluginEnv(m rpkg.Manifest, vars map[string]string) []string {
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + vars["RPKG_DATA_DIR"],
		"TMPDIR=" + vars["RPKG_RUNTIME_DIR"],
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	if _, hasAdmin := vars["RPKG_ADMIN_PORT"]; !hasAdmin && m.WebUI != nil && m.WebUI.Port > 0 {
		env = append(env, "RPKG_ADMIN_PORT="+strconv.Itoa(m.WebUI.Port))
	}
	return env
}

func startProcess(m rpkg.Manifest, vars map[string]string, logs *logRing, disableCgroup bool) (*runningProc, error) {
	return startProcessEntry(m, "", vars, logs, disableCgroup)
}

func startProcessEntry(m rpkg.Manifest, entryPath string, vars map[string]string, logs *logRing, disableCgroup bool) (*runningProc, error) {
	if entryPath == "" {
		entryPath = filepath.Join(vars["RPKG_PKG_DIR"], filepath.FromSlash(m.Entry))
	}
	if _, err := os.Stat(entryPath); err != nil {
		return nil, fmt.Errorf("入口程序不存在: %w", err)
	}
	if err := os.MkdirAll(vars["RPKG_DATA_DIR"], 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(vars["RPKG_RUNTIME_DIR"], 0o755); err != nil {
		return nil, err
	}

	args := expandPluginArgs(m.Args, vars)
	cmd := exec.Command(entryPath, args...)
	cmd.Dir = vars["RPKG_DATA_DIR"]
	cmd.Env = buildPluginEnv(m, vars)
	cmd.Stdout = logs
	cmd.Stderr = logs
	cmd.WaitDelay = 3 * time.Second
	configureCmdSys(cmd)

	targetCPU, pinCPU := resolveTargetCPU(m.CPUAffinity, core.OnlineCPUs())
	var startErr error
	if pinCPU {
		startErr = core.StartPinned(targetCPU, cmd.Start)
	} else {
		startErr = cmd.Start()
	}
	if startErr != nil {
		return nil, fmt.Errorf("启动失败: %w", startErr)
	}
	pid := cmd.Process.Pid
	if pinCPU {
		_ = core.PinCPU(pid, targetCPU)
	}
	cg, cgOK := applyCgroupLimit(m.ID, pid, m.MemoryMB, disableCgroup)
	rp := &runningProc{
		cmd:      cmd,
		pid:      pid,
		cgroup:   cg,
		cgActive: cgOK,
		started:  time.Now(),
		done:     make(chan error, 1),
	}
	go func() {
		err := cmd.Wait()
		_ = killProcessGroup(pid, syscall.SIGKILL)
		rp.mu.Lock()
		rp.exited = true
		rp.exitErr = err
		rp.mu.Unlock()
		if rp.cgroup != nil {
			_ = rp.cgroup.Remove()
		}
		rp.done <- err
		close(rp.done)
	}()
	return rp, nil
}

func resolveTargetCPU(spec string, online int) (int, bool) {
	if spec == "" || spec == "auto" {
		return 0, false
	}
	if spec == "non_cpu0" {
		if online >= 2 {
			return 1, true
		}
		return 0, false
	}
	if cpu, err := strconv.Atoi(spec); err == nil && cpu >= 0 && cpu < online {
		return cpu, true
	}
	return 0, false
}

func runOneShot(ctx context.Context, m rpkg.Manifest, relCmd string, args []string, vars map[string]string, timeout time.Duration) ActionResult {
	return runOneShotWithExec(ctx, m, relCmd, args, vars, timeout, "", true)
}

func runOneShotWithExec(ctx context.Context, m rpkg.Manifest, relCmd string, args []string, vars map[string]string, timeout time.Duration, cacheRoot string, execCapable bool) ActionResult {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmdPath := filepath.Join(vars["RPKG_PKG_DIR"], filepath.FromSlash(relCmd))
	if !execCapable && cacheRoot != "" {
		resolved, err := resolveEntryExecPathWithExec(runCtx, vars["RPKG_PKG_DIR"], relCmd, "", cacheRoot, false)
		if err != nil {
			return ActionResult{started: false, OK: false, ExitCode: 1, Output: err.Error()}
		}
		cmdPath = resolved
	}
	return runOneShotAt(runCtx, m, cmdPath, args, vars, timeout)
}

func runOneShotAt(ctx context.Context, m rpkg.Manifest, cmdPath string, args []string, vars map[string]string, timeout time.Duration) ActionResult {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, cmdPath, expandPluginArgs(args, vars)...)
	cmd.Dir = vars["RPKG_DATA_DIR"]
	cmd.Env = buildPluginEnv(m, vars)
	out := newLogRing(16 << 10)
	cmd.Cancel = func() error { return killProcessGroup(cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	cmd.Stdout = out
	cmd.Stderr = out
	configureCmdSys(cmd)
	err := cmd.Run()
	output := out.String()
	if errors.Is(err, exec.ErrWaitDelay) {
		_ = killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
	}
	if err == nil {
		return ActionResult{started: true, OK: true, ExitCode: 0, Output: output}
	}
	code := 1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	if output == "" {
		output = err.Error()
	}
	return ActionResult{started: cmd.Process != nil, OK: false, ExitCode: code, Output: output}
}

type pluginListener struct {
	network  string
	address  string
	bindOnly bool
}

func pluginListeners(m rpkg.Manifest, lan string, ap activePorts) []pluginListener {
	if m.Kind != rpkg.KindService {
		return nil
	}
	if lan == "" {
		lan = "127.0.0.1"
	}
	var targets []pluginListener
	add := func(network, host string, port int, bindOnly bool) {
		if port != 0 {
			targets = append(targets, pluginListener{network: network, address: net.JoinHostPort(host, strconv.Itoa(port)), bindOnly: bindOnly})
		}
	}
	redirTCP := ap.redirectTCP
	if redirTCP == 0 && m.Network != nil {
		redirTCP = m.Network.RedirectTCPPort
	}
	if redirTCP > 0 {
		add("tcp", lan, redirTCP, false)
	}
	redirUDP := ap.redirectUDP
	if redirUDP == 0 && m.Network != nil {
		redirUDP = m.Network.RedirectUDPPort
	}
	if redirUDP > 0 {
		add("udp", lan, redirUDP, true)
	}
	if ap.adminSocket != "" {
		targets = append(targets, pluginListener{network: "unix", address: ap.adminSocket})
	} else {
		adminPort := ap.adminPort
		if adminPort == 0 && m.WebUI != nil {
			adminPort = m.WebUI.Port
		}
		if adminPort > 0 {
			add("tcp", "127.0.0.1", adminPort, false)
		}
	}
	dnsPort := ap.dnsPort
	if dnsPort == 0 && m.Network != nil {
		dnsPort = m.Network.DNSPort
	}
	if dnsPort > 0 {
		add("udp", "127.0.0.1", dnsPort, false)
	}
	return targets
}

// A listener already present before exec must not satisfy the readiness probe.
func (l pluginListener) checkAvailable() error {
	if l.network == "unix" {
		return nil
	}
	if l.network == "udp" {
		c, err := net.ListenPacket(l.network, l.address)
		if err != nil {
			return err
		}
		return c.Close()
	}
	c, err := net.Listen(l.network, l.address)
	if err != nil {
		return err
	}
	return c.Close()
}

func (p *runningProc) waitReady(ctx context.Context, kind string, targets []pluginListener) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var last error
	timer := time.NewTimer(600 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("等待服务端口就绪: %w", errors.Join(ctx.Err(), last))
		case err := <-p.done:
			if err != nil {
				return fmt.Errorf("进程启动后立即退出: %w", err)
			}
			if kind == rpkg.KindTask {
				return nil
			}
			return errors.New("进程已退出")
		case <-timer.C:
		}
		for _, target := range targets {
			if target.bindOnly && target.network == "udp" {
				last = probeUDPBound(target.address)
			} else {
				last = probeListener(ctx, target.network, target.address)
			}
			if last != nil {
				break
			}
		}
		if last == nil {
			return nil
		}
		timer.Reset(100 * time.Millisecond)
	}
}

func probeUDPBound(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil
		}
		return err
	}
	_ = pc.Close()
	return fmt.Errorf("UDP 端口尚未监听: %s", addr)
}

func probeListener(ctx context.Context, network, addr string) error {
	d := net.Dialer{Timeout: 200 * time.Millisecond}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if network == "udp" {
		// UDP connect alone succeeds even if nothing is listening. Ask for localhost A.
		deadline := time.Now().Add(200 * time.Millisecond)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = c.SetDeadline(deadline)
		query := []byte{0x52, 0x50, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1}
		if _, err = c.Write(query); err != nil {
			return err
		}
		var buf [512]byte
		n, err := c.Read(buf[:])
		if err != nil {
			return err
		}
		if n < 12 || buf[0] != query[0] || buf[1] != query[1] || buf[2]&0x80 == 0 {
			return fmt.Errorf("无效 DNS 应答: %s", addr)
		}
	}
	return nil
}
