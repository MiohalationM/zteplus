package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/util"
)

// Runner is the command abstraction used by config validation.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return []byte(out.String()), []byte(errb.String()), err
}

// Decompressor unpacks an .xz payload into dst.
type Decompressor interface {
	Decompress(ctx context.Context, src, dst string) error
}

// BusyboxDecompressor uses the ROM BusyBox 1.35.0 xzcat (zero /Plugin cost),
// falling back to a system xz only for PC-side development.
type BusyboxDecompressor struct {
	Busybox string
}

// Decompress implements Decompressor.
func (b BusyboxDecompressor) Decompress(ctx context.Context, src, dst string) error {
	busybox := b.Busybox
	if busybox == "" {
		busybox = "/lxc/lxclower/bin/busybox"
	}
	if err := runXZ(ctx, busybox, []string{"xzcat", src}, dst); err == nil {
		return nil
	}
	if err := runXZ(ctx, "xz", []string{"-dc", src}, dst); err != nil {
		return fmt.Errorf("core: xz decompression failed: %w", err)
	}
	return nil
}

func runXZ(ctx context.Context, bin string, args []string, dst string) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = f
	var errb strings.Builder
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return f.Sync()
}

// DriverConfig wires a Driver.
type DriverConfig struct {
	Name          string // meow-rs | mihomo-lite
	XZPath        string
	XZSHA256      string
	RawSHA256     string
	BinDir        string
	ConfigDir     string
	LogDir        string
	RuntimeDir    string
	APIPort       int
	APISecret     string
	CgroupRoot    string
	MemoryLimitMB int
	PinCPU        int
	Decompressor  Decompressor
	Runner        Runner
	HTTPClient    *http.Client
	Now           func() time.Time
	// Readiness optionally enables the local listener checks in Probe.
	Readiness *Readiness
}

// Readiness describes the local listeners and interface a healthy core must
// expose.  A nil readiness (the zero value) keeps Probe to the REST checks so
// unit tests stay fast and hermetic.
type Readiness struct {
	Mode        string // hybrid | tun_only | ...
	BindAddress string // e.g. 192.168.5.1 (optional; falls back to 127.0.0.1)
	RedirPort   int
	FakeDNSPort int
	TunName     string
}

// Info is the normalised /version + /configs view.
type Info struct {
	Driver                string `json:"driver"`
	Version               string `json:"version"`
	Meta                  bool   `json:"meta"`
	TunStack              string `json:"tun_stack"`
	SupportsResponseRules bool   `json:"supports_response_rules"`
}

// coreLogMaxBytes caps the active core.log on BE5100's 64 MiB tmpfs.
// With a single .prev backup, core logs stay <= 512 KiB even across long runs
// and in-place hot reloads.
const coreLogMaxBytes int64 = 256 << 10

// rotatingLogWriter is a concurrency-safe size-bounded file writer that
// rotates path -> path+".prev" whenever appending would exceed maxBytes.
type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
	closed   bool
}

func newRotatingLogWriter(path string, maxBytes int64) (*rotatingLogWriter, error) {
	if maxBytes <= 0 {
		maxBytes = coreLogMaxBytes
	}
	w := &rotatingLogWriter{path: path, maxBytes: maxBytes}
	if err := w.openInitialLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingLogWriter) openInitialLocked() error {
	if st, err := os.Stat(w.path); err == nil && st.Size() >= w.maxBytes {
		_ = os.Rename(w.path, w.path+".prev")
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	var sz int64
	if st, err := f.Stat(); err == nil {
		sz = st.Size()
	}
	w.f = f
	w.size = sz
	return nil
}

func (w *rotatingLogWriter) rotateLocked() error {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	_ = os.Rename(w.path, w.path+".prev")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w.f = f
	w.size = 0
	return nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.f == nil {
		return len(p), nil
	}
	chunk := p
	if int64(len(chunk)) > w.maxBytes {
		chunk = chunk[len(chunk)-int(w.maxBytes):]
	}
	if w.size > 0 && w.size+int64(len(chunk)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			// Never fail the child stdout pipe on tmpfs pressure: reclaim .prev first.
			_ = os.Remove(w.path + ".prev")
			if err2 := w.rotateLocked(); err2 != nil {
				return len(p), nil
			}
		}
	}
	n, err := w.f.Write(chunk)
	w.size += int64(n)
	if err != nil {
		_ = os.Remove(w.path + ".prev")
		_ = w.rotateLocked()
		return len(p), nil
	}
	return len(p), nil
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// Driver owns one core binary and its process.
type Driver struct {
	cfg DriverConfig
	mu  sync.Mutex

	cmd       *exec.Cmd
	pid       int
	running   bool
	lastErr   string
	startedAt time.Time
	exited    chan struct{}
	logFile   io.Closer
	cgroup    *Cgroup
	readiness atomic.Pointer[Readiness]
	lastInfo  Info
	infoAt    time.Time
}

// New creates a driver.
func New(cfg DriverConfig) *Driver {
	if cfg.APIPort == 0 {
		cfg.APIPort = 9090
	}
	if cfg.BinDir == "" {
		cfg.BinDir = "bin"
	}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = "config"
	}
	if cfg.LogDir == "" {
		cfg.LogDir = "logs"
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = "."
	}
	if cfg.MemoryLimitMB <= 0 {
		cfg.MemoryLimitMB = 128
	}
	if cfg.Decompressor == nil {
		cfg.Decompressor = BusyboxDecompressor{}
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 3 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	d := &Driver{cfg: cfg, cgroup: NewCgroup(cfg.CgroupRoot), exited: make(chan struct{})}
	close(d.exited)
	if cfg.Readiness != nil {
		d.readiness.Store(cfg.Readiness)
	}
	return d
}

// Name returns the configured driver name.
func (d *Driver) Name() string { return d.cfg.Name }

// SetReadiness enables or disables the local listener checks in Probe.
func (d *Driver) SetReadiness(r Readiness) {
	d.mu.Lock()
	d.readiness.Store(&r)
	d.infoAt = time.Time{}
	d.mu.Unlock()
}

// BinaryPath returns the tmpfs binary path.
func (d *Driver) BinaryPath() string {
	return filepath.Join(d.cfg.BinDir, sanitizeName(d.cfg.Name))
}

// ConfigPath returns the active YAML path.
func (d *Driver) ConfigPath() string {
	return filepath.Join(d.cfg.ConfigDir, "core.yaml")
}

// APIBaseURL returns the loopback REST endpoint.
func (d *Driver) APIBaseURL() string {
	return "http://127.0.0.1:" + strconv.Itoa(d.cfg.APIPort)
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "core"
	}
	return b.String()
}

// Prepare verifies and unpacks the core into tmpfs.  It is idempotent: an
// already-extracted binary is reused only when its raw hash still matches AND
// the recorded source .xz digest equals the current .xz file.  The sidecar
// makes replacing /Plugin/zteplus/core/<core>.xz always invalidate tmpfs,
// even when RawSHA256 is empty.
func (d *Driver) Prepare(ctx context.Context) error {
	for _, dir := range []string{d.cfg.BinDir, d.cfg.ConfigDir, d.cfg.LogDir, d.cfg.RuntimeDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	bin := d.BinaryPath()
	sidecar := bin + ".xz.sha256"
	xzSHA := ""
	if d.cfg.XZPath != "" {
		var err error
		xzSHA, err = util.SHA256File(d.cfg.XZPath)
		if err != nil {
			return fmt.Errorf("core: hash xz: %w", err)
		}
		if d.cfg.XZSHA256 != "" && !strings.EqualFold(xzSHA, d.cfg.XZSHA256) {
			return fmt.Errorf("core: xz sha256 mismatch: got %s want %s", xzSHA, d.cfg.XZSHA256)
		}
	}
	if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() && d.binaryCurrent(bin, sidecar, xzSHA) {
		return nil
	}
	if d.cfg.XZPath == "" {
		return errors.New("core: XZPath is required to extract the core")
	}
	tmp := filepath.Join(d.cfg.BinDir, "."+sanitizeName(d.cfg.Name)+".tmp")
	_ = os.Remove(tmp)
	if err := d.cfg.Decompressor.Decompress(ctx, d.cfg.XZPath, tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d.cfg.RawSHA256 != "" {
		got, err := util.SHA256File(tmp)
		if err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if !strings.EqualFold(got, d.cfg.RawSHA256) {
			_ = os.Remove(tmp)
			return fmt.Errorf("core: raw sha256 mismatch: got %s want %s", got, d.cfg.RawSHA256)
		}
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, bin); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if f, err := os.Open(bin); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	// Record which source archive produced the tmpfs binary.
	if xzSHA != "" {
		if err := util.AtomicWriteFile(sidecar, []byte(xzSHA+"\n"), 0o600); err != nil {
			return err
		}
	} else {
		_ = os.Remove(sidecar)
	}
	return nil
}

// binaryCurrent reports whether the extracted binary still corresponds to the
// configured source archive.
func (d *Driver) binaryCurrent(bin, sidecar, xzSHA string) bool {
	if xzSHA != "" {
		recorded, err := os.ReadFile(sidecar)
		if err != nil || !strings.EqualFold(strings.TrimSpace(string(recorded)), xzSHA) {
			return false
		}
	}
	if d.cfg.RawSHA256 != "" {
		got, err := util.SHA256File(bin)
		return err == nil && strings.EqualFold(got, d.cfg.RawSHA256)
	}
	return true
}

// Validate runs "<core> -t -f <candidate>" in the config directory.
func (d *Driver) Validate(ctx context.Context, config []byte) error {
	bin := d.BinaryPath()
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("core: binary missing: %w", err)
	}
	if err := os.MkdirAll(d.cfg.ConfigDir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.cfg.ConfigDir, ".validate-*.yaml")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(config); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, errb, err := d.cfg.Runner.Run(ctx, bin, "-d", d.cfg.RuntimeDir, "-t", "-f", name)
	if err != nil {
		msg := strings.TrimSpace(string(errb))
		if msg == "" {
			msg = strings.TrimSpace(string(out))
		}
		return fmt.Errorf("core: config validation failed: %v: %s", err, msg)
	}
	// A zero exit status is authoritative.  meow-rs emits WARN lines such as
	// "Failed to parse proxy group ... skipping" for an intentionally empty
	// subscription and still ends with "Configuration test passed"; matching
	// the bare word "failed" would reject a valid config.
	if strings.Contains(strings.ToLower(string(out)+string(errb)), "configuration test failed") {
		return fmt.Errorf("core: config validation reported failure: %s", strings.TrimSpace(string(out)+string(errb)))
	}
	return nil
}

// WriteConfig atomically installs the active config.
func (d *Driver) WriteConfig(config []byte) error {
	return util.AtomicWriteFile(d.ConfigPath(), config, 0o600)
}

// Start launches the core.  The caller must have called Prepare/Validate.
func (d *Driver) Start(ctx context.Context, config []byte) error {
	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return errors.New("core: already running")
	}
	bin := d.BinaryPath()
	cfgPath := d.ConfigPath()
	d.mu.Unlock()
	if err := os.MkdirAll(d.cfg.LogDir, 0o755); err != nil {
		return err
	}
	if err := d.WriteConfig(config); err != nil {
		return err
	}
	logPath := filepath.Join(d.cfg.LogDir, "core.log")
	lf, err := newRotatingLogWriter(logPath, coreLogMaxBytes)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, "-d", d.cfg.RuntimeDir, "-f", cfgPath)
	cmd.Dir = d.cfg.RuntimeDir
	cmd.Stdout = lf
	cmd.Stderr = lf
	// Bound pipe drain after the core exits so a grandchild holding stdout/stderr
	// can never stall cmd.Wait() or Driver.Stop().
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.SysProcAttr = processAttrs()
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return fmt.Errorf("core: start: %w", err)
	}
	exited := make(chan struct{})
	d.mu.Lock()
	d.cmd = cmd
	d.pid = cmd.Process.Pid
	d.running = true
	d.lastErr = ""
	d.startedAt = d.cfg.Now()
	d.infoAt = time.Time{}
	d.exited = exited
	d.logFile = lf
	d.mu.Unlock()

	if err := d.cgroup.Create(d.cfg.MemoryLimitMB); err != nil {
		_ = terminateProcess(cmd.Process)
		_ = cmd.Wait()
		_ = lf.Close()
		d.mu.Lock()
		d.running = false
		d.pid = 0
		d.lastErr = err.Error()
		close(exited)
		d.mu.Unlock()
		return err
	}
	if err := d.cgroup.Attach(cmd.Process.Pid); err != nil {
		_ = terminateProcess(cmd.Process)
		_ = cmd.Wait()
		_ = lf.Close()
		d.mu.Lock()
		d.running = false
		d.pid = 0
		d.lastErr = err.Error()
		close(exited)
		d.mu.Unlock()
		return err
	}
	if d.cfg.PinCPU >= 0 {
		if err := PinCPU(cmd.Process.Pid, d.cfg.PinCPU); err != nil {
			// CPU pinning is an optimisation, never a startup blocker.
			fmt.Fprintf(lf, "zteplus: sched_setaffinity(%d,%d): %v\n", cmd.Process.Pid, d.cfg.PinCPU, err)
		}
	}
	fmt.Fprintf(lf, "zteplus: core %s started pid=%d at %s\n", d.cfg.Name, cmd.Process.Pid, d.cfg.Now().Format(time.RFC3339))
	go func() {
		err := cmd.Wait()
		d.mu.Lock()
		if d.cmd == cmd {
			d.running = false
			d.infoAt = time.Time{}
			d.pid = 0
			d.cmd = nil
			if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
				d.lastErr = err.Error()
			}
		}
		pid := cmd.Process.Pid
		d.mu.Unlock()
		d.cgroup.Detach(pid)
		// The process is gone: reclaim the (now empty) cgroup so a later
		// start does not inherit stale accounting.
		_ = d.cgroup.Remove()
		_ = lf.Close()
		d.mu.Lock()
		if d.exited == exited {
			close(exited)
		}
		d.mu.Unlock()
	}()
	return nil
}

// Stop terminates the core gracefully, then forcefully after 5 s.
func (d *Driver) Stop(ctx context.Context) error {
	d.mu.Lock()
	cmd := d.cmd
	exited := d.exited
	running := d.running
	d.mu.Unlock()
	if cmd == nil || !running {
		// The process may have exited on its own; still reclaim the cgroup.
		_ = d.cgroup.Remove()
		return nil
	}
	_ = terminateProcess(cmd.Process)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
		}
	case <-ctx.Done():
		_ = cmd.Process.Kill()
	}
	_ = d.cgroup.Remove()
	return nil
}

// Restart stops and starts with a new config.
func (d *Driver) Restart(ctx context.Context, config []byte) error {
	if err := d.Stop(ctx); err != nil {
		return err
	}
	return d.Start(ctx, config)
}

// Alive reports process liveness.
func (d *Driver) Alive() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running
}

// PID returns the core PID or 0.
func (d *Driver) PID() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pid
}

// Exited returns a channel closed when the current process exits.
func (d *Driver) Exited() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.exited
}

// LastError returns the last start/wait error.
func (d *Driver) LastError() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastErr
}

// StartedAt returns the last start time.
func (d *Driver) StartedAt() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.startedAt
}

// RSSBytes reads VmRSS from /proc/<pid>/status (0 on non-Linux).
func (d *Driver) RSSBytes() uint64 {
	return ProcessRSS(d.PID())
}

func ProcessRSS(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, _ := strconv.ParseUint(f[1], 10, 64)
				return n * 1024
			}
		}
	}
	return 0
}

// CgroupUsage exposes memory accounting for diagnostics.
func (d *Driver) CgroupUsage() (usage, peak, oom uint64) {
	usage, peak = d.cgroup.Usage()
	return usage, peak, d.cgroup.OOMKill()
}

// StatusInfo lets the UI reuse the supervisor's most recent successful check.
// Explicit mode has no periodic supervisor probes, so refresh on demand.
func (d *Driver) StatusInfo(ctx context.Context) (Info, error) {
	d.mu.Lock()
	info, at := d.lastInfo, d.infoAt
	d.mu.Unlock()
	if age := d.cfg.Now().Sub(at); !at.IsZero() && age >= 0 && age < 5*time.Second {
		return info, nil
	}
	return d.Probe(ctx)
}

// Probe always runs a fresh check for startup, rollback and the watchdog.
func (d *Driver) Probe(ctx context.Context) (Info, error) {
	d.mu.Lock()
	cmd, policy := d.cmd, d.readiness.Load()
	d.mu.Unlock()
	info, err := d.probe(ctx)
	d.mu.Lock()
	if d.cmd == cmd && d.readiness.Load() == policy {
		d.infoAt = time.Time{}
		if err == nil {
			d.lastInfo, d.infoAt = info, d.cfg.Now()
		}
	}
	d.mu.Unlock()
	return info, err
}

func (d *Driver) probe(ctx context.Context) (Info, error) {
	info := Info{Driver: d.cfg.Name, SupportsResponseRules: d.cfg.Name == "meow-rs"}
	if err := d.getJSON(ctx, "/version", &info); err != nil {
		return info, err
	}
	var configs struct {
		Tun json.RawMessage `json:"tun"`
	}
	if err := d.getJSON(ctx, "/configs", &configs); err != nil {
		return info, err
	}
	var tun struct {
		Stack string `json:"stack"`
	}
	if len(configs.Tun) > 0 && json.Unmarshal(configs.Tun, &tun) == nil {
		info.TunStack = strings.ToLower(tun.Stack)
	}
	if info.Version == "" {
		return info, errors.New("core: /version returned no version field")
	}
	if err := d.checkLocalListeners(); err != nil {
		return info, err
	}
	return info, nil
}

// checkLocalListeners verifies the ports/interfaces the YAML asked for.  It is
// a no-op unless the app configured a Readiness policy.
func (d *Driver) checkLocalListeners() error {
	r := d.readiness.Load()
	if r == nil {
		return nil
	}
	const dialTimeout = 500 * time.Millisecond
	if r.Mode == "hybrid" || r.Mode == "tun_only" {
		if r.RedirPort > 0 {
			port := strconv.Itoa(r.RedirPort)
			var hosts []string
			if h := strings.TrimSpace(r.BindAddress); h != "" && h != "*" && h != "0.0.0.0" {
				hosts = append(hosts, h)
			}
			hosts = append(hosts, "127.0.0.1")
			var lastErr error
			ok := false
			for _, host := range hosts {
				c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), dialTimeout)
				if err == nil {
					_ = c.Close()
					ok = true
					break
				}
				lastErr = err
			}
			if !ok {
				return fmt.Errorf("core: redir port %d is not listening: %w", r.RedirPort, lastErr)
			}
		}
	}
	if r.FakeDNSPort > 0 {
		addr := "127.0.0.1:" + strconv.Itoa(r.FakeDNSPort)
		tcpOK := false
		if c, err := net.DialTimeout("tcp", addr, dialTimeout); err == nil {
			_ = c.Close()
			tcpOK = true
		}
		if !tcpOK {
			if err := probeUDPDNS(addr, dialTimeout); err != nil {
				return fmt.Errorf("core: fake-IP DNS port %d is not listening: %w", r.FakeDNSPort, err)
			}
		}
	}
	if r.Mode == "tun_only" && r.TunName != "" {
		if _, err := net.InterfaceByName(r.TunName); err != nil {
			return fmt.Errorf("core: tun interface %q missing: %w", r.TunName, err)
		}
	}
	return nil
}

// probeUDPDNS sends a minimal A query for "localhost." to confirm a UDP DNS
// listener is genuinely bound and responding (plain net.Dial("udp") succeeds
// even when nothing listens on the port).
func probeUDPDNS(addr string, timeout time.Duration) error {
	c, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	// Header: id=0x1234, flags=0x0100 (RD), qdcount=1; QNAME=localhost., QTYPE=A, QCLASS=IN.
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := c.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || buf[0] != 0x12 || buf[1] != 0x34 {
		return errors.New("unexpected DNS probe reply")
	}
	return nil
}

type controllerStatus int

func (code controllerStatus) Error() string {
	return fmt.Sprintf("core: controller returned %d", int(code))
}

func (d *Driver) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.APIBaseURL()+path, nil)
	if err != nil {
		return err
	}
	if d.cfg.APISecret != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	}
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return controllerStatus(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("core: GET %s: %w", path, err)
	}
	return nil
}

// WaitReady polls the API until version/configs succeed.
func (d *Driver) WaitReady(ctx context.Context, timeout time.Duration) (Info, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if !d.Alive() {
			return Info{}, errors.New("core: process exited before API became ready")
		}
		info, err := d.Probe(ctx)
		if err == nil {
			return info, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return Info{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if last == nil {
		last = errors.New("timeout")
	}
	return Info{}, fmt.Errorf("core: not ready after %s: %w", timeout, last)
}

// SHA256FileHex is a small helper used by tests and the app installer.
func SHA256FileHex(path string) (string, error) {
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

// RuleSummary is one active routing rule returned by GET /rules.
type RuleSummary struct {
	Index     int    `json:"index"`
	Type      string `json:"type"`
	Payload   string `json:"payload"`
	Proxy     string `json:"proxy"`
	Size      int    `json:"size,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
	HitCount  uint64 `json:"hit_count"`
	MissCount uint64 `json:"miss_count,omitempty"`
	HitAt     string `json:"hit_at,omitempty"`
}

// RuleProviderInfo describes one rule provider returned by GET /providers/rules.
type RuleProviderInfo struct {
	Name      string `json:"name"`
	Behavior  string `json:"behavior"`
	Format    string `json:"format,omitempty"`
	RuleCount int    `json:"rule_count"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// CoreDNSResult is the response from GET /dns/query.
type CoreDNSResult struct {
	Status  int      `json:"status"`
	Answers []string `json:"answers,omitempty"`
}

// Rules returns active routing rules and hit statistics from GET /rules.
func (d *Driver) Rules(ctx context.Context) ([]RuleSummary, error) {
	var raw struct {
		Rules []struct {
			Index   *int   `json:"index"`
			Type    string `json:"type"`
			Payload string `json:"payload"`
			Proxy   string `json:"proxy"`
			Size    int    `json:"size"`
			Extra   *struct {
				Disabled  bool   `json:"disabled"`
				HitCount  uint64 `json:"hitCount"`
				MissCount uint64 `json:"missCount"`
				HitAt     string `json:"hitAt"`
			} `json:"extra"`
		} `json:"rules"`
	}
	if err := d.getJSON(ctx, "/rules", &raw); err != nil {
		return nil, err
	}
	out := make([]RuleSummary, 0, len(raw.Rules))
	for i, r := range raw.Rules {
		idx := i
		if r.Index != nil {
			idx = *r.Index
		}
		item := RuleSummary{
			Index:   idx,
			Type:    r.Type,
			Payload: r.Payload,
			Proxy:   r.Proxy,
		}
		if r.Size > 0 {
			item.Size = r.Size
		}
		if r.Extra != nil {
			item.Disabled = r.Extra.Disabled
			item.HitCount = r.Extra.HitCount
			item.MissCount = r.Extra.MissCount
			if r.Extra.HitCount > 0 && r.Extra.HitAt != "" &&
				!strings.HasPrefix(r.Extra.HitAt, "1970-01-01") &&
				!strings.HasPrefix(r.Extra.HitAt, "0001-01-01") {
				item.HitAt = r.Extra.HitAt
			}
		}
		out = append(out, item)
	}
	return out, nil
}

// RuleProviders returns metadata for all loaded rule providers from GET /providers/rules.
func (d *Driver) RuleProviders(ctx context.Context) (map[string]RuleProviderInfo, error) {
	var raw struct {
		Providers map[string]struct {
			Name      string `json:"name"`
			Behavior  string `json:"behavior"`
			Format    string `json:"format"`
			RuleCount int    `json:"ruleCount"`
			UpdatedAt string `json:"updatedAt"`
		} `json:"providers"`
	}
	if err := d.getJSON(ctx, "/providers/rules", &raw); err != nil {
		return nil, err
	}
	if raw.Providers == nil {
		return nil, errors.New("core: missing rule providers")
	}
	out := make(map[string]RuleProviderInfo, len(raw.Providers))
	for k, p := range raw.Providers {
		name := p.Name
		if name == "" {
			name = k
		}
		out[k] = RuleProviderInfo{
			Name:      name,
			Behavior:  p.Behavior,
			Format:    p.Format,
			RuleCount: p.RuleCount,
			UpdatedAt: p.UpdatedAt,
		}
	}
	return out, nil
}

// ProxyTraffic returns the full per-proxy traffic map from GET /statistics.
func (d *Driver) ProxyTraffic(ctx context.Context) (map[string]NodeBytes, error) {
	var stats struct {
		Proxies map[string]NodeBytes `json:"proxies"`
	}
	if err := d.getJSON(ctx, "/statistics", &stats); err != nil {
		return nil, err
	}
	if stats.Proxies == nil {
		return map[string]NodeBytes{}, nil
	}
	return stats.Proxies, nil
}

// DNSQuery runs GET /dns/query?type=<qtype>&name=<host> against the core's
// built-in DNS resolver and returns the raw DNS status plus deduplicated answers.
func (d *Driver) DNSQuery(ctx context.Context, host, qtype string) (CoreDNSResult, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return CoreDNSResult{}, errors.New("core: dns query host required")
	}
	qtype = strings.ToUpper(strings.TrimSpace(qtype))
	if qtype == "" {
		qtype = "A"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var raw struct {
		Status int `json:"Status"`
		Answer []struct {
			Data string `json:"data"`
			Type int    `json:"type"`
		} `json:"Answer"`
	}
	path := "/dns/query?type=" + url.QueryEscape(qtype) + "&name=" + url.QueryEscape(host)
	if err := d.getJSON(ctx, path, &raw); err != nil {
		return CoreDNSResult{}, err
	}
	res := CoreDNSResult{Status: raw.Status}
	for _, ans := range raw.Answer {
		val := strings.TrimSpace(ans.Data)
		if val == "" || slices.Contains(res.Answers, val) {
			continue
		}
		res.Answers = append(res.Answers, val)
		if len(res.Answers) >= 16 {
			break
		}
	}
	return res, nil
}
