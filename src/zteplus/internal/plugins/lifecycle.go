package plugins

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func base64Std(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimSpace(s))
}

const (
	pluginLogMax = 256 << 10 // bounded tmpfs log, zero flash writes
)

var (
	pluginStopGrace = 2 * time.Second
	pluginWaitDelay = 2 * time.Second
	pluginKillWait  = 3 * time.Second
)

// Start launches a plugin binary with its stored config path in ZTEPLUS_PLUGIN_CONFIG.
func (m *Manager) Start(ctx context.Context, id string) error {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	return m.startLocked(ctx, id)
}
func (m *Manager) startLocked(ctx context.Context, id string) error {
	m.mu.Lock()
	p, ok := m.registry[id]
	if !ok {
		m.mu.Unlock()
		return os.ErrNotExist
	}
	if !p.Enabled {
		m.mu.Unlock()
		return errors.New("plugins: plugin is disabled")
	}
	if m.running[id] != nil {
		m.mu.Unlock()
		return nil
	}
	bin := filepath.Join(m.pluginDir(id), "bin")
	cfg := m.configPath(id)
	args := make([]string, len(p.Args))
	for i, a := range p.Args {
		args[i] = strings.ReplaceAll(a, "${ZTEPLUS_PLUGIN_CONFIG}", cfg)
	}
	m.mu.Unlock()

	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("plugins: binary missing: %w", err)
	}
	logPath := filepath.Join(m.runtimeDir(), "logs", "plugin-"+id+".log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	lf, err := newRotateLog(logPath, pluginLogMax)
	if err != nil {
		return err
	}
	var cgroupErr error
	cgroupConfigured := m.cgroup != nil && m.cgroup.Root != "" && m.cfg.MemoryCapMB > 0
	if cgroupConfigured {
		if err := m.cgroup.Create(m.cfg.MemoryCapMB); err != nil {
			cgroupErr = fmt.Errorf("create cgroup (%d MiB): %w", m.cfg.MemoryCapMB, err)
			fmt.Fprintf(lf, "zteplus: WARNING: plugin %s cgroup memory limit (%d MiB) failed before start: %v\n", id, m.cfg.MemoryCapMB, err)
			log.Printf("plugins: WARNING: %s cgroup memory limit (%d MiB) failed: %v", id, m.cfg.MemoryCapMB, err)
			if m.strictMemoryCap {
				_ = lf.Close()
				m.mu.Lock()
				if rec, ok := m.registry[id]; ok {
					rec.MemoryLimited = false
					rec.MemoryLimitError = cgroupErr.Error()
					rec.LastError = cgroupErr.Error()
				}
				m.mu.Unlock()
				return fmt.Errorf("plugins: start %s: %w", id, cgroupErr)
			}
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Dir = m.pluginDir(id)
	cmd.Env = append(os.Environ(), "ZTEPLUS_PLUGIN_ID="+id, "ZTEPLUS_PLUGIN_CONFIG="+cfg)
	cmd.Stdout = lf
	cmd.Stderr = lf
	// Bound pipe drain after the plugin exits so a grandchild holding
	// stdout/stderr can never stall cmd.Wait() or Manager.Stop().
	cmd.WaitDelay = pluginWaitDelay
	cmd.SysProcAttr = pluginProcAttrs()
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return fmt.Errorf("plugins: start %s: %w", id, err)
	}
	h := &procHandle{cmd: cmd, done: make(chan struct{}), pid: cmd.Process.Pid, start: m.now()}

	memLimited := false
	if cgroupConfigured && cgroupErr == nil {
		if err := m.attachCgroup(h.pid); err != nil {
			cgroupErr = err
			fmt.Fprintf(lf, "zteplus: WARNING: plugin %s cgroup attach (pid=%d, cap=%d MiB) failed: %v\n", id, h.pid, m.cfg.MemoryCapMB, err)
			log.Printf("plugins: WARNING: %s cgroup attach (pid=%d, cap=%d MiB) failed: %v", id, h.pid, m.cfg.MemoryCapMB, err)
			if m.strictMemoryCap {
				_ = killPluginGroup(cmd.Process)
				waitDone := make(chan struct{})
				go func() {
					_ = cmd.Wait()
					_ = lf.Close()
					close(waitDone)
				}()
				t := time.NewTimer(pluginKillWait)
				select {
				case <-waitDone:
					t.Stop()
				case <-t.C:
				}
				m.mu.Lock()
				if rec, ok := m.registry[id]; ok {
					rec.PID = 0
					rec.MemoryLimited = false
					rec.MemoryLimitError = cgroupErr.Error()
					rec.LastError = cgroupErr.Error()
				}
				m.mu.Unlock()
				return fmt.Errorf("plugins: start %s: %w", id, cgroupErr)
			}
		} else {
			memLimited = true
		}
	}

	m.mu.Lock()
	m.running[id] = h
	if rec, ok := m.registry[id]; ok {
		// PID/LastStart/LastError/MemoryLimited stay in memory: no flash write per start.
		rec.PID = h.pid
		rec.LastStart = h.start
		rec.LastError = ""
		rec.MemoryLimited = memLimited
		if cgroupErr != nil {
			rec.MemoryLimitError = cgroupErr.Error()
		} else {
			rec.MemoryLimitError = ""
		}
	}
	m.mu.Unlock()
	go func() {
		err := cmd.Wait()
		if memLimited && m.cgroup != nil {
			m.cgroup.Detach(h.pid)
		}
		_ = lf.Close()
		m.mu.Lock()
		if cur := m.running[id]; cur == h {
			delete(m.running, id)
			if rec, ok := m.registry[id]; ok {
				rec.PID = 0
				rec.MemoryLimited = false
				if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
					rec.LastError = err.Error()
				}
			}
		}
		m.mu.Unlock()
		close(h.done)
	}()
	return nil
}

// attachCgroup ensures the plugin memory cgroup exists with the configured cap
// and attaches pid to it, returning any error instead of discarding failures.
func (m *Manager) attachCgroup(pid int) error {
	if m.cgroup == nil || m.cgroup.Root == "" || m.cfg.MemoryCapMB <= 0 {
		return nil
	}
	if err := m.cgroup.Create(m.cfg.MemoryCapMB); err != nil {
		return fmt.Errorf("create cgroup (%d MiB): %w", m.cfg.MemoryCapMB, err)
	}
	if err := m.cgroup.Attach(pid); err != nil {
		return fmt.Errorf("attach pid %d: %w", pid, err)
	}
	return nil
}

// Stop terminates a plugin process.  It waits on the process's done channel
// instead of sleeping blindly.
func (m *Manager) Stop(ctx context.Context, id string) error {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	return m.stopLocked(ctx, id)
}

func (m *Manager) stopLocked(ctx context.Context, id string) error {
	m.mu.Lock()
	h := m.running[id]
	m.mu.Unlock()
	if h == nil || h.cmd == nil || h.cmd.Process == nil {
		return nil
	}
	_ = terminatePlugin(h.cmd.Process)
	killAndWait := func() error {
		_ = killPluginGroup(h.cmd.Process)
		killTimer := time.NewTimer(pluginKillWait)
		defer killTimer.Stop()
		select {
		case <-h.done:
			return nil
		case <-killTimer.C:
			return fmt.Errorf("plugins: stop %s (pid %d): timed out after %v waiting for exit", id, h.pid, pluginKillWait)
		}
	}
	grace := time.NewTimer(pluginStopGrace)
	defer grace.Stop()
	select {
	case <-h.done:
		return nil
	case <-grace.C:
		return killAndWait()
	case <-ctx.Done():
		return killAndWait()
	}
}

// StopAll is called on shutdown.
func (m *Manager) StopAll(ctx context.Context) {
	m.mu.Lock()
	ids := make([]string, 0, len(m.running))
	for id := range m.running {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.Stop(ctx, id)
	}
}

// Autostart launches every enabled autostart plugin whose required config is
// complete, so an unconfigured plugin is skipped instead of crash-looping.
func (m *Manager) Autostart(ctx context.Context) []string {
	var started []string
	for _, p := range m.List() {
		if !p.Enabled || !p.Autostart {
			continue
		}
		if !m.configReady(p.ID) {
			continue
		}
		if err := m.Start(ctx, p.ID); err == nil {
			started = append(started, p.ID)
		}
	}
	return started
}

// configReady validates the stored config against the schema's required fields.
func (m *Manager) configReady(id string) bool {
	m.mu.Lock()
	rec, ok := m.registry[id]
	var ui []byte
	if ok {
		ui = append([]byte(nil), rec.UI...)
	}
	m.mu.Unlock()
	if len(ui) == 0 {
		return true
	}
	schema, err := ParseUISchema(ui)
	if err != nil {
		return false
	}
	values, err := m.readConfig(id)
	if err != nil {
		return false
	}
	return schema.ValidateConfig(MergeDefaults(schema, values)) == nil
}

// RuntimeFreeBytes is reserved for tmpfs diagnostics; procfs parsing lives in
// stewards to avoid a dependency cycle.
func (m *Manager) RuntimeFreeBytes() int64 { return 0 }
