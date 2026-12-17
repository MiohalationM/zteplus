// Package workflow implements the six idempotent device workflows that every
// companion front end (Windows desktop, macOS, Android, iOS) shares:
//
//	Inspect        read-only health and capability report
//	BackupStock    cold config.bin backup with verification
//	SetTelnet      enable / disable LAN Telnet (two paths)
//	SetupSSH       one-click persistent SSH with a fresh per-user key
//	InstallZTEPlus optional plugin install with a flash budget gate
//	RestoreStock   two-tier recovery
//
// Everything here is pure Go. There is not a single exec.Command call: transports
// are interfaces so every flow is unit-tested offline, and the same code runs
// inside gomobile bindings.
//
// Safety red lines (docs/COMPANION-ARCHITECTURE.md §3):
//  1. back up before any write;
//  2. re-encode and round-trip verify before any upload;
//  3. never touch stock `uu` / `wanchen` PluginInfo rows;
//  4. keep >= 2.5 MiB free on /Plugin;
//  5. verify SSH login before closing plaintext Telnet;
//  6. never log a password, key or PSK;
//  7. model support lives in ztecfg.DeviceProfile.
package workflow

import (
	"context"

	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"zteplus-companion/core/shell"
)

// Step identifies one workflow step. The number is stable so a UI can render a
// deterministic timeline.
type Step int

// Step identifiers shared by every workflow.
const (
	StepPreflight Step = 1
	StepBackup    Step = 2
	StepPatch     Step = 3
	StepUpload    Step = 4
	StepReboot    Step = 5
	StepTelnet    Step = 6
	StepSSH       Step = 7
	StepPlugin    Step = 8
	StepVerify    Step = 9
	StepDone      Step = 10
)

// Level classifies an event for the UI.
type Level string

// Event levels.
const (
	LevelInfo  Level = "info"
	LevelWarn  Level = "warn"
	LevelError Level = "error"
	LevelDone  Level = "done"
)

// Event is one progress notification.
//
// Title and Detail are always safe to display: no password, no private key and
// no Wi-Fi PSK ever reaches them (see Redact).
type Event struct {
	Step      Step      `json:"step"`
	Total     int       `json:"total"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail,omitempty"`
	Level     Level     `json:"level"`
	Percent   int       `json:"percent"`
	Timestamp time.Time `json:"timestamp"`
}

// ProgressFunc receives progress events. It must never block for long: the UI
// forwards them to an SSE stream.
type ProgressFunc func(Event)

// TotalSteps is the number of steps a full setup renders.
const TotalSteps = 10

// Emit is a nil-safe progress helper.
func Emit(progress ProgressFunc, step Step, total int, title, detail string, level Level, percent int) {
	if progress == nil {
		return
	}
	if total <= 0 {
		total = TotalSteps
	}
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	progress(Event{
		Step:      step,
		Total:     total,
		Title:     Redact(title),
		Detail:    Redact(detail),
		Level:     level,
		Percent:   percent,
		Timestamp: time.Now().UTC(),
	})
}

// Transport is the minimal remote shell the workflows need. Both
// sshclient.Client and telnet.Client implement it, and tests use a fake.
type Transport = shell.Transport

// WebAPI is the stock web admin surface the workflows need.
//
// *webclient.Client implements it; tests use a fake so no network is touched.
type WebAPI interface {
	Login(ctx context.Context, password string) error
	DeviceInfo(ctx context.Context) (WebDeviceInfo, error)
	DownloadConfig(ctx context.Context) ([]byte, error)
	UploadConfig(ctx context.Context, blob []byte) error
	WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error
	CloseIdleConnections()
}

// WebDeviceInfo mirrors webclient.DeviceInfo without importing it, so the
// workflow package stays transport-agnostic and gomobile friendly.
type WebDeviceInfo struct {
	Model    string            `json:"model"`
	Firmware string            `json:"firmware"`
	Hardware string            `json:"hardware"`
	Serial   string            `json:"serial,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

// Request is the common input for every workflow.
type Request struct {
	// Host is the router address (default 192.168.5.1).
	Host string `json:"host"`
	// WebPassword is the stock admin password. Never logged or returned.
	WebPassword string `json:"web_password"`
	// TelnetPassword is the LAN Telnet password used during bootstrap. Never
	// logged or returned.
	TelnetPassword string `json:"telnet_password"`
	// WorkDir is where backups and keys are written.
	WorkDir string `json:"work_dir"`
	// SSHKeyPath is an existing private key, if the user has one.
	SSHKeyPath string `json:"ssh_key_path"`
	// SSHBindAddr is an optional local source address.
	SSHBindAddr string `json:"ssh_bind_addr"`
	// SSHUser pins a username; empty means auto (Z500_w9bZ then root).
	SSHUser string `json:"ssh_user"`
	// SSHHostKey is an optional pinned host key fingerprint.
	SSHHostKey string `json:"ssh_host_key"`
	// ProfileID selects a ztecfg.DeviceProfile (default be5100).
	ProfileID string `json:"profile_id"`
	// BindAddr is a local source address for the web client too.
	BindAddr string `json:"bind_addr"`
}

// HostOrDefault returns the router address.
func (r Request) HostOrDefault() string {
	if strings.TrimSpace(r.Host) == "" {
		return "192.168.5.1"
	}
	return strings.TrimSpace(r.Host)
}

// WorkDirOrDefault returns an absolute work directory for backups and SSH keys.
func (r Request) WorkDirOrDefault() string {
	if strings.TrimSpace(r.WorkDir) != "" {
		return r.WorkDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		docs := filepath.Join(home, "Documents")
		if fi, statErr := os.Stat(docs); statErr == nil && fi.IsDir() {
			return filepath.Join(docs, "ZTEPlus")
		}
		return filepath.Join(home, "ZTEPlus")
	}
	return "ZTEPlus"
}

// Redact removes anything that looks like a secret from a log line.
//
// It is a belt-and-braces guard: the workflows never interpolate a secret in the
// first place, but a device banner or a remote error could echo one back. The
// scan only ever moves forward, so it always terminates.
func Redact(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		best, bestLen := -1, 0
		for _, marker := range secretMarkers {
			idx := strings.Index(s[i:], marker)
			if idx < 0 {
				continue
			}
			abs := i + idx
			if best < 0 || abs < best || (abs == best && len(marker) > bestLen) {
				best, bestLen = abs, len(marker)
			}
		}
		if best < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i:best])
		b.WriteString(s[best : best+bestLen])
		valueStart := best + bestLen
		for valueStart < len(s) && (s[valueStart] == '=' || s[valueStart] == ':') {
			b.WriteByte(s[valueStart])
			valueStart++
		}
		valueEnd := valueStart
		for valueEnd < len(s) && !isSeparator(s[valueEnd]) {
			valueEnd++
		}
		if valueEnd > valueStart {
			b.WriteString("***")
		}
		i = valueEnd
	}
	return b.String()
}

// secretMarkers are the substrings that introduce a secret value.
var secretMarkers = []string{
	"password=", "Password=", "PASSWORD=",
	"passwd=", "Passwd=",
	"TS_UPwd",
	"WPA", "wpa", "psk=", "PSK=",
	"PRIVATE KEY", "private_key",
	"secret=", "token=",
}

func isSeparator(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ',', ';', '"', '\'', '&':
		return true
	}
	return false
}

// ManifestEntry is one file recorded in manifest.sha256.
type ManifestEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the on-disk record written next to a backup.
type Manifest struct {
	SchemaVersion int             `json:"schema_version"`
	CreatedAt     time.Time       `json:"created_at"`
	Host          string          `json:"host"`
	ProfileID     string          `json:"profile_id"`
	Firmware      string          `json:"firmware,omitempty"`
	Model         string          `json:"model,omitempty"`
	CleanStock    *bool           `json:"clean_stock,omitempty"`
	ConfigFlags   []string        `json:"config_flags,omitempty"`
	Files         []ManifestEntry `json:"files"`
	Notes         []string        `json:"notes,omitempty"`
}

// WriteManifest writes manifest.json and manifest.sha256 inside dir.
func WriteManifest(dir string, m Manifest) error {
	if m.SchemaVersion == 0 {
		m.SchemaVersion = 1
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	jsonPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(jsonPath, data, 0o600); err != nil {
		return fmt.Errorf("workflow: cannot write %s: %w", jsonPath, err)
	}
	sum := sha256.Sum256(data)
	line := hex.EncodeToString(sum[:]) + "  manifest.json\n"
	return os.WriteFile(filepath.Join(dir, "manifest.sha256"), []byte(line), 0o600)
}

// VerifyManifest re-hashes every file and compares it with the recorded digest.
// If manifest.sha256 is present in dir, it also verifies manifest.json against
// manifest.sha256 so tampering with either file is rejected.
func VerifyManifest(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("workflow: cannot read the manifest: %w", err)
	}
	if shaRaw, shaErr := os.ReadFile(filepath.Join(dir, "manifest.sha256")); shaErr == nil {
		fields := strings.Fields(strings.TrimSpace(string(shaRaw)))
		if len(fields) == 0 {
			return fmt.Errorf("workflow: manifest.sha256 is empty")
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(fields[0], got) {
			return fmt.Errorf("workflow: manifest.sha256 digest mismatch: got %s want %s",
				truncate(got, 12), truncate(fields[0], 12))
		}
	} else if !errors.Is(shaErr, os.ErrNotExist) {
		return fmt.Errorf("workflow: cannot read manifest.sha256: %w", shaErr)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("workflow: malformed manifest: %w", err)
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("workflow: manifest lists no files")
	}
	for _, entry := range m.Files {
		path := filepath.Join(dir, entry.Path)
		blob, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("workflow: manifest file %s is missing: %w", entry.Path, err)
		}
		sum := sha256.Sum256(blob)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			return fmt.Errorf("workflow: manifest digest mismatch for %s: got %s want %s",
				entry.Path, truncate(got, 12), truncate(entry.SHA256, 12))
		}
		if int64(len(blob)) != entry.Size {
			return fmt.Errorf("workflow: manifest size mismatch for %s: got %d want %d",
				entry.Path, len(blob), entry.Size)
		}
	}
	return nil
}

// FileDigest returns the hex SHA-256 and size of a file.
func FileDigest(path string) (string, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// timestamp formats a filesystem-safe UTC stamp for backup directories.
func timestamp() string {
	return time.Now().UTC().Format("20060102-150405")
}
