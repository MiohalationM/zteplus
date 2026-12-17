package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/ztecfg"
)

// BackupResult describes a written cold backup.
type BackupResult struct {
	// Dir is the backup directory (<workDir>/backups/<timestamp>-stock).
	Dir string `json:"dir"`
	// ConfigPath is the saved config.bin.
	ConfigPath string `json:"config_path"`
	// SHA256 is the digest of config.bin.
	SHA256 string `json:"sha256"`
	// Bytes is the size of config.bin.
	Bytes int `json:"bytes"`
	// XMLBytes is the decompressed configuration size.
	XMLBytes int `json:"xml_bytes"`
	// DevicePath is the saved device.json, when SSH was available.
	DevicePath string `json:"device_path,omitempty"`
	// Verified is true after VerifyManifest succeeded.
	Verified bool `json:"verified"`
	// Firmware / Model are the identity recorded in the manifest.
	Firmware string `json:"firmware,omitempty"`
	Model    string `json:"model,omitempty"`
}

// BackupStock downloads config.bin, verifies that it decodes with the profile
// key, and writes it plus a manifest into <workDir>/backups/<timestamp>-stock/.
//
// This is red line 1: it is the mandatory first step of every write workflow.
func BackupStock(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*BackupResult, error) {
	host := req.HostOrDefault()
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if req.WebPassword == "" {
		return nil, fmt.Errorf("workflow: 备份原厂配置需要原厂管理员密码")
	}
	workDir := req.WorkDirOrDefault()
	dir, err := uniqueBackupDir(workDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("workflow: 无法创建备份目录: %w", err)
	}

	Emit(emit, StepBackup, TotalSteps, "下载原厂配置", host, LevelInfo, 10)

	web, webErr := deps.newWeb(req)
	if webErr != nil {
		return nil, webErr
	}
	defer web.CloseIdleConnections()

	if err := web.Login(ctx, req.WebPassword); err != nil {
		return nil, fmt.Errorf("workflow: 原厂 Web 登录失败: %w", err)
	}
	Emit(emit, StepBackup, TotalSteps, "登录成功", "", LevelInfo, 20)

	blob, err := web.DownloadConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("workflow: 下载 config.bin 失败: %w", err)
	}
	Emit(emit, StepBackup, TotalSteps, "校验配置容器", fmt.Sprintf("%d 字节", len(blob)), LevelInfo, 45)

	// Decode with the profile keys: a container we cannot read is not a backup.
	container, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		return nil, fmt.Errorf("workflow: 下载的 config.bin 无法解码: %w", err)
	}
	if err := ztecfg.RoundTripVerify(blob, ztecfg.KeyPair{Key: container.Key, IV: container.IV}); err != nil {
		return nil, fmt.Errorf("workflow: config.bin 往返校验失败: %w", err)
	}
	Emit(emit, StepBackup, TotalSteps, "往返校验通过",
		fmt.Sprintf("%s 分块 %d 字节", container.Key, container.ChunkSize), LevelInfo, 65)

	configPath := filepath.Join(dir, "config.bin")
	if err := os.WriteFile(configPath, blob, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 无法写入 config.bin: %w", err)
	}
	// Read back and re-hash: a truncated local write must never be reported OK.
	written, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法回读 config.bin: %w", err)
	}
	if string(written) != string(blob) {
		return nil, fmt.Errorf("workflow: config.bin 本地回读不一致")
	}

	manifest := Manifest{
		SchemaVersion: 1,
		Host:          host,
		ProfileID:     profile.ID,
		Model:         profile.DisplayName,
		Notes:         []string{"冷备于任何写入之前", "config.bin 已通过解码与往返校验"},
	}
	digest, size, err := FileDigest(configPath)
	if err != nil {
		return nil, err
	}
	manifest.Files = append(manifest.Files, ManifestEntry{Path: "config.bin", Size: size, SHA256: digest})

	// Optional device.json over SSH. On real hardware, skip dialing when port 22
	// is closed so first-connect backups on stock routers complete immediately.
	devicePath := ""
	device := map[string]any{
		"host":       host,
		"profile_id": profile.ID,
		"key":        container.Key,
		"chunk_size": container.ChunkSize,
		"xml_bytes":  len(container.XML),
	}
	sshReachable := deps.Probe != nil || deps.probe(ctx, host, SSHPort, 350*time.Millisecond)
	if !sshReachable {
		manifest.Notes = append(manifest.Notes, "SSH 未开启，未采集 device.json")
	} else if tr, sshErr := deps.openSSH(ctx, req); sshErr == nil && tr != nil {
		defer func() { _ = tr.Close() }()
		Emit(emit, StepBackup, TotalSteps, "通过 SSH 采集设备信息", "", LevelInfo, 78)
		device["ssh"] = true
		if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
			if v := strings.TrimSpace(out); v != "" {
				device["firmware"] = v
				manifest.Firmware = v
			}
		}
		if out, _, code, err := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); err == nil && code == 0 {
			device["boardtype"] = strings.TrimSpace(out)
		}
		if free, err := dfBytes(ctx, tr, PluginRoot); err == nil {
			device["plugin_free_bytes"] = free
		}
		if bad, verified, err := readNANDBadBlocks(ctx, tr); err == nil && verified {
			device["bad_blocks"] = bad
		}
		if switches, err := readUpgradeSwitches(ctx, tr); err == nil {
			device["upgrade_switches"] = switches
		}
		if rows, err := readPluginInfoRows(ctx, tr); err == nil {
			device["plugininfo_rows"] = len(rows)
		}
		data, marshalErr := json.MarshalIndent(device, "", "  ")
		if marshalErr == nil {
			data = append(data, '\n')
			devicePath = filepath.Join(dir, "device.json")
			if writeErr := os.WriteFile(devicePath, data, 0o600); writeErr == nil {
				sum, sz, digErr := FileDigest(devicePath)
				if digErr == nil {
					manifest.Files = append(manifest.Files, ManifestEntry{Path: "device.json", Size: sz, SHA256: sum})
				}
			}
		}
	} else if sshErr != nil {
		manifest.Notes = append(manifest.Notes, "SSH 不可用，未采集 device.json")
	}

	if err := WriteManifest(dir, manifest); err != nil {
		return nil, err
	}
	Emit(emit, StepBackup, TotalSteps, "校验备份完整性", dir, LevelInfo, 90)
	if err := VerifyManifest(dir); err != nil {
		return nil, fmt.Errorf("workflow: 备份自校验失败: %w", err)
	}

	Emit(emit, StepBackup, TotalSteps, "冷备完成", humanBytes(size), LevelDone, 100)
	return &BackupResult{
		Dir:        dir,
		ConfigPath: configPath,
		SHA256:     digest,
		Bytes:      int(size),
		XMLBytes:   len(container.XML),
		DevicePath: devicePath,
		Verified:   true,
		Firmware:   manifest.Firmware,
		Model:      profile.DisplayName,
	}, nil
}

// uniqueBackupDir returns <workDir>/backups/<timestamp>-stock, appending a
// numeric suffix when a backup already exists for this second. It never reuses
// an existing directory, so a cold backup can never overwrite an older one.
func uniqueBackupDir(workDir string) (string, error) {
	base := timestamp() + "-stock"
	root := filepath.Join(workDir, "backups")
	for attempt := 0; attempt < 1000; attempt++ {
		name := base
		if attempt > 0 {
			name = fmt.Sprintf("%s-%d", base, attempt)
		}
		dir := filepath.Join(root, name)
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return dir, nil
		} else if err != nil {
			return "", fmt.Errorf("workflow: cannot inspect %s: %w", dir, err)
		}
	}
	return "", fmt.Errorf("workflow: cannot allocate a unique backup directory")
}
