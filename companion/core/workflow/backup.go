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

	"zteplus-companion/core/ztecfg"
)

// BackupResult describes a written cold backup.
type BackupResult struct {
	// Dir is the backup directory (<workDir>/backups/<timestamp>-stock or -snapshot).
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
	// CleanStock is true when the exported config.bin contains no ZTEPlus/ssh32
	// plugin rows and has Telnet disabled (suitable for full stock config restore).
	CleanStock bool `json:"clean_stock"`
	// ConfigFlags lists non-clean markers found in the exported config.bin
	// (e.g. "zteplus", "ssh32", "telnet_open").
	ConfigFlags []string `json:"config_flags,omitempty"`
	// Firmware / Model / ProfileID are the identity recorded in the manifest.
	ProfileID string `json:"profile_id,omitempty"`
	Firmware  string `json:"firmware,omitempty"`
	Model     string `json:"model,omitempty"`
}

// BackupStock downloads config.bin, verifies that it decodes with the profile
// key, and writes it plus a manifest into <workDir>/backups/<timestamp>-stock/.
//
// This is red line 1: it is the mandatory first step of every write workflow.
func BackupStock(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*BackupResult, error) {
	host := req.HostOrDefault()
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if req.WebPassword == "" {
		return nil, fmt.Errorf("workflow: 备份原厂配置需要原厂管理员密码")
	}
	workDir := req.WorkDirOrDefault()

	Emit(emit, StepBackup, TotalSteps, "下载路由器配置", host, LevelInfo, 10)

	web, webErr := deps.newWeb(req)
	if webErr != nil {
		return nil, webErr
	}
	defer web.CloseIdleConnections()

	if err := web.Login(ctx, req.WebPassword); err != nil {
		return nil, fmt.Errorf("workflow: 原厂 Web 登录失败: %w", err)
	}
	Emit(emit, StepBackup, TotalSteps, "登录成功", "", LevelInfo, 20)

	webFirmware, serial := "", ""
	webProfileID := ""
	profileMatchedByWeb := false
	if info, infoErr := web.DeviceInfo(ctx); infoErr == nil {
		serial = info.Serial
		webFirmware = strings.TrimSpace(info.Firmware)
		if matched, ok := ztecfg.ProfileByBoardOrModel(info.Model, ""); ok {
			webProfileID = matched.ID
			if autoProfile {
				profile = matched
				profileMatchedByWeb = true
			} else if !strings.EqualFold(matched.ID, profile.ID) {
				return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但路由器原厂页面报告机型为 %s（档案 %s），已中止备份", profile.ID, info.Model, matched.ID)
			}
		}
	}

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
	xmlHint, xmlHintMatched := profileHintFromXML(container.XML, container.Key)
	if autoProfile {
		if profileMatchedByWeb {
			if !profile.AcceptsKey(container.Key) {
				if matched, ok, _ := ResolveContainerProfile("", container); ok {
					return nil, fmt.Errorf("workflow: 原厂页面报告机型属于档案 %s，但 config.bin 密钥 %s 属于机型档案 %s，存在身份冲突，已中止备份", profile.ID, container.Key, matched.ID)
				}
				return nil, fmt.Errorf("workflow: 原厂页面报告机型属于档案 %s，但 config.bin 密钥 %s 与该档案不匹配，存在身份冲突，已中止备份", profile.ID, container.Key)
			}
			if xmlHintMatched && !strings.EqualFold(xmlHint.ID, profile.ID) {
				return nil, fmt.Errorf("workflow: 原厂页面报告机型属于档案 %s（%s），但 config.bin DevInfo 报告机型属于档案 %s，存在身份冲突，已中止备份", profile.ID, webProfileID, xmlHint.ID)
			}
		} else {
			if xmlHintMatched {
				profile = xmlHint
			} else if matched, ok, _ := ResolveContainerProfile("", container); ok {
				profile = matched
			}
		}
	} else {
		if !profile.AcceptsKey(container.Key) {
			if matched, ok, _ := ResolveContainerProfile("", container); ok {
				return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但 config.bin 密钥 %s 属于机型档案 %s，已中止备份", profile.ID, container.Key, matched.ID)
			}
			return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但 config.bin 密钥 %s 与该档案不匹配，已中止备份", profile.ID, container.Key)
		}
		if xmlHintMatched && !strings.EqualFold(xmlHint.ID, profile.ID) {
			return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但 config.bin DevInfo 报告机型属于档案 %s，已中止备份", profile.ID, xmlHint.ID)
		}
	}
	Emit(emit, StepBackup, TotalSteps, "往返校验通过",
		fmt.Sprintf("%s 分块 %d 字节", container.Key, container.ChunkSize), LevelInfo, 65)

	cleanStock, configFlags := InspectConfigBinState(container.XML, profile)
	// Check the authenticated SSH identity before reusing a snapshot. A
	// web-only snapshot cannot stand in for the first SSH-bound backup.
	sshReachable := deps.Probe != nil || deps.probe(ctx, host, SSHPort, 350*time.Millisecond)
	var tr Transport
	var sshErr error
	if sshReachable {
		tr, sshErr = deps.openSSH(ctx, req)
		if sshErr == nil && tr != nil {
			defer func() { _ = tr.Close() }()
		}
	}
	if !cleanStock {
		sum := sha256.Sum256(blob)
		blobSHA := hex.EncodeToString(sum[:])
		var fp string
		if sshErr == nil {
			fp = hostFP(tr)
		}
		if reusedDir, reusedManifest, ok := findMatchingVerifiedSnapshot(workDir, host, profile.ID, webFirmware, blobSHA); ok &&
			reusedManifest.MatchesDevice(serial, fp) && (fp == "" || reusedManifest.MatchesDevice("", fp)) {
			configPath := filepath.Join(reusedDir, "config.bin")
			devicePath := ""
			if fi, statErr := os.Stat(filepath.Join(reusedDir, "device.json")); statErr == nil && !fi.IsDir() {
				devicePath = filepath.Join(reusedDir, "device.json")
			}
			Emit(emit, StepBackup, TotalSteps, "已有相同当前配置快照，直接复用", reusedDir, LevelInfo, 90)
			Emit(emit, StepBackup, TotalSteps, "当前配置快照已就绪", humanBytes(int64(len(blob)))+"（复用已有相同快照）", LevelDone, 100)
			return &BackupResult{
				Dir:         reusedDir,
				ConfigPath:  configPath,
				SHA256:      blobSHA,
				Bytes:       len(blob),
				XMLBytes:    len(container.XML),
				DevicePath:  devicePath,
				Verified:    true,
				CleanStock:  false,
				ConfigFlags: configFlags,
				ProfileID:   firstNonEmpty(profile.ID, reusedManifest.ProfileID),
				Firmware:    firstNonEmpty(reusedManifest.Firmware, webFirmware),
				Model:       firstNonEmpty(profile.DisplayName, reusedManifest.Model),
			}, nil
		}
	}
	dirSuffix := "stock"
	if !cleanStock {
		dirSuffix = "snapshot"
	}
	dir, err := uniqueBackupDirWithSuffix(workDir, dirSuffix)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("workflow: 无法创建备份目录: %w", err)
	}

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

	cleanCopy := cleanStock
	notes := []string{"纯净原厂配置备份（未含插件且 Telnet 关闭）", "config.bin 已通过解码与往返校验"}
	if !cleanStock {
		notes = []string{
			"当前配置快照（检测到已安装插件或已开 Telnet，仅作当前状态留底；多设备同时连入互不影响）",
			"config.bin 已通过解码与往返校验",
		}
	}
	manifest := Manifest{
		SchemaVersion: 1,
		Host:          host,
		ProfileID:     profile.ID,
		Firmware:      webFirmware,
		Model:         profile.DisplayName,
		CleanStock:    &cleanCopy,
		ConfigFlags:   configFlags,
		Notes:         notes,
	}
	digest, size, err := FileDigest(configPath)
	if err != nil {
		return nil, err
	}
	manifest.WebBinding = binding(digest, "web", serial)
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
	if !sshReachable {
		manifest.Notes = append(manifest.Notes, "SSH 未开启，未采集 device.json")
	} else if sshErr == nil && tr != nil {
		Emit(emit, StepBackup, TotalSteps, "通过 SSH 采集设备信息", "", LevelInfo, 78)
		manifest.SSHBinding = binding(digest, "ssh", hostFP(tr))
		device["ssh"] = true
		if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
			if v := strings.TrimSpace(out); v != "" {
				device["firmware"] = v
				manifest.Firmware = v
			}
		}
		if out, _, code, err := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); err == nil && code == 0 {
			boardType := strings.TrimSpace(out)
			device["boardtype"] = boardType
			if matched, ok := ztecfg.ProfileByBoardOrModel("", boardType); ok {
				if autoProfile {
					if (profileMatchedByWeb || xmlHintMatched) && !strings.EqualFold(matched.ID, profile.ID) {
						_ = os.RemoveAll(dir)
						return nil, fmt.Errorf("workflow: 此前识别机型档案为 %s，但路由器 boardtype=%s 属于机型档案 %s，存在身份冲突，已中止备份", profile.ID, boardType, matched.ID)
					}
					profile = matched
					device["profile_id"] = profile.ID
					manifest.ProfileID = profile.ID
					manifest.Model = profile.DisplayName
				} else if !strings.EqualFold(matched.ID, profile.ID) {
					_ = os.RemoveAll(dir)
					return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但路由器 boardtype=%s 属于机型档案 %s，已中止备份", profile.ID, boardType, matched.ID)
				}
			}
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
		if profile.UsesQDUUAutostart() || profile.SupportsLitePlatform() {
			if out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p "+QDUUTable+" 2>/dev/null"); err == nil && code == 0 {
				fields := parseDMFields(out)
				if v := strings.TrimSpace(fields[QDUUEnableField]); v != "" {
					device["qd_uu_enable"] = v
				}
				if v := strings.TrimSpace(fields["OwdptsplugindEnable"]); v != "" {
					device["qd_owdpts_enable"] = v
				}
			}
		} else {
			if rows, err := readPluginInfoRows(ctx, tr); err == nil {
				device["plugininfo_rows"] = len(rows)
			}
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

	if cleanStock {
		Emit(emit, StepBackup, TotalSteps, "纯净原厂配置备份完成", humanBytes(size), LevelDone, 100)
	} else {
		Emit(emit, StepBackup, TotalSteps, "当前配置快照已保存", humanBytes(size)+"（路由器已含插件/非出厂态，仅作本机留底）", LevelDone, 100)
	}
	return &BackupResult{
		Dir:         dir,
		ConfigPath:  configPath,
		SHA256:      digest,
		Bytes:       int(size),
		XMLBytes:    len(container.XML),
		DevicePath:  devicePath,
		Verified:    true,
		CleanStock:  cleanStock,
		ConfigFlags: configFlags,
		ProfileID:   profile.ID,
		Firmware:    manifest.Firmware,
		Model:       profile.DisplayName,
	}, nil
}

// uniqueBackupDir returns <workDir>/backups/<timestamp>-stock, appending a
// numeric suffix when a backup already exists for this second.
func uniqueBackupDir(workDir string) (string, error) {
	return uniqueBackupDirWithSuffix(workDir, "stock")
}

func uniqueBackupDirWithSuffix(workDir, suffix string) (string, error) {
	if strings.TrimSpace(suffix) == "" {
		suffix = "stock"
	}
	base := timestamp() + "-" + suffix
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

func isSnapshotDirName(name string) bool {
	return strings.HasSuffix(name, "-snapshot") || strings.Contains(name, "-snapshot-")
}

// findMatchingVerifiedSnapshot searches <workDir>/backups/*-snapshot for an
// existing verified snapshot matching host, profileID, known firmware and exact config.bin
// SHA-256 so repeated operations on a modified router do not accumulate
// duplicate identical snapshot folders.
func findMatchingVerifiedSnapshot(workDir, host, profileID, firmware, wantSHA256 string) (string, Manifest, bool) {
	root := filepath.Join(workDir, "backups")
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", Manifest{}, false
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && isSnapshotDirName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", Manifest{}, false
	}
	sort.Slice(names, func(i, j int) bool { return names[i] > names[j] })

	wantHost := strings.TrimSpace(host)
	wantProfile := strings.TrimSpace(profileID)
	wantDigest := strings.ToLower(strings.TrimSpace(wantSHA256))

	for _, name := range names {
		dir := filepath.Join(root, name)
		m, _, readErr := verifyBackupManifest(dir, "", 0)
		if readErr != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(m.Host), wantHost) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(m.ProfileID), wantProfile) {
			continue
		}
		if firmware != "" && !strings.EqualFold(strings.TrimSpace(m.Firmware), firmware) {
			continue
		}
		hasMatchingConfig := false
		for _, f := range m.Files {
			if f.Path == "config.bin" && strings.EqualFold(f.SHA256, wantDigest) {
				hasMatchingConfig = true
				break
			}
		}
		if !hasMatchingConfig {
			continue
		}
		return dir, m, true
	}
	return "", Manifest{}, false
}
