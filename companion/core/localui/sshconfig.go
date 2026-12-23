package localui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var validSSHAliasRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

// BuildSSHCommand constructs a ready-to-paste OpenSSH CLI command for logging
// into the router with a ZTEPlus-managed private key. Including
// `-o IdentitiesOnly=yes` prevents the user's unrelated `~/.ssh/id_*` keys from
// exhausting Dropbear's auth attempt limit before our key is tried.
func BuildSSHCommand(host, user, keyPath string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		h = "192.168.5.1"
	}
	u := strings.TrimSpace(user)
	if u == "" {
		u = "Z500_w9bZ"
	}
	k := strings.TrimSpace(keyPath)
	if k == "" {
		return fmt.Sprintf("ssh %s@%s", u, h)
	}
	quoted := quoteSSHArg(k)
	return fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes %s@%s", quoted, u, h)
}

func quoteSSHArg(p string) string {
	escaped := strings.ReplaceAll(p, `"`, `\"`)
	return `"` + escaped + `"`
}

func sshConfigBeginMarker(alias string) string {
	return fmt.Sprintf("# BEGIN ZTEPlus-Tool managed block (%s)", alias)
}

func sshConfigEndMarker(alias string) string {
	return fmt.Sprintf("# END ZTEPlus-Tool managed block (%s)", alias)
}

// ValidateSSHAlias ensures the Host alias written into ~/.ssh/config contains
// only safe identifier characters and no whitespace or wildcards.
func ValidateSSHAlias(alias string) (string, error) {
	a := strings.TrimSpace(alias)
	if a == "" {
		a = "zteplus-router"
	}
	if !validSSHAliasRE.MatchString(a) {
		return "", errors.New("SSH 别名只能包含字母、数字、点、下划线或短横线（1-48 位）")
	}
	return a, nil
}

// BuildSSHConfigBlock renders an idempotent ~/.ssh/config block bounded by
// explicit ZTEPlus-Tool marker comments so unrelated SSH hosts are never
// disturbed.
func BuildSSHConfigBlock(alias, host, user, keyPath string) (string, error) {
	cleanAlias, err := ValidateSSHAlias(alias)
	if err != nil {
		return "", err
	}
	h := strings.TrimSpace(host)
	if h == "" || !isHostLike(h) || strings.ContainsAny(h, "\r\n\t ") {
		return "", errors.New("路由器地址格式无效")
	}
	u := strings.TrimSpace(user)
	if u == "" {
		u = "Z500_w9bZ"
	}
	if strings.ContainsAny(u, "\r\n\t ") {
		return "", errors.New("SSH 用户名格式无效")
	}
	k := strings.TrimSpace(keyPath)
	if k == "" || strings.ContainsAny(k, "\r\n") {
		return "", errors.New("请先选择有效的本机 SSH 私钥路径")
	}
	// OpenSSH on Windows and POSIX accepts forward slashes or double-quoted paths.
	idFile := k
	if strings.ContainsAny(idFile, " \t") {
		idFile = `"` + strings.ReplaceAll(idFile, `"`, `\"`) + `"`
	}
	lines := []string{
		sshConfigBeginMarker(cleanAlias),
		"Host " + cleanAlias,
		"    HostName " + h,
		"    User " + u,
		"    IdentityFile " + idFile,
		"    IdentitiesOnly yes",
		sshConfigEndMarker(cleanAlias),
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// WriteSSHConfigEntry inserts or updates the ZTEPlus-Tool managed Host block in
// configPath (typically ~/.ssh/config), preserving all existing user entries.
func WriteSSHConfigEntry(configPath, alias, host, user, keyPath string) (string, error) {
	cleanAlias, err := ValidateSSHAlias(alias)
	if err != nil {
		return "", err
	}
	block, err := BuildSSHConfigBlock(cleanAlias, host, user, keyPath)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(configPath) == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", errors.New("无法定位用户主目录，无法写入 ~/.ssh/config")
		}
		configPath = filepath.Join(home, ".ssh", "config")
	}
	configPath = filepath.Clean(configPath)
	sshDir := filepath.Dir(configPath)
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", fmt.Errorf("无法创建 SSH 配置目录: %w", err)
	}

	existingBytes, readErr := os.ReadFile(configPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return "", fmt.Errorf("无法读取现有 SSH 配置: %w", readErr)
	}
	updated := upsertSSHConfigBlock(string(existingBytes), cleanAlias, block)

	tmpPath := configPath + ".zteplus.tmp"
	if err := os.WriteFile(tmpPath, []byte(updated), 0o600); err != nil {
		return "", fmt.Errorf("写入临时 SSH 配置失败: %w", err)
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("替换 SSH 配置文件失败: %w", err)
	}
	_ = os.Chmod(configPath, 0o600)
	return configPath, nil
}

func upsertSSHConfigBlock(existing, alias, block string) string {
	normalized := strings.ReplaceAll(existing, "\r\n", "\n")
	begin := sshConfigBeginMarker(alias)
	end := sshConfigEndMarker(alias)

	startIdx := strings.Index(normalized, begin)
	if startIdx >= 0 {
		if relEnd := strings.Index(normalized[startIdx:], end); relEnd >= 0 {
			endPos := startIdx + relEnd + len(end)
			if endPos < len(normalized) && normalized[endPos] == '\n' {
				endPos++
			}
			return normalized[:startIdx] + block + normalized[endPos:]
		}
	}
	trimmed := strings.TrimRight(normalized, "\n")
	if trimmed == "" {
		return block
	}
	return trimmed + "\n\n" + block
}
