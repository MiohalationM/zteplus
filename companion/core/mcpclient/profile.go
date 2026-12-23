package mcpclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/localui"
)

const (
	// ProfileFileName is the JSON credential file persisted inside the
	// companion profile directory with 0600 permissions.
	ProfileFileName = "ai-profile.json"
	// EnvURL overrides the saved router URL when --url is not provided.
	EnvURL = "ZTEPLUS_URL"
	// EnvToken overrides the saved AI Bearer token when --token is not provided.
	EnvToken = "ZTEPLUS_AI_TOKEN"
)

// Profile holds the persisted router MCP endpoint and Bearer token.
type Profile struct {
	URL       string `json:"url"`
	Token     string `json:"token"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// ResolveOptions configures endpoint and token resolution precedence:
// flags > environment variables > saved ai-profile.json > default URL.
type ResolveOptions struct {
	FlagURL    string
	FlagToken  string
	ProfileDir string
	Getenv     func(string) string
}

// ResolvedConfig is the effective MCP connection target and where each field
// came from.
type ResolvedConfig struct {
	EndpointURL string
	Token       string
	URLSource   string // "flag" | "env" | "profile" | "default"
	TokenSource string // "flag" | "env" | "profile" | "none"
	ProfilePath string
}

// DefaultProfileDir returns the OS app-config directory shared with localui.
func DefaultProfileDir() string {
	return localui.DefaultProfileDir()
}

// ProfilePath returns the full path to ai-profile.json under dir (or
// DefaultProfileDir when dir is empty).
func ProfilePath(dir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		d = DefaultProfileDir()
	}
	return filepath.Join(filepath.Clean(d), ProfileFileName)
}

// LoadProfile reads ai-profile.json from dir. When the file does not exist,
// found is false and err is nil.
func LoadProfile(dir string) (Profile, bool, error) {
	path := ProfilePath(dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Profile{}, false, nil
		}
		return Profile{}, false, fmt.Errorf("mcpclient: read %s: %w", path, err)
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return Profile{}, false, fmt.Errorf("mcpclient: parse %s: %w", path, err)
	}
	p.URL = strings.TrimSpace(p.URL)
	p.Token = strings.TrimSpace(p.Token)
	return p, true, nil
}

// SaveProfile atomically writes ai-profile.json under dir with 0600 mode.
func SaveProfile(dir string, p Profile) error {
	path := ProfilePath(dir)
	targetDir := filepath.Dir(path)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return fmt.Errorf("mcpclient: mkdir %s: %w", targetDir, err)
	}
	normURL, err := NormalizeEndpointURL(p.URL)
	if err != nil {
		return err
	}
	p.URL = normURL
	p.Token = strings.TrimSpace(p.Token)
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("mcpclient: encode profile: %w", err)
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("mcpclient: write %s: %w", tmp, err)
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mcpclient: commit %s: %w", path, err)
	}
	return nil
}

// DeleteProfile removes ai-profile.json from dir. It returns removed=false and
// err=nil when the file does not exist.
func DeleteProfile(dir string) (bool, error) {
	path := ProfilePath(dir)
	err := os.Remove(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("mcpclient: remove %s: %w", path, err)
	}
	return true, nil
}

// ResolveConfig merges CLI flags, environment variables, saved ai-profile.json,
// and the default endpoint URL according to strict precedence.
func ResolveConfig(opts ResolveOptions) (ResolvedConfig, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	path := ProfilePath(opts.ProfileDir)
	flagURL := strings.TrimSpace(opts.FlagURL)
	envURL := strings.TrimSpace(getenv(EnvURL))
	flagTok := strings.TrimSpace(opts.FlagToken)
	envTok := strings.TrimSpace(getenv(EnvToken))

	var saved Profile
	if (flagURL == "" && envURL == "") || (flagTok == "" && envTok == "") {
		var err error
		saved, _, err = LoadProfile(opts.ProfileDir)
		if err != nil {
			return ResolvedConfig{}, err
		}
	}

	rawURL := ""
	urlSource := "default"
	switch {
	case flagURL != "":
		rawURL = flagURL
		urlSource = "flag"
	case envURL != "":
		rawURL = envURL
		urlSource = "env"
	case saved.URL != "":
		rawURL = saved.URL
		urlSource = "profile"
	default:
		rawURL = DefaultEndpointURL
		urlSource = "default"
	}

	normURL, err := NormalizeEndpointURL(rawURL)
	if err != nil {
		return ResolvedConfig{}, err
	}

	token := ""
	tokenSource := "none"
	switch {
	case flagTok != "":
		token = flagTok
		tokenSource = "flag"
	case envTok != "":
		token = envTok
		tokenSource = "env"
	case saved.Token != "":
		token = saved.Token
		tokenSource = "profile"
	}

	return ResolvedConfig{
		EndpointURL: normURL,
		Token:       token,
		URLSource:   urlSource,
		TokenSource: tokenSource,
		ProfilePath: path,
	}, nil
}

// MaskToken redacts the middle of a token for safe terminal display.
func MaskToken(token string) string {
	t := strings.TrimSpace(token)
	if t == "" {
		return ""
	}
	if len(t) <= 8 {
		return "****"
	}
	return t[:4] + "…" + t[len(t)-4:]
}
