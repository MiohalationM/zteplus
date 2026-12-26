package stockweb

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"zteplus/internal/util"
)

const credFileVersion = 1

// Credential is stored strictly inside an isolated 0600 file outside config.json
// so it never enters portable backups, router snapshots, API responses, or logs.
type Credential struct {
	Version    int    `json:"version"`
	Password   string `json:"password"`
	VerifiedAt string `json:"verified_at,omitempty"`
	Model      string `json:"model,omitempty"`
	Firmware   string `json:"firmware,omitempty"`
}

// CredMeta is the secret-free view safe to expose in Web UI and status APIs.
type CredMeta struct {
	Saved      bool   `json:"credential_saved"`
	VerifiedAt string `json:"verified_at,omitempty"`
	Model      string `json:"model,omitempty"`
	Firmware   string `json:"firmware,omitempty"`
}

// CredStore manages atomic 0600 persistence for the stock :80 admin password.
type CredStore struct {
	path string
}

// NewCredStore binds a CredStore to path (typically <configDir>/stock-web.cred).
func NewCredStore(path string) *CredStore {
	return &CredStore{path: strings.TrimSpace(path)}
}

// Path returns the backing credential file path.
func (s *CredStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load reads the persisted credential. Returns (Credential{}, false, nil) when
// the file does not exist.
func (s *CredStore) Load() (Credential, bool, error) {
	if s == nil || s.path == "" {
		return Credential{}, false, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Credential{}, false, nil
		}
		return Credential{}, false, err
	}
	var c Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return Credential{}, false, errors.New("原厂密码凭据文件已损坏，请重新验证保存")
	}
	if c.Password == "" {
		return Credential{}, false, nil
	}
	return c, true, nil
}

// Meta returns secret-free metadata about the stored credential.
func (s *CredStore) Meta() CredMeta {
	c, ok, err := s.Load()
	if err != nil || !ok {
		return CredMeta{}
	}
	return CredMeta{
		Saved:      true,
		VerifiedAt: c.VerifiedAt,
		Model:      c.Model,
		Firmware:   c.Firmware,
	}
}

// Save atomically persists the verified credential with 0600 permissions.
func (s *CredStore) Save(c Credential) error {
	if s == nil || s.path == "" {
		return errors.New("未配置原厂密码存储路径")
	}
	if c.Password == "" {
		return errors.New("原厂管理员密码不能为空")
	}
	c.Version = credFileVersion
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(s.path, append(raw, '\n'), 0o600)
}

// Clear removes the stored credential file if present.
func (s *CredStore) Clear() error {
	if s == nil || s.path == "" {
		return nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
