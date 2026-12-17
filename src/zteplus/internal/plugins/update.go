package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"go/version"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus/internal/util"
)

type PackageRequest struct {
	Preview                bool
	ID, Expected, Previous string
}

func (r PackageRequest) Check(a *Archive, old *Installed) error {
	if !r.Preview {
		if r.Expected != "" && r.Expected != a.SHA256 {
			return errors.New("安装包已变化，请重新检查")
		}
		if r.ID != "" && (r.Expected == "" || r.ID != a.Manifest.ID || old == nil || r.Previous == "" || old.PackageSHA256 != r.Previous) {
			return errors.New("插件已变化，请重新检查版本")
		}
		if r.ID == "" && old != nil {
			return &GateError{Gate: GateConflict, Detail: "plugin " + old.ID + " is already installed"}
		}
	}
	if old == nil {
		return nil
	}
	if old.Signed && len(a.Signature) == 0 {
		return errors.New("已签名插件只能升级为签名版本")
	}
	// The manifest also permits non-numeric release names. Only order comparable versions.
	next := "go" + strings.TrimPrefix(a.Manifest.Version, "v")
	prev := "go" + strings.TrimPrefix(old.Version, "v")
	if next == prev || version.IsValid(next) && version.IsValid(prev) && version.Compare(next, prev) <= 0 {
		return errors.New("请选择比当前版本更新的安装包")
	}
	return nil
}

func (m *Manager) packageValues(a *Archive, old *Installed) (map[string]any, error) {
	schema, err := ParseUISchema(a.UISchema)
	if err != nil {
		return nil, err
	}
	values := MergeDefaults(schema, a.Manifest.ConfigDefaults)
	if old == nil {
		return values, nil
	}
	previous, err := ParseUISchema(old.UI)
	if err != nil {
		return nil, err
	}
	secrets := schema.SecretKeys()
	for key := range previous.SecretKeys() {
		if !secrets[key] {
			return nil, errors.New("新版移除或公开了原有密钥字段，无法保留配置")
		}
	}
	stored, err := m.readConfig(old.ID)
	if err != nil {
		return nil, err
	}
	for key, value := range stored {
		values[key] = value
	}
	if err := schema.ValidateConfig(values); err != nil {
		return nil, errors.New("当前配置与新版不兼容，请检查插件的迁移说明")
	}
	return values, nil
}

// The registry is the commit point. Preserve the old directory and configuration
// until the replacement has started and the registry has been written.
type packageChange struct {
	ID, SHA string
	Upgrade bool
	Config  []byte
}

func (m *Manager) changeDir() string { return filepath.Join(m.cfg.Dir, ".cpk-change") }
func (m *Manager) recoverPackage() error {
	dir := m.changeDir()
	raw, err := os.ReadFile(filepath.Join(dir, "change.json"))
	if os.IsNotExist(err) {
		return os.RemoveAll(dir)
	}
	if err != nil {
		return err
	}
	var change packageChange
	if json.Unmarshal(raw, &change) != nil || !idRE.MatchString(change.ID) {
		return errors.New("插件更新记录损坏")
	}
	rec := m.registry[change.ID]
	if rec == nil || rec.PackageSHA256 != change.SHA {
		final := m.pluginDir(change.ID)
		if change.Upgrade {
			previous := filepath.Join(dir, "previous")
			if _, err := os.Stat(previous); err == nil {
				if err = os.RemoveAll(final); err != nil {
					return err
				}
				if err = os.Rename(previous, final); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			if err = util.AtomicWriteFile(m.configPath(change.ID), change.Config, 0600); err != nil {
				return err
			}
		} else {
			if err = os.RemoveAll(final); err != nil {
				return err
			}
			if err = os.Remove(m.configPath(change.ID)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return os.RemoveAll(dir)
}

func (m *Manager) commitPackage(ctx context.Context, a *Archive, bin string, data []byte, rec, old *Installed, running bool) (result Installed, err error) {
	id := rec.ID
	final := m.pluginDir(id)
	if old == nil {
		for _, path := range []string{final, m.configPath(id)} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				return Installed{}, errors.New("同名插件目录或配置已存在")
			}
		}
	}
	dir := m.changeDir()
	stage := filepath.Join(dir, "new")
	if err = os.Mkdir(dir, 0700); err != nil {
		return Installed{}, err
	}
	stopped := false
	defer func() {
		if err != nil {
			if recovery := m.recoverPackage(); recovery != nil {
				err = errors.Join(err, recovery)
				return
			}
			if stopped {
				err = errors.Join(err, m.startLocked(context.Background(), id))
			}
		} else {
			_ = os.RemoveAll(dir)
		}
	}()
	if err = os.Mkdir(stage, 0700); err != nil {
		return Installed{}, err
	}
	if err = copyFile(bin, filepath.Join(stage, "bin"), 0700); err != nil {
		return Installed{}, err
	}
	if err = util.AtomicWriteFile(filepath.Join(stage, FileUISchema), a.UISchema, 0600); err != nil {
		return Installed{}, err
	}
	if err = util.AtomicWriteFile(filepath.Join(stage, FileManifest), a.ManifestRaw, 0600); err != nil {
		return Installed{}, err
	}
	if err = os.MkdirAll(m.cfg.ConfigDir, 0700); err != nil {
		return Installed{}, err
	}
	change := packageChange{ID: id, SHA: a.SHA256, Upgrade: old != nil}
	if old != nil {
		change.Config, err = os.ReadFile(m.configPath(id))
		if err != nil {
			return Installed{}, err
		}
	}
	raw, err := json.Marshal(change)
	if err != nil {
		return Installed{}, err
	}
	if err = util.AtomicWriteFile(filepath.Join(dir, "change.json"), raw, 0600); err != nil {
		return Installed{}, err
	}
	if running {
		if err = m.stopLocked(ctx, id); err != nil {
			return Installed{}, err
		}
		stopped = true
	}
	if old != nil {
		if err = os.Rename(final, filepath.Join(dir, "previous")); err != nil {
			return Installed{}, err
		}
	}
	if err = os.Rename(stage, final); err != nil {
		return Installed{}, err
	}
	if err = util.AtomicWriteFile(m.configPath(id), data, 0600); err != nil {
		return Installed{}, err
	}
	m.mu.Lock()
	m.registry[id] = rec
	if old == nil {
		m.order = append(m.order, id)
	}
	m.mu.Unlock()
	if running {
		err = m.startLocked(ctx, id)
		if err == nil {
			m.mu.Lock()
			h := m.running[id]
			m.mu.Unlock()
			if h != nil {
				select {
				case <-h.done:
				case <-time.After(time.Second):
				}
			}
		}
	}
	m.mu.Lock()
	if running && err == nil && m.running[id] == nil {
		err = errors.New("新版插件启动后立即退出")
	}
	if err == nil {
		err = m.persist()
	}
	if err != nil {
		if old != nil {
			m.registry[id] = old
		} else {
			delete(m.registry, id)
			m.order = m.order[:len(m.order)-1]
		}
	}
	m.mu.Unlock()
	if err != nil {
		_ = m.stopLocked(context.Background(), id)
		return Installed{}, err
	}
	result, _ = m.Get(id)
	return result, nil
}
