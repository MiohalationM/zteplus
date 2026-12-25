package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"weak"

	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/util"
)

const (
	maxBackupPluginRecipes = 128
	maxRecipeDevices       = 256
	maxRecipeValues        = 256
)

// PluginRecipeNetwork stores a plugin's portable network hook configuration.
type PluginRecipeNetwork struct {
	DNSScope      string   `json:"dns_scope,omitempty"`
	RedirectScope string   `json:"redirect_scope,omitempty"`
	Devices       []string `json:"devices,omitempty"`
}

// PluginRecipe stores a lightweight, secret-free plugin reinstall and
// configuration recipe inside portable .zteplus backups and snapshots.
// Plugin binaries, inline scripts, raw config files, and secret values are
// never exported.
type PluginRecipe struct {
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Version         string              `json:"version"`
	Kind            string              `json:"kind"`
	MarketRepo      string              `json:"market_repo,omitempty"`
	Publisher       string              `json:"publisher,omitempty"`
	SignatureStatus string              `json:"signature_status,omitempty"`
	Autostart       bool                `json:"autostart,omitempty"`
	MCPEnabled      bool                `json:"mcp_enabled,omitempty"`
	AutoUpdate      bool                `json:"auto_update,omitempty"`
	StorageLocation string              `json:"storage_location,omitempty"`
	Network         PluginRecipeNetwork `json:"network,omitzero"`
	Values          map[string]any      `json:"values,omitempty"`
}

type persistedPluginRecipes struct {
	RestoreID string         `json:"restore_id"`
	Recipes   []PluginRecipe `json:"recipes"`
}

type pendingRecipeState struct {
	restoreID string
	recipes   []PluginRecipe
}

var (
	pendingRecipesMu sync.Mutex
	pendingRecipes   = map[weak.Pointer[App]]pendingRecipeState{}
)

func cloneJSONValue(v any) any {
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func sortPluginRecipes(recipes []PluginRecipe) {
	sort.Slice(recipes, func(i, j int) bool {
		ri := recipes[i].Kind == rpkg.KindRuntime
		rj := recipes[j].Kind == rpkg.KindRuntime
		if ri != rj {
			return ri
		}
		return recipes[i].ID < recipes[j].ID
	})
}

func clonePluginRecipes(src []PluginRecipe) []PluginRecipe {
	if len(src) == 0 {
		return nil
	}
	out := make([]PluginRecipe, len(src))
	for i, r := range src {
		r.Network.Devices = slices.Clone(r.Network.Devices)
		if len(r.Values) > 0 {
			vals := make(map[string]any, len(r.Values))
			for k, v := range r.Values {
				vals[k] = cloneJSONValue(v)
			}
			r.Values = vals
		} else {
			r.Values = nil
		}
		out[i] = r
	}
	sortPluginRecipes(out)
	return out
}

// filterNonSecretValues keeps only schema-declared non-secret fields so secret
// values can never be exported in plaintext backups and applying a recipe later
// preserves any secret configured on the target router.
func filterNonSecretValues(schema *rpkg.UISchema, secretSet []string, raw map[string]any) map[string]any {
	if schema == nil || len(raw) == 0 {
		return nil
	}
	allowed := map[string]bool{}
	secretKeys := map[string]bool{}
	for _, k := range secretSet {
		secretKeys[k] = true
	}
	for _, f := range schema.AllFields() {
		if f.Secret || f.Type == "secret" || f.Type == "password" {
			secretKeys[f.Key] = true
			continue
		}
		allowed[f.Key] = true
	}
	out := map[string]any{}
	for k, v := range raw {
		if secretKeys[k] || !allowed[k] {
			continue
		}
		out[k] = cloneJSONValue(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (a *App) capturePluginRecipes() []PluginRecipe {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return nil
	}
	inv := m.List()
	if len(inv.Items) == 0 {
		return nil
	}
	recipes := make([]PluginRecipe, 0, len(inv.Items))
	for _, item := range inv.Items {
		if !rpkg.ValidID(item.ID) {
			continue
		}
		storageLoc := strings.TrimSpace(item.StorageLocation)
		if storageLoc == "" && item.Manifest.Requires != nil {
			storageLoc = item.Manifest.Requires.Storage
		}
		recipes = append(recipes, PluginRecipe{
			ID:              item.ID,
			Name:            item.Manifest.Name,
			Version:         item.Manifest.Version,
			Kind:            item.Manifest.Kind,
			MarketRepo:      item.MarketRepo,
			Publisher:       item.Publisher,
			SignatureStatus: item.SignatureStatus,
			Autostart:       item.Autostart,
			MCPEnabled:      item.MCPEnabled,
			AutoUpdate:      item.AutoUpdate,
			StorageLocation: storageLoc,
			Network: PluginRecipeNetwork{
				DNSScope:      item.NetworkConfig.DNSScope,
				RedirectScope: item.NetworkConfig.RedirectScope,
				Devices:       slices.Clone(item.NetworkConfig.Devices),
			},
			Values: filterNonSecretValues(item.Schema, item.SecretSet, item.Config),
		})
	}
	if len(recipes) == 0 {
		return nil
	}
	sortPluginRecipes(recipes)
	return recipes
}

func validRecipeScope(scope string) bool {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", "off", "lan", "devices":
		return true
	default:
		return false
	}
}

func validatePluginRecipes(recipes []PluginRecipe) error {
	if len(recipes) > maxBackupPluginRecipes {
		return errors.New("备份中的插件配置配方数量超过限制")
	}
	seen := make(map[string]bool, len(recipes))
	for _, r := range recipes {
		if !rpkg.ValidID(r.ID) {
			return errors.New("备份中的插件配置配方 ID 无效")
		}
		if seen[r.ID] {
			return errors.New("备份中的插件配置配方 ID 重复")
		}
		seen[r.ID] = true
		if !validRecipeScope(r.Network.DNSScope) || !validRecipeScope(r.Network.RedirectScope) {
			return errors.New("备份中的插件网络作用域无效")
		}
		if len(r.Network.Devices) > maxRecipeDevices {
			return errors.New("备份中的插件设备列表超过限制")
		}
		if len(r.Values) > maxRecipeValues {
			return errors.New("备份中的插件配置项数量超过限制")
		}
	}
	return nil
}

func (a *App) pendingPluginRecipesPath() string {
	if a == nil || a.store == nil {
		return ""
	}
	return filepath.Join(filepath.Dir(a.store.Path()), "pending-plugin-recipes.json")
}

func (a *App) writePendingPluginRecipesFileLocked(restoreID string, recipes []PluginRecipe) error {
	path := a.pendingPluginRecipesPath()
	if path == "" {
		return nil
	}
	if len(recipes) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := validatePluginRecipes(recipes); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedPluginRecipes{
		RestoreID: restoreID,
		Recipes:   clonePluginRecipes(recipes),
	})
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(path, raw, 0o600)
}

func (a *App) setPendingRecipesLocked(wp weak.Pointer[App], state pendingRecipeState) {
	a.pendingRecipesGen++
	if len(state.recipes) == 0 {
		delete(pendingRecipes, wp)
		return
	}
	if _, exists := pendingRecipes[wp]; !exists {
		runtime.AddCleanup(a, func(key weak.Pointer[App]) {
			pendingRecipesMu.Lock()
			delete(pendingRecipes, key)
			pendingRecipesMu.Unlock()
		}, wp)
	}
	pendingRecipes[wp] = state
}

func (a *App) setPendingPluginRecipes(recipes []PluginRecipe) {
	if a == nil {
		return
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	a.setPendingRecipesLocked(wp, pendingRecipeState{recipes: clonePluginRecipes(recipes)})
}

func (a *App) setPendingPluginRecipesForRestore(restoreID string, recipes []PluginRecipe) {
	if a == nil {
		return
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	a.setPendingRecipesLocked(wp, pendingRecipeState{restoreID: restoreID, recipes: clonePluginRecipes(recipes)})
}

func (a *App) commitPendingPluginRecipes(restoreID string, recipes []PluginRecipe) error {
	if a == nil {
		return nil
	}
	if err := validatePluginRecipes(recipes); err != nil {
		return err
	}
	cloned := clonePluginRecipes(recipes)
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	if err := a.writePendingPluginRecipesFileLocked(restoreID, cloned); err != nil {
		return err
	}
	a.setPendingRecipesLocked(wp, pendingRecipeState{restoreID: restoreID, recipes: cloned})
	return nil
}

func (a *App) loadPendingPluginRecipes(discardRestoreID string) {
	path := a.pendingPluginRecipesPath()
	if path == "" {
		return
	}
	committedRestoreID := ""
	if a.store != nil {
		committedRestoreID = a.store.Get().RestoreID
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		if a.log != nil {
			a.log.Printf("pending plugin recipes read failed: %v", err)
		}
		return
	}
	var payload persistedPluginRecipes
	if err := json.Unmarshal(raw, &payload); err != nil || validatePluginRecipes(payload.Recipes) != nil {
		if a.log != nil {
			a.log.Printf("pending plugin recipes corrupt; quarantining %s", path)
		}
		_ = os.Rename(path, path+".corrupt")
		return
	}
	if payload.RestoreID != "" && (payload.RestoreID == discardRestoreID || payload.RestoreID != committedRestoreID) {
		_ = os.Remove(path)
		if cur, ok := pendingRecipes[wp]; ok && cur.restoreID == payload.RestoreID {
			a.setPendingRecipesLocked(wp, pendingRecipeState{})
		}
		return
	}
	if len(payload.Recipes) == 0 {
		_ = os.Remove(path)
		if _, ok := pendingRecipes[wp]; ok {
			a.setPendingRecipesLocked(wp, pendingRecipeState{})
		}
		return
	}
	a.setPendingRecipesLocked(wp, pendingRecipeState{
		restoreID: payload.RestoreID,
		recipes:   clonePluginRecipes(payload.Recipes),
	})
}

// PendingPluginRecipes returns a deep copy of plugin recipes imported during
// the most recent backup or snapshot restore. No plugin is ever downloaded
// automatically during restore.
func (a *App) PendingPluginRecipes() []PluginRecipe {
	if a == nil {
		return nil
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	return clonePluginRecipes(pendingRecipes[wp].recipes)
}

// PendingPluginRecipesJSON returns PendingPluginRecipes as a non-nil slice for HTTP JSON responses.
func (a *App) PendingPluginRecipesJSON() any {
	list := a.PendingPluginRecipes()
	if list == nil {
		return []PluginRecipe{}
	}
	return list
}

// ClearPendingPluginRecipes discards all pending imported plugin recipes.
func (a *App) ClearPendingPluginRecipes() {
	if a == nil {
		return
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	a.pendingRecipesGen++
	delete(pendingRecipes, wp)
	if path := a.pendingPluginRecipesPath(); path != "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && a.log != nil {
			a.log.Printf("pending plugin recipes remove failed: %v", err)
		}
	}
}

func (a *App) lookupPendingPluginRecipe(id string) (PluginRecipe, uint64, bool) {
	if a == nil {
		return PluginRecipe{}, 0, false
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	cur := pendingRecipes[wp]
	for _, r := range cur.recipes {
		if r.ID == id {
			cloned := clonePluginRecipes([]PluginRecipe{r})
			return cloned[0], a.pendingRecipesGen, true
		}
	}
	return PluginRecipe{}, a.pendingRecipesGen, false
}

func (a *App) pendingRecipeGenMatches(gen uint64) bool {
	if a == nil {
		return false
	}
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	return a.pendingRecipesGen == gen
}

func (a *App) removePendingPluginRecipeIfGen(id string, expectedGen uint64) bool {
	if a == nil {
		return false
	}
	wp := weak.Make(a)
	pendingRecipesMu.Lock()
	defer pendingRecipesMu.Unlock()
	if a.pendingRecipesGen != expectedGen {
		return false
	}
	cur := pendingRecipes[wp]
	if len(cur.recipes) == 0 {
		return false
	}
	next := make([]PluginRecipe, 0, len(cur.recipes)-1)
	removed := false
	for _, r := range cur.recipes {
		if r.ID == id {
			removed = true
			continue
		}
		next = append(next, r)
	}
	if !removed {
		return false
	}
	a.pendingRecipesGen++
	if len(next) == 0 {
		delete(pendingRecipes, wp)
		if path := a.pendingPluginRecipesPath(); path != "" {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) && a.log != nil {
				a.log.Printf("pending plugin recipes remove failed: %v", err)
			}
		}
		return true
	}
	cur.recipes = next
	pendingRecipes[wp] = cur
	if cur.restoreID != "" {
		if err := a.writePendingPluginRecipesFileLocked(cur.restoreID, next); err != nil && a.log != nil {
			a.log.Printf("pending plugin recipes update failed: %v", err)
		}
	} else if path := a.pendingPluginRecipesPath(); path != "" {
		if _, err := os.Stat(path); err == nil {
			if err := a.writePendingPluginRecipesFileLocked("", next); err != nil && a.log != nil {
				a.log.Printf("pending plugin recipes update failed: %v", err)
			}
		}
	}
	return true
}

func (a *App) installedPluginIDs() map[string]bool {
	installed := map[string]bool{}
	if m := a.pluginHost.signed.Load(); m != nil {
		for _, item := range m.List().Items {
			installed[item.ID] = true
		}
	}
	return installed
}

func (a *App) pluginRecipeWarning(recipes []PluginRecipe) string {
	return a.pluginRecipeWarningWithInstalled(recipes, a.installedPluginIDs())
}

func (a *App) pluginRecipeWarningWithInstalled(recipes []PluginRecipe, installed map[string]bool) string {
	if len(recipes) == 0 {
		return ""
	}
	missing, present := 0, 0
	for _, r := range recipes {
		if installed[r.ID] {
			present++
		} else {
			missing++
		}
	}
	switch {
	case missing > 0 && present > 0:
		return fmt.Sprintf("备份包含 %d 个插件配置配方（%d 个未安装，未自动联网下载；%d 个已安装），请在插件中心按需一键恢复", len(recipes), missing, present)
	case missing > 0:
		return fmt.Sprintf("备份包含 %d 个插件配置配方，未自动联网下载，请在插件中心按需一键恢复", missing)
	default:
		return fmt.Sprintf("备份包含 %d 个已安装插件的配置配方，未自动覆盖当前插件设置，请在插件中心按需应用", present)
	}
}

func (a *App) emitRestoredPluginRecipesAlert(recipes []PluginRecipe, installed map[string]bool) {
	if len(recipes) == 0 {
		return
	}
	warn := a.pluginRecipeWarningWithInstalled(recipes, installed)
	if warn == "" {
		return
	}
	if a.alerts != nil {
		a.raiseAlert(model.Alert{
			ID:      "backup-plugin-recipes",
			Code:    "backup_plugin_recipes",
			Level:   "info",
			Message: warn,
		})
	} else if a.log != nil {
		a.log.Printf("backup restore: %s", warn)
	}
}

func (a *App) recordRestoredPluginRecipes(restoreID string, recipes []PluginRecipe, installed map[string]bool) error {
	if err := a.commitPendingPluginRecipes(restoreID, recipes); err != nil {
		return err
	}
	a.emitRestoredPluginRecipesAlert(recipes, installed)
	return nil
}

// ApplyPluginRecipeConfig applies a previously imported PluginRecipe's flags,
// network hooks, and non-secret form values onto an already-installed plugin
// atomically under pluginHost.mu and rpkghost.Manager's lock.
// Secret fields on the target router are always preserved and never overwritten.
func (a *App) ApplyPluginRecipeConfig(ctx context.Context, id string) (rpkghost.Item, error) {
	id = strings.TrimSpace(id)
	recipe, gen, found := a.lookupPendingPluginRecipe(id)
	if !found {
		return rpkghost.Item{}, fmt.Errorf("未找到待恢复的插件配置配方 %q: %w", id, rpkghost.ErrNotFound)
	}
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	if !a.pendingRecipeGenMatches(gen) {
		return rpkghost.Item{}, errors.New("待恢复的插件配置配方已变更，请刷新后重试")
	}
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	var expectedETag string
	foundInstalled := false
	inv := m.List()
	for i := range inv.Items {
		if inv.Items[i].ID == id {
			expectedETag = inv.Items[i].ETag
			foundInstalled = true
			break
		}
	}
	if !foundInstalled {
		return rpkghost.Item{}, fmt.Errorf("请先安装插件 %q 后再恢复配置: %w", id, rpkghost.ErrNotFound)
	}
	autostart := recipe.Autostart
	mcpEnabled := recipe.MCPEnabled
	autoUpdate := recipe.AutoUpdate
	netCfg := rpkghost.NetworkConfig{
		DNSScope:      recipe.Network.DNSScope,
		RedirectScope: recipe.Network.RedirectScope,
		Devices:       slices.Clone(recipe.Network.Devices),
	}
	defer a.invalidateStorage()
	item, err := m.ApplyRecipeConfig(ctx, id, expectedETag, recipe.Values, &netCfg, &autostart, &mcpEnabled, &autoUpdate)
	if err != nil {
		return rpkghost.Item{}, err
	}
	a.removePendingPluginRecipeIfGen(id, gen)
	return item, nil
}
