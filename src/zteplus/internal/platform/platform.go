// Package platform provides a thin, zero-overhead adapter registry that keeps
// ZTE stock-firmware support as the default first-class platform while allowing
// downstream brand forks (for example, MiWiFi or OpenWrt builds) to register a
// vendor adapter in a single file without scattering vendor conditionals across
// core packages.
package platform

import (
	"context"
	"sort"
	"strings"
	"sync"

	"zteplus/internal/hwprofile"
)

const (
	// PriorityZTE is the priority of the built-in ZTE stock-firmware adapter.
	PriorityZTE = 100
	// PriorityGeneric is the priority of the built-in Linux/OpenWrt fallback adapter.
	PriorityGeneric = 10
)

// Adapter describes a router platform's defaults, detection probe, and hardware
// discovery behavior.
type Adapter interface {
	Name() string
	DisplayName() string
	SupportsStockTuning() bool
	DefaultDataDir() string
	DefaultLANBridge() string
	Detect(ctx context.Context, fs hwprofile.FSReader) bool
	ProbeHardware(ctx context.Context, fs hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile
}

type registryEntry struct {
	name     string
	priority int
	factory  func() Adapter
}

var (
	registryMu sync.RWMutex
	registry   []registryEntry
)

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// Register adds or replaces a platform adapter factory with the given priority.
// Higher priority adapters are probed first during Resolve. Passing a nil
// factory, a factory returning nil, or an adapter with an empty name is a no-op.
func Register(priority int, factory func() Adapter) {
	if factory == nil {
		return
	}
	sample := factory()
	if sample == nil {
		return
	}
	name := normalizeName(sample.Name())
	if name == "" {
		return
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	for i := range registry {
		if registry[i].name == name {
			registry[i].priority = priority
			registry[i].factory = factory
			sortRegistryLocked()
			return
		}
	}
	registry = append(registry, registryEntry{
		name:     name,
		priority: priority,
		factory:  factory,
	})
	sortRegistryLocked()
}

func sortRegistryLocked() {
	sort.Slice(registry, func(i, j int) bool {
		if registry[i].priority != registry[j].priority {
			return registry[i].priority > registry[j].priority
		}
		return registry[i].name < registry[j].name
	})
}

func snapshotRegistry() []registryEntry {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]registryEntry, len(registry))
	copy(out, registry)
	return out
}

// Resolve returns the highest-priority registered adapter whose Detect method
// returns true. When no adapter explicitly matches (for example on non-Linux
// development hosts), it falls back to ZTEAdapter so baseline behavior stays
// unchanged unless overridden with ResolveByName.
func Resolve(ctx context.Context, fs hwprofile.FSReader) Adapter {
	if ctx == nil {
		ctx = context.Background()
	}
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	entries := snapshotRegistry()
	for _, entry := range entries {
		a := entry.factory()
		if a == nil {
			continue
		}
		if a.Detect(ctx, fs) {
			return a
		}
	}
	return ZTEAdapter{}
}

// ResolveByName returns the registered adapter matching name (case-insensitive)
// without running Detect.
func ResolveByName(name string) (Adapter, bool) {
	want := normalizeName(name)
	if want == "" {
		return nil, false
	}
	registryMu.RLock()
	var factory func() Adapter
	for _, entry := range registry {
		if entry.name == want {
			factory = entry.factory
			break
		}
	}
	registryMu.RUnlock()
	if factory == nil {
		return nil, false
	}
	a := factory()
	if a == nil {
		return nil, false
	}
	return a, true
}

// RegisteredNames returns registered adapter names ordered by descending
// priority (tie-broken alphabetically).
func RegisteredNames() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, len(registry))
	for i, entry := range registry {
		out[i] = entry.name
	}
	return out
}
