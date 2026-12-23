package app

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func adSnapshotConfigured(s snapshot) bool {
	return s.URL != "" || s.File != "" || s.Text != "" || len(s.Packed) > 0 || s.Status.Count > 0 || s.Status.Hours > 0
}

func (a *App) hasConfiguredAdblock(_ config.Config) bool {
	for _, kind := range server.AdKinds {
		f := a.feedByKind(kind)
		if f == nil {
			continue
		}
		f.statusMu.RLock()
		configured := f.url != "" || f.status.Count > 0 || f.status.Exceptions > 0 || f.status.Merged > 0 || f.status.Hours > 0
		f.statusMu.RUnlock()
		if configured {
			return true
		}
	}
	raw, err := os.ReadFile(a.feedPath("adblock"))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		return false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return false
	}
	var store adStore
	if json.Unmarshal(raw, &store) == nil && store.Version > 0 {
		for _, s := range store.Lists {
			if adSnapshotConfigured(s) {
				return true
			}
		}
		return false
	}
	var old snapshot
	if json.Unmarshal(raw, &old) == nil {
		return adSnapshotConfigured(old)
	}
	return true
}

// OnboardingStatus implements first-run detection (cleaned of proxy steps).
func (a *App) OnboardingStatus() model.OnboardingStatus {
	cfg := a.store.Get()
	hasAd := a.hasConfiguredAdblock(cfg)
	done := cfg.Auth.OnboardingDone
	dismissed := cfg.Auth.OnboardingDismissed
	return model.OnboardingStatus{
		Needed:     !done && !dismissed && !hasAd,
		Completed:  done,
		HasAdblock: hasAd,
	}
}

// SetOnboarding persists complete/dismiss/reopen actions.
func (a *App) SetOnboarding(action string) (model.OnboardingStatus, error) {
	switch action {
	case "complete", "dismiss", "reopen":
	default:
		return model.OnboardingStatus{}, errors.New("未知引导操作")
	}
	if err := a.store.Update(func(c *config.Config) error {
		switch action {
		case "complete":
			c.Auth.OnboardingDone = true
			c.Auth.OnboardingDismissed = false
		case "dismiss":
			c.Auth.OnboardingDismissed = true
		case "reopen":
			c.Auth.OnboardingDone = false
			c.Auth.OnboardingDismissed = false
		}
		return nil
	}); err != nil {
		return model.OnboardingStatus{}, err
	}
	return a.OnboardingStatus(), nil
}
