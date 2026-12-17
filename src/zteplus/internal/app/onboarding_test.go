package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/server"
)

func TestOnboardingFreshDismissCompleteReopen(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	st := a.Status()
	if !st.Onboarding.Needed || st.Onboarding.Completed || st.Onboarding.HasSubscription || st.Onboarding.HasAdblock {
		t.Fatalf("fresh onboarding=%+v", st.Onboarding)
	}
	// Dismiss persists and suppresses the wizard.
	got, err := a.SetOnboarding("dismiss")
	if err != nil || got.Needed || got.Completed {
		t.Fatalf("dismiss=%+v err=%v", got, err)
	}
	cfg := a.Store().Get()
	if !cfg.Auth.OnboardingDismissed || cfg.Auth.OnboardingDone {
		t.Fatalf("dismiss not persisted: %+v", cfg.Auth)
	}
	// Reopen clears both flags.
	got, err = a.SetOnboarding("reopen")
	if err != nil || !got.Needed || got.Completed {
		t.Fatalf("reopen=%+v err=%v", got, err)
	}
	// Complete persists done.
	got, err = a.SetOnboarding("complete")
	if err != nil || got.Needed || !got.Completed {
		t.Fatalf("complete=%+v err=%v", got, err)
	}
	// Reload config from disk to prove persistence.
	reopened, err := config.Open(a.Store().Path())
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Get().Auth.OnboardingDone || reopened.Get().Auth.OnboardingDismissed {
		t.Fatal("completed state not persisted on disk")
	}
	if got, err := a.SetOnboarding("reopen"); err != nil || !got.Needed || got.Completed {
		t.Fatalf("reopen after complete=%+v err=%v", got, err)
	}
	if _, err := a.SetOnboarding("bogus"); err == nil {
		t.Fatal("unknown onboarding action accepted")
	}
}

func TestOnboardingOldSubscriptionSkips(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	// Simulate an existing saved subscription snapshot from an older install.
	saved := snapshot{URL: "https://example.com/sub.yaml", Status: server.FeedStatus{Count: 3, Hours: 12}}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.feedPath("proxy"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got := a.Status().Onboarding
	if got.Needed || !got.HasSubscription {
		t.Fatalf("old subscription onboarding=%+v", got)
	}
	// Even reopen keeps old users spared from the automatic wizard.
	if reopened, err := a.SetOnboarding("reopen"); err != nil || reopened.Needed || !reopened.HasSubscription {
		t.Fatalf("old user reopen=%+v err=%v", reopened, err)
	}
}

func TestOnboardingOldAdblockSkips(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	store := adStore{Version: 1, Lists: []snapshot{{URL: "https://easylist.example/list.txt", Status: server.FeedStatus{Count: 12, Hours: 24}}}}
	raw, err := json.Marshal(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.feedPath("adblock"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got := a.Status().Onboarding
	if got.Needed || got.HasSubscription || !got.HasAdblock {
		t.Fatalf("old adblock onboarding=%+v", got)
	}
}

func TestOnboardingFieldPersistenceAcrossApps(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Old config JSON without onboarding fields loads without error.
	store, err := config.Open(cfgPath)
	if err != nil {
		t.Fatalf("old config failed to load: %v", err)
	}
	if store.Get().Auth.OnboardingDone || store.Get().Auth.OnboardingDismissed {
		t.Fatal("onboarding flags should default false")
	}
}
