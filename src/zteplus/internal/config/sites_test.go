package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestSiteScenesNormalize(t *testing.T) {
	cases := []struct {
		in   SiteScenes
		want SiteScenes
	}{
		{SiteScenes{}, SiteScenes{}},
		{SiteScenes{Apple: "direct", Microsoft: "DIRECT", Steam: " direct "}, SiteScenes{}},
		{SiteScenes{Apple: "proxy", Microsoft: "Proxy", Steam: "proxy"}, SiteScenes{Apple: "proxy", Microsoft: "proxy", Steam: "proxy"}},
	}
	for _, tc := range cases {
		got, err := (SiteRules{Routing: model.RoutingSmart, Scenes: tc.in}).Normalize()
		if err != nil {
			t.Fatalf("%+v rejected: %v", tc.in, err)
		}
		if got.Scenes != tc.want {
			t.Fatalf("%+v normalized to %+v, want %+v", tc.in, got.Scenes, tc.want)
		}
	}
	// "direct" must collapse onto the zero value so comparisons stay canonical.
	direct, _ := (SiteRules{Scenes: SiteScenes{Apple: "direct"}}).Normalize()
	if direct.Scenes != (SiteScenes{}) {
		t.Fatal("direct did not collapse to the zero value")
	}
	for _, bad := range []SiteScenes{{Apple: "always"}, {Microsoft: "off"}, {Steam: "直连"}} {
		if _, err := (SiteRules{Scenes: bad}).Normalize(); err == nil {
			t.Fatalf("invalid scene %+v accepted", bad)
		}
	}
}

func TestSiteScenesBackwardCompatibleJSON(t *testing.T) {
	// An old config.json has no scenes key at all.
	raw := `{"routing":"","proxy":"","direct":""}`
	var sites SiteRules
	if err := json.Unmarshal([]byte(raw), &sites); err != nil {
		t.Fatal(err)
	}
	if sites.Scenes != (SiteScenes{}) {
		t.Fatalf("missing scenes did not default empty: %+v", sites.Scenes)
	}
	normalized, err := sites.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	// The zero value must stay omittable so an upgrade does not rewrite files.
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "scenes") {
		t.Fatalf("zero scenes were serialised: %s", encoded)
	}

	// A proxy scene round-trips.
	proxy, err := (SiteRules{Scenes: SiteScenes{Steam: "proxy"}}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(proxy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"steam":"proxy"`) {
		t.Fatalf("proxy scene lost: %s", encoded)
	}
}

func TestSiteScenesPersistThroughStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *Config) error {
		c.Proxy.Sites.Scenes = SiteScenes{Apple: "proxy", Steam: "direct"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.Get().Proxy.Sites.Scenes
	if got.Apple != "proxy" || got.Steam != "" || got.Microsoft != "" {
		t.Fatalf("scenes not canonical after reload: %+v", got)
	}
}

func TestSiteRulesExpandedLimits(t *testing.T) {
	var list []string
	for i := 0; i < 256; i++ {
		list = append(list, "s"+string(rune('a'+i/26))+string(rune('a'+i%26))+".example.com")
	}
	if _, err := (SiteRules{Routing: model.RoutingSmart, Proxy: strings.Join(list, "\n")}).Normalize(); err != nil {
		t.Fatalf("256 domains rejected: %v", err)
	}
	list = append(list, "extra.example.com")
	if _, err := (SiteRules{Routing: model.RoutingSmart, Proxy: strings.Join(list, "\n")}).Normalize(); err == nil {
		t.Fatal("257 domains accepted")
	}
}
