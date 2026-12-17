package devmock

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func coreDo(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+DevMockCoreSecret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

func TestProxySelectorPersistsSelection(t *testing.T) {
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	name, out := "PROXY", map[string]any{}
	status, out := coreDo(t, http.MethodGet, b.CoreAPIBase()+"/proxies", nil)
	if status != http.StatusOK {
		t.Fatalf("GET proxies=%d", status)
	}
	proxies := out["proxies"].(map[string]any)
	group := proxies[name].(map[string]any)
	if group["now"] != "香港 01" {
		t.Fatalf("initial now=%v", group["now"])
	}
	if status, _ := coreDo(t, http.MethodPut, b.CoreAPIBase()+"/proxies/"+name, map[string]string{"name": "日本 02"}); status != http.StatusNoContent {
		t.Fatalf("PUT selector=%d, want 204", status)
	}
	_, out = coreDo(t, http.MethodGet, b.CoreAPIBase()+"/proxies", nil)
	group = out["proxies"].(map[string]any)[name].(map[string]any)
	if group["now"] != "日本 02" {
		t.Fatalf("selection not persisted: now=%v", group["now"])
	}
	// A node outside the group is rejected and leaves the selection intact.
	if status, _ := coreDo(t, http.MethodPut, b.CoreAPIBase()+"/proxies/"+name, map[string]string{"name": "REJECT"}); status != http.StatusBadRequest {
		t.Fatalf("invalid selector=%d, want 400", status)
	}
	_, out = coreDo(t, http.MethodGet, b.CoreAPIBase()+"/proxies", nil)
	group = out["proxies"].(map[string]any)[name].(map[string]any)
	if group["now"] != "日本 02" {
		t.Fatalf("invalid PUT changed selection: %v", group["now"])
	}
}

func TestPluginListMasksSecrets(t *testing.T) {
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for _, p := range b.Plugins() {
		if p.ID != "vpn-wireguard" {
			continue
		}
		if p.Config["private_key"] != "" {
			t.Fatalf("devmock list leaked private_key: %v", p.Config)
		}
		if p.Config["listen_port"] != 51820 {
			t.Fatalf("devmock list lost non-secret config: %v", p.Config)
		}
		return
	}
	t.Fatal("sample plugin missing")
}
