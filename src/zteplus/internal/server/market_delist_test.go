package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"zteplus/internal/rpkghost"
)

func withDelistedForTest(t *testing.T, repos ...string) {
	t.Helper()
	next := make(map[string]struct{}, len(repos))
	for _, r := range repos {
		next[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
	}
	marketDelistMu.Lock()
	prev := marketDelisted
	marketDelisted = next
	marketDelistMu.Unlock()
	t.Cleanup(func() {
		marketDelistMu.Lock()
		marketDelisted = prev
		marketDelistMu.Unlock()
	})
}

func TestEmbeddedMarketDelistManifestValid(t *testing.T) {
	set, err := parseMarketDelist(embeddedMarketDelistedJSON)
	if err != nil {
		t.Fatalf("embedded market-delisted.json invalid: %v", err)
	}
	if marketRepoDelisted("MiohalationM/zteplus-plugin-box") {
		t.Fatal("official runtime repo must never be delisted")
	}
	_ = set
}

func TestParseMarketDelistValidation(t *testing.T) {
	good := `{"v":1,"repos":["BadOwner/Bad-Plugin","other/demo.rpkg"]}`
	set, err := parseMarketDelist([]byte(good))
	if err != nil {
		t.Fatalf("valid delist rejected: %v", err)
	}
	if _, ok := set["badowner/bad-plugin"]; !ok {
		t.Fatalf("expected lowercased key in set: %+v", set)
	}

	tooBig := `{"v":1,"repos":[` + strings.Repeat(`"a/b",`, 2000) + `]}`
	var many []string
	for i := 0; i < marketDelistMaxEntries+1; i++ {
		many = append(many, `"`+strings.Repeat("a", 1)+`/`+strings.Repeat("b", 1)+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+`"`)
	}
	tooMany := `{"v":1,"repos":[` + strings.Join(many, ",") + `]}`

	badCases := []string{
		``,
		`{}`,
		`{"v":2,"repos":[]}`,
		`{"v":1,"repos":null}`,
		`{"v":1,"repos":[],"extra":true}`,
		`{"v":1,"repos":[]} trailing`,
		`{"v":1,"repos":["onlyowner"]}`,
		`{"v":1,"repos":["bad/*"]}`,
		`{"v":1,"repos":[" bad/repo "]}`,
		`{"v":1,"repos":["bad/repo","BAD/REPO"]}`,
		`{"v":1,"repos":["MiohalationM/zteplus-plugin-ddns"]}`,
		`{"v":1,"repos":["miohalationm/zteplus-plugin-box"]}`,
		tooBig,
		tooMany,
	}
	for _, raw := range badCases {
		if _, err := parseMarketDelist([]byte(raw)); err == nil {
			t.Fatalf("expected error for invalid delist manifest: %.80s", raw)
		}
	}
}

func TestMarketRepoDelistedExactAndExempt(t *testing.T) {
	withDelistedForTest(t, "badowner/bad-plugin", "MiohalationM/zteplus-plugin-ddns")

	if !marketRepoDelisted("badowner/bad-plugin") || !marketRepoDelisted("BADOWNER/Bad-Plugin") {
		t.Fatal("exact case-insensitive match failed")
	}
	for _, safe := range []string{
		"badowner/bad-plugin-2",
		"badowner/good-plugin",
		"other/bad-plugin",
		"MiohalationM/zteplus-plugin-ddns",
		"miohalationm/zteplus-plugin-ddns",
		"invalid",
	} {
		if marketRepoDelisted(safe) {
			t.Fatalf("repo %q must not be matched as delisted", safe)
		}
	}
}

type delistRoundTripFunc func(*http.Request) (*http.Response, error)

func (f delistRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type delistTestBackend struct {
	Backend
	client          *http.Client
	installCalls    atomic.Int32
	autoCalls       atomic.Int32
	targets         []rpkghost.UpdateTarget
	recordedStatus  map[string]string
	recordedVersion map[string]string
}

func (b *delistTestBackend) MarketClient() *http.Client { return b.client }
func (b *delistTestBackend) TryPackageWork() (func(), bool) {
	return func() {}, true
}
func (b *delistTestBackend) RPKGList() rpkghost.Inventory { return rpkghost.Inventory{} }
func (b *delistTestBackend) RPKGInstall(_ context.Context, _ io.ReaderAt, _ int64, _ ed25519.PublicKey, _ string, _ int64) (rpkghost.Item, error) {
	b.installCalls.Add(1)
	return rpkghost.Item{}, nil
}
func (b *delistTestBackend) PluginUpdateTargets() []rpkghost.UpdateTarget { return b.targets }
func (b *delistTestBackend) PluginUpdateStatus(t rpkghost.UpdateTarget, status string) {
	if b.recordedStatus == nil {
		b.recordedStatus = map[string]string{}
	}
	b.recordedStatus[t.ID] = status
}
func (b *delistTestBackend) PluginUpdateResult(t rpkghost.UpdateTarget, status, latest string) {
	b.PluginUpdateStatus(t, status)
	if b.recordedVersion == nil {
		b.recordedVersion = map[string]string{}
	}
	b.recordedVersion[t.ID] = latest
}
func (b *delistTestBackend) PluginAutoInstall(context.Context, rpkghost.UpdateTarget, int64, io.ReaderAt, int64) error {
	b.autoCalls.Add(1)
	return nil
}

func TestHandleMarketDelistSearchCacheDirectAndUpdates(t *testing.T) {
	prevMirror := marketAPIMirrorBase
	marketAPIMirrorBase = ""
	t.Cleanup(func() { marketAPIMirrorBase = prevMirror })

	var httpCalls atomic.Int32
	client := &http.Client{
		Transport: delistRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			if strings.HasPrefix(req.URL.Path, "/search/repositories") {
				body := `{"items":[` +
					`{"full_name":"BadOwner/Broken-Plugin","description":"bad","stargazers_count":99,"topics":["zteplus-plugin"],"html_url":"https://github.com/BadOwner/Broken-Plugin"},` +
					`{"full_name":"GoodOwner/Good-Plugin","description":"good","stargazers_count":10,"topics":["zteplus-plugin"],"html_url":"https://github.com/GoodOwner/Good-Plugin"}` +
					`]}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewBufferString(body)),
				}, nil
			}
			t.Errorf("unexpected outbound market request to %s", req.URL.String())
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
	}

	be := &delistTestBackend{
		client: client,
		targets: []rpkghost.UpdateTarget{
			{ID: "broken", Repo: "BadOwner/Broken-Plugin", Version: "1.0.0"},
		},
	}
	srv := &Server{be: be}

	// Pre-populate search cache with the soon-to-be-delisted repo to verify cache-side filtering too.
	srv.marketCache.putSearch(marketSearchCacheKey(marketQuery{Query: "cached"}), []marketRepo{
		{Name: "BadOwner/Broken-Plugin", Summary: "bad"},
	})
	// Pre-populate release cache to ensure direct lookup still blocks with 410.
	srv.marketCache.putRelease("BadOwner/Broken-Plugin", marketRelease{
		Tag:    "v1.0.0",
		Assets: []marketAsset{{ID: 42, Name: "broken-arm64.rpkg", Size: 1024, State: "uploaded"}},
	})

	withDelistedForTest(t, "badowner/broken-plugin")

	// 1. Cached search containing only delisted repo returns empty JSON array [] (not null) with 0 outbound HTTP calls.
	rec := httptest.NewRecorder()
	srv.handleMarket(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"cached"}`)))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("cached search filtered = %d %q, want 200 []", rec.Code, rec.Body.String())
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("cached search triggered %d HTTP calls", httpCalls.Load())
	}

	// 2. Live search filters out delisted repo and keeps valid repos.
	rec = httptest.NewRecorder()
	srv.handleMarket(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"demo"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("live search status = %d %s", rec.Code, rec.Body.String())
	}
	var repos []marketRepo
	if err := json.Unmarshal(rec.Body.Bytes(), &repos); err != nil {
		t.Fatalf("decode search repos: %v", err)
	}
	if len(repos) != 1 || repos[0].Name != "GoodOwner/Good-Plugin" {
		t.Fatalf("unexpected filtered repos: %+v", repos)
	}

	// 3. Direct release lookup, internal install, and USB install all return 410 market_delisted with ZERO extra HTTP or install calls.
	callsBefore := httpCalls.Load()
	for _, payload := range []string{
		`{"repo":"BadOwner/Broken-Plugin"}`,
		`{"repo":"badowner/broken-plugin","package":42,"install":true}`,
		`{"repo":"BADOWNER/BROKEN-PLUGIN","package":42,"install":true,"storage":"usb"}`,
	} {
		rec = httptest.NewRecorder()
		srv.handleMarket(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload)))
		if rec.Code != http.StatusGone {
			t.Fatalf("payload %s: status=%d want 410 (%s)", payload, rec.Code, rec.Body.String())
		}
		var errBody map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["error"] != marketDelistedCode {
			t.Fatalf("payload %s: body=%q want error=%s", payload, rec.Body.String(), marketDelistedCode)
		}
	}
	if httpCalls.Load() != callsBefore {
		t.Fatalf("delisted direct requests made %d outbound HTTP calls", httpCalls.Load()-callsBefore)
	}
	if be.installCalls.Load() != 0 {
		t.Fatalf("delisted install invoked RPKGInstall %d times", be.installCalls.Load())
	}

	// 4. serveMarketWithBackend directly also blocks delisted repos.
	if err := serveMarketWithBackend(context.Background(), httptest.NewRecorder(), client, marketQuery{Repo: "BadOwner/Broken-Plugin"}, be, nil, unknownMarketHost(), nil, &srv.marketCache, nil); err != errMarketDelisted {
		t.Fatalf("serveMarketWithBackend err = %v, want errMarketDelisted", err)
	}

	// 5. Market update checks (background auto-update + on-demand check endpoint) skip delisted repos with 0 HTTP calls.
	if st, latest := srv.checkReleaseDetailedWithSeq(context.Background(), client, be, be.targets[0], true, 1); st != "delisted" || latest != "" {
		t.Fatalf("background checkReleaseDetailedWithSeq = (%q, %q), want (delisted, \"\")", st, latest)
	}
	rec = httptest.NewRecorder()
	srv.handleRPKGCheckUpdates(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/check-updates", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleRPKGCheckUpdates status = %d %s", rec.Code, rec.Body.String())
	}
	var chk pluginUpdateCheckResp
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil {
		t.Fatalf("decode check-updates: %v", err)
	}
	if chk.Checked != 1 || chk.Available != 0 || chk.Failed != 0 || len(chk.Items) != 1 || chk.Items[0].Status != "delisted" {
		t.Fatalf("unexpected check-updates response: %+v", chk)
	}
	if be.recordedStatus["broken"] != "delisted" || be.autoCalls.Load() != 0 || httpCalls.Load() != callsBefore {
		t.Fatalf("unexpected update side effects: status=%+v auto=%d http=%d", be.recordedStatus, be.autoCalls.Load(), httpCalls.Load()-callsBefore)
	}
}
