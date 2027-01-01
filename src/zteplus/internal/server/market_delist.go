package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

//go:embed assets/market-delisted.json
var embeddedMarketDelistedJSON []byte

const (
	marketDelistMaxBytes   = 8 << 10
	marketDelistMaxEntries = 128
	marketOfficialOwner    = "miohalationm"
	marketDelistedCode     = "market_delisted"
)

var errMarketDelisted = errors.New("该仓库已从插件市场下架，已安装的插件不受影响。")

type marketDelistFile struct {
	Version int      `json:"v"`
	Repos   []string `json:"repos"`
}

var (
	marketDelistMu sync.RWMutex
	marketDelisted = mustLoadMarketDelisted(embeddedMarketDelistedJSON)
)

func mustLoadMarketDelisted(raw []byte) map[string]struct{} {
	set, err := parseMarketDelist(raw)
	if err != nil {
		panic("server: invalid assets/market-delisted.json: " + err.Error())
	}
	return set
}

func isOfficialMarketOwner(repo string) bool {
	owner, _, ok := strings.Cut(strings.TrimSpace(repo), "/")
	return ok && strings.EqualFold(owner, marketOfficialOwner)
}

func parseMarketDelist(raw []byte) (map[string]struct{}, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty delist manifest")
	}
	if len(raw) > marketDelistMaxBytes {
		return nil, fmt.Errorf("delist manifest exceeds %d bytes", marketDelistMaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc marketDelistFile
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON content")
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("unsupported delist manifest version %d", doc.Version)
	}
	if doc.Repos == nil {
		return nil, errors.New("repos list must be an array")
	}
	if len(doc.Repos) > marketDelistMaxEntries {
		return nil, fmt.Errorf("delist manifest exceeds %d entries", marketDelistMaxEntries)
	}
	out := make(map[string]struct{}, len(doc.Repos))
	for _, entry := range doc.Repos {
		if entry != strings.TrimSpace(entry) || !validRepo(entry) {
			return nil, fmt.Errorf("invalid delisted repo %q", entry)
		}
		if isOfficialMarketOwner(entry) {
			return nil, fmt.Errorf("official repo %q cannot be delisted", entry)
		}
		key := strings.ToLower(entry)
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate delisted repo %q", entry)
		}
		out[key] = struct{}{}
	}
	return out, nil
}

// marketRepoDelisted reports whether repo is exact-matched in the embedded
// marketplace delisting manifest (case-insensitive, with official owner
// always exempt). Scope is strictly marketplace discovery, direct release
// lookup, market install, and market update checks—never local .rpkg import
// or installed plugin lifecycle.
func marketRepoDelisted(repo string) bool {
	repo = strings.TrimSpace(repo)
	if !validRepo(repo) || isOfficialMarketOwner(repo) {
		return false
	}
	marketDelistMu.RLock()
	_, ok := marketDelisted[strings.ToLower(repo)]
	marketDelistMu.RUnlock()
	return ok
}

func filterMarketRepos(rows []marketRepo) []marketRepo {
	if len(rows) == 0 {
		return []marketRepo{}
	}
	out := make([]marketRepo, 0, len(rows))
	for _, r := range rows {
		if marketRepoDelisted(r.Name) {
			continue
		}
		out = append(out, r)
	}
	return out
}
