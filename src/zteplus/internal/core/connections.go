package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ConnectionFilter narrows active core connections for diagnostics.
type ConnectionFilter struct {
	ClientIP      string
	HostContains  string
	RuleContains  string
	ChainContains string
	Limit         int // default 50, max 200
}

// ConnectionSummary is a compact view of one active core connection.
type ConnectionSummary struct {
	ID          string   `json:"id"`
	Network     string   `json:"network"`
	Type        string   `json:"type,omitempty"`
	Inbound     string   `json:"inbound,omitempty"`
	SourceIP    string   `json:"source_ip"`
	SourcePort  string   `json:"source_port,omitempty"`
	DestIP      string   `json:"dest_ip,omitempty"`
	DestPort    string   `json:"dest_port,omitempty"`
	Host        string   `json:"host,omitempty"`
	SniffHost   string   `json:"sniff_host,omitempty"`
	DNSMode     string   `json:"dns_mode,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	RulePayload string   `json:"rule_payload,omitempty"`
	Chains      []string `json:"chains,omitempty"`
	Upload      uint64   `json:"upload"`
	Download    uint64   `json:"download"`
	Start       string   `json:"start,omitempty"`
}

// ConnectionsSnapshot is a filtered summary of GET /connections including totals.
type ConnectionsSnapshot struct {
	UploadTotal   uint64              `json:"upload_total"`
	DownloadTotal uint64              `json:"download_total"`
	MemoryBytes   uint64              `json:"memory_bytes"`
	TotalCount    int                 `json:"total_count"`
	MatchedCount  int                 `json:"matched_count"`
	Truncated     bool                `json:"truncated"`
	Connections   []ConnectionSummary `json:"connections"`
}

// Stream one connection at a time so a busy router never has to buffer
// both a full controller response and the console's filtered response.
func (d *Driver) Connections(ctx context.Context, query string) ([]json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", d.APIBaseURL()+"/connections", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, controllerStatus(resp.StatusCode)
	}
	return filterConnections(io.LimitReader(resp.Body, 8<<20), query)
}

func filterConnections(r io.Reader, query string) ([]json.RawMessage, error) {
	dec := json.NewDecoder(r)
	invalid := errors.New("invalid connection data")
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	_, ipErr := netip.ParseAddr(query)
	result := make([]json.RawMessage, 0)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if key != "connections" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, err
			}
			continue
		}
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if token == nil {
			return result, nil
		}
		if token != json.Delim('[') {
			return nil, invalid
		}
		for dec.More() {
			var entry json.RawMessage
			if err := dec.Decode(&entry); err != nil {
				return nil, err
			}
			var item struct {
				Metadata struct{ SourceIP, Host string }
			}
			if err := json.Unmarshal(entry, &item); err != nil {
				return nil, err
			}
			host := strings.TrimSuffix(strings.ToLower(item.Metadata.Host), ".")
			match := host == query || strings.HasSuffix(host, "."+query)
			if ipErr == nil {
				match = item.Metadata.SourceIP == query
			}
			if match {
				result = append(result, entry)
				if len(result) == 50 {
					return result, nil
				}
			}
		}
		if token, err := dec.Token(); err != nil || token != json.Delim(']') {
			return nil, invalid
		}
		return result, nil
	}
	return nil, invalid
}

// flexString accepts either a JSON string or JSON number (e.g. sourcePort/destinationPort).
type flexString string

func (s *flexString) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || string(b) == "null" {
		*s = ""
		return nil
	}
	if b[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		*s = flexString(str)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(b, &num); err == nil {
		*s = flexString(num.String())
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		*s = flexString(strconv.FormatInt(n, 10))
		return nil
	}
	return errors.New("core: invalid string/number field")
}

// ConnectionsSnapshot streams GET /connections and returns totals plus up to
// f.Limit (default 50, max 200) matching connections without buffering the full
// controller payload in RAM.
func (d *Driver) ConnectionsSnapshot(ctx context.Context, f ConnectionFilter) (ConnectionsSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.APIBaseURL()+"/connections", nil)
	if err != nil {
		return ConnectionsSnapshot{}, err
	}
	if d.cfg.APISecret != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	}
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return ConnectionsSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ConnectionsSnapshot{}, controllerStatus(resp.StatusCode)
	}
	return streamConnectionsSnapshot(io.LimitReader(resp.Body, 8<<20), f)
}

func streamConnectionsSnapshot(r io.Reader, f ConnectionFilter) (ConnectionsSnapshot, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	clientRaw := strings.TrimSpace(f.ClientIP)
	clientAddr, clientIPOK := netip.ParseAddr(clientRaw)
	hostNeedle := strings.ToLower(strings.TrimSpace(f.HostContains))
	ruleNeedle := strings.ToLower(strings.TrimSpace(f.RuleContains))
	chainNeedle := strings.ToLower(strings.TrimSpace(f.ChainContains))

	snap := ConnectionsSnapshot{
		Connections: make([]ConnectionSummary, 0),
	}
	dec := json.NewDecoder(r)
	invalid := errors.New("invalid connection data")
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ConnectionsSnapshot{}, invalid
	}
	sawConnections := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return ConnectionsSnapshot{}, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return ConnectionsSnapshot{}, invalid
		}
		switch key {
		case "uploadTotal":
			if err := dec.Decode(&snap.UploadTotal); err != nil {
				return ConnectionsSnapshot{}, err
			}
		case "downloadTotal":
			if err := dec.Decode(&snap.DownloadTotal); err != nil {
				return ConnectionsSnapshot{}, err
			}
		case "memory":
			if err := dec.Decode(&snap.MemoryBytes); err != nil {
				return ConnectionsSnapshot{}, err
			}
		case "connections":
			sawConnections = true
			arrTok, err := dec.Token()
			if err != nil {
				return ConnectionsSnapshot{}, err
			}
			if arrTok == nil {
				continue
			}
			if arrTok != json.Delim('[') {
				return ConnectionsSnapshot{}, invalid
			}
			for dec.More() {
				var raw struct {
					ID          string   `json:"id"`
					Upload      uint64   `json:"upload"`
					Download    uint64   `json:"download"`
					Start       string   `json:"start"`
					Chains      []string `json:"chains"`
					Rule        string   `json:"rule"`
					RulePayload string   `json:"rulePayload"`
					Metadata    struct {
						Network         string     `json:"network"`
						Type            string     `json:"type"`
						Inbound         string     `json:"inbound"`
						InboundName     string     `json:"inboundName"`
						SourceIP        string     `json:"sourceIP"`
						SourcePort      flexString `json:"sourcePort"`
						DestinationIP   string     `json:"destinationIP"`
						DestinationPort flexString `json:"destinationPort"`
						Host            string     `json:"host"`
						SniffHost       string     `json:"sniffHost"`
						DNSMode         string     `json:"dnsMode"`
					} `json:"metadata"`
				}
				if err := dec.Decode(&raw); err != nil {
					return ConnectionsSnapshot{}, err
				}
				snap.TotalCount++
				inbound := raw.Metadata.Inbound
				if inbound == "" {
					inbound = raw.Metadata.InboundName
				}
				summary := ConnectionSummary{
					ID:          raw.ID,
					Network:     raw.Metadata.Network,
					Type:        raw.Metadata.Type,
					Inbound:     inbound,
					SourceIP:    raw.Metadata.SourceIP,
					SourcePort:  string(raw.Metadata.SourcePort),
					DestIP:      raw.Metadata.DestinationIP,
					DestPort:    string(raw.Metadata.DestinationPort),
					Host:        raw.Metadata.Host,
					SniffHost:   raw.Metadata.SniffHost,
					DNSMode:     raw.Metadata.DNSMode,
					Rule:        raw.Rule,
					RulePayload: raw.RulePayload,
					Chains:      raw.Chains,
					Upload:      raw.Upload,
					Download:    raw.Download,
					Start:       raw.Start,
				}
				if !matchConnection(summary, clientRaw, clientAddr, clientIPOK == nil, hostNeedle, ruleNeedle, chainNeedle) {
					continue
				}
				snap.MatchedCount++
				if len(snap.Connections) < limit {
					snap.Connections = append(snap.Connections, summary)
				} else {
					snap.Truncated = true
				}
			}
			if endTok, err := dec.Token(); err != nil || endTok != json.Delim(']') {
				return ConnectionsSnapshot{}, invalid
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return ConnectionsSnapshot{}, err
			}
		}
	}
	if endTok, err := dec.Token(); err != nil || endTok != json.Delim('}') {
		return ConnectionsSnapshot{}, invalid
	}
	if !sawConnections {
		return ConnectionsSnapshot{}, invalid
	}
	return snap, nil
}

func matchConnection(c ConnectionSummary, clientRaw string, clientAddr netip.Addr, hasClientAddr bool, hostNeedle, ruleNeedle, chainNeedle string) bool {
	if clientRaw != "" {
		if hasClientAddr {
			if src, err := netip.ParseAddr(c.SourceIP); err == nil {
				if src.Unmap() != clientAddr.Unmap() {
					return false
				}
			} else if !strings.EqualFold(c.SourceIP, clientRaw) {
				return false
			}
		} else if !strings.EqualFold(c.SourceIP, clientRaw) {
			return false
		}
	}
	if hostNeedle != "" {
		h := strings.ToLower(c.Host)
		sh := strings.ToLower(c.SniffHost)
		dip := strings.ToLower(c.DestIP)
		if !strings.Contains(h, hostNeedle) && !strings.Contains(sh, hostNeedle) && !strings.Contains(dip, hostNeedle) {
			return false
		}
	}
	if ruleNeedle != "" {
		r := strings.ToLower(c.Rule)
		rp := strings.ToLower(c.RulePayload)
		combined := r + "," + rp
		if !strings.Contains(r, ruleNeedle) && !strings.Contains(rp, ruleNeedle) && !strings.Contains(combined, ruleNeedle) {
			return false
		}
	}
	if chainNeedle != "" {
		matchedChain := false
		for _, ch := range c.Chains {
			if strings.Contains(strings.ToLower(ch), chainNeedle) {
				matchedChain = true
				break
			}
		}
		if !matchedChain {
			return false
		}
	}
	return true
}

// CloseConnection closes one active connection by ID, or closes all active
// connections when id is empty (DELETE /connections).
func (d *Driver) CloseConnection(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "." || id == ".." {
		return errors.New("core: invalid connection id")
	}
	path := "/connections"
	if id != "" {
		path = "/connections/" + url.PathEscape(id)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, d.APIBaseURL()+path, nil)
	if err != nil {
		return err
	}
	if d.cfg.APISecret != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	}
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return controllerStatus(resp.StatusCode)
	}
	return nil
}
