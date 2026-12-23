package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
)

type historyBackend struct {
	Backend
	dns *dnsguard.Server
}

func (b historyBackend) AdblockLogs(n int) []dnsguard.LogEntry { return b.dns.Entries(n) }
func (b historyBackend) ClearAdblockLogs()                     { b.dns.ClearLogs() }

func TestDeviceDNSLogProjection(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	dns := dnsguard.New(dnsguard.Config{Now: func() time.Time { return now }, Blacklist: []string{"ads.example"}})
	s := &Server{be: historyBackend{dns: dns}}
	const first = "02:00:00:00:00:01"
	const second = "02:00:00:00:00:02"
	const ip = "192.0.2.5"
	query := []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x00\x00\x01\x00\x01")
	for _, mac := range []string{first, first, second, second} {
		now = now.Add(20 * time.Second)
		dns.ObserveDevices([]model.Device{{IP: ip, MAC: mac, Online: true}}, now.Add(-time.Second))
		dns.Process(query, ip, "udp")
	}
	type row struct {
		MAC    string                `json:"device_mac"`
		Policy *dnsguard.QueryPolicy `json:"policy"`
	}
	read := func(params string, status int) []row {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleAdblockLogs(w, httptest.NewRequest(http.MethodGet, "/api/v1/adblock/logs?"+params, nil))
		if w.Code != status {
			t.Fatalf("status %d for %q", w.Code, params)
		}
		var data struct{ Entries []row }
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data.Entries
	}
	all := read("", 200)
	if len(all) != 4 || all[0].MAC != first || all[1].MAC != "" || all[2].MAC != second || all[3].MAC != "" || all[0].Policy != nil {
		t.Fatal("invalid global attribution", all)
	}
	for _, mac := range []string{first, second} {
		rows := read("limit=1&action=blacklisted&device="+mac, 200)
		if len(rows) != 1 || rows[0].MAC != mac || rows[0].Policy == nil || rows[0].Policy.Reason != "user blacklist" {
			t.Fatal("device history escaped filter or missed prior rows", rows)
		}
	}
	if rows := read("device="+first+"&action=allowed", 200); rows == nil || len(rows) != 0 {
		t.Fatal("combined filters must return an empty array")
	}
	read("device=192.0.2.5", 400)
	read("device=", 400)
	read("device="+first+"&device="+second, 400)
	read("device=%zz", 400)
	for _, query := range []string{"?device=" + first, "?action=blacklisted", "?device=%zz", "?limit=1"} {
		w := httptest.NewRecorder()
		s.handleAdblockLogsClear(w, httptest.NewRequest(http.MethodDelete, "/api/v1/adblock/logs"+query, nil))
		if w.Code != 400 || len(dns.Entries(10)) != 4 {
			t.Fatal("filtered clear changed global history")
		}
	}
	w := httptest.NewRecorder()
	s.handleAdblockLogsClear(w, httptest.NewRequest(http.MethodDelete, "/api/v1/adblock/logs", nil))
	if w.Code != 200 || len(dns.Entries(10)) != 0 {
		t.Fatal("global clear failed")
	}
}
