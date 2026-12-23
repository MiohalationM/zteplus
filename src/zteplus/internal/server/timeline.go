package server

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"zteplus/internal/timeline"
)

type timelineBackend interface {
	TimelinePage(limit int, cursor string) (timeline.Page, error)
	TimelineExport() timeline.Archive
}

// Keep the read tool on the host's fixed event vocabulary. It never needs
// raw archive bytes, author data, approvals or the full digest chain.
type timelineReadPage struct {
	timeline.Range
	Source  string          `json:"source"`
	Scanned int             `json:"scanned"`
	Events  []timeline.Body `json:"events"`
	Next    string          `json:"next_cursor,omitempty"`
}

func timelineReadView(p timeline.Page, needle string) timelineReadPage {
	v := timelineReadPage{Range: p.Range, Source: "timeline", Scanned: len(p.Events), Events: make([]timeline.Body, 0, len(p.Events)), Next: p.NextCursor}
	for _, e := range p.Events {
		if needle == "" || strings.Contains(e.Kind, needle) || strings.Contains(e.Result, needle) {
			v.Events = append(v.Events, e.Body)
		}
	}
	return v
}

func (s *Server) registerTimeline(mux *http.ServeMux) {
	for _, path := range []string{"/api/v1/timeline", "/api/v1/timeline/export"} {
		mux.HandleFunc(path, s.authRead(s.handleTimeline))
	}
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "read-only timeline")
		return
	}
	be, ok := s.be.(timelineBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "timeline_unavailable", "timeline unavailable")
		return
	}
	badQuery := func() {
		writeError(w, http.StatusBadRequest, "invalid_timeline_query", "invalid timeline query")
	}
	if r.URL.Path == "/api/v1/timeline/export" {
		if r.URL.RawQuery != "" {
			badQuery()
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="zteplus-timeline.json"`)
		writeJSON(w, http.StatusOK, be.TimelineExport())
		return
	}
	if len(r.URL.RawQuery) > 256 {
		badQuery()
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		badQuery()
		return
	}
	limit := timeline.DefaultLimit
	for k, v := range q {
		if len(v) != 1 || v[0] == "" {
			badQuery()
			return
		}
		switch k {
		case "cursor":
		case "limit":
			limit, err = strconv.Atoi(v[0])
			if err != nil || limit < 1 || limit > timeline.MaxLimit || strconv.Itoa(limit) != v[0] {
				badQuery()
				return
			}
		default:
			badQuery()
			return
		}
	}
	page, err := be.TimelinePage(limit, q.Get("cursor"))
	if errors.Is(err, timeline.ErrQuery) {
		badQuery()
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "timeline_unavailable", "timeline unavailable")
		return
	}
	writeJSON(w, http.StatusOK, page)
}
