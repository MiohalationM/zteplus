package server

import (
	"context"
	"net/http"
	"time"

	"zteplus/internal/stocktune"
)

// Check is one bounded network-doctor probe result.
type Check struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Status     string `json:"status"` // ok | warn | fail
	Summary    string `json:"summary"`
	Detail     string `json:"detail,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
}

// DoctorReport is the POST /api/v1/system/doctor response.
type DoctorReport struct {
	CheckedAt  string  `json:"checked_at"`
	Overall    string  `json:"overall"` // ok | warn | fail
	DurationMS int64   `json:"duration_ms"`
	Checks     []Check `json:"checks"`
}

// DoctorRequest is the optional POST body; diagnostics reuse it to skip the
// doctor probe run.
type DoctorRequest struct {
	IncludeDoctor *bool `json:"include_doctor,omitempty"`
}

// DiagnosticsBundle is the POST /api/v1/system/diagnostics/export response.
// Content is a pretty-printed, strictly allowlisted JSON report.
type DiagnosticsBundle struct {
	Filename       string   `json:"filename"`
	GeneratedAt    string   `json:"generated_at"`
	SizeBytes      int      `json:"size_bytes"`
	RedactedFields []string `json:"redacted_fields"`
	Content        string   `json:"content"`
}

func (s *Server) handleClockSync(w http.ResponseWriter, r *http.Request) {
	clock, err := s.be.SyncClock(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "clock_sync_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, clock)
}

// Use a positive projection for the UI. Never serialize the full Wi-Fi report.
func (s *Server) handleNetworkSummary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	n, err := s.be.InspectStockNetwork(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "暂时无法读取本机网络状态")
		return
	}
	var q []stocktune.BandQuality
	if wifi, err := s.be.InspectStockWiFi(ctx); err == nil && ctx.Err() == nil {
		q = wifi.Quality()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		stocktune.NetworkSummary
		Quality []stocktune.BandQuality `json:"band_quality,omitempty"`
	}{n, q})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	report, err := s.be.Doctor(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "doctor_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	req := DoctorRequest{}
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &req, 8*1024) {
			return
		}
	}
	includeDoctor := req.IncludeDoctor == nil || *req.IncludeDoctor
	bundle, err := s.be.ExportDiagnostics(r.Context(), includeDoctor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "diagnostics_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}
