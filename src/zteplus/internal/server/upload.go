package server

import (
	"fmt"
	"io"
	"os"

	"zteplus/internal/stewards"
)

// haActionRequest is the wire form of POST /api/v1/ha/action.
type haActionRequest struct {
	Action  string `json:"action"`
	MAC     string `json:"mac,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

func (a haActionRequest) toSteward() stewards.HAAction {
	return stewards.HAAction{Action: a.Action, MAC: a.MAC, Mode: a.Mode, Minutes: a.Minutes}
}

// tempFile copies an upload to a size-limited temporary file.
func (s *Server) tempFile(src io.Reader, maxBytes int64) (string, error) {
	f, err := os.CreateTemp("", "zteplus-upload-*.cpk")
	if err != nil {
		return "", err
	}
	name := f.Name()
	lw := io.LimitReader(src, maxBytes+1)
	n, err := io.Copy(f, lw)
	cerr := f.Close()
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if cerr != nil {
		_ = os.Remove(name)
		return "", cerr
	}
	if n > maxBytes {
		_ = os.Remove(name)
		return "", fmt.Errorf("upload exceeds %d bytes", maxBytes)
	}
	return name, nil
}

func cleanupTemp(path string) { _ = os.Remove(path) }
