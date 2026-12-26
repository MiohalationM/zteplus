package stewards

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"zteplus/internal/model"
)

// HAState is the Home Assistant read model.
type HAState struct {
	Presence struct {
		Online bool     `json:"online"`
		MACs   []string `json:"macs"`
	} `json:"presence"`
	WAN       model.WANStatus     `json:"wan"`
	Mesh      *model.MeshTopology `json:"mesh,omitempty"`
	ProxyMode model.Mode          `json:"proxy_mode"`
	Adblock   model.AdblockStatus `json:"adblock"`
	Core      model.CoreStatus    `json:"core"`
	SafeMode  bool                `json:"safe_mode"`
	Devices   []model.Device      `json:"devices"`
	UpdatedAt string              `json:"updated_at"`
}

// HAAction is the Home Assistant action envelope.
type HAAction struct {
	Action  string `json:"action"`
	MAC     string `json:"mac,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

// ValidHAAction checks the action name and required fields.
func ValidHAAction(a HAAction) error {
	switch a.Action {
	case "wol":
		if strings.TrimSpace(a.MAC) == "" {
			return errors.New("ha: wol requires mac")
		}
	case "proxy_mode":
		if strings.TrimSpace(a.Mode) != string(model.ModeBypass) {
			return errors.New("ha: built-in proxy mode is disabled in this build (only bypass/direct)")
		}
	case "adblock_pause", "adblock_resume", "adblock_toggle", "state":
		// no extra fields
	default:
		return errors.New("ha: unsupported action")
	}
	return nil
}

// HAActionHandler is the narrow application callback used by the HTTP layer.
type HAActionHandler func(ctx context.Context, a HAAction) error

// AuthorizeBearer performs a constant-time comparison against the HA token.
// An empty configured token never authorises.
func AuthorizeBearer(r *http.Request, token string) bool {
	if token == "" || r == nil {
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}
