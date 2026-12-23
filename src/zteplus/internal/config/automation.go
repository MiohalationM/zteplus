package config

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// AutomationRules avoids cloning unrelated lists on every timer tick.
func (s *Store) AutomationRules() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.cfg.Automation)
}

type Rule struct {
	Trigger string `json:"trigger"`
	Action  string `json:"action"`
	At      string `json:"at,omitempty"`
	// Never accepted by Config.Validate. A live subscription cannot be restored.
	Target string `json:"target,omitempty"`
}

func ValidateRules(rules []Rule, live bool) error {
	bad := errors.New("自动化规则无效、重复或超过 16 条")
	if len(rules) > 16 {
		return bad
	}
	for n, r := range rules {
		if slices.Contains(rules[:n], r) {
			return bad
		}
		switch r.Trigger {
		case "daily":
			t, err := time.Parse("15:04", r.At)
			if err != nil || t.Format("15:04") != r.At {
				return bad
			}
		case "startup", "dns_down", "dns_recovered", "dns_switch", "plugin_exit", "cpu_high", "memory_low", "plugin_low_space", "snapshot_restore":
			if r.At != "" {
				return bad
			}
		default:
			return bad
		}
		switch r.Action {
		case "alert", "sample":
			if r.Target != "" {
				return bad
			}
		case "deliver":
			if !live || r.Trigger == "startup" || !isValidDeliverTarget(r.Target) {
				return bad
			}
		default:
			return bad
		}
	}
	return nil
}

func isValidDeliverTarget(target string) bool {
	if id, ok := strings.CutPrefix(target, "plugin:"); ok {
		return isValidPluginID(id)
	}
	return isLowerHex32(target)
}

func isValidPluginID(id string) bool {
	if len(id) < 2 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if i == 0 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && ch != '-' {
			return false
		}
	}
	return true
}

func isLowerHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}
