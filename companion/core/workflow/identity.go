package workflow

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// Bind each backup separately, without putting a serial or SSH key in JSON.
func binding(digest, kind, value string) string {
	value = strings.TrimSpace(value)
	if digest == "" || value == "" || strings.ContainsAny(value, "*?") || strings.EqualFold(value, "unknown") || strings.Trim(value, "0Xx- ") == "" || len(value) < 6 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("zteplus-backup-v1\x00"+digest+"\x00"+kind+"\x00"+value)))
}
func hostFP(tr Transport) string {
	if t, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
		return strings.TrimSpace(t.HostKeyFingerprint())
	}
	return ""
}
func (m Manifest) MatchesDevice(serial, fp string) bool {
	var digest string
	for _, f := range m.Files {
		if f.Path == "config.bin" {
			digest = f.SHA256
		}
	}
	matched := false
	for _, v := range []struct{ want, got string }{{m.WebBinding, binding(digest, "web", serial)}, {m.SSHBinding, binding(digest, "ssh", fp)}} {
		if v.want == "" || v.got == "" {
			continue
		}
		if v.want != v.got {
			return false
		}
		matched = true
	}
	return matched
}
func (m Manifest) MatchesInspection(ins *InspectResult) bool {
	if ins == nil || ins.SSH.HostKeyChanged {
		return false
	}
	var serial, fp string
	if ins.WebOK {
		serial = ins.Serial
	}
	if ins.SSH.Authenticated {
		fp = ins.SSH.HostKeyFingerprint
	}
	return m.MatchesDevice(serial, fp)
}
