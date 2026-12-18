package ztecfg

// CandidateKeys returns every key/iv pair this build knows about, in profile
// order (deduplicated). These are public, model-wide format constants published
// upstream (mkst/zte-config-utility) — not device credentials.
func CandidateKeys() []KeyPair {
	var out []KeyPair
	seen := make(map[KeyPair]struct{})
	for _, p := range DefaultProfiles() {
		for _, kp := range p.Keys {
			if _, ok := seen[kp]; ok {
				continue
			}
			seen[kp] = struct{}{}
			out = append(out, kp)
		}
	}
	return out
}
