package ztecfg

// CandidateKeys returns every key/iv pair this build knows about, in profile
// order. These are public, model-wide format constants published upstream
// (mkst/zte-config-utility) — not device credentials.
func CandidateKeys() []KeyPair {
	var out []KeyPair
	for _, p := range DefaultProfiles() {
		out = append(out, p.Keys...)
	}
	return out
}
