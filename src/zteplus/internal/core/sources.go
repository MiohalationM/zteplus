package core

import "strings"

// Fixed slots keep provider membership stable during hot reloads. Prefixes
// are applied by meow, including to names decoded from share links.
type Source struct {
	Kind, Provider, File, Prefix string
}

var Sources = [...]Source{
	{"proxy", "subscription", "sub.yaml", "[S1] "},
	{"proxy2", "subscription2", "sub2.yaml", "[S2] "},
	{"proxy3", "subscription3", "sub3.yaml", "[S3] "},
	{"fallback", "fallback", "fallback.yaml", "[S4] "},
}

func SourceIndex(kind string) int {
	for i, s := range Sources {
		if s.Kind == kind {
			return i
		}
	}
	return -1
}

func SplitNode(name string) (int, string) {
	for i, s := range Sources {
		if raw, ok := strings.CutPrefix(name, s.Prefix); ok {
			return i, raw
		}
	}
	return 0, name
}
