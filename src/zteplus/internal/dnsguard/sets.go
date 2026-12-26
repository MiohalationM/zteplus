package dnsguard

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// DomainSet matches a domain and all of its subdomains in O(labels).
type DomainSet struct {
	exact  map[string]uint8
	suffix map[string]uint8
}

// NewDomainSet returns an empty set.
func NewDomainSet() *DomainSet {
	return &DomainSet{exact: map[string]uint8{}, suffix: map[string]uint8{}}
}

// NormalizeDomain lowercases, strips adblock/hosts decorations and validates
// the result.  "*." and "+." prefixes are accepted as suffix entries.
func NormalizeDomain(raw string) (string, error) {
	if strings.ContainsAny(strings.TrimSpace(raw), " \t\r\n") {
		return "", fmt.Errorf("dnsguard: invalid domain %q", raw)
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "||") {
		if !strings.HasSuffix(s, "^") {
			return "", errors.New("expected ||domain^")
		}
		s = strings.TrimPrefix(s, "||")
		s = strings.TrimSuffix(s, "^")
	}
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, "+.")
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("dnsguard: invalid domain %q", raw)
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("dnsguard: invalid domain %q", raw)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("dnsguard: invalid domain %q", raw)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("dnsguard: invalid domain %q", raw)
		}
	}
	return s, nil
}

// NormalizeDomains validates a whole manual edit and removes duplicate
// spellings before either the real or simulated backend changes any rule.
func NormalizeDomains(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, errors.New("domain or domains required")
	}
	out := make([]string, 0, len(domains))
	seen := make(map[string]bool, len(domains))
	for _, raw := range domains {
		d, err := NormalizeDomain(raw)
		if err != nil {
			return nil, err
		}
		if !seen[d] {
			out = append(out, d)
			seen[d] = true
		}
	}
	return out, nil
}

// Add inserts d as a suffix (parent and all subdomains).
func (s *DomainSet) Add(d string) error {
	n, err := NormalizeDomain(d)
	if err != nil {
		return err
	}
	s.suffix[n] = 1
	return nil
}

// Remove deletes d from both exact and suffix sets.
func (s *DomainSet) Remove(d string) {
	n, err := NormalizeDomain(d)
	if err != nil {
		return
	}
	delete(s.exact, n)
	delete(s.suffix, n)
}

// Has reports whether name or a parent is in the set.
func (s *DomainSet) Has(name string) bool {
	return s.hasNormalized(strings.TrimSuffix(strings.ToLower(name), "."))
}

func (s *DomainSet) hasNormalized(name string) bool {
	if name == "" || s.Len() == 0 {
		return false
	}
	if _, ok := s.exact[name]; ok {
		return true
	}
	cur := name
	for {
		if _, ok := s.suffix[cur]; ok {
			return true
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 {
			break
		}
		cur = cur[i+1:]
	}
	return false
}

// Len returns the number of distinct entries.
func (s *DomainSet) Len() int { return len(s.exact) + len(s.suffix) }

// AddLine parses a hosts/adblock/text line.  It returns false for comments and
// unsupported syntax.
func (s *DomainSet) AddLine(line string) bool {
	return addRule(s, nil, strings.TrimSpace(line))
}

// Import holds immutable, zero-pointer compact block and allow domain sets.
type Import struct {
	Block, Allow *CompactSet
	Skipped      int
}

// BlockLen returns the number of deduplicated block rules.
func (r *Import) BlockLen() int {
	if r == nil || r.Block == nil {
		return 0
	}
	return r.Block.Len()
}

// AllowLen returns the number of deduplicated exception/allow rules.
func (r *Import) AllowLen() int {
	if r == nil || r.Allow == nil {
		return 0
	}
	return r.Allow.Len()
}

// TotalLen returns the combined number of block and allow rules.
func (r *Import) TotalLen() int {
	return r.BlockLen() + r.AllowLen()
}

// DataBytes returns the live backing-slice memory footprint of the compact sets.
func (r *Import) DataBytes() int {
	if r == nil {
		return 0
	}
	return r.Block.DataBytes() + r.Allow.DataBytes()
}

// ParseImport builds immutable compact sets outside the DNS lock. Only
// whole-domain ABP rules are expressible here. A hosts entry is an exact match.
func ParseImport(text string) (*Import, error) {
	return ParseImportReader(strings.NewReader(text))
}

// ParseImportReader streams a raw text filter list into an immutable compact
// *Import without allocating a map[string] or buffering the full raw input.
func ParseImportReader(r io.Reader) (*Import, error) {
	return ParseImportReaderLimit(r, MaxImportDomains)
}

// ParseImportReaderLimit is ParseImportReader with an explicit rule ceiling
// (e.g. hardware-tier adaptive budgets on 1 GiB+ Pro routers).
func ParseImportReaderLimit(r io.Reader, maxDomains int) (*Import, error) {
	if maxDomains <= 0 {
		maxDomains = MaxImportDomains
	}
	b := NewImportBuilder(maxDomains)
	b.singleErr = true
	if _, _, _, err := b.AddRaw(r); err != nil {
		return nil, err
	}
	return b.Build()
}

func addRule(block, allow *DomainSet, line string) bool {
	if len(line) > 1024 || strings.ContainsAny(line, "/$?=,~%") {
		return false
	}
	dest := block
	exact := false
	if strings.HasPrefix(line, "@@") {
		if allow == nil || !strings.HasPrefix(line, "@@||") {
			return false
		}
		line = line[2:]
		dest = allow
	}
	if strings.ContainsAny(line, " \t") {
		content, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(content)
		if len(fields) != 2 || (fields[0] != "0.0.0.0" && fields[0] != "127.0.0.1" && fields[0] != "::" && fields[0] != "::1") {
			return false
		}
		line = fields[1]
		exact = true
	}
	if strings.ContainsAny(line, "*+_") || strings.HasPrefix(line, ".") || (exact && strings.Contains(line, "|")) {
		return false
	}
	name, err := NormalizeDomain(line)
	if err != nil || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	// A substring key would retain the entire import, including skipped rules.
	keys := dest.suffix
	if exact {
		keys = dest.exact
	}
	if _, exists := keys[name]; !exists {
		keys[strings.Clone(name)] = 1
	}
	return true
}

// LoadFile loads a plain text list.  ".mrs" is proprietary binary; when a
// sibling "<name>.txt" exists it is used, otherwise a clear error is returned.
func (s *DomainSet) LoadFile(path string) error {
	if strings.HasSuffix(strings.ToLower(path), ".mrs") {
		txt := strings.TrimSuffix(path, filepath.Ext(path)) + ".txt"
		if _, err := os.Stat(txt); err != nil {
			return fmt.Errorf("dnsguard: .mrs is not decoded in-place; provide %s", txt)
		}
		path = txt
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lines := 0
	for sc.Scan() {
		lines++
		if lines > 2_000_000 {
			return errors.New("dnsguard: list has more than 2,000,000 lines")
		}
		s.AddLine(sc.Text())
		if s.Len() > MaxImportDomains {
			return fmt.Errorf("dnsguard: list exceeds %d domains", MaxImportDomains)
		}
	}
	return sc.Err()
}
