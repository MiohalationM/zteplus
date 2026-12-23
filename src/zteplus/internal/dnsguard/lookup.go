package dnsguard

import (
	"bufio"
	"io"
	"strings"
)

// WriteRules writes deterministic pre-sorted reversed-domain lines with section
// markers ("# zteplus-rev-v1") for optimal gzip compression and O(K) streaming
// merge on reload.
func (r *Import) WriteRules(dst io.Writer) error {
	w := bufio.NewWriterSize(dst, 32*1024)
	if _, err := w.WriteString(revFormatHeader + "\n"); err != nil {
		return err
	}
	writeList := func(fc *frontCodedList) error {
		if fc == nil || fc.count == 0 {
			return nil
		}
		var lineBuf [257]byte
		it := newFCIter(fc)
		for it.valid {
			k := it.key()
			copy(lineBuf[:len(k)], k)
			for i := 0; i < len(k); i++ {
				if lineBuf[i] == 0 {
					lineBuf[i] = '.'
				}
			}
			lineBuf[len(k)] = '\n'
			if _, err := w.Write(lineBuf[:len(k)+1]); err != nil {
				return err
			}
			it.next()
		}
		return nil
	}
	if r != nil && r.Block != nil {
		if err := writeList(&r.Block.suffix); err != nil {
			return err
		}
		if r.Block.exact.count > 0 {
			if _, err := w.WriteString(revExactMarker + "\n"); err != nil {
				return err
			}
			if err := writeList(&r.Block.exact); err != nil {
				return err
			}
		}
	}
	if r != nil && r.Allow != nil {
		if r.Allow.suffix.count > 0 {
			if _, err := w.WriteString(revAllowMarker + "\n"); err != nil {
				return err
			}
			if err := writeList(&r.Allow.suffix); err != nil {
				return err
			}
		}
		if r.Allow.exact.count > 0 {
			if _, err := w.WriteString(revAllowExMarker + "\n"); err != nil {
				return err
			}
			if err := writeList(&r.Allow.exact); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}

// ReadRules merges one normalized list (either new "# zteplus-rev-v1" or legacy
// v1 format) into r while enforcing MaxImportDomains. The second argument is a
// legacy slot index kept for backward compatibility; use ReadRulesLimit for an
// explicit hardware-tier rule cap.
func (r *Import) ReadRules(src io.Reader, _ int) error {
	return r.ReadRulesLimit(src, MaxImportDomains)
}

// ReadRulesLimit merges one normalized list into r while enforcing maxDomains
// (defaulting to MaxImportDomains when <= 0).
func (r *Import) ReadRulesLimit(src io.Reader, maxDomains int) error {
	if maxDomains <= 0 {
		maxDomains = MaxImportDomains
	}
	b := NewImportBuilder(maxDomains)
	if err := b.AddImport(r); err != nil {
		return err
	}
	if err := b.AddNormalized(src); err != nil {
		return err
	}
	merged, err := b.Build()
	if err != nil {
		return err
	}
	r.Block = merged.Block
	r.Allow = merged.Allow
	return nil
}

// Merge combines src into r via zero-alloc sorted iterator merging.
func (r *Import) Merge(src *Import, _ int) {
	if r == nil || src == nil {
		return
	}
	b := NewImportBuilder(0)
	_ = b.AddImport(r)
	_ = b.AddImport(src)
	if merged, err := b.Build(); err == nil {
		r.Block = merged.Block
		r.Allow = merged.Allow
	}
}

// Diff computes the exact number of rules added and removed relative to the
// currently active imported set using a zero-allocation two-pointer merge scan.
func (s *Server) Diff(next *Import) (added, removed int) {
	s.mu.RLock()
	prev := s.imported
	s.mu.RUnlock()
	added = next.TotalLen()
	if prev == nil {
		return added, 0
	}
	removed = prev.TotalLen()
	if next == nil {
		return 0, removed
	}
	common := 0
	if prev.Block != nil && next.Block != nil {
		common += countCommonFC(&prev.Block.suffix, &next.Block.suffix)
		common += countCommonFC(&prev.Block.exact, &next.Block.exact)
	}
	if prev.Allow != nil && next.Allow != nil {
		common += countCommonFC(&prev.Allow.suffix, &next.Allow.suffix)
		common += countCommonFC(&prev.Allow.exact, &next.Allow.exact)
	}
	return added - common, removed - common
}

// Lookup evaluates the DNS policy for name. Compact imported sets intentionally
// omit per-domain slot bitmasks to stay zero-pointer and support arbitrary slot
// counts; callers resolve per-slot attribution on demand via MatchNormalizedRules.
func (s *Server) Lookup(name string) (string, string, []int) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, action, reason := s.decide(norm)
	return action, reason, nil
}
