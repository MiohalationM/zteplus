package dnsguard

import (
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestMaxImportDomainsConstant(t *testing.T) {
	if MaxImportDomains != 800000 {
		t.Fatalf("MaxImportDomains = %d, want 800000", MaxImportDomains)
	}
}

func TestConfirmProbeDomain(t *testing.T) {
	if got := ConfirmProbeDomain("domestic"); got != "www.qq.com" {
		t.Fatalf("domestic confirm domain = %q, want www.qq.com", got)
	}
	if got := ConfirmProbeDomain(""); got != "www.qq.com" {
		t.Fatalf("default confirm domain = %q, want www.qq.com", got)
	}
	if got := ConfirmProbeDomain("overseas"); got != "one.one.one.one" {
		t.Fatalf("overseas confirm domain = %q, want one.one.one.one", got)
	}
	if ConfirmProbeDomain("domestic") == DefaultProbeDomain("domestic") {
		t.Fatal("domestic confirm domain must differ from default probe domain")
	}
	if ConfirmProbeDomain("overseas") == DefaultProbeDomain("overseas") {
		t.Fatal("overseas confirm domain must differ from default probe domain")
	}
}

// buildNaiveOracle parses lines using the legacy map-based DomainSet addRule
// semantics so every compact implementation can be cross-checked bit-for-bit.
func buildNaiveOracle(text string) (block, allow *DomainSet, skipped int) {
	block = NewDomainSet()
	allow = NewDomainSet()
	for line := range strings.SplitSeq(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '!' || line[0] == '#' || line[0] == '[' {
			continue
		}
		if !addRule(block, allow, line) {
			skipped++
		}
	}
	return block, allow, skipped
}

func TestCompactParityVsNaiveOracle(t *testing.T) {
	var sb strings.Builder
	// Handcrafted edge cases: '-' vs '.', parent pruning, exact hosts, allow overrides, skips.
	sb.WriteString("\ufeff! header comment\n")
	sb.WriteString("# hash comment\n")
	sb.WriteString("[Adblock Plus 2.0]\n")
	sb.WriteString("||ads.example.com^\n")
	sb.WriteString("||sub.ads.example.com^\n")      // pruned by parent ads.example.com
	sb.WriteString("||deep.sub.ads.example.com^\n") // pruned by parent ads.example.com
	sb.WriteString("||ads-cdn.example.com^\n")      // '-' < '.' edge case
	sb.WriteString("||ads.example-two.com^\n")      // '-' in SLD
	sb.WriteString("||exact-sub.only.org^\n")       // child suffix of exact-only parent
	sb.WriteString("0.0.0.0 only.org\n")            // exact-only parent
	sb.WriteString("127.0.0.1 host.example.net # trailing comment\n")
	sb.WriteString(":: ipv6.exact.test\n")
	sb.WriteString("::1 lo.exact.test\n")
	sb.WriteString("0.0.0.0 covered.ads.example.com\n") // exact covered by suffix -> pruned
	sb.WriteString("@@||ok.ads.example.com^\n")
	sb.WriteString("@@||deep.ok.ads.example.com^\n") // pruned inside allow
	sb.WriteString("@@||ok-other.ads.example.com^\n")
	sb.WriteString("UPPER.CASE.DOMAIN.ORG.\n")
	sb.WriteString("||bad/path.example^\n")
	sb.WriteString("||bad.example^$third-party\n")
	sb.WriteString("site.example##.banner\n")
	sb.WriteString("127.0.0.1 1.2.3.4\n")
	sb.WriteString("localhost\n")
	// Add a >32 KiB cosmetic line that must be skipped cleanly without ErrTooLong.
	sb.WriteString("example.com##." + strings.Repeat("a", 40000) + "\n")

	// Add 1,500 pseudorandom multi-label domains across multiple TLDs/SLDs to span ~100 front-coded blocks.
	rng := rand.New(rand.NewPCG(2026, 5100))
	tlds := []string{"com", "net", "org", "cn", "com.cn", "co.uk", "io", "tv"}
	slds := []string{"alpha", "alpha-1", "alpha-cdn", "beta", "gamma", "tracker", "track-ad", "cdn01", "metrics"}
	subs := []string{"", "a", "ad", "ad-1", "img", "s1.cdn", "x.y.z", "01", "foo-bar"}
	var generated []string
	for i := 0; i < 1500; i++ {
		tld := tlds[rng.IntN(len(tlds))]
		sld := fmt.Sprintf("%s%d", slds[rng.IntN(len(slds))], rng.IntN(40))
		sub := subs[rng.IntN(len(subs))]
		dom := sld + "." + tld
		if sub != "" {
			dom = sub + "." + dom
		}
		generated = append(generated, dom)
		switch rng.IntN(20) {
		case 0:
			sb.WriteString("0.0.0.0 " + dom + "\n")
		case 1:
			sb.WriteString("@@||" + dom + "^\n")
		default:
			sb.WriteString("||" + dom + "^\n")
		}
	}

	raw := sb.String()
	oracleBlock, oracleAllow, oracleSkipped := buildNaiveOracle(raw)

	imp, err := ParseImport(raw)
	if err != nil {
		t.Fatalf("ParseImport failed: %v", err)
	}
	if imp.Skipped != oracleSkipped {
		t.Fatalf("Skipped = %d, want %d", imp.Skipped, oracleSkipped)
	}
	if imp.BlockLen() != imp.Block.Len() || imp.AllowLen() != imp.Allow.Len() || imp.TotalLen() != imp.BlockLen()+imp.AllowLen() {
		t.Fatalf("length accessors inconsistent: %d/%d/%d", imp.BlockLen(), imp.AllowLen(), imp.TotalLen())
	}
	if imp.DataBytes() <= 0 {
		t.Fatal("expected DataBytes() > 0")
	}

	// Build a second copy via WriteRules -> ImportBuilder.AddNormalized, and a third via MergeNormalizedReaders.
	var serialized bytes.Buffer
	if err := imp.WriteRules(&serialized); err != nil {
		t.Fatalf("WriteRules failed: %v", err)
	}
	if !strings.HasPrefix(serialized.String(), revFormatHeader+"\n") {
		t.Fatalf("WriteRules missing header: %q", serialized.String()[:min(40, serialized.Len())])
	}

	b := NewImportBuilder(MaxImportDomains).WithCapHint(imp.DataBytes() + 1024)
	if err := b.AddNormalized(bytes.NewReader(serialized.Bytes())); err != nil {
		t.Fatalf("AddNormalized failed: %v", err)
	}
	impRoundtrip, err := b.Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if impRoundtrip.BlockLen() != imp.BlockLen() || impRoundtrip.AllowLen() != imp.AllowLen() {
		t.Fatalf("roundtrip counts differ: got (%d,%d) want (%d,%d)",
			impRoundtrip.BlockLen(), impRoundtrip.AllowLen(), imp.BlockLen(), imp.AllowLen())
	}

	impKWay, err := MergeNormalizedReaders([]io.Reader{bytes.NewReader(serialized.Bytes())}, MaxImportDomains, imp.DataBytes())
	if err != nil {
		t.Fatalf("MergeNormalizedReaders failed: %v", err)
	}

	// Build comprehensive query set.
	queries := []string{
		"ads.example.com", "sub.ads.example.com", "deep.sub.ads.example.com", "x.ads.example.com",
		"ads-cdn.example.com", "a.ads-cdn.example.com", "ads-other.example.com",
		"ads.example-two.com", "sub.ads.example-two.com", "example.com", "com",
		"only.org", "sub.only.org", "exact-sub.only.org", "a.exact-sub.only.org",
		"host.example.net", "sub.host.example.net", "ipv6.exact.test", "x.ipv6.exact.test",
		"lo.exact.test", "x.lo.exact.test", "covered.ads.example.com",
		"ok.ads.example.com", "deep.ok.ads.example.com", "z.ok.ads.example.com",
		"ok-other.ads.example.com", "ok-other2.ads.example.com",
		"upper.case.domain.org", "sub.upper.case.domain.org", "UPPER.CASE.DOMAIN.ORG.",
		"clean.bilibili.com", "www.google.com", "github.com", "",
	}
	for _, g := range generated {
		queries = append(queries, g, "sub1.sub2."+g, "not-"+g, g+".clean.org")
	}

	for _, tc := range []struct {
		name string
		got  *Import
	}{
		{"ParseImport", imp},
		{"RoundtripAddNormalized", impRoundtrip},
		{"MergeNormalizedReaders", impKWay},
	} {
		for _, q := range queries {
			wantBlk := oracleBlock.Has(q)
			gotBlk := tc.got.Block.Has(q)
			if wantBlk != gotBlk {
				t.Fatalf("%s Block.Has(%q) = %v, want %v", tc.name, q, gotBlk, wantBlk)
			}
			wantAlw := oracleAllow.Has(q)
			gotAlw := tc.got.Allow.Has(q)
			if wantAlw != gotAlw {
				t.Fatalf("%s Allow.Has(%q) = %v, want %v", tc.name, q, gotAlw, wantAlw)
			}
		}
	}
}

func TestMultiListMergeAndLegacyV1Compat(t *testing.T) {
	list1, err := ParseImport("||ads.example.com^\n||shared.example.net^\n0.0.0.0 exact1.org\n@@||ok.ads.example.com^\n")
	if err != nil {
		t.Fatal(err)
	}
	var buf1 bytes.Buffer
	if err := list1.WriteRules(&buf1); err != nil {
		t.Fatal(err)
	}

	// Legacy v1 unsorted normalized format (no header, ":: ", "@@||...^", bare domains).
	legacyV1 := ":: exact2.org\n:: sub.ads.example.com\nlegacy.tracker.cn\nshared.example.net\n@@||safe.legacy.tracker.cn^\n"

	// 1. ImportBuilder.AddNormalized with new + legacy mixed.
	b := NewImportBuilder(MaxImportDomains)
	if err := b.AddNormalized(bytes.NewReader(buf1.Bytes())); err != nil {
		t.Fatalf("AddNormalized(rev-v1): %v", err)
	}
	if err := b.AddNormalized(strings.NewReader(legacyV1)); err != nil {
		t.Fatalf("AddNormalized(legacy-v1): %v", err)
	}
	merged, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	// 2. MergeNormalizedReaders with new + legacy mixed.
	kway, err := MergeNormalizedReaders([]io.Reader{
		bytes.NewReader(buf1.Bytes()),
		strings.NewReader(legacyV1),
	}, MaxImportDomains, 0)
	if err != nil {
		t.Fatalf("MergeNormalizedReaders(mixed): %v", err)
	}

	// 3. Import.ReadRules & Import.Merge backwards-compat methods.
	viaRead, err := ParseImport("")
	if err != nil {
		t.Fatal(err)
	}
	if err := viaRead.ReadRules(bytes.NewReader(buf1.Bytes()), 0); err != nil {
		t.Fatalf("ReadRules(rev-v1): %v", err)
	}
	if err := viaRead.ReadRules(strings.NewReader(legacyV1), 1); err != nil {
		t.Fatalf("ReadRules(legacy-v1): %v", err)
	}

	checks := map[string]struct{ blk, alw bool }{
		"ads.example.com":        {true, false},
		"sub.ads.example.com":    {true, false},
		"ok.ads.example.com":     {true, true},
		"shared.example.net":     {true, false},
		"legacy.tracker.cn":      {true, false},
		"x.legacy.tracker.cn":    {true, false},
		"safe.legacy.tracker.cn": {true, true},
		"exact1.org":             {true, false},
		"sub.exact1.org":         {false, false},
		"exact2.org":             {true, false},
		"sub.exact2.org":         {false, false},
		"clean.example.com":      {false, false},
	}
	for name, set := range map[string]*Import{"Builder": merged, "KWay": kway, "ReadRules": viaRead} {
		for dom, want := range checks {
			if got := set.Block.Has(dom); got != want.blk {
				t.Fatalf("%s Block.Has(%q)=%v want %v", name, dom, got, want.blk)
			}
			if got := set.Allow.Has(dom); got != want.alw {
				t.Fatalf("%s Allow.Has(%q)=%v want %v", name, dom, got, want.alw)
			}
		}
		// sub.ads.example.com (exact) should have been pruned by ads.example.com (suffix):
		// Block = {ads.example.com, shared.example.net, legacy.tracker.cn} (suffix=3) + {exact1.org, exact2.org} (exact=2) = 5.
		if set.BlockLen() != 5 || set.AllowLen() != 2 {
			t.Fatalf("%s counts = (%d,%d), want (5,2)", name, set.BlockLen(), set.AllowLen())
		}
	}
}

func TestMatchNormalizedRulesBothFormats(t *testing.T) {
	imp, err := ParseImport("||ads.example.com^\n||zzz.example.net^\n0.0.0.0 exact.only.org\n@@||ok.ads.example.com^\n")
	if err != nil {
		t.Fatal(err)
	}
	var revBuf bytes.Buffer
	if err := imp.WriteRules(&revBuf); err != nil {
		t.Fatal(err)
	}
	legacy := ":: exact.only.org\nads.example.com\nzzz.example.net\n@@||ok.ads.example.com^\n"

	cases := []struct {
		domain       string
		wantBlk, alw bool
	}{
		{"ads.example.com", true, false},
		{"sub.ads.example.com", true, false},
		{"ok.ads.example.com", true, true},
		{"deep.ok.ads.example.com", true, true},
		{"ads-other.example.com", false, false},
		{"exact.only.org", true, false},
		{"sub.exact.only.org", false, false},
		{"zzz.example.net", true, false},
		{"aaa.example.aaa", false, false}, // before all entries (early exit)
		{"zzz.zzz.zzz", false, false},     // after all entries
	}

	for _, fmtCase := range []struct {
		name string
		data []byte
	}{
		{"rev-v1", revBuf.Bytes()},
		{"legacy-v1", []byte(legacy)},
	} {
		for _, tc := range cases {
			blk, alw, err := MatchNormalizedRules(bytes.NewReader(fmtCase.data), tc.domain)
			if err != nil {
				t.Fatalf("%s MatchNormalizedRules(%q) err=%v", fmtCase.name, tc.domain, err)
			}
			if blk != tc.wantBlk || alw != tc.alw {
				t.Fatalf("%s MatchNormalizedRules(%q) = (%v,%v), want (%v,%v)",
					fmtCase.name, tc.domain, blk, alw, tc.wantBlk, tc.alw)
			}
		}
	}
}

func TestCorruptAndInvalidInputsRejected(t *testing.T) {
	if _, err := ParseImport("||ads.example^\x00binary"); err == nil {
		t.Fatal("expected NUL binary input to be rejected")
	}
	badStreams := []string{
		revFormatHeader + "\nnot-a-domain-no-dot\n",
		revFormatHeader + "\ncom.zzz\ncom.aaa\n",                               // unsorted!
		revFormatHeader + "\n" + revAllowMarker + "\n" + revExactMarker + "\n", // out-of-order sections
		"bad domain with spaces\n",
		":: singlelabel\n",
	}
	for i, bad := range badStreams {
		b := NewImportBuilder(MaxImportDomains)
		if err := b.AddNormalized(strings.NewReader(bad)); err == nil {
			t.Fatalf("case %d: expected AddNormalized error on %q", i, bad)
		}
	}
}

func TestImportBuilderMaxDomainsOverflow(t *testing.T) {
	raw6 := "||a1.example^\n||a2.example^\n||a3.example^\n||a4.example^\n||a5.example^\n||a6.example^\n"
	b := NewImportBuilder(5)
	if _, _, _, err := b.AddRaw(strings.NewReader(raw6)); err == nil {
		t.Fatal("expected AddRaw overflow error when exceeding maxDomains=5")
	}

	imp4, err := ParseImport("||a1.example^\n||a2.example^\n||a3.example^\n||a4.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	imp2, err := ParseImport("||b1.example^\n||b2.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	var buf4, buf2 bytes.Buffer
	_ = imp4.WriteRules(&buf4)
	_ = imp2.WriteRules(&buf2)

	b2 := NewImportBuilder(5)
	if err := b2.AddNormalized(bytes.NewReader(buf4.Bytes())); err != nil {
		t.Fatalf("first AddNormalized unexpected err: %v", err)
	}
	if err := b2.AddNormalized(bytes.NewReader(buf2.Bytes())); err == nil {
		t.Fatal("expected second AddNormalized overflow error")
	}

	if _, err := MergeNormalizedReaders([]io.Reader{
		bytes.NewReader(buf4.Bytes()),
		bytes.NewReader(buf2.Bytes()),
	}, 5, 0); err == nil {
		t.Fatal("expected MergeNormalizedReaders overflow error")
	}
}

func TestMergeNormalizedReadersSection0To3Overflow(t *testing.T) {
	// Stream jumps straight from section 0 (block-suffix, 4 entries) to
	// section 3 (---ALLOW-EXACT---, 2 entries) with zero section 1/2 entries.
	s0 := revFormatHeader + "\ncom.a1\ncom.a2\ncom.a3\ncom.a4\n"
	s3 := revFormatHeader + "\n" + revAllowExMarker + "\ncom.ok1\ncom.ok2\n"

	if _, err := MergeNormalizedReaders([]io.Reader{
		strings.NewReader(s0),
		strings.NewReader(s3),
	}, 5, 0); err == nil {
		t.Fatal("expected MergeNormalizedReaders overflow error when section 0 jumps directly to section 3 (4+2 > 5)")
	}

	imp, err := MergeNormalizedReaders([]io.Reader{
		strings.NewReader(s0),
		strings.NewReader(s3),
	}, 6, 0)
	if err != nil {
		t.Fatalf("unexpected error at exact cap 6: %v", err)
	}
	if imp.BlockLen() != 4 || imp.AllowLen() != 2 || imp.TotalLen() != 6 {
		t.Fatalf("counts = (%d,%d,%d), want (4,2,6)", imp.BlockLen(), imp.AllowLen(), imp.TotalLen())
	}
	if !imp.Allow.Has("ok1.com") || imp.Allow.Has("sub.ok1.com") {
		t.Fatalf("allow-exact matching failed: ok1=%v sub=%v", imp.Allow.Has("ok1.com"), imp.Allow.Has("sub.ok1.com"))
	}
}

func TestServerDiffAndLookupCompact(t *testing.T) {
	s := New(Config{})
	imp1, err := ParseImport("||a.example^\n||b.example^\n0.0.0.0 ex1.example\n@@||ok.a.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	add, rem := s.Diff(imp1)
	if add != 4 || rem != 0 {
		t.Fatalf("Diff(nil->imp1) = (%d,%d), want (4,0)", add, rem)
	}
	s.SetImport(imp1)

	add, rem = s.Diff(imp1)
	if add != 0 || rem != 0 {
		t.Fatalf("Diff(imp1->imp1) = (%d,%d), want (0,0)", add, rem)
	}

	imp2, err := ParseImport("||b.example^\n||c.example^\n||d.example^\n0.0.0.0 ex2.example\n@@||ok.a.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	// Common: b.example, ok.a.example (2). imp1=4 => removed=2. imp2=5 => added=3.
	add, rem = s.Diff(imp2)
	if add != 3 || rem != 2 {
		t.Fatalf("Diff(imp1->imp2) = (%d,%d), want (3,2)", add, rem)
	}

	action, reason, matches := s.Lookup("sub.a.example")
	if action != "blocked" || reason != "imported list" || matches != nil {
		t.Fatalf("Lookup(sub.a.example) = (%q,%q,%v), want (blocked, imported list, nil)", action, reason, matches)
	}
	action, reason, matches = s.Lookup("ok.a.example")
	if action != "whitelisted" || reason != "list exception" || matches != nil {
		t.Fatalf("Lookup(ok.a.example) = (%q,%q,%v), want (whitelisted, list exception, nil)", action, reason, matches)
	}
}

func TestCapHintShrinksExcessSlack(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "||ad-%03d.tracker.example.com^\n", i)
	}
	b := NewImportBuilder(MaxImportDomains).WithCapHint(2 << 20)
	if _, _, _, err := b.AddRaw(strings.NewReader(sb.String())); err != nil {
		t.Fatal(err)
	}
	imp, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	slack := cap(imp.Block.suffix.data) - len(imp.Block.suffix.data)
	if slack > fcShrinkThreshold {
		t.Fatalf("excessive backing slice slack after Build: %d > %d", slack, fcShrinkThreshold)
	}
}

func TestCompactLookupZeroAllocs(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&sb, "||ad-%05d.trk-%02d.example.com^\n", i, i%37)
	}
	sb.WriteString("0.0.0.0 exact.host.example.com\n")
	imp, err := ParseImport(sb.String())
	if err != nil {
		t.Fatal(err)
	}

	probes := []string{
		"ad-02500.trk-21.example.com",
		"sub.img.ad-04999.trk-04.example.com",
		"exact.host.example.com",
		"www.bilibili.com",
	}
	allocs := testing.AllocsPerRun(500, func() {
		for _, p := range probes {
			_ = imp.Block.hasNormalized(p)
		}
	})
	if allocs != 0 {
		t.Fatalf("CompactSet.hasNormalized allocated %.2f allocs/run, want 0", allocs)
	}
}

func BenchmarkCompactLookup(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&sb, "||ad-%05d.trk-%03d.example.com^\n", i, i%251)
	}
	imp, err := ParseImport(sb.String())
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !imp.Block.hasNormalized("ad-25000.trk-151.example.com") {
				b.Fatal("expected hit")
			}
		}
	})
	b.Run("SubHit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !imp.Block.hasNormalized("img.cdn.ad-49999.trk-050.example.com") {
				b.Fatal("expected sub hit")
			}
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if imp.Block.hasNormalized("api.bilibili.com") {
				b.Fatal("expected miss")
			}
		}
	})
}
