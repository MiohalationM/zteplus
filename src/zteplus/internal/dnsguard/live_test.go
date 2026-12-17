package dnsguard

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestLiveDoHAndDoT is an opt-in smoke test that talks to the real public
// resolvers.  It is skipped unless ZTEPLUS_LIVE_DNS=1 so offline CI stays green.
// Note: a sandbox that forces HTTPS through an HTTP proxy cannot reach these
// resolvers directly, because the production transport deliberately disables
// proxying (the router must not depend on one).
func TestLiveDoHAndDoT(t *testing.T) {
	if os.Getenv("ZTEPLUS_LIVE_DNS") != "1" {
		t.Skip("set ZTEPLUS_LIVE_DNS=1 to run the live DoH/DoT smoke test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	results := ProbeUpstreams(ctx, []ProbeTarget{
		{ID: "alidns-doh", Address: "https://223.5.5.5/dns-query", Role: "domestic"},
		{ID: "dnspod-doh", Address: "https://1.12.12.12/dns-query", Role: "domestic"},
		{ID: "alidns-dot", Address: "tls://223.5.5.5:853", Role: "domestic"},
		{ID: "cf-doh", Address: "https://1.1.1.1/dns-query", Role: "overseas"},
	}, ProbeOptions{Timeout: 6 * time.Second, ProbeDomain: "www.baidu.com"})
	var ok int
	for _, r := range results {
		t.Logf("%-12s ok=%v rtt=%dms rcode=%d answers=%v err=%s",
			r.ID, r.OK, r.RTTMS, r.RCode, r.Answers, r.Error)
		if r.OK {
			ok++
		}
	}
	if ok == 0 {
		t.Fatal("no live resolver answered")
	}
}
