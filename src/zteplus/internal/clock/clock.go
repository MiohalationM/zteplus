// Package clock implements the forward-only startup clock guard.
//
// BE5100 has no RTC, so a cold boot can start at 1970.  zteplus may move the
// kernel clock FORWARD to the build epoch and then once to SNTP time; it must
// never move it backward at runtime (repeated backward jumps make the stock
// cspd rewrite /Plugin/db_tbl_cfg.xml ~12 min later).
package clock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"
)

// BuildEpochUnix is overridden at build time with:
//
//	-ldflags "-X zteplus/internal/clock.BuildEpochUnix=<unix seconds>"
var BuildEpochUnix = "1797120000" // 2026-12-13T00:00:00Z fallback

// BuildEpoch returns the parsed build epoch.
func BuildEpoch() time.Time {
	n, err := strconv.ParseInt(BuildEpochUnix, 10, 64)
	if err != nil || n < 1_500_000_000 {
		return time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	}
	return time.Unix(n, 0).UTC()
}

// Setter applies a system clock change.  On Linux this is settimeofday(2).
type Setter func(time.Time) error

// SNTPFunc queries an SNTP server and returns its transmit timestamp.
type SNTPFunc func(context.Context) (time.Time, error)

// StartupResult documents exactly what happened, for logs and /system/health.
type StartupResult struct {
	Before   time.Time `json:"before"`
	After    time.Time `json:"after"`
	Epoch    time.Time `json:"build_epoch"`
	Clamped  bool      `json:"clamped"`
	SNTPOK   bool      `json:"sntp_ok"`
	SNTPTime time.Time `json:"sntp_time,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Guard enforces forward-only clock correction.
type Guard struct {
	Now  func() time.Time
	Set  Setter
	SNTP SNTPFunc
	Logf func(format string, args ...any)
}

const (
	defaultCheckStartupSNTPTimeout = 6 * time.Second
	defaultPerServerSNTPTimeout    = 1500 * time.Millisecond
	sntpSyncTolerance              = 2 * time.Second
)

var defaultSNTPServers = []string{
	"ntp.aliyun.com:123",
	"time.cloudflare.com:123",
	"pool.ntp.org:123",
	"203.107.6.88:123",  // Aliyun NTP direct-IP fallback (no DNS needed)
	"162.159.200.1:123", // Cloudflare NTP direct-IP fallback (no DNS needed)
}

// New returns a production guard.  The caller may replace any field in tests.
func New(servers []string) *Guard {
	return &Guard{
		Now:  time.Now,
		Set:  SetSystemTime,
		SNTP: (&SNTPClient{Servers: servers, Timeout: defaultPerServerSNTPTimeout}).Query,
		Logf: log.Printf,
	}
}

// CheckStartup clamps a pre-build clock forward, then performs exactly one
// SNTP sync.  A backward SNTP answer is ignored.
func (g *Guard) CheckStartup(ctx context.Context) StartupResult {
	if g.Now == nil {
		g.Now = time.Now
	}
	if g.Logf == nil {
		g.Logf = func(string, ...any) {}
	}
	if g.Set == nil {
		g.Set = SetSystemTime
	}
	res := StartupResult{Before: g.Now(), Epoch: BuildEpoch()}
	cur := res.Before
	if cur.Before(res.Epoch) {
		if err := g.Set(res.Epoch); err != nil {
			res.Error = "clamp failed: " + err.Error()
		} else {
			cur = res.Epoch
			res.Clamped = true
		}
	}
	if g.SNTP != nil {
		sntpCtx, cancel := context.WithTimeout(ctx, defaultCheckStartupSNTPTimeout)
		t, err := g.SNTP(sntpCtx)
		cancel()
		if err != nil {
			if res.Error == "" {
				res.Error = "sntp: " + err.Error()
			}
		} else {
			// Re-read the live clock immediately after the network query so a
			// slow DNS/SNTP timeout cannot cause a backward jump against wall
			// time that elapsed during the query.
			if liveNow := g.Now(); liveNow.After(cur) {
				cur = liveNow
			}
			if t.After(cur) {
				if err := g.Set(t); err != nil {
					res.Error = "sntp set failed: " + err.Error()
				} else {
					cur = t
					res.SNTPOK = true
					res.SNTPTime = t
				}
			} else if cur.Sub(t) <= sntpSyncTolerance {
				// Already synchronized within tolerance: stay strictly forward-only,
				// mark synced, and avoid repeated 2-minute retry loops.
				res.SNTPOK = true
				res.SNTPTime = t
				if !res.Clamped && res.Error != "" && len(res.Error) >= 6 && res.Error[:6] == "sntp: " {
					res.Error = ""
				}
			} else {
				// A backward SNTP answer is recorded but never applied.
				res.SNTPTime = t
			}
		}
	}
	res.After = cur
	if res.Clamped || res.SNTPOK {
		g.Logf("clock guard: before=%s after=%s clamped=%v sntp=%v",
			res.Before.Format(time.RFC3339), res.After.Format(time.RFC3339), res.Clamped, res.SNTPOK)
	}
	return res
}

// SNTPClient is a minimal RFC 4330 client.  It only needs the transmit
// timestamp of a mode-4 response.
type SNTPClient struct {
	Servers []string
	Timeout time.Duration
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
}

const ntpEpochOffset = 2_208_988_800 // seconds between 1900 and 1970

// Query tries each server once and returns the first valid transmit time.
func (c *SNTPClient) Query(ctx context.Context) (time.Time, error) {
	servers := c.Servers
	if len(servers) == 0 {
		servers = defaultSNTPServers
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultPerServerSNTPTimeout
	}
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var lastErr error
	for i, srv := range servers {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		srvTimeout := timeout
		if deadline, ok := ctx.Deadline(); ok {
			rem := time.Until(deadline)
			if rem <= 0 {
				if lastErr == nil {
					lastErr = context.DeadlineExceeded
				}
				break
			}
			// Fair-share remaining context budget so hanging hostname lookups
			// cannot starve the trailing direct-IP fallbacks.
			if fair := rem / time.Duration(len(servers)-i); fair < srvTimeout {
				if fair > 0 {
					srvTimeout = fair
				} else {
					srvTimeout = rem
				}
			}
		}
		t, err := c.queryOne(ctx, dial, srv, srvTimeout)
		if err == nil {
			return t, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no sntp servers")
	}
	return time.Time{}, lastErr
}

func (c *SNTPClient) queryOne(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), srv string, timeout time.Duration) (time.Time, error) {
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(deadlineCtx, "udp", srv)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()
	rwDeadline := time.Now().Add(timeout)
	if d, ok := deadlineCtx.Deadline(); ok && d.Before(rwDeadline) {
		rwDeadline = d
	}
	_ = conn.SetDeadline(rwDeadline)
	req := make([]byte, 48)
	req[0] = 0x23 // LI=0, VN=4, Mode=3 (client)
	// Transmit timestamp: best effort using the (possibly clamped) local clock.
	fillNTP(req[40:], time.Now())
	if _, err := conn.Write(req); err != nil {
		return time.Time{}, err
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	if err != nil {
		return time.Time{}, err
	}
	if n < 48 {
		return time.Time{}, fmt.Errorf("sntp: short response %d", n)
	}
	mode := resp[0] & 0x7
	if mode != 4 {
		return time.Time{}, fmt.Errorf("sntp: unexpected mode %d", mode)
	}
	stratum := resp[1]
	if stratum == 0 || stratum > 15 {
		return time.Time{}, fmt.Errorf("sntp: bad stratum %d", stratum)
	}
	secs := binary.BigEndian.Uint32(resp[40:44])
	frac := binary.BigEndian.Uint32(resp[44:48])
	if secs == 0 {
		return time.Time{}, errors.New("sntp: zero transmit timestamp")
	}
	unix := int64(secs) - ntpEpochOffset
	ns := int64(frac) * 1e9 >> 32
	return time.Unix(unix, ns).UTC(), nil
}

func fillNTP(dst []byte, t time.Time) {
	secs := uint32(t.Unix() + ntpEpochOffset)
	frac := uint32((uint64(t.Nanosecond()) << 32) / 1_000_000_000)
	binary.BigEndian.PutUint32(dst[0:4], secs)
	binary.BigEndian.PutUint32(dst[4:8], frac)
}
