package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/server"
)

var errProbeUnavailable = errors.New("核心未能返回检测结果，请检查核心状态")

type observation struct {
	at    int64
	delay int
}

type history struct {
	results      [20]observation
	next         int
	bytes, rate  core.NodeBytes
	speedAt      time.Time
	speedBPS     int64
	trafficReady bool
	sampled      time.Time
}

func (h *history) quality(now time.Time) server.NodeQuality {
	var q server.NodeQuality
	if h == nil {
		return q
	}
	var delays [20]int
	for _, sample := range h.results {
		if sample.at == 0 || sample.at < now.Unix()-86400 || sample.at > now.Unix() {
			continue
		}
		q.Samples++
		if sample.delay > 0 {
			delays[q.Passed] = sample.delay
			q.Passed++
			if sample.delay >= 1000 {
				q.Slow++
			}
		}
	}
	if q.Passed > 0 {
		slices.Sort(delays[:q.Passed])
		q.Median = (delays[q.Passed/2] + delays[(q.Passed-1)/2]) / 2
		if q.Passed >= 5 {
			q.P90 = delays[(9*q.Passed-1)/10]
		}
	}
	if age := now.Sub(h.sampled); h.trafficReady && age >= 0 && age < 150*time.Second {
		q.TrafficReady = true
		q.DownBPS = h.rate.Download
		q.UpBPS = h.rate.Upload
	}
	if age := now.Sub(h.speedAt); age >= 0 && age < 30*time.Minute {
		q.SpeedBPS = h.speedBPS
	}
	return q
}

func (h *history) cooling(now time.Time) bool {
	if h == nil {
		return false
	}
	for i := 1; i <= 2; i++ {
		s := h.results[(h.next+len(h.results)-i)%len(h.results)]
		if s.delay > 0 || s.at == 0 || s.at < now.Unix()-600 || s.at > now.Unix() {
			return false
		}
	}
	return true
}

// Approval requires a live success. History only orders successful peers in
// the same tier. Until three observations, a new node has a neutral score.
func qualityCost(q server.NodeQuality, delay int) int {
	if q.Samples < 3 {
		return delay
	}
	// Penalize frequent stalls more heavily than occasional tail latency.
	// Traffic reflects demand, so an idle line gets no speed penalty.
	penalty := ((q.Samples-q.Passed)*3000 + q.Slow*1000) / q.Samples
	spread := min(1000, max(0, q.P90-q.Median))
	return penalty + (delay+q.Median)/2 + spread/4
}

// Caller holds m.mu. Results from a provider replacement never flow into a
// new node with the same display name.
func (m *outletMonitor) historyFor(name string) *history {
	if m.history == nil {
		m.history = make(map[string]*history)
	}
	if h := m.history[name]; h != nil {
		return h
	}
	if len(m.history) >= 512 {
		return nil
	}
	h := &history{}
	m.history[name] = h
	return h
}

func (m *outletMonitor) probe(ctx context.Context, d outletDriver, generation uint64, name string, alternate bool) int {
	m.init.Do(func() { m.slots = make(chan struct{}, 3) })
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	case <-ctx.Done():
		return 0
	}
	if generation != m.generation.Load() {
		return 0
	}
	delay := d.NodeDelay(ctx, name, alternate)
	if delay < 0 {
		return -1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation != m.generation.Load() || ctx.Err() != nil {
		return 0
	}
	if failures, ok := ctx.Value(failureKey{}).(*pendingFailures); ok && delay == 0 {
		failures.add(name)
	} else {
		m.observe(name, delay)
	}
	return delay
}

func (a *App) probeNode(ctx context.Context, name string) (server.OutletStatus, error) {
	var result server.OutletStatus
	if a.health.busy() {
		return result, errors.New("路由器负载较高，已暂停手动检测")
	}
	generation := a.outlet.generation.Load()
	s, err := a.drv.Selector(ctx)
	if err != nil {
		return result, errors.New("无法读取节点组")
	}
	if !slices.Contains(s.All, name) || !eligible(name, config.OutletPolicy{}) || a.store.Get().Proxy.Policy.Nodes[name].Disabled {
		return result, errors.New("请选择可检测的节点")
	}
	result.Delay, result.Retried = a.outlet.probeWithRetry(ctx, a.drv, generation, name)
	if generation != a.outlet.generation.Load() {
		return result, errors.New("节点列表已更新，请重试")
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if result.Delay < 0 {
		return server.OutletStatus{}, errProbeUnavailable
	}
	return result, nil
}

// Two probe sites give one observation. A failure of the first site alone
// should neither lower the pass rate nor put the node into cooldown.
func (m *outletMonitor) probeWithRetry(ctx context.Context, d outletDriver, generation uint64, name string) (int, bool) {
	first := context.WithValue(ctx, failureKey{}, &pendingFailures{})
	delay := m.probe(first, d, generation, name, false)
	if delay != 0 || ctx.Err() != nil || generation != m.generation.Load() {
		return delay, false
	}
	return m.probe(ctx, d, generation, name, true), true
}

func (m *outletMonitor) nodeStatus(all []string) map[string]server.NodeQuality {
	return m.describeNodes(all, config.OutletPolicy{})
}
func (m *outletMonitor) describeNodes(all []string, policy config.OutletPolicy) map[string]server.NodeQuality {
	now := time.Now()
	result := make(map[string]server.NodeQuality, len(all))
	for _, name := range all {
		if !eligible(name, config.OutletPolicy{}) {
			continue
		}
		m.mu.Lock()
		q := m.history[name].quality(now)
		m.mu.Unlock()
		q.Region = effectiveRegion(name, policy)
		q.Corrected = policy.Nodes[name].Region != ""
		q.Disabled = policy.Nodes[name].Disabled
		source, _ := core.SplitNode(name)
		q.Source = policy.Sources[source].Label
		q.Grade = qualityGrade(q)
		result[name] = q
	}
	return result
}

func (a *App) observeTraffic(ctx context.Context, generation uint64, name string) {
	total, ok := a.drv.NodeTraffic(ctx, name)
	if !ok {
		return
	}
	m := &a.outlet
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation != m.generation.Load() {
		return
	}
	h := m.historyFor(name)
	if h == nil {
		return
	}
	h.sampleTraffic(total, time.Now())
}

func (h *history) sampleTraffic(total core.NodeBytes, now time.Time) {
	dt := now.Sub(h.sampled)
	h.trafficReady = dt >= time.Second && dt < 150*time.Second && total.Download >= h.bytes.Download && total.Upload >= h.bytes.Upload
	if h.trafficReady {
		h.rate.Download = uint64(float64(total.Download-h.bytes.Download) / dt.Seconds())
		h.rate.Upload = uint64(float64(total.Upload-h.bytes.Upload) / dt.Seconds())
	}
	h.bytes, h.sampled = total, now
}

// Called with scan held. Sample at most two peers per interval, independent
// of failover cursors. Recent manual probes also count towards coverage.
func (m *outletMonitor) checkPeers(ctx context.Context, d outletDriver, generation uint64, s core.Selector, policy config.OutletPolicy, now time.Time) {
	elapsed := now.Sub(m.peerCheck)
	if elapsed < 2*time.Minute || len(s.All) == 0 {
		return
	}
	// Fill gaps in the first three observations. Once covered, sample
	// every five minutes, with at least five minutes between visits per peer.
	warming := elapsed < 5*time.Minute
	regions := strings.Fields(policy.Regions)
	var wg sync.WaitGroup
	started := 0
	for range s.All {
		name := s.All[m.peerCursor%len(s.All)]
		m.peerCursor = (m.peerCursor + 1) % len(s.All)
		if name == s.Now || tier(name, regions, policy) < 0 {
			continue
		}
		m.mu.Lock()
		h := m.history[name]
		skip := h.cooling(now) || warming && h.quality(now).Samples >= 3
		if h != nil {
			last := h.results[(h.next+len(h.results)-1)%len(h.results)].at
			skip = skip || (last <= now.Unix() && last > now.Unix()-300)
		}
		m.mu.Unlock()
		if skip {
			continue
		}
		m.peerCheck = now
		wg.Go(func() { m.probeWithRetry(ctx, d, generation, name) })
		started++
		if started == 2 {
			break
		}
	}
	wg.Wait()
}

// Rotate through large sources, but reserve at least one batch for each
// remaining tier. A failed 512-node subscription must not stall failover.
func (m *outletMonitor) pick(ctx context.Context, d outletDriver, generation uint64, all []string, exclude string, alternate bool, policy config.OutletPolicy) (string, int) {
	regions := strings.Fields(policy.Regions)
	var groups [finalTier + 1][]string
	for _, name := range all {
		if name == exclude {
			continue
		}
		if t := tier(name, regions, policy); t >= 0 {
			groups[t] = append(groups[t], name)
		}
	}
	remaining := 0
	for _, names := range groups {
		if len(names) > 0 {
			remaining++
		}
	}
	budget := max(3, remaining+1)
	for t, names := range groups {
		if len(names) == 0 {
			continue
		}
		if ctx.Err() != nil || generation != m.generation.Load() {
			break
		}
		remaining--
		limit := min(len(names), (budget-remaining)*3)
		name, delay, batches := m.pickTier(ctx, d, generation, t, names, limit, alternate)
		budget -= batches
		if delay != 0 {
			return name, delay
		}
	}
	return "", 0
}

func (m *outletMonitor) candidates(t int, names []string, limit int) []string {
	candidates := make([]string, 0, limit)
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	start := m.cursor[t] % len(names)
	// Reserve one place in a full batch for a proven peer, while the other
	// places rotate. Keep the cursor tied to the rotation, not the winner.
	trusted, bestCost := "", 0
	for i := range names {
		name := names[(start+i)%len(names)]
		h := m.history[name]
		if h.cooling(now) {
			continue
		}
		if len(candidates) < limit {
			candidates = append(candidates, name)
		}
		if limit < 3 || len(names) <= 3 || h == nil {
			continue
		}
		last := h.results[(h.next+len(h.results)-1)%len(h.results)]
		if last.at < now.Unix()-1800 || last.at > now.Unix() || last.delay <= 0 {
			continue
		}
		q := h.quality(now)
		if q.Samples >= 3 && q.Passed*10 >= q.Samples*9 {
			if cost := qualityCost(q, last.delay); trusted == "" || cost < bestCost {
				trusted, bestCost = name, cost
			}
		}
	}
	if trusted != "" && len(candidates) >= 3 && !slices.Contains(candidates[:3], trusted) {
		if index := slices.Index(candidates, trusted); index >= 0 {
			candidates = slices.Delete(candidates, index, index+1)
		} else {
			candidates = candidates[:len(candidates)-1]
		}
		candidates = slices.Insert(candidates, 0, trusted)
	}
	if len(candidates) == 0 {
		candidates = append(candidates, names[start])
	}
	return candidates
}

// Caller holds m.mu. Compare downloads only when the two quality scores
// are close and both nodes have recent user-initiated measurements.
func (m *outletMonitor) bestPeer(batch []string, delays []int) int {
	best := -1
	var scores [3]int
	var speeds [3]int64
	now := time.Now()
	for i, name := range batch {
		if delays[i] <= 0 {
			continue
		}
		q := m.history[name].quality(now)
		scores[i] = qualityCost(q, delays[i])
		speeds[i] = q.SpeedBPS
		if best < 0 || scores[i] < scores[best] {
			best = i
		}
	}
	if best < 0 || speeds[best] == 0 {
		return best
	}
	limit := scores[best] + min(50, scores[best]/5)
	minimum := speeds[best] + (speeds[best]+3)/4
	for i, speed := range speeds {
		if scores[i] <= limit && speed >= minimum && speed > speeds[best] {
			best = i
		}
	}
	return best
}

func (m *outletMonitor) pickTier(ctx context.Context, d outletDriver, generation uint64, t int, names []string, limit int, alternate bool) (string, int, int) {
	batches := 0
	candidates := m.candidates(t, names, limit)
	for batch := range slices.Chunk(candidates, 3) {
		if ctx.Err() != nil || generation != m.generation.Load() {
			return "", 0, batches
		}
		batches++
		var values [3]int
		var wg sync.WaitGroup
		for i := range batch {
			wg.Go(func() { values[i] = m.probe(ctx, d, generation, batch[i], alternate) })
		}
		wg.Wait()
		if slices.Contains(values[:], -1) {
			return "", -1, batches
		}
		m.mu.Lock()
		if generation != m.generation.Load() {
			m.mu.Unlock()
			return "", 0, batches
		}
		m.cursor[t] = (slices.Index(names, batch[len(batch)-1]) + 1) % len(names)
		best := m.bestPeer(batch, values[:])
		m.mu.Unlock()
		if best >= 0 {
			return batch[best], values[best], batches
		}
	}
	return "", 0, batches
}

type returnCheck struct {
	generation         uint64
	current, candidate string
	since, checked     time.Time
	passes, nextTier   int
}

// Called under scan. Only an earlier region (or any daily path from the
// final fallback) can reclaim a healthy exit. Never switch within a region.
func (m *outletMonitor) preferred(ctx context.Context, d outletDriver, generation uint64, s core.Selector, policy config.OutletPolicy, now time.Time) (string, int) {
	r := &m.recovery
	if r.current != s.Now || r.generation != generation {
		*r = returnCheck{current: s.Now, since: now, generation: generation}
	}
	regions := strings.Fields(policy.Regions)
	// Group sources by region so a healthy peer in the same region keeps
	// its lease. A fallback can yield to any permitted daily region.
	regionStart := tier(s.Now, regions, policy) / dailySources * dailySources
	if regionStart <= 0 || now.Sub(r.since) < 10*time.Minute || now.Sub(r.checked) < 2*time.Minute {
		return "", 0
	}
	r.checked = now
	var candidate string
	var delay int
	if r.candidate != "" && slices.Contains(s.All, r.candidate) {
		candidate = r.candidate
		delay = m.probe(ctx, d, generation, candidate, r.passes%2 == 1)
	} else {
		// While the current exit is healthy, sample at most three peers
		// every two minutes. Rotate tiers so a large outage in the first
		// region cannot starve the next one. pick rotates within each tier.
		var groups [finalTier][]string
		for _, name := range s.All {
			t := tier(name, regions, policy)
			if t >= 0 && t < regionStart {
				groups[t] = append(groups[t], name)
			}
		}
		budget := 3
		for range regionStart {
			t := r.nextTier
			r.nextTier = (t + 1) % regionStart
			if len(groups[t]) == 0 {
				continue
			}
			candidate, delay, _ = m.pickTier(ctx, d, generation, t, groups[t], budget, false)
			budget -= len(groups[t])
			if delay != 0 || budget <= 0 || ctx.Err() != nil {
				break
			}
		}
		r.passes = 0
	}
	if delay >= 1000 {
		delay = 0
	}
	if delay <= 0 {
		r.candidate, r.passes = "", 0
		return "", 0
	}
	r.candidate = candidate
	r.passes++
	if r.passes < 3 {
		return "", 0
	}
	return candidate, delay
}
