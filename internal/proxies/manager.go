package proxies

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/netguard"
)

const (
	// DefaultTargetAlive is the adaptive target of live dual-target proxies
	// sought on refresh (provides a comfortable buffer above 50).
	DefaultTargetAlive = 60

	defaultHealthCheckLimit      = 12000
	maxHealthCheckLimit          = 20000
	maxTargetAlive               = 300
	defaultHealthCheckTime       = 5 * time.Second
	defaultDialTimeout           = 3 * time.Second
	defaultTLSHandshakeTimeout   = 5 * time.Second
	defaultResponseHeaderTimeout = 10 * time.Second
	maxFetchRedirects            = 5
	healthCheckWorkers           = 280
	defaultFetchTimeout          = 15 * time.Second
	maxFetchBodyBytes            = 5 << 20 // 5 MB per list
	maxHealthCheckBodyBytes      = 512 << 10
	quarantineHardBanThreshold   = 2
	quarantineTransientThreshold = 3
	ewmaAlpha                    = 0.25
	maxSampleSize                = 60
	progressEmitInterval         = 150 * time.Millisecond
)

// ErrHealthCheckInProgress is returned when a pool mutation or fetch is
// attempted while a health check is actively running.
var ErrHealthCheckInProgress = errors.New("proxy health check already in progress")

// DefaultHealthCheckURLs lists the default dual-target health check URLs.
// Uses /stars/buy (~37 KiB raw / 5.9 KiB gzip) instead of the 805 KiB homepage
// so probes finish quickly without truncating keep-alive bodies.
var DefaultHealthCheckURLs = []string{
	"https://fragment.com/stars/buy",
	"https://t.me",
}

var (
	transientCooldownSchedule = []time.Duration{
		2 * time.Minute,
		4 * time.Minute,
		8 * time.Minute,
		16 * time.Minute,
		30 * time.Minute,
	}
	hardBanCooldownSchedule = []time.Duration{
		10 * time.Minute,
		20 * time.Minute,
		30 * time.Minute,
		60 * time.Minute,
	}
)

// ClientFactory builds an HTTP client configured to route through the provided proxy.
// Decoupling via this function avoids an import cycle with internal/fragment.
type ClientFactory func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error)

type poolItem struct {
	entry            model.ProxyEntry
	ewmaLatencyMS    float64
	currentWeight    int
	quarantinedUntil time.Time
	cooldownCount    int
	lastThreshold    int
}

type proxyPool struct {
	items          []poolItem
	index          map[string]int
	hasHealthCheck bool
	targetAlive    int

	checking   bool
	checked    int
	checkTotal int
}

func newProxyPool(entries []model.ProxyEntry) *proxyPool {
	p := &proxyPool{
		items: make([]poolItem, len(entries)),
		index: make(map[string]int, len(entries)),
	}
	for i, e := range entries {
		p.items[i] = poolItem{
			entry:         e,
			ewmaLatencyMS: float64(e.LatencyMS),
		}
	}
	p.rebuildIndex()
	return p
}

func (p *proxyPool) rebuildIndex() {
	p.index = make(map[string]int, len(p.items))
	for i := range p.items {
		p.index[EntryKey(&p.items[i].entry)] = i
	}
}

func (p *proxyPool) find(displayOrKey string) (int, bool) {
	if idx, ok := p.index[displayOrKey]; ok {
		return idx, true
	}
	for i := range p.items {
		if p.items[i].entry.Display == displayOrKey {
			return i, true
		}
	}
	return -1, false
}

// Manager manages separate custom and GitHub proxy pools, mode switching,
// pre-flight health checks, EWMA smooth weighted round-robin rotation,
// timed quarantine with half-open auto-recovery, and safe credential-free export.
type Manager struct {
	mu      sync.RWMutex
	mode    model.ProxyMode
	custom  *proxyPool
	github  *proxyPool
	factory ClientFactory

	// Test seams (defaulted in NewManager; never exposed externally).
	now         func() time.Time
	fetchClient func(timeout time.Duration) *http.Client

	checking bool
}

// NewManager creates a proxy manager in direct mode.
func NewManager(factory ClientFactory) *Manager {
	if factory == nil {
		factory = defaultHTTPClientFactory
	}
	return &Manager{
		mode:        model.ProxyModeDirect,
		custom:      newProxyPool(nil),
		github:      newProxyPool(nil),
		factory:     factory,
		now:         time.Now,
		fetchClient: newStrictDirectClient,
	}
}

func (m *Manager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// IsChecking reports whether a health check is currently running.
func (m *Manager) IsChecking() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.checking
}

// HealthCheckOptions configures a proxy health-check run.
type HealthCheckOptions struct {
	TargetURLs  []string
	Limit       int
	TargetAlive int
	Timeout     time.Duration
	OnProgress  func(model.ProxyStats)
}

// SetMode switches the active proxy mode while preserving loaded pools.
// Returns ErrHealthCheckInProgress if a health check is actively running.
func (m *Manager) SetMode(mode model.ProxyMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checking {
		return ErrHealthCheckInProgress
	}
	m.mode = mode.Normalize()
	return nil
}

// Mode returns the current proxy mode.
func (m *Manager) Mode() model.ProxyMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// LoadCustom parses and replaces the custom proxy pool without affecting the GitHub pool.
// Returns ErrHealthCheckInProgress if a health check is actively running.
// Non-empty input that parses to zero valid proxies preserves the existing pool.
func (m *Manager) LoadCustom(raw, defaultScheme string) (parsed, rejected, duplicates int, err error) {
	return m.loadCustomInternal(raw, defaultScheme, false)
}

// LoadCustomAndActivate parses and replaces the custom proxy pool and atomically
// activates custom mode when at least one valid proxy is parsed.
func (m *Manager) LoadCustomAndActivate(raw, defaultScheme string) (parsed, rejected, duplicates int, err error) {
	return m.loadCustomInternal(raw, defaultScheme, true)
}

func (m *Manager) loadCustomInternal(raw, defaultScheme string, activate bool) (parsed, rejected, duplicates int, err error) {
	entries, rejected, duplicates := ParseList(raw, defaultScheme)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checking {
		return 0, 0, 0, ErrHealthCheckInProgress
	}
	if strings.TrimSpace(raw) != "" && len(entries) == 0 {
		return 0, rejected, duplicates, nil
	}
	m.custom = newProxyPool(entries)
	if activate && len(entries) > 0 {
		m.mode = model.ProxyModeCustom
	}
	return len(entries), rejected, duplicates, nil
}

// HealthCheck probes up to limit proxies from the active pool against targetURL
// (or DefaultHealthCheckURLs when targetURL is empty).
func (m *Manager) HealthCheck(
	ctx context.Context,
	targetURL string,
	limit int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return m.HealthCheckTargets(ctx, DefaultHealthCheckURLs, limit, timeout, onProgress)
	}
	return m.HealthCheckTargets(ctx, []string{targetURL}, limit, timeout, onProgress)
}

// HealthCheckTargets probes up to limit proxies from the active pool sequentially
// across all targetURLs using a single proxied HTTP client per proxy, updates
// liveness and summed latency, sorts alive proxies fastest-first, and emits
// onProgress callbacks without holding the manager mutex.
func (m *Manager) HealthCheckTargets(
	ctx context.Context,
	targetURLs []string,
	limit int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	return m.HealthCheckWithTarget(ctx, targetURLs, limit, 0, timeout, onProgress)
}

// HealthCheckWithTarget delegates to Check.
func (m *Manager) HealthCheckWithTarget(
	ctx context.Context,
	targetURLs []string,
	limit int,
	targetAlive int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	return m.Check(ctx, HealthCheckOptions{
		TargetURLs:  targetURLs,
		Limit:       limit,
		TargetAlive: targetAlive,
		Timeout:     timeout,
		OnProgress:  onProgress,
	})
}

// Check probes up to opts.Limit proxies sequentially across opts.TargetURLs.
// When opts.TargetAlive > 0, probing stops early via context cancellation as
// soon as opts.TargetAlive proxies pass all targets, without overwriting
// canceled in-flight probes as dead or checked.
func (m *Manager) Check(ctx context.Context, opts HealthCheckOptions) model.ProxyStats {
	targetsList := normalizeTargetURLs(opts.TargetURLs)
	limit := opts.Limit
	targetAlive := opts.TargetAlive
	timeout := opts.Timeout
	onProgress := opts.OnProgress
	if limit <= 0 {
		limit = defaultHealthCheckLimit
	}
	if limit > maxHealthCheckLimit {
		limit = maxHealthCheckLimit
	}
	if targetAlive < 0 {
		targetAlive = 0
	}
	if targetAlive > maxTargetAlive {
		targetAlive = maxTargetAlive
	}
	if timeout <= 0 {
		timeout = defaultHealthCheckTime
	}

	m.mu.Lock()
	if m.checking {
		stats := m.statsLocked()
		m.mu.Unlock()
		return stats
	}
	pool := m.activePoolLocked()
	if pool == nil || len(pool.items) == 0 {
		stats := m.statsLocked()
		m.mu.Unlock()
		return stats
	}

	checkCount := len(pool.items)
	if checkCount > limit {
		checkCount = limit
	}
	targets := make([]model.ProxyEntry, checkCount)
	for i := 0; i < checkCount; i++ {
		targets[i] = pool.items[i].entry
	}

	m.checking = true
	pool.checking = true
	pool.checked = 0
	pool.checkTotal = checkCount
	pool.targetAlive = targetAlive
	initialStats := m.statsLocked()
	factory := m.factory
	m.mu.Unlock()

	var (
		completed     int
		aliveFound    int
		targetReached bool
		finalStats    model.ProxyStats
		finalized     bool
	)
	defer func() {
		if finalized {
			return
		}
		m.mu.Lock()
		if completed > 0 {
			sortPoolItems(pool)
			pool.hasHealthCheck = true
			resetPoolWeights(pool)
		}
		pool.checking = false
		m.checking = false
		m.mu.Unlock()
	}()

	if onProgress != nil {
		onProgress(initialStats)
	}

	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()

	workers := healthCheckWorkers
	if len(targets) < workers {
		workers = len(targets)
	}

	jobs := make(chan model.ProxyEntry, len(targets))
	for _, entry := range targets {
		jobs <- entry
	}
	close(jobs)

	var (
		lastEmitAt time.Time
		wg         sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range jobs {
				if probeCtx.Err() != nil {
					return
				}

				alive, latencyMS := probeProxyTargets(probeCtx, factory, &entry, targetsList, timeout)
				// Never record aborted in-flight probes as dead or checked when
				// canceled due to parent cancellation or reaching targetAlive.
				if !alive && probeCtx.Err() != nil {
					return
				}

				key := EntryKey(&entry)
				var (
					shouldEmit     bool
					progressStats  model.ProxyStats
					reachedNow     bool
				)

				m.mu.Lock()
				if idx, ok := pool.find(key); ok {
					item := &pool.items[idx]
					e := &item.entry
					if alive {
						e.Alive = true
						e.Quarantined = false
						e.FailStreak = 0
						e.LatencyMS = latencyMS
						item.ewmaLatencyMS = float64(latencyMS)
						item.quarantinedUntil = time.Time{}
						item.cooldownCount = 0
						item.lastThreshold = 0
						item.currentWeight = 0
						aliveFound++
						if targetAlive > 0 && !targetReached && aliveFound >= targetAlive {
							targetReached = true
							reachedNow = true
						}
					} else {
						e.Alive = false
						// Do not overwrite e.LatencyMS on failed probes so dead
						// rows do not appear artificially fast in the UI sample.
					}
				}
				pool.checked++
				completed++
				if onProgress != nil && (reachedNow || lastEmitAt.IsZero() || time.Since(lastEmitAt) >= progressEmitInterval) {
					lastEmitAt = time.Now()
					progressStats = m.statsLocked()
					shouldEmit = true
				}
				m.mu.Unlock()

				if reachedNow {
					probeCancel()
				}
				if shouldEmit {
					onProgress(progressStats)
				}
			}
		}()
	}

	wg.Wait()

	m.mu.Lock()
	if completed > 0 {
		sortPoolItems(pool)
		pool.hasHealthCheck = true
		resetPoolWeights(pool)
	}
	pool.checking = false
	m.checking = false
	finalStats = m.statsLocked()
	finalized = true
	m.mu.Unlock()

	if onProgress != nil {
		onProgress(finalStats)
	}

	return finalStats
}

func normalizeTargetURLs(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return DefaultHealthCheckURLs
	}
	return out
}

// Next selects the next eligible proxy from the active pool using EWMA latency
// smooth weighted round-robin rotation. Expired quarantined entries are promoted
// to half-open state automatically. In direct mode it returns nil.
func (m *Manager) Next() *model.ProxyEntry {
	return m.NextExcluding("")
}

// NextExcluding selects the next eligible proxy using EWMA smooth weighted
// round-robin rotation while avoiding excludeKey whenever at least one other
// eligible proxy is available (falls back to excludeKey only when it is the
// sole eligible entry). Expired quarantined entries are promoted to half-open.
func (m *Manager) NextExcluding(excludeKey string) *model.ProxyEntry {
	m.mu.Lock()
	defer m.mu.Unlock()

	pool := m.activePoolLocked()
	if pool == nil || len(pool.items) == 0 {
		return nil
	}

	promoteExpiredQuarantines(pool, m.nowTime())

	// Prefer alive non-quarantined entries when available.
	if cp, ok := pickNextSWRR(pool, true, excludeKey); ok {
		return cp
	}

	// Before a health check runs, allow rotating unchecked non-quarantined entries.
	if !pool.hasHealthCheck {
		if cp, ok := pickNextSWRR(pool, false, excludeKey); ok {
			return cp
		}
	}

	return nil
}

func promoteExpiredQuarantines(pool *proxyPool, now time.Time) {
	for i := range pool.items {
		item := &pool.items[i]
		if !item.entry.Quarantined || item.quarantinedUntil.IsZero() {
			continue
		}
		if now.Before(item.quarantinedUntil) {
			continue
		}
		// Promote to half-open: one repeat failure re-quarantines with escalated
		// backoff; one success resets streak & cooldown.
		item.entry.Quarantined = false
		item.entry.Alive = true
		item.quarantinedUntil = time.Time{}
		threshold := item.lastThreshold
		if threshold <= 0 {
			threshold = quarantineTransientThreshold
		}
		item.entry.FailStreak = threshold - 1
		item.currentWeight = 0
	}
}

func pickNextSWRR(pool *proxyPool, requireAlive bool, excludeKey string) (*model.ProxyEntry, bool) {
	eligibleCount := 0
	nonExcludedCount := 0
	for i := range pool.items {
		e := pool.items[i].entry
		if e.Quarantined {
			continue
		}
		if requireAlive && !e.Alive {
			continue
		}
		eligibleCount++
		if excludeKey == "" || EntryKey(&e) != excludeKey {
			nonExcludedCount++
		}
	}
	if eligibleCount == 0 {
		return nil, false
	}

	applyExclude := excludeKey != "" && nonExcludedCount > 0

	bestIdx := -1
	totalWeight := 0
	for i := range pool.items {
		item := &pool.items[i]
		e := item.entry
		if e.Quarantined {
			continue
		}
		if requireAlive && !e.Alive {
			continue
		}
		if applyExclude && EntryKey(&e) == excludeKey {
			continue
		}
		w := effectiveWeight(item)
		item.currentWeight += w
		totalWeight += w
		if bestIdx == -1 || item.currentWeight > pool.items[bestIdx].currentWeight {
			bestIdx = i
		}
	}
	if bestIdx == -1 {
		return nil, false
	}

	pool.items[bestIdx].currentWeight -= totalWeight
	cp := pool.items[bestIdx].entry
	return &cp, true
}

func effectiveLatencyMS(item *poolItem) float64 {
	if item.ewmaLatencyMS > 0 {
		return item.ewmaLatencyMS
	}
	return float64(item.entry.LatencyMS)
}

// effectiveWeight returns an integer SWRR weight corresponding to:
// <1500ms -> 8 (4x), 1500-3000ms -> 4 (2x), >3000ms -> 2 (1x), halved when FailStreak > 0.
func effectiveWeight(item *poolItem) int {
	lat := effectiveLatencyMS(item)
	var w int
	switch {
	case lat <= 0:
		w = 4
	case lat < 1500:
		w = 8
	case lat <= 3000:
		w = 4
	default:
		w = 2
	}
	if item.entry.FailStreak > 0 {
		w /= 2
		if w < 1 {
			w = 1
		}
	}
	return w
}

func resetPoolWeights(pool *proxyPool) {
	for i := range pool.items {
		pool.items[i].currentWeight = 0
	}
}

// ReportSuccess resets the failure streak and cooldown backoff for the matching
// proxy and updates its EWMA latency (alpha = 0.25).
func (m *Manager) ReportSuccess(displayOrKey string, latencyMS int64) {
	if displayOrKey == "" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	pool, idx, ok := m.findEntryLocked(displayOrKey)
	if !ok {
		return
	}
	item := &pool.items[idx]
	e := &item.entry
	if !e.Quarantined {
		e.FailStreak = 0
		item.cooldownCount = 0
		item.quarantinedUntil = time.Time{}
		item.lastThreshold = 0
	}
	if latencyMS >= 0 {
		if item.ewmaLatencyMS <= 0 {
			item.ewmaLatencyMS = float64(latencyMS)
		} else {
			item.ewmaLatencyMS = ewmaAlpha*float64(latencyMS) + (1-ewmaAlpha)*item.ewmaLatencyMS
		}
		e.LatencyMS = int64(math.Round(item.ewmaLatencyMS))
	}
}

// ReportFailure increments the consecutive failure streak for the matching proxy.
// Hard bans (403/429/Cloudflare/soft-block) quarantine after 2 consecutive hits
// with cooldown 10m -> 20m -> 30m (cap 60m); transient errors quarantine after
// 3 consecutive hits with cooldown 2m -> 4m -> 8m -> 16m (cap 30m).
func (m *Manager) ReportFailure(displayOrKey string, hardBan bool) {
	if displayOrKey == "" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	pool, idx, ok := m.findEntryLocked(displayOrKey)
	if !ok {
		return
	}
	item := &pool.items[idx]
	e := &item.entry
	e.FailStreak++
	threshold := quarantineTransientThreshold
	if hardBan {
		threshold = quarantineHardBanThreshold
	}
	if e.FailStreak >= threshold {
		e.Quarantined = true
		e.Alive = false
		item.currentWeight = 0
		item.lastThreshold = threshold
		item.cooldownCount++
		item.quarantinedUntil = m.nowTime().Add(quarantineCooldown(item.cooldownCount, hardBan))
	}
}

func quarantineCooldown(count int, hardBan bool) time.Duration {
	schedule := transientCooldownSchedule
	if hardBan {
		schedule = hardBanCooldownSchedule
	}
	if count <= 1 {
		return schedule[0]
	}
	idx := count - 1
	if idx >= len(schedule) {
		idx = len(schedule) - 1
	}
	return schedule[idx]
}

// ExportAlive returns credential-free "scheme://host:port" lines for all alive,
// non-quarantined entries in the active pool sorted fastest-first. Entries carrying
// authentication credentials are never emitted; their count is returned in omittedAuth.
func (m *Manager) ExportAlive() (publicLines []string, omittedAuth int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	pool := m.activePoolLocked()
	if pool == nil {
		return nil, 0
	}

	type exportRow struct {
		line    string
		latency float64
	}
	var rows []exportRow
	for i := range pool.items {
		item := &pool.items[i]
		e := item.entry
		if !e.Alive || e.Quarantined {
			continue
		}
		if e.Username != "" || e.Password != "" {
			omittedAuth++
			continue
		}
		line := fmt.Sprintf("%s://%s", e.Scheme, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)))
		rows = append(rows, exportRow{
			line:    line,
			latency: effectiveLatencyMS(item),
		})
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].latency != rows[j].latency {
			return rows[i].latency < rows[j].latency
		}
		return rows[i].line < rows[j].line
	})

	publicLines = make([]string, len(rows))
	for i, r := range rows {
		publicLines[i] = r.line
	}
	return publicLines, omittedAuth
}

// Stats returns a sanitized, read-only snapshot of the active proxy pool
// (no passwords or raw URLs).
func (m *Manager) Stats() model.ProxyStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statsLocked()
}

func (m *Manager) statsLocked() model.ProxyStats {
	stats := model.ProxyStats{
		Mode:   m.mode,
		Sample: []model.ProxyPublic{},
	}

	pool := m.activePoolLocked()
	if pool == nil {
		return stats
	}

	stats.Checking = pool.checking
	stats.Checked = pool.checked
	stats.CheckTotal = pool.checkTotal
	stats.TargetAlive = pool.targetAlive
	stats.Total = len(pool.items)
	sampleLen := len(pool.items)
	if sampleLen > maxSampleSize {
		sampleLen = maxSampleSize
	}
	stats.Sample = make([]model.ProxyPublic, 0, sampleLen)

	now := m.nowTime()
	var (
		protocols       map[string]int
		latencySum      int64
		latencyCount    int64
		bestLatency     int64
		nextRecoverySec int
	)

	for i := range pool.items {
		item := &pool.items[i]
		e := item.entry
		if e.Alive && !e.Quarantined {
			stats.Alive++
			if protocols == nil {
				protocols = make(map[string]int, 4)
			}
			protocols[e.Scheme]++
			if e.LatencyMS > 0 {
				latencySum += e.LatencyMS
				latencyCount++
				if bestLatency == 0 || e.LatencyMS < bestLatency {
					bestLatency = e.LatencyMS
				}
			}
		}
		if e.Quarantined {
			stats.Quarantined++
			if !item.quarantinedUntil.IsZero() {
				rem := item.quarantinedUntil.Sub(now)
				sec := 1
				if rem > 0 {
					sec = int(math.Ceil(rem.Seconds()))
					if sec < 1 {
						sec = 1
					}
				}
				if nextRecoverySec == 0 || sec < nextRecoverySec {
					nextRecoverySec = sec
				}
			}
		}
		if len(stats.Sample) < maxSampleSize {
			stats.Sample = append(stats.Sample, e.Public())
		}
	}

	if len(protocols) > 0 {
		stats.Protocols = protocols
	}
	if latencyCount > 0 {
		stats.AvgLatencyMS = latencySum / latencyCount
		stats.BestLatencyMS = bestLatency
	}
	stats.NextRecoverySec = nextRecoverySec

	return stats
}

func (m *Manager) activePoolLocked() *proxyPool {
	switch m.mode {
	case model.ProxyModeCustom:
		return m.custom
	case model.ProxyModeGitHub:
		return m.github
	default:
		return nil
	}
}

func (m *Manager) findEntryLocked(displayOrKey string) (*proxyPool, int, bool) {
	if active := m.activePoolLocked(); active != nil {
		if idx, ok := active.find(displayOrKey); ok {
			return active, idx, true
		}
	}
	for _, pool := range []*proxyPool{m.custom, m.github} {
		if idx, ok := pool.find(displayOrKey); ok {
			return pool, idx, true
		}
	}
	return nil, -1, false
}

func sortPoolItems(pool *proxyPool) {
	sort.SliceStable(pool.items, func(i, j int) bool {
		a, b := pool.items[i].entry, pool.items[j].entry
		ra, rb := entrySortRank(a), entrySortRank(b)
		if ra != rb {
			return ra < rb
		}
		if ra == 0 && a.LatencyMS != b.LatencyMS {
			return a.LatencyMS < b.LatencyMS
		}
		return false
	})
	pool.rebuildIndex()
}

func entrySortRank(e model.ProxyEntry) int {
	if e.Alive && !e.Quarantined {
		return 0
	}
	if !e.Quarantined {
		return 1
	}
	return 2
}

func probeProxyTargets(
	ctx context.Context,
	factory ClientFactory,
	entry *model.ProxyEntry,
	targetURLs []string,
	timeout time.Duration,
) (alive bool, totalLatencyMS int64) {
	client, err := factory(entry, timeout)
	if err != nil || client == nil {
		return false, 0
	}
	defer client.CloseIdleConnections()

	var totalLatency int64
	for _, targetURL := range targetURLs {
		if ctx.Err() != nil {
			return false, totalLatency
		}
		// Give each target its own timeout budget while relying on the 3s TCP
		// dial cap on target 1 to fail dead proxies quickly.
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		ok, latency := probeSingleTarget(tCtx, client, targetURL)
		cancel()
		totalLatency += latency
		if !ok {
			return false, totalLatency
		}
	}

	return true, totalLatency
}

func probeSingleTarget(
	ctx context.Context,
	client *http.Client,
	targetURL string,
) (ok bool, latencyMS int64) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, 0
	}
	netguard.SetBrowserHeaders(req)

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthCheckBodyBytes))
	if err != nil {
		return false, latency
	}
	if resp.StatusCode != http.StatusOK {
		return false, latency
	}
	body := string(bodyBytes)
	if netguard.ContainsCloudflareMarker(body) {
		return false, latency
	}
	if !isExpectedTargetBody(targetURL, body) {
		return false, latency
	}

	return true, latency
}

func isExpectedTargetBody(targetURL, body string) bool {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	lower := strings.ToLower(body)
	switch {
	case host == "fragment.com" || strings.HasSuffix(host, ".fragment.com"):
		return strings.Contains(lower, "fragment")
	case host == "t.me" || strings.HasSuffix(host, ".t.me"):
		return strings.Contains(lower, "telegram")
	default:
		return true
	}
}

var strictPublicDialControl = netguard.StrictDialControl(true, false)

func newStrictDirectClient(timeout time.Duration) *http.Client {
	dialTimeout := defaultDialTimeout
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   strictPublicDialControl,
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ResponseHeaderTimeout: defaultResponseHeaderTimeout,
		TLSClientConfig:       netguard.NewStrictTLSConfig(),
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFetchRedirects {
				return fmt.Errorf("stopped after %d redirects", maxFetchRedirects)
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refused non-HTTPS redirect")
			}
			return nil
		},
	}
}

func defaultHTTPClientFactory(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
	if proxy == nil {
		return newStrictDirectClient(timeout), nil
	}
	if proxy.Scheme != "http" && proxy.Scheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q for default factory", proxy.Scheme)
	}
	proxyURL, err := url.Parse(EntryKey(proxy))
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL for %s", proxy.Display)
	}
	dialTimeout := defaultDialTimeout
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   netguard.StrictDialControl(proxy.PublicFeed, false),
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ResponseHeaderTimeout: defaultResponseHeaderTimeout,
		TLSClientConfig:       netguard.NewStrictTLSConfig(),
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
	}, nil
}
