package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/k3bit/tg-username-checker/internal/fragment"
	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/proxies"
	"github.com/k3bit/tg-username-checker/internal/storage"
	"github.com/k3bit/tg-username-checker/internal/validator"
)

const (
	defaultConcurrency     = 3
	maxConcurrency         = 30
	defaultRequestTimeout  = 15 * time.Second
	defaultRetryBaseDelay  = 1 * time.Second
	proxyStatsEmitInterval = 250 * time.Millisecond
	maxBackoffShift        = 6
	killSwitchLogMsg       = "Kill Switch сработал: активных прокси не осталось — сканирование остановлено, основной IP не использовался"
)

var (
	// ErrScanInProgress is returned when Start is called while a scan is not idle.
	ErrScanInProgress = errors.New("scan already in progress")
	// ErrScanActive is returned when ClearHistory is called while a scan is active.
	ErrScanActive = errors.New("cannot clear history while scan is active")
)

// Callbacks receives live updates from the engine without holding engine mutexes.
type Callbacks struct {
	OnResult     func(model.CheckResult)
	OnStats      func(model.ScanStats)
	OnProxyStats func(model.ProxyStats)
	OnCleared    func(deleted int64, stats model.ScanStats)
	OnLog        func(model.LogEntry)
}

// Options configures a scanner Engine instance.
type Options struct {
	Store          *storage.Store
	Exporter       *storage.Exporter
	ProxyMgr       *proxies.Manager
	BaseURL        string
	TmeBaseURL     string
	NFTBaseURL     string
	PeerBaseURL    string
	ClientFactory  proxies.ClientFactory
	RequestTimeout time.Duration
	RetryBaseDelay time.Duration
	ExportInterval time.Duration
	Callbacks      Callbacks
}

// Engine coordinates concurrent Fragment.com username checks, retries, pause/resume,
// SQLite persistence, and coalesced atomic file exports.
type Engine struct {
	store          *storage.Store
	exporter       *storage.Exporter
	exportCoord    *exportCoordinator
	proxyMgr       *proxies.Manager
	baseURL        string
	tmeBaseURL     string
	nftBaseURL     string
	peerBaseURL    string
	clientFactory  proxies.ClientFactory
	requestTimeout time.Duration
	retryBaseDelay time.Duration
	callbacks      Callbacks
	rescanCache    *clientCache

	opMu                 sync.RWMutex
	mu                   sync.Mutex
	clearing             bool
	state                model.ScanState
	sessionID            string
	startedAt            time.Time
	finishedAt           time.Time
	pausedAt             time.Time
	pausedTotal          time.Duration
	emaRPS               float64
	lastRPSSampleAt      time.Time
	lastRPSProcessed     int
	sessionStatuses      map[string]model.Status
	dbHydrated           bool
	dbTotal              int
	dbCounts             map[model.Status]int
	stats                model.ScanStats
	paused               bool
	pauseCh              chan struct{}
	cancel               context.CancelFunc
	queue                *jobQueue
	done                 chan struct{}
	killSwitchTripped    bool
	lastProxyEmitAt      time.Time
	lastProxyAlive       int
	lastProxyQuarantined int
}

// NewEngine constructs a scanner Engine with safe defaults.
func NewEngine(opts Options) *Engine {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = fragment.DefaultBaseURL
	}
	tmeBaseURL := strings.TrimRight(strings.TrimSpace(opts.TmeBaseURL), "/")
	if tmeBaseURL == "" {
		tmeBaseURL = fragment.DefaultTmeBaseURL
	}
	nftBaseURL := strings.TrimRight(strings.TrimSpace(opts.NFTBaseURL), "/")
	if nftBaseURL == "" {
		nftBaseURL = fragment.DefaultNFTBaseURL
	}
	peerBaseURL := strings.TrimRight(strings.TrimSpace(opts.PeerBaseURL), "/")
	if peerBaseURL == "" && baseURL == fragment.DefaultBaseURL {
		peerBaseURL = fragment.DefaultBaseURL
	}
	factory := opts.ClientFactory
	if factory == nil {
		factory = fragment.NewHTTPClient
	}
	reqTimeout := opts.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultRetryBaseDelay
	}
	exportInterval := opts.ExportInterval
	if exportInterval <= 0 {
		exportInterval = defaultExportDebounce
	}

	eng := &Engine{
		store:           opts.Store,
		exporter:        opts.Exporter,
		proxyMgr:        opts.ProxyMgr,
		baseURL:         baseURL,
		tmeBaseURL:      tmeBaseURL,
		nftBaseURL:      nftBaseURL,
		peerBaseURL:     peerBaseURL,
		clientFactory:   factory,
		requestTimeout:  reqTimeout,
		retryBaseDelay:  retryBase,
		callbacks:       opts.Callbacks,
		rescanCache:     newClientCache(factory, reqTimeout, maxCachedProxyClients),
		state:           model.ScanStateIdle,
		sessionStatuses: make(map[string]model.Status),
		dbCounts:        make(map[model.Status]int),
		stats: model.ScanStats{
			State: model.ScanStateIdle,
		},
	}
	eng.exportCoord = newExportCoordinator(opts.Store, opts.Exporter, exportInterval, func(msg string) {
		eng.emitLog("ERROR", msg)
	})
	if opts.Store != nil {
		eng.hydrateDBCounts(context.Background())
	}
	return eng
}

// SetTmeBaseURL overrides the t.me base URL used for Stages 2-3 cross-verification.
// Passing an empty string disables Stages 2-3 checks.
func (e *Engine) SetTmeBaseURL(raw string) {
	e.mu.Lock()
	e.tmeBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// SetNFTBaseURL overrides the nft.fragment.com base URL used for Stage 4 NFT checks.
// Passing an empty string disables Stage 4 checks.
func (e *Engine) SetNFTBaseURL(raw string) {
	e.mu.Lock()
	e.nftBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// SetPeerBaseURL overrides the Fragment base URL used for Stages 5-7 Peer/Oracle checks.
// Passing an empty string disables Stages 5-7 checks.
func (e *Engine) SetPeerBaseURL(raw string) {
	e.mu.Lock()
	e.peerBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// State returns the current engine state.
func (e *Engine) State() model.ScanState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Stats returns a snapshot of the current scan statistics including hydrated DB totals.
func (e *Engine) Stats() model.ScanStats {
	e.mu.Lock()
	hydrated := e.dbHydrated
	e.mu.Unlock()
	if !hydrated && e.store != nil {
		e.hydrateDBCounts(context.Background())
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotStatsLocked()
}

// Start validates input, records INVALID usernames in a single batch transaction,
// optionally skips already-checked usernames from SQLite, and launches the worker pool.
// Proxy mode is snapshotted at Start so an active proxied scan can never downgrade to direct.
func (e *Engine) Start(cfg model.ScanConfig) (queued, skippedChecked, invalidCount int, err error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	e.mu.Lock()
	if e.state != model.ScanStateIdle || e.clearing {
		e.mu.Unlock()
		cancel()
		return 0, 0, 0, ErrScanInProgress
	}
	e.state = model.ScanStateRunning
	e.paused = false
	e.pausedAt = time.Time{}
	e.pausedTotal = 0
	e.emaRPS = 0
	e.lastRPSSampleAt = time.Time{}
	e.lastRPSProcessed = 0
	e.pauseCh = nil
	e.cancel = cancel
	e.queue = nil
	e.done = done
	e.killSwitchTripped = false
	e.lastProxyAlive = -1
	e.lastProxyQuarantined = -1
	e.lastProxyEmitAt = time.Time{}
	e.stats.State = model.ScanStateRunning
	e.mu.Unlock()

	finishRun := func(logMsg string) {
		cancel()
		e.mu.Lock()
		if e.paused && !e.pausedAt.IsZero() {
			e.pausedTotal += time.Since(e.pausedAt)
			e.pausedAt = time.Time{}
		}
		e.state = model.ScanStateIdle
		e.finishedAt = time.Now()
		e.paused = false
		if e.pauseCh != nil {
			close(e.pauseCh)
			e.pauseCh = nil
		}
		e.cancel = nil
		e.queue = nil
		e.done = nil
		e.stats.State = model.ScanStateIdle
		finalStats := e.snapshotStatsLocked()
		e.mu.Unlock()

		e.emitStats(finalStats)
		if logMsg != "" {
			e.emitLog("INFO", logMsg)
		}
		close(done)
	}

	concurrency, jitterMin, jitterMax, maxRetries := normalizeStartBounds(cfg)

	runProxyMode := model.ProxyModeDirect
	if e.proxyMgr != nil {
		if cfg.ProxyMode != "" {
			e.proxyMgr.SetMode(cfg.ProxyMode)
			e.emitProxyStats(e.proxyMgr.Stats())
		}
		runProxyMode = e.proxyMgr.Mode()
	}

	validJobs, invalidResults, skippedChecked, prepErr := e.prepareJobs(ctx, cfg)
	if prepErr != nil {
		if ctx.Err() != nil {
			finishRun("Scan stopped during setup")
			return 0, 0, 0, nil
		}
		e.emitLog("ERROR", fmt.Sprintf("Failed to filter checked usernames: %v", prepErr))
		finishRun("")
		return 0, 0, 0, prepErr
	}

	if ctx.Err() != nil {
		finishRun("Scan stopped during setup")
		return 0, skippedChecked, 0, nil
	}

	queued = len(validJobs)
	invalidCount = len(invalidResults)
	sessionID := newSessionID()
	startedAt := time.Now()

	e.mu.Lock()
	e.sessionID = sessionID
	e.startedAt = startedAt
	e.finishedAt = time.Time{}
	e.pausedAt = time.Time{}
	e.pausedTotal = 0
	e.emaRPS = 0
	e.lastRPSSampleAt = startedAt
	e.lastRPSProcessed = 0
	e.sessionStatuses = make(map[string]model.Status, queued+invalidCount)
	e.stats = model.ScanStats{
		State: model.ScanStateRunning,
		Total: queued + invalidCount,
	}
	initialStats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(initialStats)

	// Persist INVALID usernames in one SQLite batch transaction without hitting Fragment.
	persistedInvalid := 0
	if len(invalidResults) > 0 {
		if e.store != nil {
			if batchErr := e.store.UpsertBatch(ctx, invalidResults); batchErr != nil {
				if ctx.Err() != nil {
					finishRun("Scan stopped during setup")
					return 0, skippedChecked, 0, nil
				}
				e.emitLog("ERROR", fmt.Sprintf("SQLite batch upsert failed for invalid usernames: %v", batchErr))
			}
		}
		e.mu.Lock()
		for _, res := range invalidResults {
			e.recordSessionStatusLocked(res.Username, res.Status, false, "")
		}
		e.mu.Unlock()
		if e.store != nil {
			e.hydrateDBCounts(context.Background())
		}
		e.mu.Lock()
		afterInvalidStats := e.snapshotStatsLocked()
		e.mu.Unlock()

		for _, res := range invalidResults {
			e.emitResult(res)
		}
		e.emitStats(afterInvalidStats)
		persistedInvalid = len(invalidResults)
	}

	if queued == 0 || ctx.Err() != nil {
		if persistedInvalid > 0 {
			e.exportCoord.flushNow(context.Background())
		}
		msg := fmt.Sprintf("Scan finished immediately: queued=0, skipped=%d, invalid=%d", skippedChecked, invalidCount)
		if ctx.Err() != nil {
			msg = "Scan stopped during setup"
		}
		finishRun(msg)
		return 0, skippedChecked, persistedInvalid, nil
	}

	workers := concurrency
	if queued < workers {
		workers = queued
	}

	queue := newJobQueue(validJobs)

	e.mu.Lock()
	if ctx.Err() != nil || e.state == model.ScanStateStopping {
		e.mu.Unlock()
		queue.shutdown()
		if persistedInvalid > 0 {
			e.exportCoord.flushNow(context.Background())
		}
		finishRun("Scan stopped during setup")
		return 0, skippedChecked, persistedInvalid, nil
	}
	e.queue = queue
	e.mu.Unlock()

	e.exportCoord.start()
	if persistedInvalid > 0 {
		e.exportCoord.markDirty(persistedInvalid)
	}

	e.emitLog("INFO", fmt.Sprintf("Scan started: session=%s, queued=%d, workers=%d, skipped=%d, invalid=%d, max_retries=%d, proxy_mode=%s",
		sessionID, queued, workers, skippedChecked, invalidCount, maxRetries, runProxyMode))

	clientCache := newClientCache(e.clientFactory, e.requestTimeout, 0)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.runWorker(ctx, cancel, sessionID, runProxyMode, queue, clientCache, jitterMin, jitterMax, maxRetries)
		}()
	}

	go func() {
		wg.Wait()
		clientCache.closeIdle()
		e.exportCoord.stopAndFlush(context.Background())

		st := e.Stats()
		finishRun(fmt.Sprintf("Scan completed: session=%s, processed=%d/%d, available=%d, auction=%d, taken=%d, sold=%d",
			sessionID, st.Processed, st.Total, st.Available, st.Auction, st.Taken, st.Sold))
	}()

	return queued, skippedChecked, invalidCount, nil
}

// RetryFailed queries SQLite for ERROR, RATE_LIMITED, and UNKNOWN usernames
// and starts a scan to re-check them with skip_checked disabled.
func (e *Engine) RetryFailed(ctx context.Context, cfg model.ScanConfig) (queued int, err error) {
	if e.store == nil {
		return 0, nil
	}
	failed, err := e.store.GetUsernamesByStatuses(ctx, []model.Status{
		model.StatusError,
		model.StatusRateLimited,
		model.StatusUnknown,
	})
	if err != nil {
		return 0, err
	}
	if len(failed) == 0 {
		return 0, nil
	}

	hasFourChar := cfg.Include4Char
	for _, u := range failed {
		if len(u) == 4 {
			hasFourChar = true
			break
		}
	}

	cfg.Usernames = failed
	cfg.UsernamesText = ""
	cfg.SkipChecked = false
	cfg.Include4Char = hasFourChar
	queued, _, _, err = e.Start(cfg)
	return queued, err
}

func normalizeStartBounds(cfg model.ScanConfig) (concurrency, jitterMin, jitterMax, maxRetries int) {
	concurrency = cfg.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	if concurrency > maxConcurrency {
		concurrency = maxConcurrency
	}
	jitterMin = cfg.JitterMinMS
	if jitterMin < 0 {
		jitterMin = 0
	}
	jitterMax = cfg.JitterMaxMS
	if jitterMax < jitterMin {
		jitterMax = jitterMin
	}
	maxRetries = cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	return concurrency, jitterMin, jitterMax, maxRetries
}

func (e *Engine) prepareJobs(ctx context.Context, cfg model.ScanConfig) (validJobs []scanJob, invalidResults []model.CheckResult, skippedChecked int, err error) {
	rawParts := make([]string, 0, len(cfg.Usernames)+1)
	rawParts = append(rawParts, cfg.Usernames...)
	if strings.TrimSpace(cfg.UsernamesText) != "" {
		rawParts = append(rawParts, cfg.UsernamesText)
	}
	cleaned := validator.CleanInput(strings.Join(rawParts, "\n"))

	validJobs = make([]scanJob, 0, len(cleaned))
	invalidResults = make([]model.CheckResult, 0)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	for _, u := range cleaned {
		vr := validator.Validate(u, cfg.Include4Char)
		if !vr.Valid {
			invalidResults = append(invalidResults, model.CheckResult{
				Username:   vr.Username,
				Status:     model.StatusInvalid,
				Details:    vr.Reason,
				IsFourChar: vr.IsFourChar,
				CheckedAt:  nowStr,
			})
			continue
		}
		validJobs = append(validJobs, scanJob{
			username:   vr.Username,
			isFourChar: vr.IsFourChar,
		})
	}

	if cfg.SkipChecked && e.store != nil && len(validJobs) > 0 {
		names := make([]string, len(validJobs))
		byName := make(map[string]scanJob, len(validJobs))
		for i, j := range validJobs {
			names[i], byName[j.username] = j.username, j
		}
		unchecked, skipped, filterErr := e.store.FilterUnchecked(ctx, names)
		if filterErr != nil {
			return nil, nil, 0, filterErr
		}
		skippedChecked = skipped
		filtered := make([]scanJob, 0, len(unchecked))
		for _, u := range unchecked {
			if j, ok := byName[u]; ok {
				filtered = append(filtered, j)
			}
		}
		validJobs = filtered
	}
	return validJobs, invalidResults, skippedChecked, nil
}

// Pause halts workers before new requests and flushes exports to disk.
func (e *Engine) Pause() model.ScanState {
	e.mu.Lock()
	if e.state != model.ScanStateRunning {
		state := e.state
		e.mu.Unlock()
		return state
	}
	e.state = model.ScanStatePaused
	e.paused = true
	e.pausedAt = time.Now()
	e.pauseCh = make(chan struct{})
	e.stats.State = model.ScanStatePaused
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.exportCoord.flushNow(context.Background())
	e.emitStats(stats)
	e.emitLog("INFO", "Scan paused")
	return model.ScanStatePaused
}

// Resume wakes paused workers and continues scanning without distorting elapsed/RPS.
func (e *Engine) Resume() model.ScanState {
	e.mu.Lock()
	if e.state != model.ScanStatePaused {
		state := e.state
		e.mu.Unlock()
		return state
	}
	if !e.pausedAt.IsZero() {
		e.pausedTotal += time.Since(e.pausedAt)
		e.pausedAt = time.Time{}
	}
	e.lastRPSSampleAt = time.Now()
	e.lastRPSProcessed = e.stats.Processed
	e.state = model.ScanStateRunning
	e.paused = false
	if e.pauseCh != nil {
		close(e.pauseCh)
		e.pauseCh = nil
	}
	e.stats.State = model.ScanStateRunning
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(stats)
	e.emitLog("INFO", "Scan resumed")
	return model.ScanStateRunning
}

// Stop cancels the active scan (even while paused or during Start setup), wakes
// all workers, waits for clean shutdown, flushes exports, and returns idle.
func (e *Engine) Stop() model.ScanState {
	e.mu.Lock()
	if e.state == model.ScanStateIdle {
		e.mu.Unlock()
		return model.ScanStateIdle
	}
	if e.state != model.ScanStateStopping {
		e.state = model.ScanStateStopping
		e.stats.State = model.ScanStateStopping
	}
	if e.paused && !e.pausedAt.IsZero() {
		e.pausedTotal += time.Since(e.pausedAt)
		e.pausedAt = time.Time{}
	}
	e.paused = false
	if e.pauseCh != nil {
		close(e.pauseCh)
		e.pauseCh = nil
	}
	cancel := e.cancel
	queue := e.queue
	done := e.done
	stoppingStats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(stoppingStats)
	e.emitLog("INFO", "Stopping scan...")

	if cancel != nil {
		cancel()
	}
	if queue != nil {
		queue.shutdown()
	}
	if done != nil {
		<-done
	}
	e.rescanCache.closeIdle()
	return model.ScanStateIdle
}

// ClearHistory deletes all stored results, resets in-memory session state and stats,
// rewrites empty export files, and emits stats/cleared/log events.
// Serialized with Rescan and rejected with ErrScanActive while a scan is not idle.
func (e *Engine) ClearHistory(ctx context.Context) (int64, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.state != model.ScanStateIdle {
		e.mu.Unlock()
		return 0, ErrScanActive
	}
	e.clearing = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.clearing = false
		e.mu.Unlock()
	}()

	var deleted int64
	if e.store != nil {
		var err error
		deleted, err = e.store.ClearAll(ctx)
		if err != nil {
			e.emitLog("ERROR", fmt.Sprintf("Failed to clear SQLite history: %v", err))
			return 0, err
		}
	}

	e.rescanCache.closeIdle()

	e.mu.Lock()
	e.sessionID = ""
	e.startedAt = time.Time{}
	e.finishedAt = time.Time{}
	e.pausedAt = time.Time{}
	e.pausedTotal = 0
	e.emaRPS = 0
	e.lastRPSSampleAt = time.Time{}
	e.lastRPSProcessed = 0
	e.killSwitchTripped = false
	e.lastProxyAlive = -1
	e.lastProxyQuarantined = -1
	e.lastProxyEmitAt = time.Time{}
	e.sessionStatuses = make(map[string]model.Status)
	e.dbCounts = make(map[model.Status]int)
	e.dbTotal = 0
	e.dbHydrated = true
	e.stats = model.ScanStats{State: model.ScanStateIdle}
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	if e.exporter != nil {
		if err := e.exporter.WriteAll([]model.CheckResult{}); err != nil {
			e.emitLog("ERROR", fmt.Sprintf("Failed to clear export files: %v", err))
			return deleted, err
		}
	}

	e.emitStats(stats)
	if e.callbacks.OnCleared != nil {
		e.callbacks.OnCleared(deleted, stats)
	}
	e.emitLog("INFO", fmt.Sprintf("История очищена: удалено записей %d", deleted))
	return deleted, nil
}

// Rescan immediately re-checks a single username, updates SQLite and both session
// and DB-wide status counts accurately, refreshes export files, and emits live events.
func (e *Engine) Rescan(ctx context.Context, username string, include4Char bool) (model.CheckResult, error) {
	e.opMu.RLock()
	defer e.opMu.RUnlock()

	vr := validator.Validate(username, include4Char)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	e.mu.Lock()
	sessionID := e.sessionID
	if sessionID == "" {
		sessionID = "rescan"
	}
	e.mu.Unlock()

	var res model.CheckResult
	if !vr.Valid {
		res = model.CheckResult{
			Username:   vr.Username,
			Status:     model.StatusInvalid,
			Details:    vr.Reason,
			IsFourChar: vr.IsFourChar,
			CheckedAt:  nowStr,
		}
	} else {
		var killSwitch bool
		res, _, killSwitch, _ = e.executeCheck(ctx, vr.Username, vr.IsFourChar, "", "", e.rescanCache)
		if killSwitch {
			e.emitLog("ERROR", res.Details)
		}
	}

	e.finalizeResult(res, sessionID, true)
	e.emitLog("INFO", fmt.Sprintf("Rescan @%s -> %s (%dms)", res.Username, res.Status, res.LatencyMS))
	return res, nil
}

// executeCheck performs one username lookup enforcing the configured proxy mode.
// When modeOverride is non-empty (snapshotted at Start), it prevents mid-scan downgrades
// to direct mode. When no active proxy is available in non-direct mode, it trips the
// Kill Switch without ever dialing direct.
func (e *Engine) executeCheck(
	ctx context.Context,
	username string,
	isFourChar bool,
	modeOverride model.ProxyMode,
	excludeProxyKey string,
	cache *clientCache,
) (res model.CheckResult, retryable bool, killSwitch bool, usedProxyKey string) {
	var (
		mode       = model.ProxyModeDirect
		proxyEntry *model.ProxyEntry
		proxyKey   string
		proxyDisp  string
	)
	if e.proxyMgr != nil {
		mode = modeOverride
		if mode == "" {
			mode = e.proxyMgr.Mode()
		}
		if mode != model.ProxyModeDirect {
			proxyEntry = e.proxyMgr.NextExcluding(excludeProxyKey)
			if proxyEntry == nil {
				return model.CheckResult{
					Username:   username,
					Status:     model.StatusError,
					Details:    fmt.Sprintf("Kill Switch: нет живых прокси в режиме %s — прямой IP заблокирован", mode),
					IsFourChar: isFourChar,
					CheckedAt:  time.Now().UTC().Format(time.RFC3339),
				}, false, true, ""
			}
			proxyKey = proxies.EntryKey(proxyEntry)
			proxyDisp = proxyEntry.Display
		}
	}

	var (
		client    *http.Client
		peerSess  *fragment.PeerSession
		clientErr error
	)
	if cache != nil {
		client, peerSess, clientErr = cache.get(proxyEntry)
	} else {
		client, clientErr = e.clientFactory(proxyEntry, e.requestTimeout)
		if clientErr == nil && client != nil {
			defer client.CloseIdleConnections()
		}
	}

	if clientErr != nil {
		res = model.CheckResult{
			Username:   username,
			Status:     model.StatusError,
			Details:    fmt.Sprintf("proxy client error: %v", clientErr),
			ProxyUsed:  proxyDisp,
			IsFourChar: isFourChar,
			CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		retryable = true
	} else {
		e.mu.Lock()
		tmeBase := e.tmeBaseURL
		nftBase := e.nftBaseURL
		peerBase := e.peerBaseURL
		e.mu.Unlock()
		res = fragment.CheckUsernameDeepWithPeer(ctx, client, peerSess, e.baseURL, tmeBase, nftBase, peerBase, username, isFourChar)
		res.ProxyUsed = proxyDisp
		retryable = isRetryableStatus(res)
	}

	// Skip proxy feedback if caller cancelled ctx mid-request.
	if ctx.Err() == nil && e.proxyMgr != nil && proxyKey != "" {
		if retryable {
			hardBan := res.Status == model.StatusRateLimited || res.Status == model.StatusBlocked
			e.proxyMgr.ReportFailure(proxyKey, hardBan)
			if cache != nil && hardBan {
				cache.evict(proxyKey)
			}
		} else {
			reportLatency := res.Stage1LatencyMS
			if reportLatency <= 0 {
				reportLatency = res.LatencyMS
			}
			e.proxyMgr.ReportSuccess(proxyKey, reportLatency)
		}
		e.maybeEmitProxyStats(e.proxyMgr.Stats())
	}

	return res, retryable, false, proxyKey
}

func (e *Engine) markKillSwitch() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.killSwitchTripped {
		return false
	}
	e.killSwitchTripped = true
	return true
}

func (e *Engine) runWorker(
	ctx context.Context,
	cancel context.CancelFunc,
	sessionID string,
	proxyMode model.ProxyMode,
	queue *jobQueue,
	cache *clientCache,
	jitterMinMS int,
	jitterMaxMS int,
	maxRetries int,
) {
	first := true
	for {
		if !e.waitIfPaused(ctx) {
			return
		}

		job, ok := queue.pop(ctx)
		if !ok {
			return
		}

		if !e.waitIfPaused(ctx) {
			queue.finish()
			return
		}

		if !first && jitterMaxMS > 0 {
			delay := randomDurationMS(jitterMinMS, jitterMaxMS)
			if !sleepWithContext(ctx, delay) {
				queue.finish()
				return
			}
			if !e.waitIfPaused(ctx) {
				queue.finish()
				return
			}
		}
		first = false

		res, retryable, killSwitch, usedProxyKey := e.executeCheck(ctx, job.username, job.isFourChar, proxyMode, job.lastProxyKey, cache)
		if ctx.Err() != nil {
			queue.finish()
			return
		}
		if killSwitch {
			if e.markKillSwitch() {
				e.finalizeResult(res, sessionID, false)
				e.emitLog("ERROR", killSwitchLogMsg)
				queue.shutdown()
				cancel()
			}
			queue.finish()
			return
		}

		if retryable && job.attempt < maxRetries && ctx.Err() == nil {
			backoff := e.computeRetryDelay(job.attempt, res.Status, jitterMinMS, jitterMaxMS)
			e.emitLog("WARN", fmt.Sprintf("Retry %d/%d for @%s after %s (wait %s)",
				job.attempt+1, maxRetries, job.username, res.Status, backoff.Round(time.Millisecond)))
			queue.requeue(scanJob{
				username:     job.username,
				isFourChar:   job.isFourChar,
				attempt:      job.attempt + 1,
				lastProxyKey: usedProxyKey,
				readyAt:      time.Now().Add(backoff),
			})
			continue
		}

		e.finalizeResult(res, sessionID, false)
		queue.finish()
	}
}

func (e *Engine) finalizeResult(res model.CheckResult, sessionID string, forceExport bool) {
	var (
		hadPrevInDB  bool
		prevDBStatus model.Status
	)
	if e.store != nil {
		if existing, err := e.store.GetByUsername(context.Background(), res.Username); err == nil && existing != nil {
			hadPrevInDB = true
			prevDBStatus = existing.Status
		}
		if err := e.store.Upsert(context.Background(), res, sessionID); err != nil {
			e.emitLog("ERROR", fmt.Sprintf("SQLite upsert failed for @%s: %v", res.Username, err))
		}
	}

	e.mu.Lock()
	e.recordSessionStatusLocked(res.Username, res.Status, hadPrevInDB, prevDBStatus)
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	if forceExport {
		e.exportCoord.flushNow(context.Background())
	} else {
		e.exportCoord.markDirty(1)
	}

	e.emitResult(res)
	e.emitStats(stats)
}

func (e *Engine) waitIfPaused(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		e.mu.Lock()
		if !e.paused || e.pauseCh == nil {
			e.mu.Unlock()
			return true
		}
		ch := e.pauseCh
		e.mu.Unlock()

		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (e *Engine) computeRetryDelay(attempt int, status model.Status, jitterMinMS, jitterMaxMS int) time.Duration {
	shift := attempt
	if shift > maxBackoffShift {
		shift = maxBackoffShift
	}
	base := e.retryBaseDelay * time.Duration(1<<shift)
	if status == model.StatusRateLimited {
		base = base + base/2
	}
	if jitterMaxMS > 0 {
		return base + randomDurationMS(jitterMinMS, jitterMaxMS)
	}
	maxExtra := base / 5
	if maxExtra <= 0 {
		return base
	}
	return base + randomDuration(0, maxExtra)
}

func isRetryableStatus(res model.CheckResult) bool {
	switch res.Status {
	case model.StatusRateLimited, model.StatusError:
		return true
	case model.StatusBlocked:
		return !fragment.IsNonRetryableBlockedDetails(res.Details)
	default:
		return false
	}
}

func (e *Engine) emitResult(res model.CheckResult) {
	if e.callbacks.OnResult != nil {
		e.callbacks.OnResult(res)
	}
}

func (e *Engine) emitStats(stats model.ScanStats) {
	if e.callbacks.OnStats != nil {
		e.callbacks.OnStats(stats)
	}
}

func (e *Engine) emitProxyStats(stats model.ProxyStats) {
	if e.callbacks.OnProxyStats != nil {
		e.callbacks.OnProxyStats(stats)
	}
}

func (e *Engine) maybeEmitProxyStats(stats model.ProxyStats) {
	if e.callbacks.OnProxyStats == nil {
		return
	}
	e.mu.Lock()
	changed := stats.Alive != e.lastProxyAlive || stats.Quarantined != e.lastProxyQuarantined
	due := e.lastProxyEmitAt.IsZero() || time.Since(e.lastProxyEmitAt) >= proxyStatsEmitInterval
	if changed || due {
		e.lastProxyAlive = stats.Alive
		e.lastProxyQuarantined = stats.Quarantined
		e.lastProxyEmitAt = time.Now()
		e.mu.Unlock()
		e.callbacks.OnProxyStats(stats)
		return
	}
	e.mu.Unlock()
}

func (e *Engine) emitLog(level, msg string) {
	if e.callbacks.OnLog != nil {
		e.callbacks.OnLog(model.LogEntry{TS: time.Now().UTC().Format(time.RFC3339), Level: level, Msg: msg})
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func randomDurationMS(minMS, maxMS int) time.Duration {
	if maxMS <= 0 {
		return 0
	}
	if minMS < 0 {
		minMS = 0
	}
	return randomDuration(time.Duration(minMS)*time.Millisecond, time.Duration(maxMS)*time.Millisecond)
}

func randomDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxD-minD)+1))
	if err != nil {
		return minD
	}
	return minD + time.Duration(n.Int64())
}

func newSessionID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
