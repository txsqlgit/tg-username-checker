package scanner

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/storage"
)

const (
	defaultExportDebounce = 2 * time.Second
	exportDirtyThreshold  = 50
	rpsWindowMinInterval  = 250 * time.Millisecond
	rpsEMAAlpha           = 0.3
)

// exportCoordinator coalesces background export writes using a dirty flag and
// debounce timer so workers never stall on O(N^2) full-DB writes and stale
// snapshots can never overwrite newer exports.
type exportCoordinator struct {
	store    *storage.Store
	exporter *storage.Exporter
	debounce time.Duration
	onError  func(string)

	mu         sync.Mutex
	dirtyCount int
	running    bool
	wakeupCh   chan struct{}
	stopCh     chan struct{}
	doneCh     chan struct{}
}

func newExportCoordinator(store *storage.Store, exporter *storage.Exporter, debounce time.Duration, onError func(string)) *exportCoordinator {
	if debounce <= 0 {
		debounce = defaultExportDebounce
	}
	return &exportCoordinator{
		store:    store,
		exporter: exporter,
		debounce: debounce,
		onError:  onError,
		wakeupCh: make(chan struct{}, 1),
	}
}

func (ec *exportCoordinator) start() {
	if ec == nil || ec.exporter == nil || ec.store == nil {
		return
	}
	ec.mu.Lock()
	if ec.running {
		ec.mu.Unlock()
		return
	}
	ec.running = true
	ec.stopCh = make(chan struct{})
	ec.doneCh = make(chan struct{})
	stopCh := ec.stopCh
	doneCh := ec.doneCh
	ec.mu.Unlock()

	go ec.loop(stopCh, doneCh)
}

func (ec *exportCoordinator) markDirty(n int) {
	if ec == nil || ec.exporter == nil || ec.store == nil || n <= 0 {
		return
	}
	ec.mu.Lock()
	ec.dirtyCount += n
	ec.mu.Unlock()

	select {
	case ec.wakeupCh <- struct{}{}:
	default:
	}
}

func (ec *exportCoordinator) loop(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)

	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case <-stopCh:
			return
		case <-ec.wakeupCh:
			ec.mu.Lock()
			dirty := ec.dirtyCount
			ec.mu.Unlock()
			if dirty >= exportDirtyThreshold {
				stopTimer()
				ec.flushNow(context.Background())
				continue
			}
			if dirty > 0 && timer == nil {
				timer = time.NewTimer(ec.debounce)
				timerC = timer.C
			}
		case <-timerC:
			timer = nil
			timerC = nil
			ec.flushNow(context.Background())
		}
	}
}

func (ec *exportCoordinator) flushNow(ctx context.Context) {
	if ec == nil || ec.exporter == nil || ec.store == nil {
		return
	}
	ec.mu.Lock()
	ec.dirtyCount = 0
	ec.mu.Unlock()

	err := ec.exporter.WriteAllWithFetch(ctx, func() ([]model.CheckResult, error) {
		return ec.store.GetAll(ctx)
	})
	if err != nil && ec.onError != nil {
		ec.onError(fmt.Sprintf("Failed to write exports: %v", err))
	}
}

func (ec *exportCoordinator) stopAndFlush(ctx context.Context) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	wasRunning := ec.running
	stopCh := ec.stopCh
	doneCh := ec.doneCh
	ec.running = false
	ec.mu.Unlock()

	if wasRunning && stopCh != nil {
		close(stopCh)
		<-doneCh
	}
	ec.flushNow(ctx)
}

func (e *Engine) hydrateDBCounts(ctx context.Context) {
	if e.store == nil {
		return
	}
	verBefore := e.store.Version()
	counts, err := e.store.CountByStatus(ctx, "")
	if err != nil {
		return
	}
	total := 0
	for _, n := range counts {
		total += n
	}

	e.mu.Lock()
	e.dbCounts = counts
	e.dbTotal = total
	e.dbVersion = verBefore
	e.dbHydrated = true
	e.mu.Unlock()
}

func (e *Engine) recordDBStatusChangeLocked(oldStatus model.Status, hadOld bool, newStatus model.Status) {
	if !e.dbHydrated {
		return
	}
	if e.dbCounts == nil {
		e.dbCounts = make(map[model.Status]int)
	}
	if hadOld {
		if oldStatus == newStatus {
			return
		}
		if e.dbCounts[oldStatus] > 0 {
			e.dbCounts[oldStatus]--
			if e.dbCounts[oldStatus] == 0 {
				delete(e.dbCounts, oldStatus)
			}
		}
		e.dbCounts[newStatus]++
		return
	}
	e.dbCounts[newStatus]++
	e.dbTotal++
}

func (e *Engine) recordSessionStatusLocked(username string, newStatus model.Status, hadPrevInDB bool, prevDBStatus model.Status) {
	key := strings.ToLower(strings.TrimSpace(username))
	if key == "" {
		return
	}
	if oldStatus, exists := e.sessionStatuses[key]; exists {
		if oldStatus != newStatus {
			e.adjustStatusCountLocked(oldStatus, -1)
			e.adjustStatusCountLocked(newStatus, 1)
			e.sessionStatuses[key] = newStatus
		}
		e.recordDBStatusChangeLocked(oldStatus, true, newStatus)
		return
	}

	e.sessionStatuses[key] = newStatus
	e.adjustStatusCountLocked(newStatus, 1)
	e.stats.Processed++
	if e.stats.Processed > e.stats.Total {
		e.stats.Total = e.stats.Processed
	}
	e.recordDBStatusChangeLocked(prevDBStatus, hadPrevInDB, newStatus)
	e.updateEMARPSLocked(time.Now())
}

func (e *Engine) updateEMARPSLocked(now time.Time) {
	if e.startedAt.IsZero() {
		return
	}
	if e.lastRPSSampleAt.IsZero() {
		e.lastRPSSampleAt = e.startedAt
		e.lastRPSProcessed = 0
	}
	dt := now.Sub(e.lastRPSSampleAt)
	if dt < rpsWindowMinInterval {
		return
	}
	delta := e.stats.Processed - e.lastRPSProcessed
	if delta <= 0 {
		return
	}
	inst := float64(delta) / dt.Seconds()
	if e.emaRPS <= 0 {
		e.emaRPS = inst
	} else {
		e.emaRPS = rpsEMAAlpha*inst + (1-rpsEMAAlpha)*e.emaRPS
	}
	e.lastRPSSampleAt = now
	e.lastRPSProcessed = e.stats.Processed
}

func (e *Engine) adjustStatusCountLocked(status model.Status, delta int) {
	switch status {
	case model.StatusAvailable:
		e.stats.Available += delta
	case model.StatusAuction:
		e.stats.Auction += delta
	case model.StatusTaken:
		e.stats.Taken += delta
	case model.StatusSold:
		e.stats.Sold += delta
	case model.StatusRateLimited:
		e.stats.RateLimited += delta
	case model.StatusBlocked:
		e.stats.Blocked += delta
	case model.StatusInvalid:
		e.stats.Invalid += delta
	case model.StatusError:
		e.stats.Error += delta
	default:
		e.stats.Unknown += delta
	}
}

func (e *Engine) snapshotStatsLocked() model.ScanStats {
	s := e.stats
	s.State = e.state
	if !e.startedAt.IsZero() {
		end := time.Now()
		if !e.finishedAt.IsZero() {
			end = e.finishedAt
		}
		pausedDur := e.pausedTotal
		if e.paused && !e.pausedAt.IsZero() && end.After(e.pausedAt) {
			pausedDur += end.Sub(e.pausedAt)
		}
		elapsed := end.Sub(e.startedAt) - pausedDur
		if elapsed < 0 {
			elapsed = 0
		}
		if s.Processed > 0 {
			s.ElapsedMS = elapsed.Milliseconds()
			if elapsed > 0 {
				overall := float64(s.Processed) / elapsed.Seconds()
				if e.state == model.ScanStateRunning && e.emaRPS > 0 {
					s.RPS = 0.5*e.emaRPS + 0.5*overall
				} else {
					s.RPS = overall
				}
			}
		} else if e.state != model.ScanStateIdle {
			s.ElapsedMS = elapsed.Milliseconds()
		}

		remaining := s.Total - s.Processed
		if remaining > 0 && s.RPS > 0 && (e.state == model.ScanStateRunning || e.state == model.ScanStatePaused) {
			s.ETASec = int(math.Ceil(float64(remaining) / s.RPS))
		}
	}

	if e.dbHydrated {
		s.DBTotal = e.dbTotal
		if len(e.dbCounts) > 0 {
			counts := make(map[model.Status]int, len(e.dbCounts))
			for k, v := range e.dbCounts {
				counts[k] = v
			}
			s.DBCounts = counts
		} else {
			s.DBCounts = map[model.Status]int{}
		}
	}
	return s
}
