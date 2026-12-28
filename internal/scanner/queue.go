package scanner

import (
	"context"
	"sync"
	"time"
)

type scanJob struct {
	username     string
	isFourChar   bool
	attempt      int
	lastProxyKey string
	readyAt      time.Time
}

// jobQueue is an unbounded mutex-protected retry queue supporting delayed retries
// and immediate context cancellation without bounded-channel deadlocks.
type jobQueue struct {
	mu       sync.Mutex
	items    []scanJob
	inFlight int
	closed   bool
	notify   chan struct{}
}

func newJobQueue(initial []scanJob) *jobQueue {
	items := make([]scanJob, len(initial))
	copy(items, initial)
	return &jobQueue{
		items:  items,
		closed: len(items) == 0,
		notify: make(chan struct{}),
	}
}

func (q *jobQueue) broadcastLocked() {
	close(q.notify)
	q.notify = make(chan struct{})
}

func (q *jobQueue) pop(ctx context.Context) (scanJob, bool) {
	for {
		if ctx.Err() != nil {
			return scanJob{}, false
		}

		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return scanJob{}, false
		}
		if len(q.items) == 0 {
			ch := q.notify
			q.mu.Unlock()
			select {
			case <-ctx.Done():
				return scanJob{}, false
			case <-ch:
				continue
			}
		}

		now := time.Now()
		bestIdx := 0
		earliest := q.items[0].readyAt
		for i := 1; i < len(q.items); i++ {
			if q.items[i].readyAt.Before(earliest) {
				earliest = q.items[i].readyAt
				bestIdx = i
			}
		}

		if !earliest.After(now) {
			job := q.items[bestIdx]
			last := len(q.items) - 1
			q.items[bestIdx] = q.items[last]
			q.items = q.items[:last]
			q.inFlight++
			q.mu.Unlock()
			return job, true
		}

		wait := time.Until(earliest)
		ch := q.notify
		q.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return scanJob{}, false
		case <-ch:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (q *jobQueue) requeue(job scanJob) {
	q.mu.Lock()
	if q.inFlight > 0 {
		q.inFlight--
	}
	if !q.closed {
		q.items = append(q.items, job)
	}
	q.broadcastLocked()
	q.mu.Unlock()
}

func (q *jobQueue) finish() {
	q.mu.Lock()
	if q.inFlight > 0 {
		q.inFlight--
	}
	if len(q.items) == 0 && q.inFlight == 0 {
		q.closed = true
	}
	q.broadcastLocked()
	q.mu.Unlock()
}

func (q *jobQueue) shutdown() {
	q.mu.Lock()
	q.closed = true
	q.broadcastLocked()
	q.mu.Unlock()
}
