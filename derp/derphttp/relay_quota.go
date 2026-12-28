// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"
)

// RelayQuota shares WebSocket retry deadlines across replacement clients
// of one engine. Its zero value is ready for use.
type RelayQuota struct {
	mu      sync.Mutex
	until   map[int]time.Time
	changed chan struct{}
}

// Reset releases all waiters after a network or relay map change.
func (q *RelayQuota) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.changed != nil {
		close(q.changed)
		q.changed = nil
	}
	clear(q.until)
}

func (q *RelayQuota) remaining(id int) (time.Duration, <-chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return time.Until(q.until[id]), q.changed
}

// Blocked reports whether this region is still refusing upgrades.
func (q *RelayQuota) Blocked(id int) bool {
	d, _ := q.remaining(id)
	return d > 0
}

func (q *RelayQuota) refuse(id int, delay time.Duration) {
	// Preserve short server delays and spread retries after a common reset.
	// Sample the cap separately so even a midnight reset stays staggered.
	limit := 12*time.Minute + rand.N(3*time.Minute)
	delay = min(limit, delay+rand.N(delay/10+1))
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.until == nil {
		q.until = make(map[int]time.Time)
	}
	if q.changed == nil {
		q.changed = make(chan struct{})
	}
	if until := time.Now().Add(delay); until.After(q.until[id]) {
		q.until[id] = until
	}
}

// Wait sleeps only the affected reader. Writers check the same deadline
// before fetching credentials, without blocking other regions or shutdown.
func (q *RelayQuota) Wait(ctx context.Context, id int) bool {
	d, changed := q.remaining(id)
	if d <= 0 {
		return false
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-changed:
	case <-ctx.Done():
	}
	return true
}
