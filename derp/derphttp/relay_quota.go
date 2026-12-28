// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/sagernet/tailscale/tailcfg"
)

// ErrRelayQuota identifies a WebSocket upgrade refused or deferred by quota.
// A close of an established socket is deliberately not an upgrade refusal.
var ErrRelayQuota = errors.New("relay quota cooldown")

type quotaDeadline struct {
	until, floor time.Time
	minimum      time.Duration
	healthySince time.Time
}

// RelayQuota shares WebSocket retry deadlines across replacement clients
// of one engine. Its zero value is ready for use.
type RelayQuota struct {
	mu      sync.Mutex
	regions map[int]quotaDeadline
	changed chan struct{}
	wallNow func() time.Time // optional wall clock for suspend tests
}

// Reset shortens server delays after a network or relay map change. Even
// repeated changes must not bypass the local per-region retry minimum.
func (q *RelayQuota) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, r := range q.regions {
		r.until = r.floor
		q.regions[id] = r
	}
	q.wakeLocked()
}

func (q *RelayQuota) wakeLocked() {
	if q.changed != nil {
		close(q.changed)
		q.changed = nil
	}
}

func (q *RelayQuota) remaining(id int) (time.Duration, <-chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.regions[id]
	if r.until.IsZero() {
		return 0, nil
	}
	// Round(0) strips the monotonic reading. Some platforms stop their
	// monotonic clock during suspend. A backwards wall jump must not extend it.
	now := time.Now()
	wall := now.Round(0)
	if q.wallNow != nil {
		wall = q.wallNow()
	}
	d := min(r.until.Sub(now), r.until.Round(0).Sub(wall))
	if d <= 0 {
		r.until = time.Time{}
		r.floor = time.Time{}
		q.regions[id] = r
		q.wakeLocked()
		return 0, nil
	}
	if q.changed == nil {
		q.changed = make(chan struct{})
	}
	return d, q.changed
}

// Blocked reports whether an upgrade must still wait.
func (q *RelayQuota) Blocked(id int) bool {
	d, _ := q.remaining(id)
	return d > 0
}

// Unavailable keeps a refused region out of routing until a successful
// reconnect, including during a retry. A legacy transport is independent.
func (q *RelayQuota) Unavailable(reg *tailcfg.DERPRegion) bool {
	if reg == nil {
		return false
	}
	q.mu.Lock()
	r, refused := q.regions[reg.RegionID]
	q.mu.Unlock()
	if !refused || !r.healthySince.IsZero() {
		return false
	}
	_, _, ws := resolveStormbirdWebSocket(reg, nil, (&Client{}).urlString)
	return ws
}

// Connected records authenticated server information after a retry.
func (q *RelayQuota) Connected(id int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if r, ok := q.regions[id]; ok && r.until.IsZero() {
		r.healthySince = time.Now()
		q.regions[id] = r
	}
}

func (q *RelayQuota) refuse(id int, delay time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.regions == nil {
		q.regions = make(map[int]quotaDeadline)
	}
	r := q.regions[id]
	// An upgrade followed by an immediate quota close is another refusal.
	if !r.healthySince.IsZero() && time.Since(r.healthySince) >= time.Minute {
		r.minimum = 0
	}
	r.healthySince = time.Time{}
	r.minimum = min(12*time.Minute, max(time.Minute, 2*r.minimum))
	limit := 12*time.Minute + rand.N(3*time.Minute)
	floor := min(limit, r.minimum+rand.N(r.minimum/10))
	now := time.Now()
	r.floor = now.Add(floor)
	r.until = now.Add(max(floor, min(limit, delay+rand.N(delay/10+1))))
	q.regions[id] = r
}

// Wait blocks only a refused reader. A dial checks both clocks immediately.
// Recheck at most a minute after resume even on an otherwise idle device.
func (q *RelayQuota) Wait(ctx context.Context, id int) bool {
	waited := false
	for {
		d, changed := q.remaining(id)
		if d <= 0 {
			return waited
		}
		waited = true
		timer := time.NewTimer(min(d, time.Minute))
		select {
		case <-timer.C:
		case <-changed:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return true
		}
	}
}
