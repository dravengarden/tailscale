// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Serialize signing, writing and acknowledging, including explicit publications
// outside the session writer. Never hold ControlClient.mu over a network write.
type runtimePublication struct {
	mu                           sync.Mutex
	timer                        *time.Timer
	pending                      *NodeRuntime
	deferred                     bool
	weak                         bool // addresses echoed with an older certificate
	attempts                     int
	due, refused, reconnectAfter time.Time
	sent                         [5]time.Time
	retries                      [4]time.Time
}

func (p *runtimePublication) allowed() time.Time {
	// Leave a margin around the server's five-per-ten-second window.
	at := p.sent[0].Add(11 * time.Second)
	if p.refused.After(at) {
		return p.refused
	}
	return at
}

func (p *runtimePublication) schedule(at time.Time) {
	p.due = at
	p.timer.Reset(time.Until(at))
}

func (p *runtimePublication) published(rt *NodeRuntime, now time.Time) {
	copy(p.sent[:], p.sent[1:])
	p.sent[4] = now
	if p.pending != rt {
		p.weak = false
	}
	p.refused = time.Time{}
	p.pending = rt
	p.deferred = false
	delay := 5 * time.Minute
	if !p.weak && p.attempts < 3 {
		delay = 4 * time.Second << p.attempts
	}
	p.schedule(now.Add(delay))
}

func (p *runtimePublication) refuse(delay time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A refusal is a reply. Keep the hourly budget and any slow mode.
	if p.attempts < 3 {
		p.attempts = 0
	}
	if until := time.Now().Add(delay); until.After(p.refused) {
		p.refused = until
	}
}

func (p *runtimePublication) observe(rt *NodeRuntime) {
	p.mu.Lock()
	defer p.mu.Unlock()
	want := p.pending
	if want == nil || rt == nil || rt.StableID != want.StableID || rt.HomeDERP != want.HomeDERP ||
		!slices.Equal(rt.Endpoints, want.Endpoints) || rt.EphemeralKeyCert == nil {
		return
	}
	if rt.EphemeralKeyCert.SignatureHex != want.EphemeralKeyCert.SignatureHex {
		// The server can forward current addresses with saved keys.
		// Keep renewing until it echoes the exact certificate. Even an
		// ambiguous delayed echo can only slow down retries.
		var a, b EphemeralKeyCert
		if json.Unmarshal(rt.EphemeralKeyCert.Payload, &a) != nil ||
			json.Unmarshal(want.EphemeralKeyCert.Payload, &b) != nil || a.KeySeq >= b.KeySeq ||
			a.StableID != b.StableID || a.Generation != b.Generation || a.NodeKeyHex != b.NodeKeyHex || a.DiscoKeyHex != b.DiscoKeyHex {
			return
		}
		p.weak = true
		p.attempts = 0
		if !p.deferred {
			p.schedule(p.sent[4].Add(5 * time.Minute))
		}
		return
	}
	p.pending = nil
	p.weak = false
	p.attempts = 0
	p.refused = time.Time{}
	if p.deferred {
		// Release a queued replacement, still respecting the send window.
		p.schedule(p.allowed())
	} else {
		p.timer.Stop()
	}
}

func (c *ControlClient) retryRuntime(ctx context.Context, conn *websocket.Conn) error {
	p := &c.publication
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || p.timer == nil || now.Before(p.due) || (!p.deferred && p.pending == nil) {
		return nil
	}
	if at := p.allowed(); at.After(now) {
		p.schedule(at)
		return nil
	}
	if !p.deferred {
		if !p.reserveRetry(now) {
			return nil
		}
		if p.attempts >= 3 && p.refused.IsZero() && !now.Before(p.reconnectAfter) {
			p.reconnectAfter = now.Add(time.Hour)
			return errors.New("controlws: missing runtime echo")
		}
	}
	return c.publishLocked(ctx, conn, true, !p.deferred)
}

func (p *runtimePublication) reserveRetry(now time.Time) bool {
	// Four quick retries at most in any hour. Once exhausted, space
	// attempts five minutes apart even across confirmations or reconnects.
	if at := p.retries[3].Add(5 * time.Minute); now.Sub(p.retries[0]) < time.Hour && now.Before(at) {
		p.schedule(at)
		return false
	}
	copy(p.retries[:], p.retries[1:])
	p.retries[3] = now
	if !p.weak && p.refused.IsZero() {
		p.attempts++
	}
	return true
}
