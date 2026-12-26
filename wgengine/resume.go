// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"context"
	"time"

	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/wireguard-go/device"
)

// ResumeSessions is an opt-in startup pass for an embedding that restored
// its node key but lost its transport keys. The caller owns the lifecycle
// and must join this call before closing the engine.
func (e *userspaceEngine) ResumeSessions(ctx context.Context, self key.NodePublic, current func() *netmap.NetworkMap) {
	e.resumeOnce.Do(func() {
		window, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer e.magicConn.ForgetResumeResponses()
		tick := time.NewTicker(15 * time.Millisecond)
		dialing := make(map[int]bool)
		probed := make(map[key.NodePublic]bool)
		var pending []key.NodePublic
	loop:
		for {
			select {
			case <-window.Done():
				break loop
			case <-tick.C:
			}
			if !e.magicConn.NetworkUp() {
				continue
			}
			if pending == nil {
				nm := current()
				if nm == nil || nm.NodeKey != self || len(nm.Peers) == 0 {
					continue
				}
				seen := make(map[key.NodePublic]bool)
				for _, p := range nm.Peers {
					k := p.Key()
					if k.IsZero() || k == self || seen[k] || p.Expired() || p.IsWireGuardOnly() {
						continue
					}
					seen[k] = true
					pending = append(pending, k)
				}
				e.magicConn.TrackResumePeers(pending)
			}
			pending = resumeNext(pending, func(k key.NodePublic) bool {
				return e.magicConn.ReadyResumePath(k, dialing) && e.resumePeer(self, k)
			}, probed, e.magicConn.ProbeResumePath)
			if len(pending) == 0 {
				break
			}
		}
		tick.Stop()
		cancel()
		// Keep only the latest receiver hint per peer through the normal
		// retry window. No more polling or sends from the startup pass.
		const retry = device.RekeyTimeout + device.RekeyTimeoutJitterMaxMs*time.Millisecond
		select {
		case <-ctx.Done():
		case <-time.After((device.MaxTimerHandshakes + 2) * retry):
		}
	})
}

// A delayed relay must not block peers using another region. Consume at
// most one ready peer per tick, even when many relays connect together.
// Pace discovery separately. A missing endpoint must not spend the tick's
// probe or prevent later peers from discovering a direct path.
func resumeNext(queue []key.NodePublic, try func(key.NodePublic) bool, probed map[key.NodePublic]bool, probe func(key.NodePublic) bool) []key.NodePublic {
	didProbe := false
	for i, p := range queue {
		if try(p) {
			return append(queue[:i], queue[i+1:]...)
		}
		if !didProbe && !probed[p] && probe(p) {
			probed[p] = true
			didProbe = true
		}
	}
	return queue
}

func (e *userspaceEngine) resumePeer(self, peerKey key.NodePublic) bool {
	e.wgLock.Lock()
	priv := e.lastCfg.PrivateKey
	e.wgLock.Unlock()
	if priv.IsZero() || priv.Public() != self {
		return false
	}
	pk := peerKey.Raw32()
	// Normal traffic has priority, including any in-flight handshake.
	if _, ok := e.wgdev.LookupActivePeer(pk); ok {
		return true
	}
	peer := e.wgdev.LookupPeer(pk)
	if peer == nil {
		return true
	}
	// Traffic may win the race after LookupActivePeer. Both senders
	// must share WireGuard's handshake limiter, cookie state and timer.
	peer.SendHandshakeInitiation(false)
	return true
}
