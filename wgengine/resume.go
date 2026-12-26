// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"context"
	"encoding/binary"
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
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		defer e.magicConn.ForgetResumeResponses()
		tick := time.NewTicker(15 * time.Millisecond)
		defer tick.Stop()
		var pending []resumePeer
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			if pending == nil {
				nm := current()
				if nm == nil || nm.NodeKey != self || len(nm.Peers) == 0 {
					continue
				}
				seen := make(map[key.NodePublic]bool)
				for _, p := range nm.Peers {
					k := p.Key()
					if k.IsZero() || k == self || seen[k] || p.Expired() {
						continue
					}
					seen[k] = true
					pending = append(pending, resumePeer{k, p.HomeDERP()})
				}
			}
			pending = resumeNext(pending, func(p resumePeer) bool { return e.resumePeer(self, p) })
			if len(pending) == 0 {
				// Keep the direct response lookup alive for the final peer.
				select {
				case <-ctx.Done():
				case <-time.After(device.RekeyTimeout):
				}
				return
			}
		}
	})
}

type resumePeer struct {
	key  key.NodePublic
	home int
}

// A delayed relay must not block peers using another region. Consume at
// most one ready peer per tick, even when many relays connect together.
func resumeNext(queue []resumePeer, try func(resumePeer) bool) []resumePeer {
	for i, p := range queue {
		if try(p) {
			return append(queue[:i], queue[i+1:]...)
		}
	}
	return queue
}

func (e *userspaceEngine) resumePeer(self key.NodePublic, p resumePeer) bool {
	region := e.magicConn.ReadyPeerRelay(p.key, p.home)
	if region == 0 {
		return false
	}
	e.wgLock.Lock()
	priv := e.lastCfg.PrivateKey
	e.wgLock.Unlock()
	if priv.IsZero() || priv.Public() != self {
		return false
	}
	pk := p.key.Raw32()
	// Normal traffic has priority, including any in-flight handshake.
	if _, ok := e.wgdev.LookupActivePeer(pk); ok {
		return true
	}
	peer := e.wgdev.LookupPeer(pk)
	if peer == nil {
		return true
	}
	// SendHandshakeInitiation arms the standard retry timer. Use the device's
	// own handshake state and cookie implementation, but submit just one
	// initiation. The normal receive path handles the response and confirmation.
	msg, err := e.wgdev.CreateMessageInitiation(peer)
	if err != nil {
		return true
	}
	var buf [device.MessageInitiationSize]byte
	if n, err := binary.Encode(buf[:], binary.LittleEndian, msg); err != nil || n != len(buf) {
		return true
	}
	var cookie device.CookieGenerator
	cookie.Init(pk)
	cookie.AddMacs(buf[:])
	e.magicConn.SendResumeInitiation(p.key, region, msg.Sender, buf[:])
	return true
}
