// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"sync/atomic"
	"testing"

	"github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

func TestResumeNextDelayedRelay(t *testing.T) {
	var q []key.NodePublic
	delayed := map[key.NodePublic]bool{}
	for i := range 50 {
		k := key.NewNode().Public()
		delayed[k] = i%2 == 0
		q = append(q, k)
	}
	seen := map[key.NodePublic]bool{}
	for tick := range 225 {
		sent := 0
		q = resumeNext(q, func(p key.NodePublic) bool {
			if delayed[p] && tick < 200 {
				return false
			}
			if seen[p] {
				t.Fatal("duplicate initiation")
			}
			seen[p] = true
			sent++
			return true
		}, make(map[key.NodePublic]bool), func(key.NodePublic) bool { return false })
		if sent > 1 || (tick == 24 && len(seen) != 25) {
			t.Fatalf("tick %d: sent %d, total %d", tick, sent, len(seen))
		}
	}
	if len(q) != 0 || len(seen) != 50 {
		t.Fatalf("sent %d, pending %d", len(seen), len(q))
	}
}

// resumeBind collects initiations without opening a socket.
type resumeBind struct {
	conn.Bind
	sends atomic.Int32
}

func (*resumeBind) BatchSize() int                                  { return 1 }
func (*resumeBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (*resumeBind) Close() error                                    { return nil }
func (b *resumeBind) Send(packets [][]byte, _ conn.Endpoint, offset int) error {
	for _, packet := range packets {
		if len(packet)-offset == device.MessageInitiationSize {
			b.sends.Add(1)
		}
	}
	return nil
}

func TestResumeSharesHandshakeLimiter(t *testing.T) {
	for _, trafficFirst := range []bool{false, true} {
		b := new(resumeBind)
		d := device.NewDevice(t.Context(), tstun.NewFake(), b, device.NewLogger(device.LogLevelSilent, ""), 1)
		t.Cleanup(d.Close)
		self, remote := key.NewNode(), key.NewNode().Public()
		if err := d.SetPrivateKey(self.Raw32()); err != nil {
			t.Fatal(err)
		}
		if err := d.Up(); err != nil {
			t.Fatal(err)
		}
		ep := &struct{ conn.Endpoint }{}
		d.SetPeerLookupFunc(func(pk device.NoisePublicKey) (*device.NewPeerConfig, bool) {
			if trafficFirst {
				// Simulate the data path winning between LookupActivePeer
				// and lazy peer creation. LookupPeer returns that same peer.
				p, err := d.NewPeer(pk)
				if err != nil {
					t.Fatal(err)
				}
				p.SetEndpointFromPacket(ep)
				p.Start()
				if err := p.SendHandshakeInitiation(false); err != nil {
					t.Fatal(err)
				}
			}
			return &device.NewPeerConfig{Endpoint: ep}, true
		})
		e := &userspaceEngine{wgdev: d}
		e.lastCfg.PrivateKey = self
		if !e.resumePeer(self.Public(), remote) {
			t.Fatal("resume was not attempted")
		}
		if !trafficFirst {
			if err := d.LookupPeer(remote.Raw32()).SendHandshakeInitiation(false); err != nil {
				t.Fatal(err)
			}
		}
		if got := b.sends.Load(); got != 1 {
			t.Fatalf("trafficFirst=%v: got %d initiations, want 1", trafficFirst, got)
		}
	}
}

func TestResumeProbeSkipsMissingEndpoint(t *testing.T) {
	a, b, c := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	queue := []key.NodePublic{a, b, c}
	probed := make(map[key.NodePublic]bool)
	ready := func(key.NodePublic) bool { return false }
	for tick, want := range []key.NodePublic{b, c, a} {
		var sent []key.NodePublic
		queue = resumeNext(queue, ready, probed, func(k key.NodePublic) bool {
			if k == a && tick < 2 {
				return false
			}
			sent = append(sent, k)
			return true
		})
		if len(sent) != 1 || sent[0] != want || len(probed) != tick+1 {
			t.Fatalf("tick %d: got %v, want only %v", tick, sent, want)
		}
	}
}
