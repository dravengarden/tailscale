// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/tailscale/disco"
	"github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/util/usermetric"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

type resumeBind struct {
	conn.Bind
	c *Conn
}

func (*resumeBind) BatchSize() int                                  { return 1 }
func (*resumeBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (*resumeBind) Close() error                                    { return nil }
func (b *resumeBind) Send(p [][]byte, ep conn.Endpoint, offset int) error {
	return b.c.Send(p, ep, offset)
}

// Real application data stays staged until WireGuard has a keypair. Even
// when the relay accepts writes, the first initiation must explore the LAN.
func TestResumeStagedTraffic(t *testing.T) {
	for _, mode := range []string{"no-relay", "absent-from-relay", "wireguard-only"} {
		t.Run(mode, func(t *testing.T) {
			socket := func() *net.UDPConn {
				s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				return s
			}
			lan := socket()
			c := newConn(t.Logf)
			c.metrics = registerMetrics(new(usermetric.Registry))
			c.privateKey = key.NewNode()
			c.lastEndpointsTime = time.Now()
			c.pconn4.setConnLocked(socket(), "udp4", 1, nil)
			q := make(chan derpWriteRequest, 4)
			if mode != "no-relay" {
				now := time.Now()
				c.derpMap = &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}}}
				c.activeDerp = map[int]activeDerp{17: {writeCh: q, lastWrite: &now}}
			}
			k := key.NewNode().Public()
			n := &tailcfg.Node{ID: 1, Key: k, HomeDERP: 17, Endpoints: []netip.AddrPort{lan.LocalAddr().(*net.UDPAddr).AddrPort()}}
			if mode == "wireguard-only" {
				n.IsWireGuardOnly = true
			} else {
				n.DiscoKey = key.NewDisco().Public()
			}
			c.upsertPeerLocked(n.View(), debugFlags{heartbeatDisabled: true}, 8)
			ep, ok := c.peerMap.endpointForNodeKey(k)
			if !ok {
				t.Fatal("missing endpoint")
			}
			c.TrackResumePeers([]key.NodePublic{k})
			wg := device.NewDevice(t.Context(), tstun.NewFake(), &resumeBind{c: c}, device.NewLogger(device.LogLevelSilent, ""), 1)
			defer wg.Close()
			if err := wg.SetPrivateKey(c.privateKey.Raw32()); err != nil {
				t.Fatal(err)
			}
			if err := wg.Up(); err != nil {
				t.Fatal(err)
			}
			p, err := wg.NewPeer(k.Raw32())
			if err != nil {
				t.Fatal(err)
			}
			dst := netip.MustParseAddr("192.0.2.2")
			p.SetAllowedIPs([]netip.Prefix{netip.PrefixFrom(dst, 32)})
			p.SetEndpointFromPacket(ep)
			p.Start()
			var ip [20]byte
			ip[0] = 0x45
			copy(ip[16:], dst.AsSlice())
			wg.InputPacket(dst.AsSlice(), [][]byte{ip[:]})
			if err := lan.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var buf [2048]byte
			size, err := lan.Read(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			if mode == "wireguard-only" {
				if size != device.MessageInitiationSize || binary.LittleEndian.Uint32(buf[:]) != device.MessageInitiationType || len(q) != 0 {
					t.Fatal("WireGuard-only peer did not use native UDP")
				}
			} else if string(buf[:len(disco.Magic)]) != disco.Magic {
				t.Fatal("missing discovery packet")
			}
			if mode == "absent-from-relay" {
				// The relay accepts the initiation but never answers it.
				for {
					select {
					case m := <-q:
						if m.isDisco {
							continue
						}
						if len(m.b) != device.MessageInitiationSize || c.resumeResponses[binary.LittleEndian.Uint32(m.b[4:])] != k {
							t.Fatal("missing sender index for staged traffic")
						}
						return
					default:
						t.Fatal("no initiation on connected relay")
					}
				}
			}
		})
	}
}
