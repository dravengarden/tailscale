// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/tailscale/ipn/ipnstate"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/util/eventbus"
	"github.com/sagernet/tailscale/util/usermetric"
	"github.com/sagernet/tailscale/wgengine/magicsock"
	"github.com/sagernet/tailscale/wgengine/wgcfg"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// The only route out of each gVisor stack is WireGuard. The only underlay
// available to magicsock is loopback UDP. No host route or relay is involved.
type meshTUN struct {
	tun.Device
	link *channel.Endpoint
}

func (d *meshTUN) Read(b [][]byte, sizes []int, off int) (int, error) {
	p := d.link.ReadContext(context.Background())
	if p == nil {
		return 0, io.EOF
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	sizes[0] = copy(b[0][off:], v.AsSlice())
	return 1, nil
}
func (d *meshTUN) Write(b [][]byte, off int) (int, error) {
	for _, raw := range b {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(raw[off:]))})
		d.link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
	}
	return len(b), nil
}
func (d *meshTUN) Close() error { d.link.Close(); return d.Device.Close() }

type meshPeer struct {
	client *ControlClient
	magic  *magicsock.Conn
	stack  *stack.Stack
	addr   netip.Addr
	tun    *meshTUN
}

func meshAddr(ip netip.Addr, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: port}
}

func (m *meshPeer) dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	conn, err := gonet.DialTCPWithBind(ctx, m.stack, meshAddr(m.addr, 0), meshAddr(dst.Addr(), dst.Port()), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func newMeshPeer(t *testing.T, f *cacheFixture, dev AuthoritativeDevice, priv ed25519.PrivateKey, rc RecoveryConfig, now func() time.Time) *meshPeer {
	t.Helper()
	m := &meshPeer{addr: netip.MustParseAddr(dev.IPv4)}
	if dev.StableID != rc.HawkID {
		rc.DialContext = m.dial
	}
	g := *f
	g.path = filepath.Join(t.TempDir(), "monotonic")
	cert := *f.edge.ParsedCert
	cert.StableID, cert.MachineKeyHex = dev.StableID, dev.MachineKeyHex
	cert.ExpiresAtMs = f.now + 7*MaxEphemeralKeyCertTTLMs
	env, _ := SignEnvelope(cert, DomainDeviceCert, "authority", f.auth)
	g.edge = &EdgeClient{DeviceCert: env, ParsedCert: &cert, MachinePriv: priv}
	m.client = recoveryClient(t, &g, rc)
	m.client.delivery.now = now
	m.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	t.Cleanup(m.stack.Destroy)
	m.tun = &meshTUN{tstun.NewFake(), channel.New(128, 1280, "")}
	if err := m.stack.CreateNIC(1, m.tun.link); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(m.addr.AsSlice()).WithPrefix()}
	if err := m.stack.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	m.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	var err error
	m.magic, err = magicsock.NewConn(magicsock.Options{Logf: t.Logf, NetMon: netmon.NewStatic(), EventBus: bus, TestOnlyPacketListener: loopbackListener{}, DisablePortMapper: true, Metrics: new(usermetric.Registry)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.magic.Close() })
	if err := m.magic.SetPrivateKey(m.client.nodePriv); err != nil {
		t.Fatal(err)
	}
	m.client.SetDiscoPublicKey(m.magic.DiscoPublicKey())
	deliver(t, m.client, authorityMessage(t, f))
	return m
}

func (m *meshPeer) connect(t *testing.T, all []*meshPeer) {
	t.Helper()
	var rts []*NodeRuntime
	for _, other := range all {
		if m == other {
			continue
		}
		rt, err := other.client.ownRuntime(other.client.now())
		if err != nil {
			t.Fatal(err)
		}
		rt.Endpoints = []string{fmt.Sprintf("127.0.0.1:%d", other.magic.LocalPort())}
		rts = append(rts, rt)
	}
	deliver(t, m.client, controlServerMsg{Type: "runtime_snapshot", Runtimes: rts})
	nm := m.client.LastNetMap()
	m.magic.SetNetworkMap(nm.SelfNode, nm.Peers)
	m.client.cfg.OnNetMap = func(nm *netmap.NetworkMap) { m.magic.SetNetworkMap(nm.SelfNode, nm.Peers) }
	wg := wgcfg.NewDevice(context.Background(), m.tun, m.magic.Bind(), device.NewLogger(device.LogLevelError, ""), 1)
	t.Cleanup(wg.Close)
	conf := fmt.Sprintf("private_key=%x\n", m.client.nodePriv.Raw32())
	for _, peer := range nm.Peers {
		k := peer.Key().Raw32()
		conf += fmt.Sprintf("public_key=%x\nendpoint=%x\nallowed_ip=%s\n", k, k, peer.Addresses().At(0))
	}
	if err := wg.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := wg.Up(); err != nil {
		t.Fatal(err)
	}
}

func (m *meshPeer) check(t *testing.T, hour int) {
	t.Helper()
	nm := m.client.LastNetMap()
	if nm == nil || len(nm.Peers) != 2 || m.client.Connected() {
		t.Fatalf("hour %d: missing offline peers on %v", hour, m.addr)
	}
	for _, peer := range nm.Peers {
		rt := m.client.verifiedPeers[string(peer.StableID())]
		if rt == nil || rt.expiresAtMs <= uint64(m.client.now().UnixMilli()) || rt.KeySeq < uint64(1+hour/12) || peer.HomeDERP() != 0 || peer.Endpoints().Len() != 1 {
			t.Fatalf("hour %d: failed certificate renewal or lost direct hints for %s on %v", hour, peer.StableID(), m.addr)
		}
		ch := make(chan *ipnstate.PingResult, 1)
		m.magic.Ping(peer, new(ipnstate.PingResult), 0, func(r *ipnstate.PingResult) { ch <- r })
		select {
		case r := <-ch:
			if r.Endpoint == "" {
				t.Fatalf("not direct: %+v", r)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("hour %d: direct probe failed", hour)
		}
	}
}

// Also carry application data directly between the two non-Hawk devices.
// Each check opens a fresh TCP connection across their WireGuard devices.
func checkMeshTraffic(t *testing.T, a, b *meshPeer, hour int) {
	t.Helper()
	ln, err := gonet.ListenTCP(b.stack, meshAddr(b.addr, 0), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	dst, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	left, err := a.dial(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	deadline, _ := ctx.Deadline()
	left.SetDeadline(deadline)
	right.SetDeadline(deadline)
	for i, pair := range [][2]net.Conn{{left, right}, {right, left}} {
		want := []byte(fmt.Sprintf("hour %d direction %d", hour, i))
		got := make([]byte, len(want))
		if _, err := pair[0].Write(want); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(pair[1], got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("hour %d: direct TCP: %v", hour, err)
		}
	}
}

func TestRecoveryMesh72Hours(t *testing.T) {
	f := newCacheFixture(t)
	f.proj.NotAfterMs = f.now + MaxEphemeralKeyCertTTLMs
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, recovery, _ := ed25519.GenerateKey(nil)
	third := f.proj.Devices[1]
	third.StableID, third.IPv4, third.MachineKeyHex = "third", "100.64.10.3", hex.EncodeToString(pub)
	f.proj.Devices = append(f.proj.Devices, third)
	var elapsed atomic.Int64
	now := func() time.Time { return time.UnixMilli(int64(f.now)).Add(time.Duration(elapsed.Load())) }
	dir := t.TempDir()
	var nodes []*meshPeer
	for i, sk := range []ed25519.PrivateKey{f.edge.MachinePriv, f.peer, priv} {
		rc := RecoveryConfig{HawkID: "self", Port: 8723}
		if i == 0 {
			rc.PublicationDir = dir
			rc.MirrorDir = filepath.Join(t.TempDir(), "mirror")
		}
		nodes = append(nodes, newMeshPeer(t, f, f.proj.Devices[i], sk, rc, now))
	}
	for _, n := range nodes {
		n.connect(t, nodes)
	}
	for _, n := range nodes {
		n.check(t, 0)
	}
	hawk := nodes[0]
	ln, err := gonet.ListenTCP(hawk.stack, meshAddr(hawk.addr, 8723), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- hawk.client.ServeRecovery(ln) }()
	defer func() {
		hawk.client.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	// Worker is now absent. Fast-forward idle intervals, exercising both
	// sides of every half-TTL boundary and the following 30-second poll.
	p := f.proj
	p.TrustEpoch++
	for hour := 0; hour <= 72; hour++ {
		elapsed.Store(int64(time.Duration(hour)*time.Hour + workerSilence))
		if hour%12 == 0 {
			p.IssuedAtMs = uint64(now().UnixMilli())
			p.NotAfterMs = p.IssuedAtMs + MaxEphemeralKeyCertTTLMs
			p.PolicyRevision++
			b := signRecovery(t, f, p, recovery)
			if err := persistBytesAtomic0600(filepath.Join(dir, "current.json"), encoded(t, b)); err != nil {
				t.Fatal(err)
			}
		}
		if err := hawk.client.recoveryStep(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			for _, n := range nodes[1:] {
				if err := n.client.recoveryStep(t.Context()); err != nil {
					t.Fatalf("hour %d on %s: %v", hour, n.addr, err)
				}
			}
			elapsed.Add(int64(recoveryPeriod))
		}
		if hour%12 == 0 {
			checkMeshTraffic(t, nodes[1], nodes[2], hour)
		}
		for _, n := range nodes {
			if got := n.client.cfg.Verifier.ActiveProjection().PolicyRevision; got != p.PolicyRevision {
				t.Fatalf("hour %d: revision %d, want %d", hour, got, p.PolicyRevision)
			}
			if hour%12 == 0 {
				n.check(t, hour)
			}
		}
	}
}
