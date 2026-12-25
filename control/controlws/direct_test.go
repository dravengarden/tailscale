// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/ipn/ipnstate"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/packet"
	"github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/types/persist"
	"github.com/sagernet/tailscale/util/eventbus"
	"github.com/sagernet/tailscale/util/usermetric"
	"github.com/sagernet/tailscale/wgengine/magicsock"
	"github.com/sagernet/tailscale/wgengine/wgcfg"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// Only the host TUN is simulated. WireGuard encrypts and authenticates real IP
// packets and magicsock has only loopback UDP sockets, with no relay configured.
type directTUN struct {
	tun.Device
	out, in chan []byte
	done    chan struct{}
}

func (d *directTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	select {
	case p := <-d.out:
		sizes[0] = copy(bufs[0][off:], p)
		return 1, nil
	case <-d.done:
		return 0, io.EOF
	}
}

func (d *directTUN) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		select {
		case d.in <- bytes.Clone(b[off:]):
		case <-d.done:
			return 0, io.EOF
		}
	}
	return len(bufs), nil
}

func (d *directTUN) Close() error { close(d.done); return d.Device.Close() }

type loopbackListener struct{}

func (loopbackListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	addr := "127.0.0.1:0"
	if network == "udp6" {
		addr = "[::1]:0"
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, network, addr)
}

func directControlServer(t *testing.T, f *cacheFixture) (string, func()) {
	t.Helper()
	proj, err := SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	runtimes := map[string]chan *NodeRuntime{"self": make(chan *NodeRuntime, 1), "peer": make(chan *NodeRuntime, 1)}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/edge/challenge" {
			json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		_, data, err := ws.Read(ctx)
		var m controlServerMsg
		if err != nil || json.Unmarshal(data, &m) != nil || m.Runtime == nil {
			return
		}
		id := m.Runtime.StableID
		other := "peer"
		if id == "peer" {
			other = "self"
		}
		select {
		case runtimes[other] <- m.Runtime:
		case <-ctx.Done():
			return
		}
		select {
		case rt := <-runtimes[id]:
			for _, msg := range []controlServerMsg{{Type: "projection", Envelope: proj}, {Type: "runtime_snapshot", Runtimes: []*NodeRuntime{rt}}} {
				data, _ := json.Marshal(msg)
				if ws.Write(ctx, websocket.MessageText, data) != nil {
					return
				}
			}
			select {
			case <-stop:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}))
	shutdown := sync.OnceFunc(func() {
		s.Close()
		close(stop)
	})
	t.Cleanup(shutdown)
	return s.URL, shutdown
}

type directPeer struct {
	c     *ControlClient
	m     *magicsock.Conn
	node  key.NodePrivate
	tun   *directTUN
	ready chan *netmap.NetworkMap
	ip    netip.Addr
	close func()
}

func startDirectPeer(t *testing.T, f *cacheFixture, node key.NodePrivate, keepDisco bool) *directPeer {
	t.Helper()
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	v, err := NewClientVerifier(f.root.Public().(ed25519.PublicKey), f.auth.Public().(ed25519.PublicKey), f.path)
	if err != nil {
		t.Fatal(err)
	}
	opts := magicsock.Options{Logf: t.Logf, NetMon: netmon.NewStatic(), EventBus: bus, TestOnlyPacketListener: loopbackListener{}, DisablePortMapper: true, Metrics: new(usermetric.Registry)}
	if keepDisco {
		store := NewDiscoKeyStore(v, f.edge, nil)
		opts.ForceDiscoKey = store.LoadOrCreate()
		opts.RotateDiscoKey = store.Rotate
	}
	m, err := magicsock.NewConn(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if err := m.SetPrivateKey(node); err != nil {
		t.Fatal(err)
	}
	d := &directTUN{tstun.NewFake(), make(chan []byte, 1), make(chan []byte, 16), make(chan struct{})}
	p := &directPeer{m: m, node: node, tun: d, ready: make(chan *netmap.NetworkMap, 1)}
	onMap := func(nm *netmap.NetworkMap) {
		if len(nm.Peers) == 1 {
			select {
			case p.ready <- nm:
			default:
			}
		}
	}
	c, err := NewControlClient(controlclient.Options{
		SkipStartForTests: true, Persist: persist.Persist{PrivateNodeKey: node}, DiscoPublicKey: m.DiscoPublicKey(),
	}, ControlClientConfig{Edge: f.edge, Verifier: v, OnNetMap: onMap})
	if err != nil {
		t.Fatal(err)
	}
	p.c = c
	t.Cleanup(c.Shutdown)
	c.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.LocalPort())}})
	c.Start()
	return p
}

func (p *directPeer) connect(t *testing.T) {
	t.Helper()
	var nm *netmap.NetworkMap
	select {
	case nm = <-p.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("no verified peer map")
	}
	p.ip = nm.SelfNode.Addresses().At(0).Addr()
	peer := nm.Peers[0]
	if peer.HomeDERP() != 0 || peer.Endpoints().Len() != 1 {
		t.Fatal("expected direct-only peer")
	}
	p.m.SetNetworkMap(nm.SelfNode, nm.Peers)
	wg := wgcfg.NewDevice(context.Background(), p.tun, p.m.Bind(), device.NewLogger(device.LogLevelError, ""), 1)
	p.close = sync.OnceFunc(func() { p.c.Shutdown(); wg.Close(); p.m.Close() })
	t.Cleanup(p.close)
	pub := peer.Key().Raw32()
	if err := wg.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%x\nallowed_ip=%s\n", p.node.Raw32(), pub, pub, peer.Addresses().At(0))); err != nil {
		t.Fatal(err)
	}
	if err := wg.Up(); err != nil {
		t.Fatal(err)
	}
}

func (p *directPeer) probe() <-chan *ipnstate.PingResult {
	ch := make(chan *ipnstate.PingResult, 1)
	p.m.Ping(p.c.LastNetMap().Peers[0], new(ipnstate.PingResult), 0, func(r *ipnstate.PingResult) { ch <- r })
	return ch
}

func (p *directPeer) sendTo(other *directPeer, tag string, timeout time.Duration) bool {
	msg := packet.Generate(packet.UDP4Header{IP4Header: packet.IP4Header{Src: p.ip, Dst: other.ip}, SrcPort: 3210, DstPort: 4321}, []byte(tag))
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case p.tun.out <- msg:
		default:
		}
		select {
		case data := <-other.tun.in:
			if bytes.Equal(data, msg) {
				return true
			}
		case <-ticker.C:
		case <-deadline.C:
			return false
		}
	}
}

func TestDirectRestartWithoutControl(t *testing.T) {
	for _, persist := range []bool{true, false} {
		t.Run(fmt.Sprintf("persist=%v", persist), func(t *testing.T) {
			a := newCacheFixture(t)
			url, stop := directControlServer(t, a)
			a.edge.BaseURL = url
			b := *a
			b.path = filepath.Join(t.TempDir(), "monotonic.json")
			cert := *a.edge.ParsedCert
			cert.StableID, cert.MachineKeyHex = "peer", a.proj.Devices[1].MachineKeyHex
			env, _ := SignEnvelope(cert, DomainDeviceCert, "auth", a.auth)
			b.edge = &EdgeClient{BaseURL: url, MachinePriv: a.peer, DeviceCert: env, ParsedCert: &cert}
			node := key.NewNode()
			x := startDirectPeer(t, a, node, persist)
			y := startDirectPeer(t, &b, key.NewNode(), true)
			x.connect(t)
			y.connect(t)
			for _, probe := range []<-chan *ipnstate.PingResult{x.probe(), y.probe()} {
				select {
				case res := <-probe:
					if res.Endpoint == "" {
						t.Fatalf("no direct path: %+v", res)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("initial discovery failed")
				}
			}
			if !x.sendTo(y, "before", 3*time.Second) || !y.sendTo(x, "reply", 3*time.Second) {
				t.Fatal("initial WireGuard exchange failed")
			}
			if !x.c.Connected() || !y.c.Connected() {
				t.Fatal("expected live control before outage")
			}
			stop()
			x.close()
			restarted := startDirectPeer(t, a, node, persist)
			restarted.connect(t)
			if restarted.c.Connected() {
				t.Fatal("unexpected control connection")
			}
			probe := restarted.probe()
			// Both arms get the same discovery and WireGuard retry windows.
			// The other client retains its old path and session throughout.
			direct := false
			select {
			case res := <-probe:
				direct = res.Endpoint != ""
			case <-time.After(2 * time.Second):
			}
			passed := restarted.sendTo(y, "offline", 12*time.Second)
			if direct != persist || passed != persist {
				t.Fatalf("persist=%v, direct discovery=%v, WireGuard=%v", persist, direct, passed)
			}
			if passed && !y.sendTo(restarted, "offline reply", 3*time.Second) {
				t.Fatal("offline reply failed")
			}
		})
	}
}
