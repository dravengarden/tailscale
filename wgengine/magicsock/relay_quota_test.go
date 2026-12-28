// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package magicsock

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/derp/derpserver"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/net/netcheck"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/syncs"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/util/eventbus"
)

func TestRelayQuotaStandbyAndReset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1800")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	t.Cleanup(derphttp.HookWebSocketRegionPolicy.SetForTest(func(int, *tailcfg.DERPNode, string) (string, bool) {
		return "ws" + strings.TrimPrefix(srv.URL, "http"), true
	}))
	c := newConn(t.Logf)
	bus := eventbus.New()
	defer bus.Close()
	c.health = health.NewTracker(bus)
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 18: {RegionID: 18}}}
	c.SetDERPMapWithoutReSTUN(dm)
	dc := derphttp.NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return dm.Regions[17] })
	defer dc.Close()
	dc.RelayQuota = &c.relayQuota
	refuse := func() {
		if dc.Connect(t.Context()) == nil || !c.relayQuota.Blocked(17) {
			t.Fatal("missing cooldown")
		}
	}
	refuse()
	c.SetDERPMapWithoutReSTUN(dm.Clone())
	if !c.relayQuota.Blocked(17) {
		t.Fatal("unchanged map cleared cooldown")
	}
	old := HookPeerTransportPolicy.Load()
	defer HookPeerTransportPolicy.Store(old)
	peer := key.NewNode().Public()
	c.transportPeers.Store(peer, (&tailcfg.Node{StableID: "peer", Key: peer}).View())
	HookPeerTransportPolicy.Store(func(tailcfg.StableNodeID) PeerTransportPolicy { return PeerTransportPolicy{DERPRegions: []int{17, 18}} })
	c.health.SetDERPRegionConnectedState(19, true)
	if _, ok := c.selectPeerDERP(peer, 17); ok {
		t.Fatal("used unapproved or disconnected relay")
	}
	c.health.SetDERPRegionConnectedState(18, true)
	if got, ok := c.selectPeerDERP(peer, 17); !ok || got != 18 {
		t.Fatalf("standby = %d", got)
	}
	HookPeerTransportPolicy.Store(old)
	next := dm.Clone()
	next.Regions[17].RegionCode = "new"
	c.SetDERPMapWithoutReSTUN(next)
	if !c.relayQuota.Blocked(17) {
		t.Fatal("map change bypassed retry minimum")
	}
	c.SetNetworkUp(false)
	if !c.relayQuota.Blocked(17) {
		t.Fatal("network change bypassed retry minimum")
	}
}

func quotaReader(t *testing.T, canary bool) *Conn {
	t.Helper()
	c, _, _ := quotaReaderClient(t, canary, new(atomic.Bool))
	return c
}

func quotaReaderClient(t *testing.T, canary bool, legacy *atomic.Bool) (*Conn, *derphttp.Client, *derpserver.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if canary {
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}})
			if err == nil {
				ws.Close(4029, "quota")
			}
			return
		}
		w.Header().Set("Retry-After", "1800")
		w.WriteHeader(429)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(derphttp.HookQuotaShedRetryAfter.SetForTest(func(id int, d time.Duration) {
		if canary && d == 0 {
			legacy.Store(true)
		}
	}))
	t.Cleanup(derphttp.HookWebSocketRegionPolicy.SetForTest(func(int, *tailcfg.DERPNode, string) (string, bool) {
		if legacy.Load() {
			return "", false
		}
		return "ws" + strings.TrimPrefix(srv.URL, "http"), true
	}))
	c := newConn(t.Logf)
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	c.health = health.NewTracker(bus)
	client := bus.Client("home")
	t.Cleanup(client.Close)
	c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](client)
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 18: {RegionID: 18}, 19: {RegionID: 19, NoMeasureNoHome: true}}}
	server := derpserver.New(key.NewNode(), t.Logf)
	{
		t.Cleanup(func() { server.Close() })
		legacyServer := httptest.NewTLSServer(derpserver.Handler(server))
		t.Cleanup(legacyServer.Close)
		addr := legacyServer.Listener.Addr().(*net.TCPAddr)
		dm.Regions[17].Nodes = []*tailcfg.DERPNode{{Name: "test", RegionID: 17, HostName: addr.IP.String(), IPv4: addr.IP.String(), IPv6: "none", DERPPort: addr.Port, InsecureForTests: true}}
	}
	c.SetDERPMapWithoutReSTUN(dm)
	c.myDerp = 17
	c.endpointsUpdateActive = true
	dc := derphttp.NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return dm.Regions[17] })
	dc.RelayQuota = &c.relayQuota
	ctx, cancel := context.WithCancel(t.Context())
	wg := syncs.NewWaitGroupChan()
	wg.Add(1)
	go c.runDerpReader(ctx, 17, dc, wg, syncs.ClosedChan())
	t.Cleanup(func() { cancel(); dc.Close(); <-wg.DoneChan() })
	for end := time.Now().Add(2 * time.Second); !c.relayQuota.Blocked(17) || canary && !legacy.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no refusal")
		}
	}
	return c, dc, server
}

func TestRelayQuotaCanaryClose(t *testing.T) {
	c := quotaReader(t, true)
	for end := time.Now().Add(2 * time.Second); !c.health.DERPRegionConnected(17); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("reader did not receive legacy server info")
		}
	}
	old := HookFallbackDERPRegions.Load()
	defer HookFallbackDERPRegions.Store(old)
	HookFallbackDERPRegions.Store(func() []int { return []int{17, 18} })
	if id, ok := c.selectPeerDERP(key.NewNode().Public(), 17); !ok || id != 17 {
		t.Fatal("legacy transport suppressed")
	}
}

func TestRelayQuotaIdleHome(t *testing.T) {
	c := quotaReader(t, false)
	c.health.SetDERPRegionConnectedState(18, true)
	for end := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		why := c.wantEndpointsUpdate
		c.mu.Unlock()
		if why == "derp-recv-error" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("missing idle ReSTUN")
		}
	}
	if got := c.pickDERPFallback(); got != 18 {
		t.Errorf("fallback %d", got)
	}
	if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: 17}, false); got != 18 {
		t.Fatalf("idle home %d", got)
	}
}

func TestRelayQuotaPeerRoute(t *testing.T) {
	c := quotaReader(t, false)
	old := HookFallbackDERPRegions.Load()
	defer HookFallbackDERPRegions.Store(old)
	HookFallbackDERPRegions.Store(func() []int { return []int{17, 18, 19} })
	peer := key.NewNode().Public()
	c.health.SetDERPRegionConnectedState(18, true)
	c.health.SetDERPRegionConnectedState(19, true)
	c.transportPeers.Store(peer, (&tailcfg.Node{StableID: "peer", Key: peer}).View())
	c.addDerpPeerRoute(peer, 19, nil)
	if id, ok := c.selectPeerDERP(peer, 17); !ok || id != 19 {
		t.Fatalf("peer seen on last standby, selected %d", id)
	}

	c.notePeerGone(peer, 19, nil)
	if id, ok := c.selectPeerDERP(peer, 17); !ok || id != 18 {
		t.Fatalf("gone route selected: %d", id)
	}
	c.notePeerGone(peer, 18, nil)
	if _, ok := c.selectPeerDERP(peer, 17); ok {
		t.Fatal("all standbys reported peer gone")
	}
	c.addDerpPeerRoute(peer, 19, nil)
	if id, ok := c.selectPeerDERP(peer, 17); !ok || id != 19 {
		t.Fatal("fresh packet did not restore route")
	}
}

func TestRelayQuotaAllRefused(t *testing.T) {
	c := quotaReader(t, false)
	dm := c.derpMapAtomic.Load()
	dc := derphttp.NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return dm.Regions[18] })
	defer dc.Close()
	dc.RelayQuota = &c.relayQuota
	if dc.Connect(t.Context()) == nil || !c.relayQuota.Blocked(18) {
		t.Fatal("missing second refusal")
	}
	if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: 18}, false); got != 17 {
		t.Fatalf("lost last home: %d", got)
	}
}

func TestRelayQuotaPinnedHome(t *testing.T) {
	c := quotaReader(t, false)
	old := HookHomeDERPRegion.Load()
	defer HookHomeDERPRegion.Store(old)
	HookHomeDERPRegion.Store(func() int { return 17 })
	c.health.SetDERPRegionConnectedState(18, true)
	if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: 18}, false); got != 17 {
		t.Fatalf("escaped home policy: %d", got)
	}
}

func TestRelayQuotaLateLegacyWriter(t *testing.T) {
	var legacy atomic.Bool
	c, dc, server := quotaReaderClient(t, false, &legacy)
	// Allow the reader to enter its long wait before changing policy.
	time.Sleep(50 * time.Millisecond)
	legacy.Store(true)
	if err := dc.Send(key.NewNode().Public(), []byte("test")); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(2 * time.Second); !c.health.DERPRegionConnected(17); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("writer connected but reader never received server info")
		}
	}
	legacy.Store(false)
	if c.relayUnavailable(17) || !c.relayQuota.Blocked(17) {
		t.Fatal("legacy server info must restore routing without lifting the upgrade limit")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(2 * time.Second); !c.relayUnavailable(17); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("blocked upgrade left the dead legacy region available")
		}
	}
	if got := c.quotaHome(17); got != 18 {
		t.Fatalf("home = %d, want 18", got)
	}
	// A blocked dial requests one endpoint update. A reader stuck on
	// normal backoff would request another within the next 60 ms.
	time.Sleep(50 * time.Millisecond)
	c.mu.Lock()
	c.wantEndpointsUpdate = ""
	c.mu.Unlock()
	time.Sleep(250 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wantEndpointsUpdate != "" {
		t.Fatalf("reader retried during quota wait: %s", c.wantEndpointsUpdate)
	}
}

type quotaRejection struct{}

func (quotaRejection) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"1800"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

func TestRelayQuotaExpiredHome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := http.DefaultTransport
		http.DefaultTransport = quotaRejection{}
		defer func() { http.DefaultTransport = old }()
		defer derphttp.HookWebSocketRegionPolicy.SetForTest(func(int, *tailcfg.DERPNode, string) (string, bool) { return "ws://relay.test/ws", true })()
		c := newConn(t.Logf)
		dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 18: {RegionID: 18}}}
		c.SetDERPMapWithoutReSTUN(dm)
		refuse := func(id int) {
			dc := derphttp.NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return dm.Regions[id] })
			defer dc.Close()
			dc.RelayQuota = &c.relayQuota
			if dc.Connect(t.Context()) == nil || !c.relayQuota.Blocked(id) {
				t.Fatal("expected refusal")
			}
		}
		c.myDerp = 17
		refuse(17)
		c.myDerp = c.quotaHome(17)
		if c.myDerp != 18 {
			t.Fatal("did not fail over")
		}
		// The old reader is gone. No call clears its expired dial deadline.
		time.Sleep(16 * time.Minute)
		if c.relayUnavailable(17) {
			t.Error("expired region excluded forever")
		}
		refuse(18)
		if got := c.quotaHome(18); got != 17 {
			t.Fatalf("kept refused home %d", got)
		}
		refuse(17)
		for range 10 {
			if got := c.quotaHome(17); got != 18 {
				t.Fatalf("flapped to %d", got)
			}
			time.Sleep(time.Second)
		}
		// At the next expiry only the first region is dialable, but it
		// still has a grace period for a possible in-flight reconnect.
		for c.relayQuota.Blocked(17) {
			time.Sleep(time.Second)
		}
		refuse(18)
		if got := c.quotaHome(18); got != 17 {
			t.Fatalf("ignored dialable region during grace: %d", got)
		}
	})
}
