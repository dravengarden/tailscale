// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package magicsock

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/tailscale/derp/derpserver"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/net/netcheck"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/util/eventbus"
	"github.com/sagernet/tailscale/util/usermetric"
)

func useControlHealth(t *testing.T) {
	checkControlHealthDuringNearestDERPInTests = true
	t.Cleanup(func() { checkControlHealthDuringNearestDERPInTests = false })
}

func TestControlWSHomeBounds(t *testing.T) {
	useControlHealth(t)
	synctest.Test(t, func(t *testing.T) {
		bus := eventbus.New()
		defer bus.Close()
		c := newConn(t.Logf)
		c.health = health.NewTracker(bus)
		client := bus.Client("home-bounds")
		defer client.Close()
		c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](client)
		c.SetDERPMapWithoutReSTUN(&tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 901: {RegionID: 901}}})
		var updates atomic.Int32
		c.SetNetInfoCallback(func(*tailcfg.NetInfo) { updates.Add(1) })
		pick := func(want int) int {
			got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: want}, false)
			c.callNetInfoCallback(&tailcfg.NetInfo{PreferredDERP: got})
			return got
		}
		if pick(17) != 17 || pick(901) != 17 {
			t.Fatal("offline home moved")
		}
		c.health.SetControlWSConnected(1, true)
		if pick(901) != 901 {
			t.Fatal("failed to switch on reconnect")
		}
		for i := range 30 {
			if pick(17) != 901 || pick(901) != 901 {
				t.Fatalf("flapped after %d seconds", i)
			}
			time.Sleep(time.Second)
		}
		if pick(17) != 17 {
			t.Fatal("preferred relay remained suppressed")
		}
		synctest.Wait()
		if n := updates.Load(); n != 3 {
			t.Fatalf("got %d updates, want initial home, failover and return", n)
		}
		c.health.SetControlWSConnected(1, false)
		c.health.GotStreamedMapResponse()
		if pick(901) != 901 || pick(17) != 17 {
			t.Fatal("ordinary map poll inherited controlws cooldown")
		}
	})
}

func TestControlWSTwoRelays(t *testing.T) {
	useControlHealth(t)
	t.Run("live", func(t *testing.T) { testTwoRelays(t, true) })
	t.Run("reconnect", func(t *testing.T) { testTwoRelays(t, false) })
}

func testTwoRelays(t *testing.T, live bool) {
	bus := eventbus.New()
	defer bus.Close()
	h := health.NewTracker(bus)
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{}}
	relay := func(id int, delay time.Duration) *atomic.Pointer[derpserver.Server] {
		var current atomic.Pointer[derpserver.Server]
		current.Store(derpserver.New(key.NewNode(), t.Logf))
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/derp/latency-check" {
				time.Sleep(delay)
			}
			s := current.Load()
			if s == nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			derpserver.Handler(s).ServeHTTP(w, r)
		}))
		port := srv.Listener.Addr().(*net.TCPAddr).Port
		node := &tailcfg.DERPNode{Name: fmt.Sprint(id) + "a", RegionID: id, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", STUNPort: -1, DERPPort: port, InsecureForTests: true}
		dm.Regions[id] = &tailcfg.DERPRegion{RegionID: id, RegionCode: fmt.Sprint(id), Nodes: []*tailcfg.DERPNode{node}}
		t.Cleanup(func() {
			srv.Close()
			if s := current.Load(); s != nil {
				s.Close()
			}
		})
		return &current
	}
	first := relay(17, 0)
	second := relay(901, 70*time.Millisecond)
	monitor := netmon.NewStatic()
	defer monitor.Close()
	c, err := NewConn(Options{Logf: t.Logf, NetMon: monitor, EventBus: bus, HealthTracker: h, DisablePortMapper: true, Metrics: new(usermetric.Registry)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.onlyTCP443.Store(true)
	c.SetDERPMapWithoutReSTUN(dm)
	node := key.NewNode()
	if err := c.SetPrivateKey(node); err != nil {
		t.Fatal(err)
	}
	wait := func(condition func() bool) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); !condition(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("relay condition timed out")
			}
		}
	}
	wait(func() bool { return first.Load().IsClientConnectedForTest(node.Public()) })
	h.SetControlWSConnected(1, live)
	first.Swap(nil).Close()
	// Let the normal recent-frame hysteresis expire before checking the backup.
	time.Sleep(netcheck.PreferredDERPFrameTime + 100*time.Millisecond)
	c.ReSTUN("relay failure")
	if !live {
		wait(func() bool { r := c.lastNetCheckReport.Load(); return r != nil && r.PreferredDERP == 901 })
		c.mu.Lock()
		home := c.myDerp
		c.mu.Unlock()
		if home != 17 || second.Load().IsClientConnectedForTest(node.Public()) {
			t.Fatal("changed home without control")
		}
		h.SetControlWSConnected(1, true)
		c.ReSTUN("control returned")
	}
	wait(func() bool { return second.Load().IsClientConnectedForTest(node.Public()) })
	if live {
		// Restore the same endpoint and bring the end of the hold closer.
		// With no peers there is no periodic STUN to rescue a missed retry.
		first.Store(derpserver.New(key.NewNode(), t.Logf))
		c.mu.Lock()
		c.lastWSHomeChange = time.Now().Add(-28 * time.Second)
		c.mu.Unlock()
		c.ReSTUN("preferred returned")
		wait(func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.wsHomeRetry != nil && c.myDerp == 901
		})
		// Lose control across expiry. An idle node has no periodic
		// netcheck that could otherwise discover the restored region.
		h.SetControlWSConnected(1, false)
		wait(func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.wsHomeRetry == nil
		})
		h.SetControlWSConnected(1, true)
		wait(func() bool {
			c.mu.Lock()
			home := c.myDerp
			c.mu.Unlock()
			return home == 17 && first.Load().IsClientConnectedForTest(node.Public())
		})
	}
}

func TestControlWSHomeKeyCycle(t *testing.T) {
	useControlHealth(t)
	synctest.Test(t, func(t *testing.T) {
		bus := eventbus.New()
		defer bus.Close()
		client := bus.Client("home-key-cycle")
		defer client.Close()
		c := newConn(t.Logf)
		c.health = health.NewTracker(bus)
		c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](client)
		eventbus.SubscribeFunc(client, func(health.ControlWSConnected) { c.resumeWSHomeRetry() })
		c.SetDERPMapWithoutReSTUN(&tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 901: {RegionID: 901}}})
		// Keep DERP sockets closed and collect ReSTUN requests behind an
		// active update. Supply the corresponding reports synchronously.
		c.checkNetworkUpDuringTests = true
		c.networkUp.Store(false)
		c.endpointsUpdateActive = true
		node := key.NewNode()
		setKey := func(k key.NodePrivate) {
			t.Helper()
			if err := c.SetPrivateKey(k); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		expectProbe := func(want string) {
			t.Helper()
			synctest.Wait()
			if got := c.wantEndpointsUpdate; got != want {
				t.Fatalf("queued probe %q, want %q", got, want)
			}
			c.wantEndpointsUpdate = ""
		}
		report := func(preferred, want int) {
			t.Helper()
			if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: preferred}, false); got != want {
				t.Fatalf("preferred %d, home %d, want %d", preferred, got, want)
			}
		}
		c.health.SetControlWSConnected(1, true)
		setKey(node)
		expectProbe("set-private-key")
		report(17, 17)
		report(901, 901)
		report(17, 901)
		if c.wsHomeRetry == nil {
			t.Fatal("missing hold timer")
		}
		setKey(key.NodePrivate{})
		time.Sleep(10 * time.Second)
		setKey(node)
		expectProbe("set-private-key")
		report(17, 901)
		time.Sleep(20 * time.Second)
		expectProbe("controlws-home-recheck")
		report(17, 17)

		// If the hold expires while stopped, reconnect may add one probe
		// to the normal key initialization. A live report consumes it.
		report(901, 17)
		setKey(key.NodePrivate{})
		time.Sleep(30 * time.Second)
		expectProbe("")
		c.health.SetControlWSConnected(1, false)
		time.Sleep(3 * time.Hour)
		expectProbe("")
		setKey(node)
		expectProbe("set-private-key")
		c.health.SetControlWSConnected(1, true)
		expectProbe("controlws-home-recheck")
		report(17, 17)
		c.health.SetControlWSConnected(1, false)
		c.health.SetControlWSConnected(1, true)
		time.Sleep(time.Minute)
		expectProbe("")
	})
}
