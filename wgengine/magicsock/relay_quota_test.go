// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package magicsock

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/net/netmon"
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
	if c.relayQuota.Blocked(17) {
		t.Fatal("changed map retained cooldown")
	}
	refuse()
	c.SetNetworkUp(false)
	if c.relayQuota.Blocked(17) {
		t.Fatal("network change retained cooldown")
	}
}
