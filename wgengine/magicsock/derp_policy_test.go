package magicsock

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/net/netcheck"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tstime/mono"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/util/eventbus"
)

func TestDERPPolicyRemovesCachedAndReportedHome(t *testing.T) {
	t.Cleanup(derphttp.HookMapPolicy.SetForTest(func(dm *tailcfg.DERPMap) *tailcfg.DERPMap {
		filtered := dm.Clone()
		delete(filtered.Regions, 999)
		return filtered
	}))
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{
		17: {RegionID: 17}, 999: {RegionID: 999},
	}}
	c := newConn(t.Logf)
	bus := eventbus.New()
	c.health = health.NewTracker(bus)
	client := bus.Client("policy-test")
	defer client.Close()
	c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](client)
	c.myDerp = 999
	c.SetDERPMapWithoutReSTUN(dm)
	if c.myDerp != 0 || c.derpMap.Regions[999] != nil || dm.Regions[999] == nil {
		t.Fatal("policy retained cached home or mutated the control map")
	}
	if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: 999}, true); got != 17 {
		t.Fatalf("unapproved reported home selected: %d", got)
	}
	// Even a stale cached value cannot escape through fallback selection.
	c.myDerp = 999
	if got := c.pickDERPFallback(); got != 17 {
		t.Fatalf("unapproved cached fallback selected: %d", got)
	}
	c.SetDERPMapWithoutReSTUN(&tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{999: {RegionID: 999}}})
	if got := c.maybeSetNearestDERP(&netcheck.Report{PreferredDERP: 999}, true); got != 0 {
		t.Fatalf("empty approved map did not fail closed: %d", got)
	}
}

func TestReadyResumePathRequiresAuthenticatedPairRegion(t *testing.T) {
	old := HookPeerTransportPolicy.Load()
	t.Cleanup(func() { HookPeerTransportPolicy.Store(old) })
	HookPeerTransportPolicy.Store(func(tailcfg.StableNodeID) PeerTransportPolicy { return PeerTransportPolicy{DERPRegions: []int{17}} })
	peer := key.NewNode().Public()
	c := newConn(t.Logf)
	c.transportPeers.Store(peer, (&tailcfg.Node{StableID: "peer", Key: peer}).View())
	c.health = health.NewTracker(eventbus.New())
	c.health.SetDERPRegionConnectedState(23, true)
	ep := &endpoint{c: c, nodeID: 1, publicKey: peer, derpAddr: peerDERPAddress(23)}
	ep.updateDiscoKey(key.NewDisco().Public())
	c.peerMap.upsertEndpoint(ep, key.DiscoPublic{})
	dialing := make(map[int]bool)
	if c.ReadyResumePath(peer, dialing) || dialing[17] {
		t.Fatal("attempt before the map arrives must not consume the dial")
	}
	c.privateKey = key.NewNode()
	c.derpMap = &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{17: {RegionID: 17}, 31: {RegionID: 31}}}
	c.activeDerp = make(map[int]activeDerp)
	for _, region := range []int{17, 31} {
		c.activeDerp[region] = activeDerp{lastWrite: new(time.Time), writeCh: make(chan derpWriteRequest, 1)}
	}
	if c.ReadyResumePath(peer, dialing) || !dialing[17] || dialing[23] {
		t.Fatal("expected a dial of the permitted region only")
	}
	c.health.SetDERPRegionConnectedState(17, true)
	if !c.ReadyResumePath(peer, dialing) {
		t.Fatal("missing pair relay")
	}
	HookPeerTransportPolicy.Store(nil)
	ep.derpAddr = peerDERPAddress(31)
	if c.ReadyResumePath(peer, dialing) || !dialing[31] {
		t.Fatal("unscoped home must be dialed")
	}
	ep.derpAddr = peerDERPAddress(23)
	if !c.ReadyResumePath(peer, dialing) {
		t.Fatal("missed an incremental home change")
	}
}

func TestResumePathRequiresTrustedPermittedLAN(t *testing.T) {
	old := HookPeerTransportPolicy.Load()
	t.Cleanup(func() { HookPeerTransportPolicy.Store(old) })
	allowed := false
	HookPeerTransportPolicy.Store(func(tailcfg.StableNodeID) PeerTransportPolicy {
		return PeerTransportPolicy{NativeUDP: allowed}
	})
	peer := key.NewNode().Public()
	c := newConn(t.Logf)
	c.transportPeers.Store(peer, (&tailcfg.Node{StableID: "peer", Key: peer}).View())
	ep := &endpoint{c: c, nodeID: 1, publicKey: peer}
	ep.updateDiscoKey(key.NewDisco().Public())
	c.peerMap.upsertEndpoint(ep, key.DiscoPublic{})
	ep.bestAddr.ap = netip.MustParseAddrPort("192.0.2.1:12345")
	ep.trustBestAddrUntil = mono.Now().Add(time.Minute)
	c.ProbeResumePath(peer)
	if !ep.lastFullPing.IsZero() || c.ReadyResumePath(peer, nil) {
		t.Fatal("disallowed native path")
	}
	allowed = true
	if !c.ReadyResumePath(peer, nil) {
		t.Fatal("confirmed LAN path must work without a relay")
	}
	ep.trustBestAddrUntil = mono.Now().Add(-time.Minute)
	if c.ReadyResumePath(peer, nil) {
		t.Fatal("stale LAN path")
	}
}

func TestResumeProbeWaitsForEndpointAndNetwork(t *testing.T) {
	c := newConn(t.Logf)
	c.checkNetworkUpDuringTests = true
	c.SetNetworkUp(true)
	peer := key.NewNode().Public()
	if c.ProbeResumePath(peer) {
		t.Fatal("missing endpoint consumed probe")
	}
	ep := &endpoint{c: c, nodeID: 1, publicKey: peer}
	ep.updateDiscoKey(key.NewDisco().Public())
	c.peerMap.upsertEndpoint(ep, key.DiscoPublic{})
	c.SetNetworkUp(false)
	if c.ProbeResumePath(peer) || !ep.lastFullPing.IsZero() {
		t.Fatal("offline endpoint consumed probe")
	}
	c.pconn4.pconn = newBlockForeverConn()
	c.SetNetworkUp(true)
	if c.ProbeResumePath(peer) || !ep.lastFullPing.IsZero() {
		t.Fatal("failed UDP bind consumed probe")
	}
	c.pconn4.pconn = nil
	if !c.ProbeResumePath(peer) || ep.lastFullPing.IsZero() {
		t.Fatal("probe did not run after network recovery")
	}
	first := ep.lastFullPing
	if !c.ProbeResumePath(peer) || ep.lastFullPing != first {
		t.Fatal("existing discovery should count without another ping")
	}
}
