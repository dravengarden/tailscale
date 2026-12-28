package magicsock

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/tailscale/syncs"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tstime/mono"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/wireguard-go/device"
)

// PeerTransportPolicy is an optional embedding boundary. NativeUDP includes
// discovery, not just WireGuard data. DERPRegions confines both discovery and
// data to the same region set; it also constrains reverse-route reuse.
type PeerTransportPolicy struct {
	NativeUDP             bool
	ProxyUDP              bool
	DERPRegions           []int
	UnderlayAddressFamily PeerUnderlayAddressFamily
	// HedgeCopies, when at least two with a nonzero budget, copies native
	// WireGuard data to up to HedgeCopies-1 additional pong-confirmed direct
	// endpoints. The zero value preserves single-path sends.
	HedgeCopies               uint8
	HedgeBudgetBytesPerSecond uint32
}

// PeerUnderlayAddressFamily restricts only a peer's outer UDP endpoints.
// It does not restrict WireGuard's inner addresses or shared DERP sockets.
// The zero value preserves the legacy dual-stack behavior.
type PeerUnderlayAddressFamily uint8

const (
	PeerUnderlayDualStack PeerUnderlayAddressFamily = iota
	PeerUnderlayIPv4Only
	PeerUnderlayIPv6Only
)

func (c *Conn) permitsPeerAddress(peer key.NodePublic, address netip.AddrPort) bool {
	p, scoped := c.transportPolicy(peer)
	if !scoped || p.UnderlayAddressFamily == PeerUnderlayDualStack {
		return true
	}
	if !address.IsValid() {
		return false
	}
	switch p.UnderlayAddressFamily {
	case PeerUnderlayDualStack:
		return true
	case PeerUnderlayIPv4Only:
		return address.Addr().Unmap().Is4()
	case PeerUnderlayIPv6Only:
		return address.Addr().Unmap().Is6()
	default:
		return false
	}
}

func (c *Conn) permitsDiscoAddress(disco key.DiscoPublic, address netip.AddrPort) bool {
	if HookPeerTransportPolicy.Load() == nil {
		return true
	}
	found, allowed := false, true
	c.transportDiscoKeys.Range(func(k, value any) bool {
		if value.(key.DiscoPublic) == disco {
			found = true
			allowed = allowed && c.permitsPeerAddress(k.(key.NodePublic), address)
		}
		return allowed
	})
	return found && allowed
}

// HookPeerTransportPolicy returns the embedding application's explicit policy
// for a control-authenticated stable node identity. An empty policy denies all
// paths. With no hook installed, upstream behavior is unchanged.
// Scoped mode supports Tailscale discovery peers only. WireGuard-only peers
// cannot establish a control-authenticated discovery identity after roaming
// and are denied rather than admitting unknown UDP or emitting cookie replies.
// The callback must be bounded and must not call back into Conn.
var HookPeerTransportPolicy syncs.AtomicValue[func(tailcfg.StableNodeID) PeerTransportPolicy]

// HookHomeDERPRegion confines the advertised receive rendezvous without
// removing regions needed by other scoped peers from the shared DERP map.
var HookHomeDERPRegion syncs.AtomicValue[func() int]

// HookFallbackDERPRegions is an optional legacy embedding boundary for a
// deliberately filtered DERP map. A peer may advertise a home outside that
// map. Retain the approved rendezvous connections and use the first approved
// region in that case; never reopen the filtered authority. Both endpoints
// must share a rendezvous. Explicit per-peer policy takes precedence.
// This hook does not change native UDP or WireGuard peer authorization.
var HookFallbackDERPRegions syncs.AtomicValue[func() []int]

// HookPeerTransportObservation is local, bounded telemetry. It never carries
// packet contents, keys, destinations, or credentials. "sent" means a socket
// write succeeded, not that the remote application acknowledged the packet.
var HookPeerTransportObservation syncs.AtomicValue[func(tailcfg.StableNodeID, string, int, string, int)]

func (c *Conn) observePeerTransport(peer key.NodePublic, path string, region int, action string, bytes int) {
	if hook := HookPeerTransportObservation.Load(); hook != nil {
		if node, ok := c.transportPeers.Load(peer); ok {
			hook(node.(tailcfg.NodeView).StableID(), path, region, action, bytes)
		}
	}
}

func (c *Conn) transportPolicy(peer key.NodePublic) (PeerTransportPolicy, bool) {
	hook := HookPeerTransportPolicy.Load()
	if hook == nil {
		return PeerTransportPolicy{}, false
	}
	node, ok := c.transportPeers.Load(peer)
	if !ok {
		return PeerTransportPolicy{}, true
	}
	view := node.(tailcfg.NodeView)
	if view.IsWireGuardOnly() {
		return PeerTransportPolicy{}, true
	}
	return hook(view.StableID()), true
}

func (c *Conn) permitsNativePeer(peer key.NodePublic, peerRelay bool) bool {
	p, scoped := c.transportPolicy(peer)
	return !scoped || (!peerRelay && p.NativeUDP)
}

// selectPeerDERP never substitutes an unauthorized reverse route or region.
// The first region is the deterministic rendezvous when the peer advertises
// a home outside its approved set. Both scoped peers must share that region.
func (c *Conn) selectPeerDERP(peer key.NodePublic, region int) (int, bool) {
	p, scoped := c.transportPolicy(peer)
	if !scoped {
		if hook := HookFallbackDERPRegions.Load(); hook != nil {
			p.DERPRegions = hook()
		} else {
			return region, true
		}
	}
	if len(p.DERPRegions) == 0 {
		return 0, false
	}
	if !slices.Contains(p.DERPRegions, region) {
		region = p.DERPRegions[0]
	}
	// The peer's home announcement can lag failover. Use only an
	// authenticated standby already allowed for this pair.
	if c.relayQuota.Blocked(region) && c.relayUnavailable(region) {
		hint, _ := c.relayHints.Load(peer)
		now := time.Now()
		usable := func(alt int) bool {
			return alt != region && !now.Before(hint.gone[alt]) && !c.relayUnavailable(alt) && c.health.DERPRegionConnected(alt)
		}
		if hint.last != 0 && slices.Contains(p.DERPRegions, hint.last) && usable(hint.last) {
			return hint.last, true
		}
		for _, alt := range p.DERPRegions {
			if usable(alt) {
				return alt, true
			}
		}
		return 0, false
	}
	return region, true
}

func (c *Conn) permitsPeerDERP(peer key.NodePublic, region int) bool {
	p, scoped := c.transportPolicy(peer)
	if !scoped {
		if hook := HookFallbackDERPRegions.Load(); hook != nil {
			return slices.Contains(hook(), region)
		}
	}
	return !scoped || slices.Contains(p.DERPRegions, region)
}

// Discovery can identify peers by a disco key before their UDP endpoint is
// known. Ambiguous disco keys are admitted only if every matching peer agrees.
func (c *Conn) permitsNativeDisco(disco key.DiscoPublic, peerRelay bool) bool {
	if HookPeerTransportPolicy.Load() == nil {
		return true
	}
	found, allowed := false, true
	c.transportPeers.Range(func(k, _ any) bool {
		current, exists := c.transportDiscoKeys.Load(k)
		if exists && current.(key.DiscoPublic) == disco {
			found = true
			allowed = allowed && c.permitsNativePeer(k.(key.NodePublic), peerRelay)
		}
		return allowed
	})
	return found && allowed
}

func peerDERPAddress(region int) netip.AddrPort {
	return netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, uint16(region))
}

func (c *Conn) requiredPeerDERPs() map[int]bool {
	regions := make(map[int]bool)
	if HookPeerTransportPolicy.Load() == nil {
		if hook := HookFallbackDERPRegions.Load(); hook != nil {
			for _, region := range hook() {
				regions[region] = true
			}
		}
		return regions
	}
	c.transportPeers.Range(func(k, _ any) bool {
		p, _ := c.transportPolicy(k.(key.NodePublic))
		for _, region := range p.DERPRegions {
			regions[region] = true
		}
		return true
	})
	return regions
}

func (c *Conn) ensurePeerPolicyDERPs() {
	for region := range c.requiredPeerDERPs() {
		c.goDerpConnect(region)
	}
}

// ReadyResumePath follows live home changes, including incremental updates.
// Request at most one dial per region during the caller's startup pass.
func (c *Conn) ReadyResumePath(peer key.NodePublic, dialing map[int]bool) bool {
	c.mu.Lock()
	ep, ok := c.peerMap.endpointForNodeKey(peer)
	c.mu.Unlock()
	if !ok {
		return false
	}
	ep.mu.Lock()
	home := int(ep.derpAddr.Port())
	direct := ep.bestAddr.epAddr
	trusted := direct.isDirect() && mono.Now().Before(ep.trustBestAddrUntil)
	ep.mu.Unlock()
	if trusted && c.permitsNativePeer(peer, false) && c.permitsPeerAddress(peer, direct.ap) {
		return true
	}
	region, ok := c.selectPeerDERP(peer, home)
	if !ok || region <= 0 {
		return false
	}
	if c.health.DERPRegionConnected(region) {
		return true
	}
	if !dialing[region] {
		// The key or DERP map may still be arriving. Only count a dial
		// once a writer exists. Creating the writer starts the actual
		// network connection asynchronously.
		dialing[region] = c.derpWriteChanForRegion(region, key.NodePublic{}) != nil
	}
	return false
}

// NetworkUp reports whether magicsock can currently attempt network sends.
func (c *Conn) NetworkUp() bool { return !c.networkDown() }

// ProbeResumePath tries advertised native addresses without a relay.
// It returns false if discovery must wait for the network or endpoint.
// A peer that needs no discovery is already done.
func (c *Conn) ProbeResumePath(peer key.NodePublic) bool {
	c.mu.Lock()
	ep, ok := c.peerMap.endpointForNodeKey(peer)
	c.mu.Unlock()
	if !ok {
		return false
	}
	// A link can return before Rebind replaces a failed startup socket.
	// Check the socket outside ep.mu so we never nest the two locks.
	unbound := c.udp4Unbound()
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if c.networkDown() {
		return false
	}
	if !ep.expired && !ep.isWireguardOnly && ep.lastFullPing.IsZero() && c.permitsNativePeer(peer, false) {
		if unbound {
			return false
		}
		ep.sendDiscoPingsLocked(mono.Now(), false)
	}
	return true
}

// TrackResumePeers limits startup hints to the restored peer snapshot.
func (c *Conn) TrackResumePeers(peers []key.NodePublic) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resumePeers = make(map[key.NodePublic]uint32, len(peers))
	c.resumeResponses = make(map[uint32]key.NodePublic, len(peers))
	for _, peer := range peers {
		c.resumePeers[peer] = 0
	}
}

// noteResumeIndex tracks the latest real WireGuard sender index per
// startup peer. Retries replace stale hints without changing routing.
func (c *Conn) noteResumeIndex(peer key.NodePublic, index uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, pending := c.resumePeers[peer]; pending {
		if c.resumeResponses[last] == peer {
			delete(c.resumeResponses, last)
		}
		c.resumePeers[peer] = index
		c.resumeResponses[index] = peer
	}
}

func (c *Conn) resumeReceiverLocked(b []byte) (key.NodePublic, bool) {
	var index uint32
	switch {
	case len(b) == device.MessageResponseSize && binary.LittleEndian.Uint32(b) == device.MessageResponseType:
		index = binary.LittleEndian.Uint32(b[8:])
	case len(b) == device.MessageCookieReplySize && binary.LittleEndian.Uint32(b) == device.MessageCookieReplyType:
		index = binary.LittleEndian.Uint32(b[4:])
	default:
		return key.NodePublic{}, false
	}
	peer, ok := c.resumeResponses[index]
	return peer, ok
}

// ForgetResumeResponses drops all startup lookup hints.
func (c *Conn) ForgetResumeResponses() {
	c.mu.Lock()
	c.resumePeers = nil
	c.resumeResponses = nil
	c.mu.Unlock()
}
