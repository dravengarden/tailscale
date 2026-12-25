// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"

	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/dnstype"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/util/set"
	"github.com/sagernet/tailscale/wgengine/filter"
	"go4.org/mem"
)

const (
	// MaxEphemeralKeyCertTTLMs matches `tailnet_control_core::MAX_EPHEMERAL_KEY_CERT_TTL_MS` (24 h).
	MaxEphemeralKeyCertTTLMs uint64 = 24 * 60 * 60 * 1000
	// EphemeralKeySkewMs tolerates minor clock skew when checking issued_at_ms.
	EphemeralKeySkewMs uint64 = 60 * 1000
)

var (
	ErrSelfDeviceNotFound   = errors.New("controlws: self stable_id not found or revoked in projection")
	ErrInvalidEphemeralCert = errors.New("controlws: invalid or non-monotonic ephemeral key cert")
	errExpiredPeerCert      = fmt.Errorf("%w: expired", ErrInvalidEphemeralCert)
)

// NodeRuntime matches `tailnet_control_core::NodeRuntime` byte-for-byte.
type NodeRuntime struct {
	StableID         string          `json:"stable_id"`
	Endpoints        []string        `json:"endpoints"`
	HomeDERP         uint16          `json:"home_derp"`
	EphemeralKeyCert *SignedEnvelope `json:"ephemeral_key_cert"`
	LastSeenMs       uint64          `json:"last_seen_ms"`
}

// VerifiedPeerRuntime holds cryptographically verified runtime WireGuard/Disco
// keys and endpoints for a peer derived from its AuthoritativeDevice.MachineKeyHex.
type VerifiedPeerRuntime struct {
	expiresAtMs   uint64
	runtime       *NodeRuntime
	StableID      string
	Generation    uint64
	MachineKeyHex string
	NodeKey       key.NodePublic
	DiscoKey      key.DiscoPublic
	KeySeq        uint64
	HomeDERP      int
	Endpoints     []netip.AddrPort
	LastSeenMs    uint64
}

// SignEphemeralKeyCert signs a device's current ephemeral WireGuard NodePublic
// and DiscoPublic keys using its long-lived Ed25519 machine identity key.
func SignEphemeralKeyCert(
	machinePriv ed25519.PrivateKey,
	signerKeyID string,
	stableID string,
	generation uint64,
	nodePub key.NodePublic,
	discoPub key.DiscoPublic,
	keySeq uint64,
	nowMs uint64,
	ttlMs uint64,
) (*SignedEnvelope, error) {
	if ttlMs == 0 || ttlMs > MaxEphemeralKeyCertTTLMs {
		ttlMs = MaxEphemeralKeyCertTTLMs
	}
	rawNode := nodePub.Raw32()
	rawDisco := discoPub.Raw32()
	cert := EphemeralKeyCert{
		Version:     1,
		StableID:    stableID,
		Generation:  generation,
		NodeKeyHex:  hex.EncodeToString(rawNode[:]),
		DiscoKeyHex: hex.EncodeToString(rawDisco[:]),
		KeySeq:      keySeq,
		IssuedAtMs:  nowMs,
		ExpiresAtMs: nowMs + ttlMs,
	}
	return SignEnvelope(cert, DomainKeyCert, signerKeyID, machinePriv)
}

// VerifyPeerRuntime verifies a peer's `NodeRuntime.EphemeralKeyCert` against
// the authoritative `AuthoritativeDevice.MachineKeyHex` and enforces monotonic
// `key_seq` per `stable_id`.
func (cv *ClientVerifier) VerifyPeerRuntime(
	dev *AuthoritativeDevice,
	rt *NodeRuntime,
	wallNowMs uint64,
) (*VerifiedPeerRuntime, error) {
	if dev == nil || rt == nil || rt.EphemeralKeyCert == nil {
		return nil, ErrInvalidEphemeralCert
	}
	if rt.StableID != dev.StableID {
		return nil, ErrInvalidEphemeralCert
	}
	pubBytes, err := hex.DecodeString(dev.MachineKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, ErrInvalidEphemeralCert
	}
	if err := VerifyEnvelope(rt.EphemeralKeyCert, DomainKeyCert, ed25519.PublicKey(pubBytes)); err != nil {
		return nil, ErrInvalidEphemeralCert
	}
	var cert EphemeralKeyCert
	if err := decodeStrictJSON(rt.EphemeralKeyCert.Payload, &cert); err != nil {
		return nil, ErrInvalidEphemeralCert
	}
	if cert.Version != 1 ||
		cert.StableID != dev.StableID ||
		cert.Generation != dev.Generation ||
		cert.ExpiresAtMs <= cert.IssuedAtMs ||
		cert.ExpiresAtMs-cert.IssuedAtMs > MaxEphemeralKeyCertTTLMs ||
		wallNowMs+EphemeralKeySkewMs < cert.IssuedAtMs {
		return nil, ErrInvalidEphemeralCert
	}

	nodeBytes, err := hex.DecodeString(cert.NodeKeyHex)
	if err != nil || len(nodeBytes) != 32 {
		return nil, ErrInvalidEphemeralCert
	}
	discoBytes, err := hex.DecodeString(cert.DiscoKeyHex)
	if err != nil || len(discoBytes) != 32 {
		return nil, ErrInvalidEphemeralCert
	}

	cv.mu.Lock()
	peerKey := fmt.Sprintf("%s#%d", dev.StableID, dev.Generation)
	if prev, ok := cv.monotonic.PeerKeySeqs[peerKey]; ok {
		if cert.KeySeq < prev.KeySeq {
			cv.mu.Unlock()
			return nil, ErrInvalidEphemeralCert
		}
		if cert.KeySeq == prev.KeySeq && (cert.NodeKeyHex != prev.NodeKeyHex || cert.DiscoKeyHex != prev.DiscoKeyHex) {
			cv.mu.Unlock()
			return nil, ErrInvalidEphemeralCert
		}
	}
	// Expiration is recoverable on cache restore only after all identity,
	// signature, key format and rollback checks have succeeded.
	if wallNowMs >= cert.ExpiresAtMs {
		cv.mu.Unlock()
		return nil, errExpiredPeerCert
	}
	rec := PeerKeyRecord{
		KeySeq:      cert.KeySeq,
		NodeKeyHex:  cert.NodeKeyHex,
		DiscoKeyHex: cert.DiscoKeyHex,
	}
	if prev, ok := cv.monotonic.PeerKeySeqs[peerKey]; !ok || prev != rec {
		cv.monotonic.PeerKeySeqs[peerKey] = rec
		if cv.storePath != "" {
			oldHash := cv.monotonic.CacheSHA256
			cv.monotonic.CacheSHA256 = ""
			if err := persistFileAtomic0600(cv.storePath, cv.monotonic); err != nil {
				cv.monotonic.CacheSHA256 = oldHash
				if ok {
					cv.monotonic.PeerKeySeqs[peerKey] = prev
				} else {
					delete(cv.monotonic.PeerKeySeqs, peerKey)
				}
				cv.mu.Unlock()
				return nil, err
			}
		}
	}
	cv.mu.Unlock()

	endpoints := make([]netip.AddrPort, 0, len(rt.Endpoints))
	for _, epStr := range rt.Endpoints {
		if ap, err := netip.ParseAddrPort(epStr); err == nil {
			endpoints = append(endpoints, ap)
		}
	}

	return &VerifiedPeerRuntime{
		expiresAtMs:   cert.ExpiresAtMs,
		runtime:       rt,
		StableID:      dev.StableID,
		Generation:    dev.Generation,
		MachineKeyHex: dev.MachineKeyHex,
		NodeKey:       key.NodePublicFromRaw32(mem.B(nodeBytes)),
		DiscoKey:      key.DiscoPublicFromRaw32(mem.B(discoBytes)),
		KeySeq:        cert.KeySeq,
		HomeDERP:      int(rt.HomeDERP),
		Endpoints:     endpoints,
		LastSeenMs:    rt.LastSeenMs,
	}, nil
}

// DeterministicNodeID maps an immutable Stormbird `stable_id` to a positive,
// stable `tailcfg.NodeID` shared consistently across all peers.
func DeterministicNodeID(stableID string) tailcfg.NodeID {
	h := fnv.New64a()
	_, _ = h.Write([]byte("stormbird-node-id-v1:"))
	_, _ = h.Write([]byte(stableID))
	id := int64(h.Sum64() & 0x7fff_ffff_ffff_ffff)
	if id == 0 {
		id = 1
	}
	return tailcfg.NodeID(id)
}

// BuildNetworkMap translates a verified `SecurityProjection` and verified peer
// runtimes into a Tailscale `*netmap.NetworkMap` ready for `LocalBackend` / `wgengine`.
// Revoked devices and peers lacking a valid `EphemeralKeyCert` are excluded fail-closed.
func BuildNetworkMap(
	selfStableID string,
	proj *SecurityProjection,
	verifiedPeers map[string]*VerifiedPeerRuntime,
	selfNodeKey key.NodePublic,
	selfDiscoKey key.DiscoPublic,
	selfMachineKey key.MachinePublic,
	selfHomeDERP int,
	selfEndpoints []netip.AddrPort,
) (*netmap.NetworkMap, error) {
	if proj == nil {
		return nil, ErrSelfDeviceNotFound
	}
	revoked := make(map[string]struct{}, len(proj.RevokedStableIDs))
	for _, id := range proj.RevokedStableIDs {
		revoked[id] = struct{}{}
	}
	isDeviceActive := func(d *AuthoritativeDevice) bool {
		if _, isRev := revoked[d.StableID]; isRev {
			return false
		}
		if minEpoch, ok := proj.MinAuthEpochs[d.StableID]; ok && d.AuthEpoch < minEpoch {
			return false
		}
		return true
	}

	domain := strings.TrimSuffix(proj.DNSConfig.MagicDNSSuffix, ".")
	if domain == "" {
		domain = "hs.stormbird.xyz"
	}

	var selfNode *tailcfg.Node
	peers := make([]*tailcfg.Node, 0, len(proj.Devices))

	for i := range proj.Devices {
		dev := &proj.Devices[i]
		if !isDeviceActive(dev) {
			continue
		}

		addrs := parseDeviceAddresses(dev.IPv4, dev.IPv6)
		allowedIPs := parsePrefixes(dev.AllowedIPs, addrs)
		primaryRoutes := parsePrefixes(dev.PrimaryRoutes, nil)

		fqdn := fmt.Sprintf("%s.%s.", strings.TrimSuffix(dev.GivenName, "."), domain)
		nodeID := DeterministicNodeID(dev.StableID)
		capMap := buildCapMap(dev.CapMap)

		if dev.StableID == selfStableID {
			selfNode = &tailcfg.Node{
				ID:            nodeID,
				StableID:      tailcfg.StableNodeID(dev.StableID),
				Name:          fqdn,
				User:          1,
				Key:           selfNodeKey,
				Machine:       selfMachineKey,
				DiscoKey:      selfDiscoKey,
				Addresses:     addrs,
				AllowedIPs:    allowedIPs,
				PrimaryRoutes: primaryRoutes,
				Endpoints:     append([]netip.AddrPort(nil), selfEndpoints...),
				HomeDERP:      selfHomeDERP,
				Tags:          append([]string(nil), dev.Tags...),
				CapMap:        capMap,
				Hostinfo:      (&tailcfg.Hostinfo{Hostname: dev.GivenName}).View(),
				Cap:           tailcfg.CurrentCapabilityVersion,
			}
			continue
		}

		// Peer MUST have a cryptographically verified EphemeralKeyCert bound to
		// its authoritative MachineKeyHex before entering WireGuard peer state.
		rt := verifiedPeers[dev.StableID]
		if rt == nil || rt.NodeKey.IsZero() {
			continue
		}
		peers = append(peers, &tailcfg.Node{
			ID:            nodeID,
			StableID:      tailcfg.StableNodeID(dev.StableID),
			Name:          fqdn,
			User:          1,
			Key:           rt.NodeKey,
			DiscoKey:      rt.DiscoKey,
			Addresses:     addrs,
			AllowedIPs:    allowedIPs,
			PrimaryRoutes: primaryRoutes,
			Endpoints:     append([]netip.AddrPort(nil), rt.Endpoints...),
			HomeDERP:      rt.HomeDERP,
			Tags:          append([]string(nil), dev.Tags...),
			CapMap:        capMap,
			Hostinfo:      (&tailcfg.Hostinfo{Hostname: dev.GivenName}).View(),
			Cap:           tailcfg.CurrentCapabilityVersion,
		})
	}

	if selfNode == nil {
		return nil, ErrSelfDeviceNotFound
	}

	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	peerViews := make([]tailcfg.NodeView, len(peers))
	for i, p := range peers {
		peerViews[i] = p.View()
	}

	allCaps := make(set.Set[tailcfg.NodeCapability], len(selfNode.CapMap))
	for k := range selfNode.CapMap {
		allCaps.Add(k)
	}

	derpMap := buildDERPMap(&proj.DERPMap)
	dnsCfg := buildDNSConfig(&proj.DNSConfig)
	filterRules := buildFilterRules(proj.PacketFilter)
	matches, err := filter.MatchesFromFilterRules(filterRules)
	if err != nil {
		// Fail-closed: if packet filter rules fail to compile, keep empty match set (deny-all).
		matches = nil
	}

	nm := &netmap.NetworkMap{
		SelfNode:     selfNode.View(),
		AllCaps:      allCaps,
		NodeKey:      selfNodeKey,
		MachineKey:   selfMachineKey,
		Peers:        peerViews,
		DNS:          dnsCfg,
		PacketFilter: matches,
		DERPMap:      derpMap,
		Domain:       domain,
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			1: (&tailcfg.UserProfile{
				ID:          1,
				LoginName:   "stormbird@" + domain,
				DisplayName: "Stormbird Fleet",
			}).View(),
		},
	}
	return nm, nil
}

func parseDeviceAddresses(ipv4, ipv6 string) []netip.Prefix {
	out := make([]netip.Prefix, 0, 2)
	if addr, err := netip.ParseAddr(ipv4); err == nil {
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if addr, err := netip.ParseAddr(ipv6); err == nil {
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out
}

func parsePrefixes(raw []string, fallback []netip.Prefix) []netip.Prefix {
	if len(raw) == 0 {
		return append([]netip.Prefix(nil), fallback...)
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	if len(out) == 0 && len(fallback) > 0 {
		return append([]netip.Prefix(nil), fallback...)
	}
	return out
}

func buildCapMap(raw map[string][]string) tailcfg.NodeCapMap {
	if len(raw) == 0 {
		return nil
	}
	out := make(tailcfg.NodeCapMap, len(raw))
	for k, vals := range raw {
		msgs := make([]tailcfg.RawMessage, 0, len(vals))
		for _, v := range vals {
			msgs = append(msgs, tailcfg.RawMessage(v))
		}
		out[tailcfg.NodeCapability(k)] = msgs
	}
	return out
}

func buildDERPMap(snap *DerpMapSnapshot) *tailcfg.DERPMap {
	dm := &tailcfg.DERPMap{
		OmitDefaultRegions: true,
		Regions:            make(map[int]*tailcfg.DERPRegion, len(snap.Regions)),
	}
	for _, reg := range snap.Regions {
		rid := int(reg.RegionID)
		nodes := make([]*tailcfg.DERPNode, 0, len(reg.Nodes))
		for _, n := range reg.Nodes {
			stunPort := int(n.StunPort)
			if n.DerpOnly {
				stunPort = -1
			}
			nodes = append(nodes, &tailcfg.DERPNode{
				Name:     n.Name,
				RegionID: rid,
				HostName: n.HostName,
				DERPPort: int(n.DerpPort),
				STUNPort: stunPort,
				STUNOnly: n.StunOnly,
			})
		}
		dm.Regions[rid] = &tailcfg.DERPRegion{
			RegionID:   rid,
			RegionCode: reg.RegionCode,
			RegionName: reg.RegionCode,
			Avoid:      reg.Avoid,
			Nodes:      nodes,
		}
	}
	return dm
}

func buildDNSConfig(snap *DnsConfigSnapshot) tailcfg.DNSConfig {
	cfg := tailcfg.DNSConfig{
		Proxied: true,
	}
	if snap.MagicDNSSuffix != "" {
		cfg.Domains = []string{strings.TrimSuffix(snap.MagicDNSSuffix, ".")}
	}
	for _, r := range snap.Resolvers {
		if addr, err := netip.ParseAddr(r); err == nil {
			cfg.Resolvers = append(cfg.Resolvers, &dnstype.Resolver{Addr: addr.String()})
		}
	}
	if len(snap.SplitDNS) > 0 {
		cfg.Routes = make(map[string][]*dnstype.Resolver, len(snap.SplitDNS))
		for domain, addrs := range snap.SplitDNS {
			list := make([]*dnstype.Resolver, 0, len(addrs))
			for _, a := range addrs {
				list = append(list, &dnstype.Resolver{Addr: a})
			}
			cfg.Routes[domain] = list
		}
	}
	return cfg
}

func buildFilterRules(rules []PacketFilterRule) []tailcfg.FilterRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]tailcfg.FilterRule, 0, len(rules))
	for _, r := range rules {
		fr := tailcfg.FilterRule{
			SrcIPs:  append([]string(nil), r.SrcIPs...),
			IPProto: make([]int, 0, len(r.IPProto)),
		}
		for _, p := range r.IPProto {
			fr.IPProto = append(fr.IPProto, int(p))
		}
		for _, dp := range r.DstPorts {
			if parsed, ok := parseNetPortRange(dp); ok {
				fr.DstPorts = append(fr.DstPorts, parsed)
			}
		}
		out = append(out, fr)
	}
	return out
}

func parseNetPortRange(spec string) (tailcfg.NetPortRange, bool) {
	idx := strings.LastIndex(spec, ":")
	if idx <= 0 || idx >= len(spec)-1 {
		return tailcfg.NetPortRange{}, false
	}
	ipPart := spec[:idx]
	portPart := spec[idx+1:]
	if portPart == "*" {
		return tailcfg.NetPortRange{IP: ipPart, Ports: tailcfg.PortRangeAny}, true
	}
	var lo, hi uint16
	if strings.Contains(portPart, "-") {
		if _, err := fmt.Sscanf(portPart, "%d-%d", &lo, &hi); err != nil {
			return tailcfg.NetPortRange{}, false
		}
	} else {
		if _, err := fmt.Sscanf(portPart, "%d", &lo); err != nil {
			return tailcfg.NetPortRange{}, false
		}
		hi = lo
	}
	return tailcfg.NetPortRange{IP: ipPart, Ports: tailcfg.PortRange{First: lo, Last: hi}}, true
}
