// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
)

func TestBuildNetworkMapAndPeerEphemeralVerification(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	authPub, authPriv, _ := ed25519.GenerateKey(nil)
	peerAPub, _, _ := ed25519.GenerateKey(nil)
	peerBPub, peerBPriv, _ := ed25519.GenerateKey(nil)
	_, attackerPriv, _ := ed25519.GenerateKey(nil)

	nowMs := uint64(time.Now().UnixMilli())
	proj := SecurityProjection{
		Version:        1,
		TrustEpoch:     1,
		PolicyRevision: 3,
		IssuedAtMs:     nowMs,
		NotAfterMs:     nowMs + 24*60*60*1000,
		Devices: []AuthoritativeDevice{
			{
				StableID:      "peer-a",
				GivenName:     "hawk",
				Generation:    1,
				MachineKeyHex: hex.EncodeToString(peerAPub),
				IPv4:          "100.64.0.10",
				IPv6:          "fd7a:115c:a1e0::10",
				AllowedIPs:    []string{"100.64.0.10/32", "fd7a:115c:a1e0::10/128"},
				Tags:          []string{"tag:server"},
				AuthEpoch:     1,
			},
			{
				StableID:      "peer-b",
				GivenName:     "falcon",
				Generation:    1,
				MachineKeyHex: hex.EncodeToString(peerBPub),
				IPv4:          "100.64.0.11",
				IPv6:          "fd7a:115c:a1e0::11",
				AllowedIPs:    []string{"100.64.0.11/32"},
				Tags:          []string{"tag:server"},
				AuthEpoch:     1,
			},
			{
				StableID:      "peer-revoked",
				GivenName:     "old",
				Generation:    1,
				MachineKeyHex: hex.EncodeToString(peerBPub),
				IPv4:          "100.64.0.99",
				IPv6:          "fd7a:115c:a1e0::99",
				AuthEpoch:     1,
			},
		},
		RevokedStableIDs: []string{"peer-revoked"},
		MinAuthEpochs:    map[string]uint64{"peer-a": 1, "peer-b": 1, "peer-revoked": 9007199254740991},
		PacketFilter: []PacketFilterRule{
			{SrcIPs: []string{"100.64.0.10"}, DstPorts: []string{"100.64.0.11:*"}, IPProto: []uint8{6, 17}},
		},
		DNSConfig: DnsConfigSnapshot{
			MagicDNSSuffix: "hs.stormbird.xyz",
			Resolvers:      []string{"100.100.100.100"},
		},
		DERPMap: DerpMapSnapshot{
			Regions: map[string]DerpRegionSnapshot{
				"901": {
					RegionID:   901,
					RegionCode: "cf-apac",
					Nodes: []DerpNodeSnapshot{
						{Name: "901a", HostName: "tailnet-staging.stormbird.xyz", DerpPort: 443, StunPort: -1, DerpOnly: true, WSTransport: true},
					},
				},
			},
		},
	}

	env, err := SignEnvelope(proj, DomainProjection, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign projection: %v", err)
	}
	cv, err := NewClientVerifier(rootPriv.Public().(ed25519.PublicKey), authPub, "")
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	verifiedProj, err := cv.VerifyAndCommitProjection(env, nil, nowMs, time.Now())
	if err != nil {
		t.Fatalf("verify projection: %v", err)
	}

	peerBNode := key.NewNode().Public()
	peerBDisco := key.NewDisco().Public()

	// 1. Forged EphemeralKeyCert (wrong private key) MUST be rejected.
	forgedCert, err := SignEphemeralKeyCert(attackerPriv, "peer-b-gen-1", "peer-b", 1, peerBNode, peerBDisco, 2, nowMs, MaxEphemeralKeyCertTTLMs)
	if err != nil {
		t.Fatalf("sign forged cert: %v", err)
	}
	if _, err := cv.VerifyPeerRuntime(&verifiedProj.Devices[1], &NodeRuntime{
		StableID:         "peer-b",
		HomeDERP:         901,
		EphemeralKeyCert: forgedCert,
		LastSeenMs:       nowMs,
	}, nowMs); err == nil {
		t.Fatal("expected forged EphemeralKeyCert to be rejected")
	}

	// 2. Authentic EphemeralKeyCert passes and advances monotonic key_seq.
	validCert, err := SignEphemeralKeyCert(peerBPriv, "peer-b-gen-1", "peer-b", 1, peerBNode, peerBDisco, 2, nowMs, MaxEphemeralKeyCertTTLMs)
	if err != nil {
		t.Fatalf("sign valid cert: %v", err)
	}
	rtB, err := cv.VerifyPeerRuntime(&verifiedProj.Devices[1], &NodeRuntime{
		StableID:         "peer-b",
		Endpoints:        []string{"203.0.113.5:41641"},
		HomeDERP:         901,
		EphemeralKeyCert: validCert,
		LastSeenMs:       nowMs,
	}, nowMs)
	if err != nil {
		t.Fatalf("verify authentic peer cert: %v", err)
	}

	// 3. Rollback to key_seq=1 MUST fail closed.
	staleCert, err := SignEphemeralKeyCert(peerBPriv, "peer-b-gen-1", "peer-b", 1, peerBNode, peerBDisco, 1, nowMs, MaxEphemeralKeyCertTTLMs)
	if err != nil {
		t.Fatalf("sign stale cert: %v", err)
	}
	if _, err := cv.VerifyPeerRuntime(&verifiedProj.Devices[1], &NodeRuntime{
		StableID:         "peer-b",
		HomeDERP:         901,
		EphemeralKeyCert: staleCert,
		LastSeenMs:       nowMs,
	}, nowMs); err == nil {
		t.Fatal("expected non-monotonic key_seq rollback to be rejected")
	}

	// 4. BuildNetworkMap includes self + verified peer-b and excludes revoked peer.
	selfNode := key.NewNode().Public()
	selfDisco := key.NewDisco().Public()
	selfMach := key.NewMachine().Public()
	nm, err := BuildNetworkMap(
		"peer-a",
		verifiedProj,
		map[string]*VerifiedPeerRuntime{"peer-b": rtB},
		selfNode,
		selfDisco,
		selfMach,
		901,
		[]netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:41641")},
	)
	if err != nil {
		t.Fatalf("BuildNetworkMap: %v", err)
	}
	if !nm.SelfNode.Valid() || nm.SelfNode.Name() != "hawk.hs.stormbird.xyz." {
		t.Fatalf("unexpected SelfNode: %+v", nm.SelfNode)
	}
	if len(nm.Peers) != 1 {
		t.Fatalf("expected exactly 1 active verified peer, got %d", len(nm.Peers))
	}
	if nm.Peers[0].Key() != peerBNode || nm.Peers[0].DiscoKey() != peerBDisco || nm.Peers[0].HomeDERP() != 901 {
		t.Fatalf("peer-b runtime keys/derp mismatch: %+v", nm.Peers[0])
	}
	if nm.DERPMap == nil || nm.DERPMap.Regions[901] == nil {
		t.Fatalf("expected DERP region 901 in netmap")
	}
	if len(nm.PacketFilter) != 1 {
		t.Fatalf("expected 1 compiled PacketFilter match, got %d", len(nm.PacketFilter))
	}
}

type captureObserver struct {
	mu       sync.Mutex
	statuses []controlclient.Status
	gotNM    chan *netmap.NetworkMap
	gotErr   chan error
}

func (o *captureObserver) SetControlClientStatus(_ controlclient.Client, st controlclient.Status) {
	o.mu.Lock()
	o.statuses = append(o.statuses, st)
	o.mu.Unlock()
	if st.NetMap != nil {
		select {
		case o.gotNM <- st.NetMap:
		default:
		}
	}
	if st.Err != nil {
		select {
		case o.gotErr <- st.Err:
		default:
		}
	}
}

func TestControlClientSessionAndRevocation(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	authPub, authPriv, _ := ed25519.GenerateKey(nil)
	peerAPub, peerAPriv, _ := ed25519.GenerateKey(nil)
	peerBPub, peerBPriv, _ := ed25519.GenerateKey(nil)

	nowMs := uint64(time.Now().UnixMilli())
	certA := DeviceCert{
		Version:       1,
		StableID:      "peer-a",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(peerAPub),
		AuthEpoch:     1,
		IssuedAtMs:    nowMs,
		ExpiresAtMs:   nowMs + 3600_000,
	}
	signedCertA, err := SignEnvelope(certA, DomainDeviceCert, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign device cert: %v", err)
	}
	proj := SecurityProjection{
		Version:        1,
		TrustEpoch:     1,
		PolicyRevision: 1,
		IssuedAtMs:     nowMs,
		NotAfterMs:     nowMs + 24*60*60*1000,
		Devices: []AuthoritativeDevice{
			{
				StableID:      "peer-a",
				GivenName:     "hawk",
				Generation:    1,
				MachineKeyHex: hex.EncodeToString(peerAPub),
				IPv4:          "100.64.0.10",
				IPv6:          "fd7a:115c:a1e0::10",
				AuthEpoch:     1,
			},
			{
				StableID:      "peer-b",
				GivenName:     "falcon",
				Generation:    1,
				MachineKeyHex: hex.EncodeToString(peerBPub),
				IPv4:          "100.64.0.11",
				IPv6:          "fd7a:115c:a1e0::11",
				AuthEpoch:     1,
			},
		},
		MinAuthEpochs: map[string]uint64{"peer-a": 1, "peer-b": 1},
		DNSConfig:     DnsConfigSnapshot{MagicDNSSuffix: "hs.stormbird.xyz"},
		DERPMap:       DerpMapSnapshot{Regions: map[string]DerpRegionSnapshot{}},
	}
	signedProj, err := SignEnvelope(proj, DomainProjection, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign projection: %v", err)
	}
	peerBNode := key.NewNode().Public()
	peerBDisco := key.NewDisco().Public()
	peerBCert, err := SignEphemeralKeyCert(peerBPriv, "peer-b-gen-1", "peer-b", 1, peerBNode, peerBDisco, 1, nowMs, MaxEphemeralKeyCertTTLMs)
	if err != nil {
		t.Fatalf("sign peer-b key cert: %v", err)
	}

	pongCh := make(chan struct{}, 2)
	revokedCh := make(chan struct{}, 1)
	kickCh := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body:   ChallengeBody{Version: 1, NonceHex: "00", HostOrigin: r.Host, IssuedAtMs: nowMs, ExpiresAtMs: nowMs + 60_000},
				MacHex: "00",
			})
		case "/v1/control/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close(websocket.StatusNormalClosure, "")
			// Push projection + runtime_snapshot for peer-b.
			pMsg, _ := json.Marshal(map[string]any{"type": "projection", "envelope": signedProj})
			_ = c.Write(r.Context(), websocket.MessageText, pMsg)
			rtMsg, _ := json.Marshal(map[string]any{
				"type": "runtime_snapshot",
				"runtimes": []NodeRuntime{{
					StableID:         "peer-b",
					Endpoints:        []string{"203.0.113.8:41641"},
					HomeDERP:         901,
					EphemeralKeyCert: peerBCert,
					LastSeenMs:       nowMs,
				}},
			})
			_ = c.Write(r.Context(), websocket.MessageText, rtMsg)
			// Respond to TEXT "ping" with zero-wake TEXT "pong", then close 4003 when signaled.
			doneSrv := make(chan struct{})
			defer close(doneSrv)
			go func() {
				select {
				case <-kickCh:
					_ = c.Close(ControlCloseRevoked, "revoked")
				case <-doneSrv:
				}
			}()
			for {
				_, data, err := c.Read(r.Context())
				if err != nil {
					return
				}
				if string(data) == "ping" {
					_ = c.Write(r.Context(), websocket.MessageText, []byte("pong"))
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cv, err := NewClientVerifier(rootPriv.Public().(ed25519.PublicKey), authPub, "")
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	obs := &captureObserver{gotNM: make(chan *netmap.NetworkMap, 4), gotErr: make(chan error, 4)}
	cc, err := NewControlClient(controlclient.Options{
		Observer:       obs,
		DiscoPublicKey: key.NewDisco().Public(),
	}, ControlClientConfig{
		Edge: &EdgeClient{
			BaseURL:     srv.URL,
			HTTPClient:  srv.Client(),
			DeviceCert:  signedCertA,
			ParsedCert:  &certA,
			MachinePriv: peerAPriv,
		},
		Verifier:          cv,
		KeepaliveInterval: 60 * time.Millisecond,
		SelfHomeDERP:      901,
		OnKeepalivePong: func() {
			select {
			case pongCh <- struct{}{}:
			default:
			}
		},
		OnRevoked: func() {
			select {
			case revokedCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewControlClient: %v", err)
	}
	defer cc.Shutdown()

	// Wait for NetMap containing verified peer-b.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case nm := <-obs.gotNM:
			if len(nm.Peers) == 1 && nm.Peers[0].Key() == peerBNode {
				goto gotPeer
			}
		case <-deadline:
			t.Fatal("timed out waiting for NetworkMap with verified peer-b")
		}
	}
gotPeer:
	// Wait for zero-wake TEXT pong.
	select {
	case <-pongCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TEXT keepalive pong")
	}

	// Trigger live 4003 revocation kick and verify fail-closed state.
	cc.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("198.51.100.2:41641")}})
	kickCh <- struct{}{}
	select {
	case <-revokedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for 4003 revocation handler")
	}
	if !cc.AuthCantContinue() {
		t.Fatal("expected AuthCantContinue() == true after 4003 revocation")
	}
	if cc.LastNetMap() != nil {
		t.Fatal("expected LastNetMap cleared fail-closed after revocation")
	}
}
