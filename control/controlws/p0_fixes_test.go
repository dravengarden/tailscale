// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
)

func makeTestAuthorityAndDevice(t *testing.T, stableID string, certIssuedMs, certExpiresMs uint64) (
	rootPub ed25519.PublicKey,
	authPub ed25519.PublicKey,
	authPriv ed25519.PrivateKey,
	machinePub ed25519.PublicKey,
	machinePriv ed25519.PrivateKey,
	certEnv *SignedEnvelope,
	parsedCert *DeviceCert,
) {
	t.Helper()
	rootPub, _, _ = ed25519.GenerateKey(nil)
	authPub, authPriv, _ = ed25519.GenerateKey(nil)
	machinePub, machinePriv, _ = ed25519.GenerateKey(nil)

	cert := DeviceCert{
		Version:       1,
		StableID:      stableID,
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machinePub),
		AuthEpoch:     1,
		IssuedAtMs:    certIssuedMs,
		ExpiresAtMs:   certExpiresMs,
	}
	env, err := SignEnvelope(cert, DomainDeviceCert, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("sign device cert: %v", err)
	}
	return rootPub, authPub, authPriv, machinePub, machinePriv, env, &cert
}

func makeTestProjection(t *testing.T, authPriv ed25519.PrivateKey, rev uint64, issuedMs, notAfterMs uint64, stableID string, machinePub ed25519.PublicKey) *SignedEnvelope {
	t.Helper()
	proj := SecurityProjection{
		Version:        1,
		TrustEpoch:     1,
		PolicyRevision: rev,
		IssuedAtMs:     issuedMs,
		NotAfterMs:     notAfterMs,
		Devices: []AuthoritativeDevice{{
			StableID:       stableID,
			GivenName:      stableID,
			Generation:     1,
			MachineKeyHex:  hex.EncodeToString(machinePub),
			IPv4:           "100.64.10.1",
			IPv6:           "fd7a:115c:a1e0::10:1",
			AllowedIPs:     []string{"100.64.10.1/32"},
			PrimaryRoutes:  []string{},
			Tags:           []string{"tag:test"},
			CapMap:        map[string][]string{},
			AuthEpoch:     1,
		}},
		RevokedStableIDs: []string{},
		MinAuthEpochs:    map[string]uint64{},
		PacketFilter:     []PacketFilterRule{},
		SSHPolicy:        SshPolicySnapshot{Enabled: false},
		DNSConfig:        DnsConfigSnapshot{MagicDNSSuffix: "hs.stormbird.xyz", Resolvers: []string{"100.100.100.100"}, SplitDNS: map[string][]string{}},
		DERPMap:          DerpMapSnapshot{Regions: map[string]DerpRegionSnapshot{}},
	}
	env, err := SignEnvelope(proj, DomainProjection, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("sign projection: %v", err)
	}
	return env
}

func TestSelfKeySeqPersistsAcrossRestart(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	rootPub, authPub, authPriv, machinePub, machinePriv, certEnv, parsedCert := makeTestAuthorityAndDevice(
		t, "dev-restart", nowMs-1000, nowMs+7*24*3600*1000,
	)
	projEnv := makeTestProjection(t, authPriv, 1, nowMs-1000, nowMs+24*3600*1000, "dev-restart", machinePub)

	var mu sync.Mutex
	var receivedRuntimes []*NodeRuntime
	rtCh := make(chan *NodeRuntime, 16)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			})
		case "/v1/control/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ != websocket.MessageText {
					continue
				}
				if string(data) == "ping" {
					_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
					continue
				}
				var msg struct {
					Type    string       `json:"type"`
					Runtime *NodeRuntime `json:"runtime"`
				}
				if json.Unmarshal(data, &msg) == nil && msg.Type == "runtime_update" && msg.Runtime != nil {
					mu.Lock()
					receivedRuntimes = append(receivedRuntimes, msg.Runtime)
					mu.Unlock()
					rtCh <- msg.Runtime
				}
			}
		}
	}))
	defer srv.Close()

	storePath := filepath.Join(t.TempDir(), "monotonic.json")
	peerVerifier, err := NewClientVerifier(rootPub, authPub, filepath.Join(t.TempDir(), "peer-mono.json"))
	if err != nil {
		t.Fatalf("peerVerifier: %v", err)
	}
	authDev := &AuthoritativeDevice{
		StableID:      "dev-restart",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machinePub),
	}

	// Run #1: initial runtime_update (key_seq=1) + endpoint change (key_seq=2),
	// plus an identical endpoint call that must NOT emit key_seq=3.
	cv1, err := NewClientVerifier(rootPub, authPub, storePath)
	if err != nil {
		t.Fatalf("cv1: %v", err)
	}
	edge1 := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	cc1, err := NewControlClient(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()}, ControlClientConfig{
		Edge:              edge1,
		Verifier:          cv1,
		KeepaliveInterval: 5 * time.Second,
		EndpointDebounce:  25 * time.Millisecond,
		NodePrivate:       key.NewNode(),
	})
	if err != nil {
		t.Fatalf("cc1: %v", err)
	}

	rt1 := <-rtCh
	v1, err := peerVerifier.VerifyPeerRuntime(authDev, rt1, uint64(time.Now().UnixMilli()))
	if err != nil || v1.KeySeq != 1 {
		t.Fatalf("first runtime_update verify failed: v1=%+v err=%v", v1, err)
	}

	ep := []tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("198.51.100.1:41641")}}
	cc1.UpdateEndpoints(ep)
	rt2 := <-rtCh
	v2, err := peerVerifier.VerifyPeerRuntime(authDev, rt2, uint64(time.Now().UnixMilli()))
	if err != nil || v2.KeySeq != 2 {
		t.Fatalf("second runtime_update verify failed: v2=%+v err=%v", v2, err)
	}

	// Identical endpoint update must be deduplicated (no extra runtime_update).
	cc1.UpdateEndpoints(ep)
	select {
	case extra := <-rtCh:
		t.Fatalf("unexpected duplicate runtime_update emitted: %+v", extra)
	case <-time.After(120 * time.Millisecond):
	}
	cc1.Shutdown()

	// Run #2: simulate full process restart with fresh ephemeral NodeKey + DiscoKey,
	// loading the same persisted MonotonicStorePath.
	cv2, err := NewClientVerifier(rootPub, authPub, storePath)
	if err != nil {
		t.Fatalf("cv2 after restart: %v", err)
	}
	edge2 := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	cc2, err := NewControlClient(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()}, ControlClientConfig{
		Edge:              edge2,
		Verifier:          cv2,
		KeepaliveInterval: 5 * time.Second,
		EndpointDebounce:  25 * time.Millisecond,
		NodePrivate:       key.NewNode(),
	})
	if err != nil {
		t.Fatalf("cc2: %v", err)
	}
	defer cc2.Shutdown()

	rt3 := <-rtCh
	v3, err := peerVerifier.VerifyPeerRuntime(authDev, rt3, uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatalf("post-restart runtime_update rejected by peer verifier: %v", err)
	}
	if v3.KeySeq != 3 {
		t.Fatalf("expected post-restart key_seq=3, got %d", v3.KeySeq)
	}
	if v3.NodeKey == v1.NodeKey {
		t.Fatalf("expected fresh NodeKey after restart")
	}
}

func TestProactiveProjectionRefreshAndCertRenewPersistence(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	// Initial DeviceCert is already 5 days into its 7-day TTL (> 50% threshold).
	oldCertIssued := nowMs - 5*24*3600*1000
	oldCertExp := nowMs + 2*24*3600*1000
	rootPub, authPub, authPriv, machinePub, machinePriv, certEnv, parsedCert := makeTestAuthorityAndDevice(
		t, "dev-renew", oldCertIssued, oldCertExp,
	)

	// Initial projection is already 18 hours into its 24-hour lease (> 50% threshold).
	oldProjEnv := makeTestProjection(t, authPriv, 1, nowMs-18*3600*1000, nowMs+6*3600*1000, "dev-renew", machinePub)
	freshProjEnv := makeTestProjection(t, authPriv, 1, nowMs, nowMs+24*3600*1000, "dev-renew", machinePub)

	newCertExp := nowMs + 7*24*3600*1000
	freshCert := DeviceCert{
		Version:       1,
		StableID:      "dev-renew",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machinePub),
		AuthEpoch:     1,
		IssuedAtMs:    nowMs,
		ExpiresAtMs:   newCertExp,
	}
	freshCertEnv, err := SignEnvelope(freshCert, DomainDeviceCert, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("sign fresh cert: %v", err)
	}

	var gotProjRefresh, gotCertRenew atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "11112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			})
		case "/v1/control/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": oldProjEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ != websocket.MessageText {
					continue
				}
				if string(data) == "ping" {
					_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
					continue
				}
				var msg struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(data, &msg) != nil {
					continue
				}
				switch msg.Type {
				case "projection_refresh":
					gotProjRefresh.Store(true)
					resp, _ := json.Marshal(map[string]any{"type": "projection", "envelope": freshProjEnv})
					_ = c.Write(ctx, websocket.MessageText, resp)
				case "cert_renew":
					gotCertRenew.Store(true)
					resp, _ := json.Marshal(map[string]any{"type": "device_cert", "envelope": freshCertEnv})
					_ = c.Write(ctx, websocket.MessageText, resp)
				}
			}
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "device-cert.json")
	if err := persistFileAtomic0600(certPath, certEnv); err != nil {
		t.Fatalf("seed certPath: %v", err)
	}
	cv, err := NewClientVerifier(rootPub, authPub, filepath.Join(dir, "mono.json"))
	if err != nil {
		t.Fatalf("cv: %v", err)
	}
	edge := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	renewedCh := make(chan *DeviceCert, 4)

	cc, err := NewControlClient(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()}, ControlClientConfig{
		Edge:                 edge,
		Verifier:             cv,
		KeepaliveInterval:    100 * time.Millisecond,
		RefreshRetryCooldown: 100 * time.Millisecond,
		DeviceCertPath:       certPath,
		NodePrivate:          key.NewNode(),
		OnDeviceCertRenewed:  func(dc *DeviceCert) { renewedCh <- dc },
	})
	if err != nil {
		t.Fatalf("cc: %v", err)
	}
	defer cc.Shutdown()

	select {
	case dc := <-renewedCh:
		if dc.ExpiresAtMs != newCertExp {
			t.Fatalf("expected renewed cert exp=%d, got %d", newCertExp, dc.ExpiresAtMs)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for proactive cert_renew")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p := cv.ActiveProjection()
		if gotProjRefresh.Load() && gotCertRenew.Load() && p != nil && p.NotAfterMs >= nowMs+23*3600*1000 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotProjRefresh.Load() {
		t.Fatalf("expected client to proactively send projection_refresh")
	}
	if p := cv.ActiveProjection(); p == nil || p.NotAfterMs < nowMs+23*3600*1000 {
		t.Fatalf("expected refreshed 24h projection, got %+v", p)
	}

	// Verify renewed DeviceCert was atomically persisted to disk with mode 0600.
	fi, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat certPath: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected certPath mode 0600, got %o", fi.Mode().Perm())
	}
	rawDisk, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certPath: %v", err)
	}
	var diskEnv SignedEnvelope
	if err := json.Unmarshal(rawDisk, &diskEnv); err != nil {
		t.Fatalf("unmarshal disk cert: %v", err)
	}
	if err := VerifyEnvelope(&diskEnv, DomainDeviceCert, authPub); err != nil {
		t.Fatalf("disk cert signature invalid: %v", err)
	}
	var diskCert DeviceCert
	if err := decodeStrictJSON(diskEnv.Payload, &diskCert); err != nil {
		t.Fatalf("decode disk cert: %v", err)
	}
	if diskCert.ExpiresAtMs != newCertExp {
		t.Fatalf("expected disk cert exp=%d, got %d", newCertExp, diskCert.ExpiresAtMs)
	}
}

func TestControlKeepalivePongTimeoutTriggersReconnect(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	rootPub, authPub, authPriv, machinePub, machinePriv, certEnv, parsedCert := makeTestAuthorityAndDevice(
		t, "dev-timeout", nowMs-1000, nowMs+7*24*3600*1000,
	)
	projEnv := makeTestProjection(t, authPriv, 1, nowMs-1000, nowMs+24*3600*1000, "dev-timeout", machinePub)

	var connCount atomic.Int32
	reconnectedCh := make(chan struct{}, 1)
	pongCh := make(chan struct{}, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "22222233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			})
		case "/v1/control/ws":
			n := connCount.Add(1)
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			if n >= 2 {
				select {
				case reconnectedCh <- struct{}{}:
				default:
				}
			}
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ == websocket.MessageText && string(data) == "ping" {
					// First connection simulates a half-open silent drop (never answers pong).
					if n >= 2 {
						_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
					}
				}
			}
		}
	}))
	defer srv.Close()

	cv, err := NewClientVerifier(rootPub, authPub, "")
	if err != nil {
		t.Fatalf("cv: %v", err)
	}
	edge := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	cc, err := NewControlClient(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()}, ControlClientConfig{
		Edge:              edge,
		Verifier:          cv,
		KeepaliveInterval: 40 * time.Millisecond,
		KeepaliveTimeout:  120 * time.Millisecond,
		NodePrivate:       key.NewNode(),
		OnKeepalivePong: func() {
			select {
			case pongCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("cc: %v", err)
	}
	defer cc.Shutdown()

	select {
	case <-reconnectedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected reconnect after silent pong timeout, connCount=%d", connCount.Load())
	}
	select {
	case <-pongCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected healthy pong on reconnected session")
	}
}

type fakeLegacyClient struct {
	mu           sync.Mutex
	opts         controlclient.Options
	loggedIn     bool
	loginFlags   controlclient.LoginFlags
	hostinfo     *tailcfg.Hostinfo
	netinfo      *tailcfg.NetInfo
	endpoints    []tailcfg.Endpoint
	disco        key.DiscoPublic
	shutdownDone bool
}

func (f *fakeLegacyClient) Shutdown()                           { f.mu.Lock(); f.shutdownDone = true; f.mu.Unlock() }
func (f *fakeLegacyClient) Login(fl controlclient.LoginFlags)   { f.mu.Lock(); f.loggedIn = true; f.loginFlags = fl; f.mu.Unlock() }
func (f *fakeLegacyClient) Logout(context.Context) error        { return nil }
func (f *fakeLegacyClient) SetPaused(bool)                      {}
func (f *fakeLegacyClient) AuthCantContinue() bool              { return false }
func (f *fakeLegacyClient) SetHostinfo(h *tailcfg.Hostinfo)     { f.mu.Lock(); f.hostinfo = h; f.mu.Unlock() }
func (f *fakeLegacyClient) SetNetInfo(n *tailcfg.NetInfo)       { f.mu.Lock(); f.netinfo = n; f.mu.Unlock() }
func (f *fakeLegacyClient) SetTKAHead(string)                   {}
func (f *fakeLegacyClient) UpdateEndpoints(e []tailcfg.Endpoint) { f.mu.Lock(); f.endpoints = e; f.mu.Unlock() }
func (f *fakeLegacyClient) SetDiscoPublicKey(d key.DiscoPublic) { f.mu.Lock(); f.disco = d; f.mu.Unlock() }
func (f *fakeLegacyClient) SetIPForwardingBroken(bool)          {}
func (f *fakeLegacyClient) ClientID() int64                     { return 999 }

type recordingObserver struct {
	mu      sync.Mutex
	clients []controlclient.Client
	maps    []*netmap.NetworkMap
}

func (o *recordingObserver) SetControlClientStatus(c controlclient.Client, st controlclient.Status) {
	o.mu.Lock()
	o.clients = append(o.clients, c)
	if st.NetMap != nil {
		o.maps = append(o.maps, st.NetMap)
	}
	o.mu.Unlock()
}

func (o *recordingObserver) SetURL(string) {}

func TestGuardedControlClientFallbackAndWatchdogCooldown(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	rootPub, authPub, authPriv, machinePub, machinePriv, certEnv, parsedCert := makeTestAuthorityAndDevice(
		t, "dev-guard", nowMs-1000, nowMs+7*24*3600*1000,
	)
	projEnv := makeTestProjection(t, authPriv, 1, nowMs-1000, nowMs+24*3600*1000, "dev-guard", machinePub)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "33332233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
			})
		case "/v1/control/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ == websocket.MessageText && string(data) == "ping" {
					_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
				}
			}
		}
	}))
	defer srv.Close()

	obs := &recordingObserver{}
	var legacyClient *fakeLegacyClient
	var outerShutdownCount atomic.Int32

	cv, err := NewClientVerifier(rootPub, authPub, "")
	if err != nil {
		t.Fatalf("cv: %v", err)
	}
	edge := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	disco := key.NewDisco().Public()

	guarded, err := NewGuardedControlClient(
		controlclient.Options{
			Observer:       obs,
			DiscoPublicKey: disco,
			Shutdown:       func() { outerShutdownCount.Add(1) },
		},
		ControlClientConfig{
			Edge:              edge,
			Verifier:          cv,
			KeepaliveInterval: 2 * time.Second,
			NodePrivate:       key.NewNode(),
		},
		func(opts controlclient.Options) (controlclient.Client, error) {
			legacyClient = &fakeLegacyClient{opts: opts}
			return legacyClient, nil
		},
	)
	if err != nil {
		t.Fatalf("NewGuardedControlClient: %v", err)
	}
	defer guarded.Shutdown()

	guarded.SetHostinfo(&tailcfg.Hostinfo{Hostname: "hawk"})
	guarded.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 901})
	guarded.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("198.51.100.9:41641")}})
	guarded.Login(controlclient.LoginDefault)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !guarded.Connected() {
		time.Sleep(20 * time.Millisecond)
	}
	if !guarded.Connected() {
		t.Fatalf("expected guarded CF control client to be connected")
	}

	if err := guarded.FallbackToLegacy(); err != nil {
		t.Fatalf("FallbackToLegacy: %v", err)
	}
	if !guarded.IsRolledBack() || guarded.Connected() {
		t.Fatalf("expected rolledBack=true connected=false after fallback")
	}
	if outerShutdownCount.Load() != 0 {
		t.Fatalf("FallbackToLegacy must NOT invoke outer Shutdown callback")
	}
	if legacyClient == nil || !legacyClient.loggedIn || legacyClient.hostinfo == nil || legacyClient.hostinfo.Hostname != "hawk" || len(legacyClient.endpoints) != 1 {
		t.Fatalf("legacy client did not receive replayed LocalBackend state: %+v", legacyClient)
	}

	// Status emitted by legacy client must arrive tagged with `guarded` pointer identity.
	legacyClient.opts.Observer.SetControlClientStatus(legacyClient, controlclient.Status{
		LoggedIn: true,
		NetMap:   &netmap.NetworkMap{Domain: "legacy.hs.stormbird.xyz"},
	})
	obs.mu.Lock()
	if len(obs.clients) < 2 {
		t.Fatalf("expected observer updates from both CF and legacy phases, got %d", len(obs.clients))
	}
	for i, c := range obs.clients {
		if c != guarded {
			t.Fatalf("observer call %d had wrong client identity (breaks LocalBackend b.cc == c)", i)
		}
	}
	lastMap := obs.maps[len(obs.maps)-1]
	obs.mu.Unlock()
	if lastMap.Domain != "legacy.hs.stormbird.xyz" {
		t.Fatalf("expected legacy netmap domain, got %q", lastMap.Domain)
	}

	// Verify persisted rollback receipt enforces cooldown across restart.
	receiptPath := filepath.Join(t.TempDir(), "rollback-receipt.json")
	wd1 := NewMigrationWatchdog(ModeCFCanaryGuarded, WatchdogConfig{
		MaxConsecutiveFailures: 1,
		RollbackCooldown:       10 * time.Minute,
		ReceiptPath:            receiptPath,
	}, nil)
	rolled, rec := wd1.Observe(HealthSample{At: time.Now(), ControlConnected: false})
	if !rolled || rec == nil {
		t.Fatalf("expected watchdog rollback")
	}
	wd2 := NewMigrationWatchdog(ModeCFCanaryGuarded, WatchdogConfig{
		MaxConsecutiveFailures: 1,
		RollbackCooldown:       10 * time.Minute,
		ReceiptPath:            receiptPath,
	}, nil)
	if wd2.Mode() != ModeLegacyOnly {
		t.Fatalf("expected restarted watchdog inside cooldown to stay ModeLegacyOnly, got %s", wd2.Mode())
	}

	// Verify EdgeClient.Clone shares renewed credentials across clones.
	cloned := edge.Clone(nil)
	newCert := *parsedCert
	newCert.ExpiresAtMs += 3600_000
	newEnv, err := SignEnvelope(newCert, DomainDeviceCert, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("sign renewed cert: %v", err)
	}
	cloned.UpdateDeviceCert(newEnv, &newCert)
	if _, got := edge.Credentials(); got == nil || got.ExpiresAtMs != newCert.ExpiresAtMs {
		t.Fatalf("expected EdgeClient.Clone credential update to propagate to parent")
	}
}

func TestControlUnauthorizedBackoffAndDiskCertReload(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	// Start with an already-expired DeviceCert so server rejects with 401.
	rootPub, authPub, authPriv, machinePub, machinePriv, expiredEnv, expiredCert := makeTestAuthorityAndDevice(
		t, "dev-unauth", nowMs-8*24*3600*1000, nowMs-1000,
	)
	projEnv := makeTestProjection(t, authPriv, 1, nowMs-1000, nowMs+24*3600*1000, "dev-unauth", machinePub)

	freshCert := DeviceCert{
		Version:       1,
		StableID:      "dev-unauth",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machinePub),
		AuthEpoch:     1,
		IssuedAtMs:    nowMs,
		ExpiresAtMs:   nowMs + 7*24*3600*1000,
	}
	freshEnv, err := SignEnvelope(freshCert, DomainDeviceCert, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("sign fresh cert: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "device-cert.json")
	if err := persistFileAtomic0600(certPath, expiredEnv); err != nil {
		t.Fatalf("seed expired cert: %v", err)
	}

	var dialAttempts atomic.Int32
	connectedCh := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "55552233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			})
		case "/v1/control/ws":
			attempt := dialAttempts.Add(1)
			if attempt == 1 {
				http.Error(w, "cert_expired", http.StatusUnauthorized)
				// Simulate operator refreshing DeviceCert on disk after first 401.
				_ = persistFileAtomic0600(certPath, freshEnv)
				return
			}
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			select {
			case connectedCh <- struct{}{}:
			default:
			}
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ == websocket.MessageText && string(data) == "ping" {
					_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
				}
			}
		}
	}))
	defer srv.Close()

	cv, err := NewClientVerifier(rootPub, authPub, filepath.Join(dir, "mono.json"))
	if err != nil {
		t.Fatalf("cv: %v", err)
	}
	edge := &EdgeClient{BaseURL: srv.URL, DeviceCert: expiredEnv, ParsedCert: expiredCert, MachinePriv: machinePriv}
	cc, err := NewControlClient(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()}, ControlClientConfig{
		Edge:                   edge,
		Verifier:               cv,
		DeviceCertPath:         certPath,
		KeepaliveInterval:      2 * time.Second,
		UnauthorizedMinBackoff: 120 * time.Millisecond,
		UnauthorizedMaxBackoff: 300 * time.Millisecond,
		NodePrivate:            key.NewNode(),
	})
	if err != nil {
		t.Fatalf("cc: %v", err)
	}
	defer cc.Shutdown()

	start := time.Now()
	select {
	case <-connectedCh:
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Fatalf("expected 401 escalated backoff >= 120ms, reconnected too fast in %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("expected ControlClient to reload refreshed DeviceCert from disk and reconnect, attempts=%d", dialAttempts.Load())
	}
	if _, got := edge.Credentials(); got == nil || got.ExpiresAtMs != freshCert.ExpiresAtMs {
		t.Fatalf("expected EdgeClient to hold reloaded fresh cert, got %+v", got)
	}
}

func TestControlUnauthorizedBackoffEnforcesLkgLeaseExpiryMidSleep(t *testing.T) {
	nowMs := uint64(time.Now().UnixMilli())
	rootPub, authPub, authPriv, machinePub, machinePriv, certEnv, parsedCert := makeTestAuthorityAndDevice(
		t, "dev-lkg-mid-401", nowMs-1000, nowMs+7*24*3600*1000,
	)
	projEnv := makeTestProjection(t, authPriv, 1, nowMs-1000, nowMs+24*3600*1000, "dev-lkg-mid-401", machinePub)

	var attempts atomic.Int32
	dropFirstConn := make(chan struct{})
	unauthHitCh := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(ChallengeToken{
				Body: ChallengeBody{
					NonceHex:    "66662233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
			})
		case "/v1/control/ws":
			if attempts.Add(1) == 1 {
				c, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
				_ = c.Write(r.Context(), websocket.MessageText, rawProj)
				select {
				case <-dropFirstConn:
				case <-r.Context().Done():
				}
				_ = c.Close(websocket.StatusGoingAway, "simulate disconnect")
				return
			}
			// Subsequent reconnects fail with 401 -> enters 5-second unauthorized backoff!
			http.Error(w, "cert_expired", http.StatusUnauthorized)
			select {
			case unauthHitCh <- struct{}{}:
			default:
			}
		}
	}))
	defer srv.Close()

	cv, err := NewClientVerifier(rootPub, authPub, filepath.Join(t.TempDir(), "mono.json"))
	if err != nil {
		t.Fatalf("cv: %v", err)
	}
	obs := &captureObserver{gotNM: make(chan *netmap.NetworkMap, 8), gotErr: make(chan error, 8)}
	edge := &EdgeClient{BaseURL: srv.URL, DeviceCert: certEnv, ParsedCert: parsedCert, MachinePriv: machinePriv}
	cc, err := NewControlClient(controlclient.Options{
		DiscoPublicKey: key.NewDisco().Public(),
		Observer:       obs,
	}, ControlClientConfig{
		Edge:                    edge,
		Verifier:                cv,
		KeepaliveInterval:       2 * time.Second,
		UnauthorizedMinBackoff:  5 * time.Second,
		UnauthorizedMaxBackoff:  5 * time.Second,
		BackoffLkgCheckInterval: 40 * time.Millisecond,
		NodePrivate:             key.NewNode(),
	})
	if err != nil {
		t.Fatalf("cc: %v", err)
	}
	defer cc.Shutdown()

	// Wait until the initial projection is applied, then drop connection so reconnect hits 401.
	select {
	case <-obs.gotNM:
	case <-time.After(3 * time.Second):
		t.Fatalf("initial projection never applied")
	}
	close(dropFirstConn)

	// Wait until the client enters the 5-second 401 backoff sleep.
	select {
	case <-unauthHitCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("client never reached 401 reconnect attempt")
	}

	// Simulate the LKG lease + degraded grace expiring mid-way through the 5s 401 backoff.
	start := time.Now()
	cv.mu.Lock()
	cv.acceptedAt = time.Now().Add(-(40 * time.Hour))
	cv.mu.Unlock()

	select {
	case err := <-obs.gotErr:
		if err == nil {
			t.Fatalf("expected non-nil fail-closed error")
		}
		if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
			t.Fatalf("LKG fail-closed eviction was delayed by 5s 401 backoff (took %v)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("expected LKG fail-closed eviction to fire mid-401-backoff within 2s (attempts=%d)", attempts.Load())
	}
	if status := cv.LkgStatus(uint64(time.Now().UnixMilli()), time.Now()); status != LkgFailClosed {
		t.Fatalf("expected LkgFailClosed, got %v", status)
	}
}
