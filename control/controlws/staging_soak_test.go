// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/derp"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
)

const domainCardeaTicket = "stormbird-tailnet-v1:cardea-ticket:"

type cardeaTicketPayload struct {
	Version                uint8   `json:"version"`
	OperationID            string  `json:"operation_id"`
	ClaimID                string  `json:"claim_id"`
	Action                 string  `json:"action"`
	MutationDigestHex      string  `json:"mutation_digest_hex"`
	ExpectedPolicyRevision uint64  `json:"expected_policy_revision"`
	TargetStableID         *string `json:"target_stable_id"`
	ExpectedGeneration     *uint64 `json:"expected_generation"`
	IssuedAtMs             uint64  `json:"issued_at_ms"`
	ExpiresAtMs            uint64  `json:"expires_at_ms"`
}

func TestLiveStagingDualPeerSoak(t *testing.T) {
	baseURL := strings.TrimRight(os.Getenv("STORMBIRD_STAGING_SOAK_URL"), "/")
	secretsDir := os.Getenv("STORMBIRD_STAGING_SECRETS_DIR")
	if baseURL == "" || secretsDir == "" {
		t.Skip("set STORMBIRD_STAGING_SOAK_URL and STORMBIRD_STAGING_SECRETS_DIR to run live Cloudflare staging dual-peer soak")
	}

	var secrets struct {
		AdminBearerToken string `json:"ADMIN_BEARER_TOKEN"`
		AuthorityVkHex   string `json:"AUTHORITY_VK_HEX"`
		OfflineRootVkHex string `json:"OFFLINE_ROOT_VK_HEX"`
	}
	var seeds struct {
		CardeaSkHex string `json:"cardea_sk_hex"`
	}
	mustReadJSON(t, filepath.Join(secretsDir, "secrets.json"), &secrets)
	mustReadJSON(t, filepath.Join(secretsDir, "local-signer-seeds.json"), &seeds)

	cardeaSeed, err := hex.DecodeString(seeds.CardeaSkHex)
	if err != nil || len(cardeaSeed) != ed25519.SeedSize {
		t.Fatalf("invalid cardea_sk_hex")
	}
	cardeaPriv := ed25519.NewKeyFromSeed(cardeaSeed)
	authPub, err := hex.DecodeString(secrets.AuthorityVkHex)
	if err != nil || len(authPub) != ed25519.PublicKeySize {
		t.Fatalf("invalid AUTHORITY_VK_HEX")
	}
	rootPub, err := hex.DecodeString(secrets.OfflineRootVkHex)
	if err != nil || len(rootPub) != ed25519.PublicKeySize {
		t.Fatalf("invalid OFFLINE_ROOT_VK_HEX")
	}

	httpClient := &http.Client{Timeout: 20 * time.Second}
	adminReq := func(method, path string, body any) (int, []byte) {
		var r io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal %s: %v", path, err)
			}
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, r)
		if err != nil {
			t.Fatalf("new req %s: %v", path, err)
		}
		req.Header.Set("Authorization", "Bearer "+secrets.AdminBearerToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("http %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, out
	}

	// 1. Verify live Cardea /cardea/v1/capabilities.
	capResp, err := httpClient.Get(baseURL + "/cardea/v1/capabilities")
	if err != nil {
		t.Fatalf("GET /cardea/v1/capabilities: %v", err)
	}
	capBody, _ := io.ReadAll(capResp.Body)
	capResp.Body.Close()
	if capResp.StatusCode != 200 || !strings.Contains(string(capBody), "stormbird-tailnet-staging") {
		t.Fatalf("unexpected /cardea/v1/capabilities status=%d body=%s", capResp.StatusCode, string(capBody))
	}

	// 2. Enroll 2 isolated staging soak peers via real Cardea prepare -> sign -> execute -> receipt.
	runID := time.Now().Unix()
	octetA := 10 + int(runID%100)
	octetB := 120 + int(runID%100)
	peerAID := fmt.Sprintf("soak-a-%d", runID)
	peerBID := fmt.Sprintf("soak-b-%d", runID)
	peerAPub, peerAPriv, _ := ed25519.GenerateKey(nil)
	peerBPub, peerBPriv, _ := ed25519.GenerateKey(nil)

	runCardeaMutation := func(action string, mutation map[string]any, verifyIdempotency bool) (*SignedEnvelope, uint64) {
		opID := fmt.Sprintf("op-%s-%d", action, time.Now().UnixNano())
		claimID := fmt.Sprintf("claim-%s-%d", action, time.Now().UnixNano())
		st, prepBytes := adminReq(http.MethodPost, "/cardea/v1/prepare", map[string]any{
			"operation_id": opID,
			"action":       action,
			"mutation":     mutation,
		})
		if st != 200 {
			t.Fatalf("cardea prepare %s failed status=%d body=%s", action, st, string(prepBytes))
		}
		var prep struct {
			PlanDigestHex          string  `json:"plan_digest_hex"`
			ExpectedPolicyRevision uint64  `json:"expected_policy_revision"`
			TargetStableID         *string `json:"target_stable_id"`
			ExpectedGeneration     *uint64 `json:"expected_generation"`
		}
		if err := json.Unmarshal(prepBytes, &prep); err != nil {
			t.Fatalf("parse prepare: %v", err)
		}
		nowMs := uint64(time.Now().UnixMilli())
		ticketEnv, err := SignEnvelope(cardeaTicketPayload{
			Version:                1,
			OperationID:            opID,
			ClaimID:                claimID,
			Action:                 action,
			MutationDigestHex:      prep.PlanDigestHex,
			ExpectedPolicyRevision: prep.ExpectedPolicyRevision,
			TargetStableID:         prep.TargetStableID,
			ExpectedGeneration:     prep.ExpectedGeneration,
			IssuedAtMs:             nowMs,
			ExpiresAtMs:            nowMs + 300_000,
		}, domainCardeaTicket, "cardea-staging-k1", cardeaPriv)
		if err != nil {
			t.Fatalf("sign cardea ticket: %v", err)
		}

		execBody := map[string]any{
			"operation_id": opID,
			"claim_id":     claimID,
			"ticket":       ticketEnv,
		}
		st, execBytes := adminReq(http.MethodPost, "/cardea/v1/execute", execBody)
		if st != 200 {
			t.Fatalf("cardea execute %s failed status=%d body=%s", action, st, string(execBytes))
		}
		var execResp struct {
			PolicyRevision uint64          `json:"policy_revision"`
			DeviceCert     *SignedEnvelope `json:"device_cert"`
		}
		if err := json.Unmarshal(execBytes, &execResp); err != nil {
			t.Fatalf("parse execute: %v", err)
		}

		if verifyIdempotency {
			st2, _ := adminReq(http.MethodPost, "/cardea/v1/execute", execBody)
			if st2 != 200 {
				t.Fatalf("idempotent replay failed: status=%d", st2)
			}
			stConflict, _ := adminReq(http.MethodPost, "/cardea/v1/execute", map[string]any{
				"operation_id": opID,
				"claim_id":     claimID + "-tampered",
				"ticket":       ticketEnv,
			})
			if stConflict != 409 {
				t.Fatalf("expected 409 on mismatched claim replay, got %d", stConflict)
			}
			stRec, _ := adminReq(http.MethodPost, "/cardea/v1/receipt", map[string]any{"operation_id": opID})
			if stRec != 200 {
				t.Fatalf("cardea receipt readback failed: status=%d", stRec)
			}
		}
		return execResp.DeviceCert, execResp.PolicyRevision
	}

	certEnvA, revA := runCardeaMutation("tailnet.device.enroll", map[string]any{
		"kind":             "enroll_device",
		"stable_id":        peerAID,
		"given_name":       peerAID,
		"cardea_device_id": "cd-" + peerAID,
		"machine_key_hex":  hex.EncodeToString(peerAPub),
		"ipv4":             fmt.Sprintf("100.64.250.%d", octetA),
		"ipv6":             fmt.Sprintf("fd7a:115c:a1e0::fa:%x", octetA),
		"allowed_ips":      []string{fmt.Sprintf("100.64.250.%d/32", octetA)},
		"primary_routes":   []string{},
		"tags":             []string{"tag:staging-soak"},
		"cap_map":          map[string][]string{},
	}, true)
	certEnvB, revB := runCardeaMutation("tailnet.device.enroll", map[string]any{
		"kind":             "enroll_device",
		"stable_id":        peerBID,
		"given_name":       peerBID,
		"cardea_device_id": "cd-" + peerBID,
		"machine_key_hex":  hex.EncodeToString(peerBPub),
		"ipv4":             fmt.Sprintf("100.64.250.%d", octetB),
		"ipv6":             fmt.Sprintf("fd7a:115c:a1e0::fa:%x", octetB),
		"allowed_ips":      []string{fmt.Sprintf("100.64.250.%d/32", octetB)},
		"primary_routes":   []string{},
		"tags":             []string{"tag:staging-soak"},
		"cap_map":          map[string][]string{},
	}, false)
	t.Logf("Enrolled %s (rev=%d) and %s (rev=%d) via live Cardea adapter", peerAID, revA, peerBID, revB)

	// Always revoke temporary staging soak peers on exit so staging stays clean.
	var peerARevoked, peerBRevoked atomic.Bool
	t.Cleanup(func() {
		if !peerBRevoked.Load() {
			_, _ = runCardeaMutation("tailnet.device.revoke", map[string]any{
				"kind": "revoke_device", "stable_id": peerBID, "expected_gen": 1,
			}, false)
		}
		if !peerARevoked.Load() {
			_, _ = runCardeaMutation("tailnet.device.revoke", map[string]any{
				"kind": "revoke_device", "stable_id": peerAID, "expected_gen": 1,
			}, false)
		}
	})

	if err := VerifyEnvelope(certEnvA, DomainDeviceCert, ed25519.PublicKey(authPub)); err != nil {
		t.Fatalf("verify minted DeviceCert A: %v", err)
	}
	if err := VerifyEnvelope(certEnvB, DomainDeviceCert, ed25519.PublicKey(authPub)); err != nil {
		t.Fatalf("verify minted DeviceCert B: %v", err)
	}
	var parsedCertA, parsedCertB DeviceCert
	_ = json.Unmarshal(certEnvA.Payload, &parsedCertA)
	_ = json.Unmarshal(certEnvB.Payload, &parsedCertB)

	// 3. Connect BOTH peers via real controlws.ControlClient to wss://tailnet-staging.stormbird.xyz/v1/control/ws.
	tmpDir := t.TempDir()
	telA := NewTelemetryRecorder(filepath.Join(tmpDir, "clio-peer-a.jsonl"), 0)
	telB := NewTelemetryRecorder(filepath.Join(tmpDir, "clio-peer-b.jsonl"), 0)
	cvA, err := NewClientVerifier(ed25519.PublicKey(rootPub), ed25519.PublicKey(authPub), filepath.Join(tmpDir, "mono-a.json"))
	if err != nil {
		t.Fatalf("cvA: %v", err)
	}
	cvB, err := NewClientVerifier(ed25519.PublicKey(rootPub), ed25519.PublicKey(authPub), filepath.Join(tmpDir, "mono-b.json"))
	if err != nil {
		t.Fatalf("cvB: %v", err)
	}

	edgeA := &EdgeClient{BaseURL: baseURL, HTTPClient: httpClient, DeviceCert: certEnvA, ParsedCert: &parsedCertA, MachinePriv: peerAPriv}
	edgeB := &EdgeClient{BaseURL: baseURL, HTTPClient: httpClient, DeviceCert: certEnvB, ParsedCert: &parsedCertB, MachinePriv: peerBPriv}

	nodePrivA := key.NewNode()
	nodePrivB := key.NewNode()
	discoPubA := key.NewDisco().Public()
	discoPubB := key.NewDisco().Public()

	nmChA := make(chan *netmap.NetworkMap, 16)
	nmChB := make(chan *netmap.NetworkMap, 16)
	var pongsA, pongsB atomic.Int64
	revokedBCh := make(chan struct{}, 1)

	ccA, err := NewControlClient(controlclient.Options{DiscoPublicKey: discoPubA}, ControlClientConfig{
		Edge:              edgeA,
		Verifier:          cvA,
		Telemetry:         telA,
		KeepaliveInterval: 4 * time.Second,
		NodePrivate:       nodePrivA,
		SelfHomeDERP:      901,
		OnNetMap:          func(nm *netmap.NetworkMap) { select { case nmChA <- nm: default: } },
		OnKeepalivePong:   func() { pongsA.Add(1) },
	})
	if err != nil {
		t.Fatalf("ccA: %v", err)
	}
	defer ccA.Shutdown()

	ccB, err := NewControlClient(controlclient.Options{DiscoPublicKey: discoPubB}, ControlClientConfig{
		Edge:              edgeB,
		Verifier:          cvB,
		Telemetry:         telB,
		KeepaliveInterval: 4 * time.Second,
		NodePrivate:       nodePrivB,
		SelfHomeDERP:      901,
		OnNetMap:          func(nm *netmap.NetworkMap) { select { case nmChB <- nm: default: } },
		OnKeepalivePong:   func() { pongsB.Add(1) },
		OnRevoked:         func() { select { case revokedBCh <- struct{}{}: default: } },
	})
	if err != nil {
		t.Fatalf("ccB: %v", err)
	}
	defer ccB.Shutdown()

	ccA.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("198.51.100.10:41641")}})
	ccB.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("198.51.100.11:41641")}})

	waitPeerDiscovered := func(name string, ch <-chan *netmap.NetworkMap, wantKey key.NodePublic, wantDisco key.DiscoPublic) {
		deadline := time.After(20 * time.Second)
		for {
			select {
			case nm := <-ch:
				for _, p := range nm.Peers {
					if p.Key() == wantKey && p.DiscoKey() == wantDisco {
						t.Logf("%s discovered verified partner %s (home_derp=%d)", name, p.Name(), p.HomeDERP())
						return
					}
				}
			case <-deadline:
				t.Fatalf("%s timed out waiting for verified partner in NetworkMap", name)
			}
		}
	}
	waitPeerDiscovered("PeerA", nmChA, nodePrivB.Public(), discoPubB)
	waitPeerDiscovered("PeerB", nmChB, nodePrivA.Public(), discoPubA)

	// 4. Snapshot ControlPlaneDO wake_count BEFORE Edge DERP token minting, DERP relay, and zero-wake keepalives!
	readMetrics := func() (cpWakes int64, region901Writes int64, marginalUSD float64, pendingRev int64) {
		st, body := adminReq(http.MethodGet, "/v1/metrics/summary", nil)
		if st != 200 {
			t.Fatalf("GET /v1/metrics/summary status=%d body=%s", st, string(body))
		}
		var m struct {
			ControlPlane struct {
				WakeCount          int64 `json:"wake_count"`
				PendingRevocations int64 `json:"pending_revocations"`
			} `json:"control_plane"`
			DerpRegions []struct {
				RegionID         int   `json:"region_id"`
				SqliteWriteCount int64 `json:"sqlite_write_count"`
			} `json:"derp_regions"`
			CostProjection struct {
				MonthlyMarginalUSD float64 `json:"monthly_marginal_usd"`
			} `json:"cost_projection"`
		}
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("parse metrics: %v", err)
		}
		var r901 int64
		for _, r := range m.DerpRegions {
			if r.RegionID == 901 {
				r901 = r.SqliteWriteCount
			}
		}
		return m.ControlPlane.WakeCount, r901, m.CostProjection.MonthlyMarginalUSD, m.ControlPlane.PendingRevocations
	}

	cpWakesBefore, _, _, _ := readMetrics()

	// 5. Connect BOTH peers via real derphttp.Client over wss://tailnet-staging.stormbird.xyz/v1/derp/901/ws
	//    using Edge-minted <= 5 min DERP tokens (0 ControlPlaneDO wakes!).
	wsRegionURL := "wss://" + strings.TrimPrefix(baseURL, "https://") + "/v1/derp/901/ws"
	tpA := NewDerpTokenProvider(edgeA, nodePrivA.Public(), 5*time.Minute)
	tpB := NewDerpTokenProvider(edgeB, nodePrivB.Public(), 5*time.Minute)

	prevInterval := derphttp.WebSocketKeepaliveInterval.Swap(int64(4 * time.Second))
	defer derphttp.WebSocketKeepaliveInterval.Store(prevInterval)

	var derpPongs atomic.Int64
	var activeTokenProv atomic.Pointer[DerpTokenProvider]
	restorePolicy := derphttp.HookWebSocketRegionPolicy.SetForTest(func(regionID int, _ *tailcfg.DERPNode, _ string) (string, bool) {
		if regionID == 901 {
			return wsRegionURL, true
		}
		return "", false
	})
	defer restorePolicy()
	restoreAuth := derphttp.HookWebSocketAuthHeaders.SetForTest(func(ctx context.Context, regionID int, wsURL string) (http.Header, error) {
		tp := activeTokenProv.Load()
		if tp == nil {
			return nil, fmt.Errorf("no active token provider")
		}
		return tp.AuthHeaders(ctx, regionID, wsURL)
	})
	defer restoreAuth()
	restorePong := derphttp.HookWebSocketKeepalivePong.SetForTest(func(regionID int) {
		derpPongs.Add(1)
		telA.RecordWSKeepalivePong(regionID)
	})
	defer restorePong()

	hostOnly := strings.TrimPrefix(baseURL, "https://")
	region901 := &tailcfg.DERPRegion{
		RegionID:   901,
		RegionCode: "cf-staging",
		Nodes: []*tailcfg.DERPNode{{
			Name:     "901a",
			RegionID: 901,
			HostName: hostOnly,
			DERPPort: 443,
			STUNPort: -1,
		}},
	}

	connectDerp := func(nodePriv key.NodePrivate, tp *DerpTokenProvider) *derphttp.Client {
		activeTokenProv.Store(tp)
		dc := derphttp.NewRegionClient(nodePriv, t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return region901 })
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := dc.Connect(ctx); err != nil {
			t.Fatalf("derp Connect: %v", err)
		}
		return dc
	}

	derpA := connectDerp(nodePrivA, tpA)
	defer derpA.Close()
	derpB := connectDerp(nodePrivB, tpB)
	defer derpB.Close()

	// Run background Recv() loops just like real Tailscale magicsock so both
	// peers complete ServerInfo handshake and continuously observe zero-wake
	// TEXT "pong" keepalives during the idle soak window.
	type derpReader struct {
		readyCh chan struct{}
		pktCh   chan derp.ReceivedPacket
		errCh   chan error
	}
	startDerpReader := func(name string, dc *derphttp.Client) *derpReader {
		dr := &derpReader{
			readyCh: make(chan struct{}),
			pktCh:   make(chan derp.ReceivedPacket, 64),
			errCh:   make(chan error, 1),
		}
		go func() {
			var readyOnce bool
			for {
				msg, err := dc.Recv()
				if err != nil {
					select {
					case dr.errCh <- err:
					default:
					}
					return
				}
				switch m := msg.(type) {
				case derp.ServerInfoMessage:
					if !readyOnce {
						readyOnce = true
						t.Logf("%s completed live DerpRegionDO handshake (ServerInfo received)", name)
						close(dr.readyCh)
					}
				case derp.ReceivedPacket:
					pktCopy := derp.ReceivedPacket{
						Source: m.Source,
						Data:   append([]byte(nil), m.Data...),
					}
					select {
					case dr.pktCh <- pktCopy:
					default:
					}
				}
			}
		}()
		return dr
	}

	readA := startDerpReader("PeerA", derpA)
	readB := startDerpReader("PeerB", derpB)

	for _, pair := range []struct {
		name string
		dr   *derpReader
	}{{"PeerA", readA}, {"PeerB", readB}} {
		select {
		case <-pair.dr.readyCh:
		case err := <-pair.dr.errCh:
			t.Fatalf("%s DERP handshake failed: %v", pair.name, err)
		case <-time.After(15 * time.Second):
			t.Fatalf("%s timed out waiting for ServerInfo from live DerpRegionDO(901)", pair.name)
		}
	}

	// Relay 3 real bidirectional Disco + WG frames across live Cloudflare DerpRegionDO(901).
	recvMatch := func(name string, dr *derpReader, wantSrc key.NodePublic, wantPayload []byte) {
		deadline := time.After(15 * time.Second)
		for {
			select {
			case pkt := <-dr.pktCh:
				if pkt.Source == wantSrc && bytes.Equal(pkt.Data, wantPayload) {
					return
				}
			case err := <-dr.errCh:
				t.Fatalf("%s derp Recv: %v", name, err)
			case <-deadline:
				t.Fatalf("%s timed out waiting for relayed packet", name)
			}
		}
	}

	var totalRTT time.Duration
	for round := 1; round <= 3; round++ {
		t0 := time.Now()
		discoPayload := append([]byte("TS💬"), []byte(fmt.Sprintf("soak-disco-%d", round))...)
		if err := derpA.Send(nodePrivB.Public(), discoPayload); err != nil {
			t.Fatalf("derpA.Send round %d: %v", round, err)
		}
		recvMatch("PeerB", readB, nodePrivA.Public(), discoPayload)

		wgPayload := []byte(fmt.Sprintf("soak-wg-ciphertext-%d", round))
		if err := derpB.Send(nodePrivA.Public(), wgPayload); err != nil {
			t.Fatalf("derpB.Send round %d: %v", round, err)
		}
		recvMatch("PeerA", readA, nodePrivB.Public(), wgPayload)
		totalRTT += time.Since(t0)
	}
	t.Logf("Live Cloudflare DerpRegionDO(901) 3x bidirectional Disco+WG relay succeeded (avg round-trip %v)", totalRTT/3)

	// Also send 36 consecutive WG frames across live Cloudflare DerpRegionDO(901)
	// to prove on live Cloudflare edge that the 32-frame queue stall bug is fixed!
	for i := 1; i <= 36; i++ {
		payload := []byte(fmt.Sprintf("soak-wg-burst-%02d", i))
		if err := derpA.Send(nodePrivB.Public(), payload); err != nil {
			t.Fatalf("derpA.Send burst %d: %v", i, err)
		}
	}
	for i := 1; i <= 36; i++ {
		want := []byte(fmt.Sprintf("soak-wg-burst-%02d", i))
		recvMatch("PeerB", readB, nodePrivA.Public(), want)
	}
	t.Logf("Live Cloudflare DerpRegionDO(901) 36/36 consecutive WG burst delivered (proves >32 fix live)")

	// 6. Zero-wake keepalive soak window (13 seconds -> >= 3 pings per WS).
	time.Sleep(13 * time.Second)
	if pongsA.Load() < 2 || pongsB.Load() < 2 || derpPongs.Load() < 2 {
		t.Fatalf("expected >=2 zero-wake pongs on control & DERP WS; got ctrlA=%d ctrlB=%d derp=%d",
			pongsA.Load(), pongsB.Load(), derpPongs.Load())
	}

	cpWakesAfter, r901Writes, marginalUSD, _ := readMetrics()
	// Exact zero-wake proof:
	// - `cpWakesAfter == 1`: TRUE Cloudflare DO hibernation occurred during the
	//   TEXT ping/pong keepalive window (isolate evicted to 0 GB-s while both WS
	//   remained open, and /v1/metrics/summary was the very first wake!).
	// - `cpWakesAfter == cpWakesBefore + 1`: isolate stayed warm (e.g. local workerd)
	//   with 0 wakes during DERP token minting / relay / keepalives (+1 for /metrics).
	hibernated := cpWakesAfter == 1
	if !hibernated && cpWakesAfter != cpWakesBefore+1 {
		t.Fatalf("ControlPlaneDO woke unexpectedly during DERP + zero-wake keepalive soak: before=%d after=%d",
			cpWakesBefore, cpWakesAfter)
	}
	if marginalUSD != 0 {
		t.Fatalf("expected $0 marginal Paid cost projection, got $%.4f", marginalUSD)
	}
	t.Logf("ZERO-WAKE VERIFIED (hibernated=%v): cp_wakes %d -> %d, ctrlPongs=(%d,%d), derpPongs=%d, r901_sqlite_writes=%d, marginal_usd=$%.2f",
		hibernated, cpWakesBefore, cpWakesAfter, pongsA.Load(), pongsB.Load(), derpPongs.Load(), r901Writes, marginalUSD)

	// 7. Live revocation kick of Peer B across Cloudflare ControlPlaneDO -> DerpRegionDO outbox!
	_, revRevoke := runCardeaMutation("tailnet.device.revoke", map[string]any{
		"kind": "revoke_device", "stable_id": peerBID, "expected_gen": 1,
	}, false)
	peerBRevoked.Store(true)

	select {
	case <-revokedBCh:
		t.Logf("PeerB received live 4003 revocation kick from Cloudflare ControlPlaneDO (rev=%d)", revRevoke)
	case <-time.After(15 * time.Second):
		t.Fatalf("PeerB did not receive live 4003 revocation kick")
	}
	if !ccB.AuthCantContinue() || ccB.LastNetMap() != nil {
		t.Fatalf("PeerB must be fail-closed after live 4003 kick")
	}

	// Verify revocation outbox was ACKed by DerpRegionDOs (pending_revocations == 0).
	_, _, _, pendingRev := readMetrics()
	if pendingRev != 0 {
		t.Fatalf("expected 0 pending revocations after live kick, got %d", pendingRev)
	}

	// Revoke Peer A cleanly as well.
	_, _ = runCardeaMutation("tailnet.device.revoke", map[string]any{
		"kind": "revoke_device", "stable_id": peerAID, "expected_gen": 1,
	}, false)
	peerARevoked.Store(true)

	// Verify Clio JSONL + Prometheus telemetry output.
	prom := telA.RenderPrometheus()
	if !strings.Contains(prom, "stormbird_tailnet_ws_keepalive_pongs_total") {
		t.Fatalf("missing Prometheus keepalive counter:\n%s", prom)
	}
	clioBytes, err := os.ReadFile(filepath.Join(tmpDir, "clio-peer-a.jsonl"))
	if err != nil || len(clioBytes) == 0 {
		t.Fatalf("expected non-empty Clio JSONL log: err=%v len=%d", err, len(clioBytes))
	}
	t.Logf("LIVE STAGING DUAL-PEER SOAK PASSED! Clio log bytes=%d\n%s", len(clioBytes), prom)
}

func mustReadJSON(t *testing.T, path string, dst any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
}
