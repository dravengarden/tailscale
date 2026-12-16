// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/tailscale/derp"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
)

// TestLiveWorkerdGoInterop exercises real Go `controlws.EdgeClient` +
// `controlws.ClientVerifier` + TWO real Go `derphttp.Client` instances
// directly against a live local `workerd` (`stormbird-tailnet`) Worker.
// Skipped unless `STORMBIRD_TAILNET_TEST_URL` and `STORMBIRD_TAILNET_FIXTURE_JSON` are set.
func TestLiveWorkerdGoInterop(t *testing.T) {
	baseURL := os.Getenv("STORMBIRD_TAILNET_TEST_URL")
	fixtureRaw := os.Getenv("STORMBIRD_TAILNET_FIXTURE_JSON")
	adminToken := os.Getenv("STORMBIRD_TAILNET_ADMIN_TOKEN")
	if baseURL == "" || fixtureRaw == "" || adminToken == "" {
		t.Skip("set STORMBIRD_TAILNET_TEST_URL, STORMBIRD_TAILNET_FIXTURE_JSON, and STORMBIRD_TAILNET_ADMIN_TOKEN to run live Rust/WASM <-> Go interop")
	}

	var fx struct {
		AuthorityVKHex    string          `json:"authority_vk_hex"`
		OfflineRootVKHex  string          `json:"offline_root_vk_hex"`
		HawkMachineSKHex  string          `json:"hawk_machine_sk_hex"`
		MbaMachineSKHex   string          `json:"mba_machine_sk_hex"`
		HawkDeviceCert    SignedEnvelope  `json:"hawk_device_cert"`
		MbaDeviceCert     SignedEnvelope  `json:"mba_device_cert"`
		EnrollHawkReq     json.RawMessage `json:"enroll_hawk_req"`
		EnrollMbaReq      json.RawMessage `json:"enroll_mba_req"`
		RevokeMbaReq      json.RawMessage `json:"revoke_mba_req"`
	}
	if err := json.Unmarshal([]byte(fixtureRaw), &fx); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	mustHex := func(h string) []byte {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatalf("bad hex %q: %v", h, err)
		}
		return b
	}

	authPub := ed25519.PublicKey(mustHex(fx.AuthorityVKHex))
	rootPub := ed25519.PublicKey(mustHex(fx.OfflineRootVKHex))
	hawkPriv := ed25519.NewKeyFromSeed(mustHex(fx.HawkMachineSKHex))
	mbaPriv := ed25519.NewKeyFromSeed(mustHex(fx.MbaMachineSKHex))

	var hawkCert, mbaCert DeviceCert
	if err := decodeStrictJSON(fx.HawkDeviceCert.Payload, &hawkCert); err != nil {
		t.Fatalf("decode hawk cert: %v", err)
	}
	if err := decodeStrictJSON(fx.MbaDeviceCert.Payload, &mbaCert); err != nil {
		t.Fatalf("decode mba cert: %v", err)
	}

	// 1. Enroll hawk and mba via Cardea-signed mutations and verify Rust-signed SecurityProjection in Go!
	postMutate := func(body json.RawMessage) *SignedEnvelope {
		req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/admin/mutate", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mutate: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("mutate status %d: %s", resp.StatusCode, string(raw))
		}
		var out struct {
			Projection SignedEnvelope `json:"projection"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode mutate response: %v", err)
		}
		return &out.Projection
	}

	_ = postMutate(fx.EnrollHawkReq)
	projEnv2 := postMutate(fx.EnrollMbaReq)

	cv, err := NewClientVerifier(rootPub, authPub, "")
	if err != nil {
		t.Fatalf("NewClientVerifier: %v", err)
	}
	proj, err := cv.VerifyAndCommitProjection(projEnv2, nil, uint64(time.Now().UnixMilli()), time.Now())
	if err != nil {
		t.Fatalf("Go ClientVerifier failed to verify Rust-signed SecurityProjection: %v", err)
	}
	if proj.PolicyRevision != 2 || len(proj.Devices) != 2 {
		t.Fatalf("unexpected projection: rev=%d devices=%d", proj.PolicyRevision, len(proj.Devices))
	}

	// 2. Real Go EdgeClient mints <= 5 min DERP tokens at Edge for two real Tailscale NodePrivate keys.
	hawkEdge := &EdgeClient{BaseURL: baseURL, DeviceCert: &fx.HawkDeviceCert, ParsedCert: &hawkCert, MachinePriv: hawkPriv}
	mbaEdge := &EdgeClient{BaseURL: baseURL, DeviceCert: &fx.MbaDeviceCert, ParsedCert: &mbaCert, MachinePriv: mbaPriv}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if _, err := hawkEdge.LatencyCheck(ctx); err != nil {
		t.Fatalf("Edge LatencyCheck failed: %v", err)
	}

	hawkNodePriv := key.NewNode()
	mbaNodePriv := key.NewNode()
	hawkNodeRaw := hawkNodePriv.Public().Raw32()
	mbaNodeRaw := mbaNodePriv.Public().Raw32()
	hawkNodeHex := hex.EncodeToString(hawkNodeRaw[:])
	mbaNodeHex := hex.EncodeToString(mbaNodeRaw[:])

	hawkTok, err := hawkEdge.MintDerpAdmissionToken(ctx, hawkNodeHex, 901, 300_000)
	if err != nil {
		t.Fatalf("mint hawk token: %v", err)
	}
	mbaTok, err := mbaEdge.MintDerpAdmissionToken(ctx, mbaNodeHex, 901, 300_000)
	if err != nil {
		t.Fatalf("mint mba token: %v", err)
	}

	// 3. Connect TWO real `derphttp.Client` instances through our Stormbird WS hooks!
	origInterval := derphttp.WebSocketKeepaliveInterval.Swap(int64(80 * time.Millisecond))
	var pongs atomic.Int32
	t.Cleanup(func() {
		derphttp.WebSocketKeepaliveInterval.Store(origInterval)
		derphttp.HookWebSocketRegionPolicy.SetForTest(nil)
		derphttp.HookWebSocketAuthHeaders.SetForTest(nil)
		derphttp.HookWebSocketKeepalivePong.SetForTest(nil)
	})

	wsURL := "ws" + strings.TrimPrefix(strings.TrimRight(baseURL, "/"), "http") + "/v1/derp/901/ws"
	derphttp.HookWebSocketRegionPolicy.SetForTest(func(regionID int, _ *tailcfg.DERPNode, _ string) (string, bool) {
		if regionID == 901 {
			return wsURL, true
		}
		return "", false
	})
	derphttp.HookWebSocketKeepalivePong.SetForTest(func(regionID int) {
		if regionID == 901 {
			pongs.Add(1)
		}
	})

	reg := &tailcfg.DERPRegion{
		RegionID:   901,
		RegionCode: "cf-sin",
		Nodes: []*tailcfg.DERPNode{{
			Name:     "901a",
			RegionID: 901,
			HostName: "127.0.0.1",
		}},
	}

	var curTok atomic.Value
	derphttp.HookWebSocketAuthHeaders.SetForTest(func(_ context.Context, _ int, _ string) (http.Header, error) {
		h := make(http.Header)
		h.Set("X-Stormbird-Derp-Token", curTok.Load().(string))
		return h, nil
	})

	curTok.Store(hawkTok)
	hawkClient := derphttp.NewRegionClient(hawkNodePriv, t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return reg })
	defer hawkClient.Close()
	if err := hawkClient.Connect(ctx); err != nil {
		t.Fatalf("hawk derphttp.Client.Connect failed against Rust DerpRegionDO: %v", err)
	}

	curTok.Store(mbaTok)
	mbaClient := derphttp.NewRegionClient(mbaNodePriv, t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return reg })
	defer mbaClient.Close()
	if err := mbaClient.Connect(ctx); err != nil {
		t.Fatalf("mba derphttp.Client.Connect failed against Rust DerpRegionDO: %v", err)
	}

	// 4. Send real Tailscale Disco packet from hawk -> mba via live workerd Rust DerpRegionDO!
	discoPayload := append([]byte("TS\xf0\x9f\x92\xac"), []byte("go-to-rust-to-go-disco")...)
	if err := hawkClient.Send(mbaNodePriv.Public(), discoPayload); err != nil {
		t.Fatalf("hawk Send disco: %v", err)
	}
	var pkt derp.ReceivedPacket
	var gotServerInfo bool
	for {
		msg, err := mbaClient.Recv()
		if err != nil {
			t.Fatalf("mba Recv: %v", err)
		}
		if _, ok := msg.(derp.ServerInfoMessage); ok {
			gotServerInfo = true
			continue
		}
		if _, ok := msg.(derp.KeepAliveMessage); ok {
			continue
		}
		p, ok := msg.(derp.ReceivedPacket)
		if !ok {
			t.Fatalf("unexpected DERP message %T", msg)
		}
		pkt = p
		break
	}
	if !gotServerInfo {
		t.Fatalf("expected derp.ServerInfoMessage from Rust DerpRegionDO")
	}
	if pkt.Source != hawkNodePriv.Public() || !bytes.Equal(pkt.Data, discoPayload) {
		t.Fatalf("packet mismatch: src=%v data=%q", pkt.Source, string(pkt.Data))
	}

	// Wait briefly to confirm zero-wake Edge TEXT ping/pong keepalive succeeds over live workerd
	// and synthesizes a 5-byte FrameKeepAlive so derp.Client.Recv() resets its 120s deadline.
	wgPayload := []byte("wg-live-workerd-interop-frame")
	time.Sleep(180 * time.Millisecond)
	if err := mbaClient.Send(hawkNodePriv.Public(), wgPayload); err != nil {
		t.Fatalf("mba Send wg: %v", err)
	}
	var gotKeepAlive bool
	for {
		msg, err := hawkClient.Recv()
		if err != nil {
			t.Fatalf("hawk Recv: %v", err)
		}
		if _, ok := msg.(derp.ServerInfoMessage); ok {
			continue
		}
		if _, ok := msg.(derp.KeepAliveMessage); ok {
			gotKeepAlive = true
			continue
		}
		p, ok := msg.(derp.ReceivedPacket)
		if !ok {
			t.Fatalf("unexpected DERP message on hawk: %T", msg)
		}
		if p.Source != mbaNodePriv.Public() || !bytes.Equal(p.Data, wgPayload) {
			t.Fatalf("wg mismatch: src=%v data=%q", p.Source, string(p.Data))
		}
		break
	}
	if pongs.Load() == 0 {
		t.Fatalf("expected >= 1 zero-wake Edge pong on live workerd, got 0")
	}
	if !gotKeepAlive {
		t.Fatalf("expected synthesized derp.KeepAliveMessage on hawk after Edge pong")
	}

	// 5. Revoke mba via ControlPlaneDO -> live mba derphttp.Client must get kicked!
	_ = postMutate(fx.RevokeMbaReq)
	var recvErr error
	for i := 0; i < 16; i++ {
		var msg derp.ReceivedMessage
		msg, recvErr = mbaClient.Recv()
		if recvErr != nil {
			break
		}
		if _, ok := msg.(derp.KeepAliveMessage); ok {
			continue
		}
	}
	if recvErr == nil {
		t.Fatalf("expected revoked mbaClient.Recv() to fail after push-kick")
	}
}
