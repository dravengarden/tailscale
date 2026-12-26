// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
)

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	b, err := encodeRecovery(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestImportAndWorkerReturn(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer", Port: 8723, DialContext: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, net.ErrClosed }})
	now := time.UnixMilli(int64(f.now))
	c.delivery.now = func() time.Time { return now }
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	_, priv, _ := ed25519.GenerateKey(nil)
	p := f.proj
	p.TrustEpoch, p.PolicyRevision = 2, 2
	raw := encoded(t, signRecovery(t, f, p, priv))
	now = now.Add(5 * time.Minute)
	if err := c.ImportRecovery(raw); err != nil {
		t.Fatal(err)
	}
	anchor := c.cfg.Verifier.acceptedAt
	now = now.Add(time.Second)
	if err := c.ImportRecovery(raw); err != nil || c.cfg.Verifier.acceptedAt != anchor {
		t.Fatalf("replay reset lease: %v", err)
	}

	// The Worker refused this bundle because it knew an additional revocation.
	// It may even have a higher revision in its older epoch.
	f.proj.PolicyRevision = 9
	f.proj.RevokedStableIDs = []string{"peer"}
	if c.handleServerMessage(encoded(t, authorityMessage(t, f))) {
		t.Fatal("admitted rollback")
	}
	c.workerPong()
	if _, ok := c.hawkAddress(now); !ok || c.Connected() || c.cfg.Verifier.ActiveProjection().TrustEpoch != 2 {
		t.Fatal("rollback disabled recovery")
	}
	// Owner supplies both histories to issue, distributes the correction and
	// posts it to the Worker. Authority adoption spends the delegation.
	f.proj.TrustEpoch, f.proj.PolicyRevision = 2, 10
	f.proj.IssuedAtMs = uint64(now.UnixMilli())
	f.proj.NotAfterMs = f.proj.IssuedAtMs + MaxEphemeralKeyCertTTLMs
	corrected := signRecovery(t, f, f.proj, priv)
	if err := c.ImportRecovery(encoded(t, corrected)); err != nil || len(c.LastNetMap().Peers) != 0 {
		t.Fatalf("correction: %v", err)
	}
	deliver(t, c, controlServerMsg{Type: "projection", Envelope: corrected.Projection, Delegation: corrected.Delegation})
	if c.delivery.lastWorker != now {
		t.Fatal("did not return to adopted Worker")
	}
	deliver(t, c, authorityMessage(t, f))
	f.proj.PolicyRevision++
	if err := c.ImportRecovery(encoded(t, signRecovery(t, f, f.proj, priv))); err == nil {
		t.Fatal("spent delegation reused")
	}
	deliver(t, c, authorityMessage(t, f))
	if c.cfg.Verifier.ActiveProjection().PolicyRevision != 11 {
		t.Fatal("authority renewal failed")
	}
}

func TestImportPeerVerification(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	before := c.LastNetMap().Peers[0]
	rt := f.rt
	rt.HomeDERP = 99
	rt.Endpoints = []string{"192.0.2.8:1234"}
	newKey := key.NewNode().Public()
	rt.EphemeralKeyCert, _ = SignEphemeralKeyCert(f.peer, "peer", "peer", 1, newKey, key.NewDisco().Public(), 2, f.now, 60000)
	msg := controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{&rt}}
	if err := c.ImportRecovery(encoded(t, msg)); err != nil {
		t.Fatal(err)
	}
	after := c.LastNetMap().Peers[0]
	if after.Key() != newKey || after.HomeDERP() != before.HomeDERP() || after.Endpoints().At(0) != before.Endpoints().At(0) {
		t.Fatal("unsigned hints changed or signed key ignored")
	}
	rt.EphemeralKeyCert.SignatureHex = "bad"
	for _, bad := range [][]byte{encoded(t, msg), encoded(t, controlServerMsg{Type: "runtime_update", Runtime: &f.rt}), encoded(t, authorityMessage(t, f)), []byte(`{"type":"runtime_snapshot","runtimes":[],"extra":0}`), []byte(`{}{}`), make([]byte, maxCacheBytes+1)} {
		if err := c.ImportRecovery(bad); err == nil {
			t.Fatal("accepted invalid import")
		}
	}
	if c.LastNetMap().Peers[0].Key() != newKey {
		t.Fatal("invalid import modified keys")
	}
}

func TestRecoveryOff(t *testing.T) {
	f := newCacheFixture(t)
	c := f.client(t)
	deliver(t, c, authorityMessage(t, f))
	if c.delivery != nil || c.cfg.Verifier.monotonic.Recovery != nil || c.ImportRecovery(nil) != ErrRecoveryDisabled {
		t.Fatal("recovery enabled implicitly")
	}
	if _, err := c.ExportRuntime(); !errors.Is(err, ErrRecoveryDisabled) {
		t.Fatal(err)
	}
	if _, err := c.MirrorSnapshot(); !errors.Is(err, ErrRecoveryDisabled) {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(filepath.Dir(f.path))
	if len(files) != 3 {
		t.Fatalf("expected only existing monotonic store, cache and telemetry: %v", files)
	}
}

func TestHawkLimitsAndIdentity(t *testing.T) {
	f := newCacheFixture(t)
	dir := t.TempDir()
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", Port: 8723, PublicationDir: dir})
	now := time.UnixMilli(int64(f.now))
	c.delivery.now = func() time.Time { return now }
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	_, priv, _ := ed25519.GenerateKey(nil)
	f.proj.TrustEpoch, f.proj.PolicyRevision = 2, 2
	b := encoded(t, signRecovery(t, f, f.proj, priv))
	if err := os.WriteFile(filepath.Join(dir, "current.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.basis"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.recoveryStep(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := &recoveryHandler{c: c, local: netip.MustParseAddrPort("100.64.10.1:8723"), byPeer: map[string]requestWindow{}}
	req := func(from, method, path string, body []byte, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.RemoteAddr = from + ":1234"
		r.Header.Set("X-Forwarded-For", "100.64.10.2")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		return w.Body.Bytes()
	}
	const peer = "100.64.10.2"
	req("192.0.2.1", "GET", "/bundle", nil, 403)
	if !bytes.Equal(req(peer, "GET", "/bundle", nil, 200), b) {
		t.Fatal("wrong bundle")
	}
	req(peer, "GET", "/bundle.basis", nil, 404)
	req(peer, "POST", "/runtime_update", make([]byte, maxUpload+1), 413)
	rt := f.rt
	rt.StableID = "self"
	req(peer, "POST", "/runtime_update", encoded(t, controlServerMsg{Type: "runtime_update", Runtime: &rt}), 400)
	rt = f.rt
	bad := *rt.EphemeralKeyCert
	bad.SignatureHex = "bad"
	rt.EphemeralKeyCert = &bad
	req(peer, "POST", "/runtime_update", encoded(t, controlServerMsg{Type: "runtime_update", Runtime: &rt}), 400)
	req(peer, "POST", "/runtime_update", encoded(t, controlServerMsg{Type: "runtime_update", Runtime: &f.rt}), 204)
	for range 6 {
		req(peer, "GET", "/runtime_snapshot", nil, 200)
	}
	for range 25 {
		req(peer, "GET", "/bundle", nil, 429)
	}
	if got := h.global.TokensAt(now); got != 150-12 {
		t.Errorf("over-budget requests charged globally: %v tokens left", got)
	}
	now = now.Add(time.Minute)
	for range 20 {
		req("192.0.2.1", "GET", "/bundle", nil, 403)
	}
	req(peer, "GET", "/bundle", nil, 200)
	if !h.global.AllowN(now, 149) {
		t.Fatal("unauthorized requests charged globally")
	}
	req(peer, "GET", "/bundle", nil, 429)
	now = now.Add(time.Second)
	f.proj.PolicyRevision++
	f.proj.RevokedStableIDs = []string{"peer"}
	if err := c.ImportRecovery(encoded(t, signRecovery(t, f, f.proj, priv))); err != nil {
		t.Fatal(err)
	}
	req(peer, "GET", "/bundle", nil, 403)
}

func FuzzDelivery(f *testing.F) {
	f.Add([]byte(`{"projection":{},"delegation":{}}`))
	f.Add([]byte(`{"type":"runtime_snapshot","runtimes":[]}`))
	f.Add([]byte(`{"type":"runtime_update","runtime":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		msg, err := parseDelivery(b)
		if err == nil && (!json.Valid(b) || len(b) > maxCacheBytes || msg.Type == "") {
			t.Fatal("accepted invalid document")
		}
	})
}

func TestRecoverySchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCacheFixture(t)
		var calls atomic.Int32
		dial := func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
			if dst != netip.MustParseAddrPort("100.64.10.2:8723") {
				t.Errorf("wrong signed destination %v", dst)
			}
			calls.Add(1)
			return nil, net.ErrClosed
		}
		c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer", Port: 8723, DialContext: dial})
		deliver(t, c, authorityMessage(t, f))
		deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
		stop := c.startRecovery()
		defer stop()
		check := func(wait time.Duration, want int32) {
			t.Helper()
			time.Sleep(wait)
			synctest.Wait()
			if n := calls.Load(); n != want {
				t.Fatalf("got %d dials want %d", n, want)
			}
		}
		synctest.Wait()
		check(5*time.Minute-time.Second, 0)
		check(time.Second, 1)
		check(30*time.Second, 2)
		deliver(t, c, authorityMessage(t, f))
		check(4*time.Minute+30*time.Second, 2)
		c.SetPaused(true)
		check(time.Minute, 2)
		c.SetPaused(false)
		check(30*time.Second, 3)
	})
}

func TestWorkerSocketBelowRecoveryFloor(t *testing.T) {
	f := newCacheFixture(t)
	other := f.proj.Devices[1]
	other.StableID, other.IPv4 = "existing", "100.64.10.3"
	f.proj.Devices = append(f.proj.Devices, other)
	_, sk, _ := ed25519.GenerateKey(nil)
	p := f.proj
	p.TrustEpoch, p.PolicyRevision = 2, 2
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
	tracker := attachHealth(t, c)
	if err := c.ImportRecovery(encoded(t, signRecovery(t, f, p, sk))); err != nil {
		t.Fatal(err)
	}
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: testRuntime(t, f, "existing", 1, f.now, 0)})
	old := encoded(t, authorityMessage(t, f))
	p.PolicyRevision++
	p.RevokedStableIDs = []string{"lost"}
	correction := signRecovery(t, f, p, sk)
	adopted := encoded(t, controlServerMsg{Type: "projection", Envelope: correction.Projection, Delegation: correction.Delegation})
	stale := encoded(t, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{&f.rt}})
	dropped := encoded(t, controlServerMsg{Type: "runtime_update", Runtime: testRuntime(t, f, "peer", 2, f.now, 0)})
	fresh := encoded(t, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{testRuntime(t, f, "peer", 3, f.now, 0)}})

	var sockets atomic.Int32
	proceed := make(chan struct{}, 4)
	release := make(chan struct{})
	pongs := make(chan struct{}, 8)
	c.cfg.OnKeepalivePong = func() { pongs <- struct{}{} }
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/edge/challenge" {
			json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		_, own, err := ws.Read(ctx)
		if err != nil {
			return
		}
		send := func(messages ...[]byte) bool {
			for _, msg := range messages {
				if ws.Write(ctx, websocket.MessageText, msg) != nil {
					return false
				}
			}
			return true
		}
		step := func(messages ...[]byte) bool {
			if !send(messages...) || !send([]byte("pong")) {
				return false
			}
			select {
			case <-proceed:
				return true
			case <-ctx.Done():
				return false
			}
		}
		switch sockets.Add(1) {
		case 1:
			if !step(old, stale, dropped) {
				return
			}
			send(adopted)
			// The Worker may never answer the close frame. That must not
			// delay the reconnect.
			<-release
			return
		case 2:
			if !step(adopted) || !step(fresh, adopted, adopted) || !step(old, stale) {
				return
			}
			send(adopted)
		case 3:
			// Worker omits an empty snapshot. Its own-runtime echo
			// follows the initial projection and any nonempty snapshot.
			send(adopted, own, []byte("pong"))
		default:
			t.Error("unexpected extra reconnect")
		}
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				return
			}
		}
	}))
	defer s.Close()
	defer close(release)
	f.edge.BaseURL = s.URL
	c.Start()
	defer c.Shutdown()
	wait := func(n int32, ready bool, peers int) {
		t.Helper()
		select {
		case <-pongs:
		case <-time.After(4 * time.Second):
			t.Fatalf("waiting for socket %d: sockets=%d connected=%v peers=%d", n, sockets.Load(), c.Connected(), len(c.LastNetMap().Peers))
		}
		if tracker.GetInPollNetMap() != ready {
			t.Fatalf("socket %d health disagrees with expected readiness %v", n, ready)
		}
		if sockets.Load() != n || c.Connected() != ready || len(c.LastNetMap().Peers) != peers {
			t.Fatalf("sockets=%d connected=%v peers=%d, want %d %v %d", sockets.Load(), c.Connected(), len(c.LastNetMap().Peers), n, ready, peers)
		}
	}
	wait(1, false, 1)
	if err := c.ImportRecovery(encoded(t, correction)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	proceed <- struct{}{}
	wait(2, false, 1)
	if time.Since(start) < 500*time.Millisecond {
		t.Fatal("skipped reconnect backoff")
	}
	proceed <- struct{}{}
	wait(2, true, 2)
	c.mu.Lock()
	peer := c.verifiedPeers["peer"]
	c.mu.Unlock()
	if peer == nil || peer.KeySeq != 3 {
		t.Fatal("did not obtain fresh peer keys")
	}
	proceed <- struct{}{}
	wait(2, false, 2)
	proceed <- struct{}{}
	wait(3, true, 2)
}

// After a long outage the Worker can start with an expired projection. The
// client drops the peer list that follows it and must ask for a new one.
func TestRefusedInitialProjectionRefreshesPeers(t *testing.T) {
	for _, issue := range []string{"expired", "signature"} {
		t.Run(issue, func(t *testing.T) {
			f := newCacheFixture(t)
			now := int64(f.now)
			c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
			c.delivery.now = func() time.Time { return time.UnixMilli(now) }
			bad := authorityMessage(t, f)
			switch issue {
			case "expired":
				now = int64(f.proj.NotAfterMs + MaxClockSkewMs + 1000)
			case "signature":
				env := *bad.Envelope
				env.SignatureHex = strings.Repeat("00", ed25519.SignatureSize)
				bad.Envelope = &env
			}
			c.mu.Lock()
			c.activeConn = new(websocket.Conn)
			c.mu.Unlock()
			defer func() {
				c.mu.Lock()
				c.activeConn = nil
				c.mu.Unlock()
			}()
			if ok, refresh := c.handleWorkerMessage(encoded(t, bad)); ok || refresh {
				t.Fatalf("refused projection: accepted %v, refresh %v", ok, refresh)
			}
			c.handleWorkerMessage(encoded(t, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{&f.rt}}))
			ttl := f.proj.NotAfterMs - f.proj.IssuedAtMs
			f.proj.PolicyRevision++
			f.proj.IssuedAtMs, f.proj.NotAfterMs = uint64(now), uint64(now)+ttl
			ok, refresh := c.handleWorkerMessage(encoded(t, authorityMessage(t, f)))
			if !ok || !refresh || c.Connected() {
				t.Fatalf("renewed projection: accepted %v, refresh %v, connected %v", ok, refresh, c.Connected())
			}
		})
	}
}

func TestRecoveryListenerBoundary(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", Port: 8723})
	deliver(t, c, authorityMessage(t, f))
	for _, bind := range []string{"0.0.0.0:8723", "127.0.0.1:8723", "100.64.10.2:8723", "100.64.10.1:8724"} {
		ln := &invalidListener{addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(bind))}
		if err := c.ServeRecovery(ln); !errors.Is(err, ErrRecoveryDisabled) || !ln.closed {
			t.Fatalf("accepted %s: %v", bind, err)
		}
	}
	// Pausing from inside a synchronous NetMap observer must not wait on
	// the same commit lock that made the callback.
	c.cfg.OnNetMap = func(*netmap.NetworkMap) { c.SetPaused(true) }
	f.proj.PolicyRevision++
	deliver(t, c, authorityMessage(t, f))
	if _, err := c.ExportRuntime(); err == nil {
		t.Fatal("paused client exported key")
	}
}

type invalidListener struct {
	addr   net.Addr
	closed bool
}

func (l *invalidListener) Addr() net.Addr            { return l.addr }
func (l *invalidListener) Accept() (net.Conn, error) { panic("unexpected accept") }
func (l *invalidListener) Close() error              { l.closed = true; return nil }

func TestBundleDoesNotRenewPeerKeys(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
	now := time.UnixMilli(int64(f.now))
	c.delivery.now = func() time.Time { return now }
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	_, priv, _ := ed25519.GenerateKey(nil)
	p := f.proj
	p.TrustEpoch++
	for range 3 {
		p.PolicyRevision++
		p.IssuedAtMs = uint64(now.UnixMilli())
		p.NotAfterMs = p.IssuedAtMs + MaxEphemeralKeyCertTTLMs
		if err := c.ImportRecovery(encoded(t, signRecovery(t, f, p, priv))); err != nil {
			t.Fatal(err)
		}
		now = now.Add(12 * time.Hour)
	}
	if nm := c.LastNetMap(); nm == nil || len(nm.Peers) != 0 {
		t.Fatal("bundle extended peer key lease")
	}
}

// Three polls can straddle the start of a fixed minute by milliseconds.
// Exercise both ordinary jitter and an entire fleet waking together.
func TestHawkPollBudget(t *testing.T) {
	for _, size := range []int{1, 50} {
		t.Run(fmt.Sprintf("%d", size), func(t *testing.T) {
			f := newCacheFixture(t)
			c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", Port: 8723})
			start := time.UnixMilli(int64(f.now))
			now := start
			c.delivery.now = func() time.Time { return now }
			f.proj.Devices = f.proj.Devices[:1]
			var ips []netip.Addr
			for i := range size {
				id := fmt.Sprintf("dev-%d", i)
				ip := netip.AddrFrom4([4]byte{100, 64, 10, byte(i + 2)})
				ips = append(ips, ip)
				f.proj.Devices = append(f.proj.Devices, AuthoritativeDevice{StableID: id, IPv4: ip.String()})
			}
			deliver(t, c, authorityMessage(t, f))
			for _, d := range f.proj.Devices[1:] {
				c.verifiedPeers[d.StableID] = &VerifiedPeerRuntime{expiresAtMs: f.now + MaxEphemeralKeyCertTTLMs}
			}
			h := recoveryHandler{c: c, local: netip.MustParseAddrPort("100.64.10.1:8723"), byPeer: make(map[string]requestWindow)}
			for poll, jitter := range []time.Duration{20 * time.Millisecond, 0, 10 * time.Millisecond} {
				for i, path := range []string{"/bundle", "/runtime_update", "/runtime_snapshot"} {
					now = start.Add(time.Duration(poll)*recoveryPeriod + jitter + time.Duration(i)*time.Millisecond)
					for _, ip := range ips {
						if _, status := h.authorize(ip, true); status != 0 {
							t.Fatalf("poll %d %s %s refused with %d", poll+1, ip, path, status)
						}
					}
				}
				if size == 50 {
					if _, status := h.authorize(ips[0], true); status != 429 {
						t.Fatal("unbounded global burst")
					}
				}
			}
		})
	}
}
