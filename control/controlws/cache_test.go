// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/types/key"
)

type cacheFixture struct {
	now              uint64
	path             string
	edge             *EdgeClient
	root, auth, peer ed25519.PrivateKey
	proj             SecurityProjection
	rt               NodeRuntime
}

func newCacheFixture(t *testing.T) *cacheFixture {
	t.Helper()
	ms := uint64(time.Now().UnixMilli())
	_, _, auth, pub, priv, env, self := makeTestAuthorityAndDevice(t, "self", ms-1000, ms+86400000)
	_, root, _ := ed25519.GenerateKey(nil)
	peerPub, peer, _ := ed25519.GenerateKey(nil)
	f := &cacheFixture{now: ms, path: filepath.Join(t.TempDir(), "monotonic.json"),
		edge: &EdgeClient{MachinePriv: priv, DeviceCert: env, ParsedCert: self},
		root: root, auth: auth, peer: peer}
	if err := json.Unmarshal(makeTestProjection(t, auth, 1, ms-1000, ms+3600000, "self", pub).Payload, &f.proj); err != nil {
		t.Fatal(err)
	}
	f.proj.Devices = append(f.proj.Devices, AuthoritativeDevice{StableID: "peer", Generation: 1, AuthEpoch: 1, MachineKeyHex: hex.EncodeToString(peerPub), IPv4: "100.64.10.2"})
	cert, err := SignEphemeralKeyCert(peer, "peer", "peer", 1, key.NewNode().Public(), key.NewDisco().Public(), 1, ms-1000, MaxEphemeralKeyCertTTLMs)
	if err != nil {
		t.Fatal(err)
	}
	f.rt = NodeRuntime{StableID: "peer", EphemeralKeyCert: cert, Endpoints: []string{"192.0.2.1:1234"}, HomeDERP: 2}
	return f
}

func (f *cacheFixture) client(t *testing.T) *ControlClient {
	t.Helper()
	v, err := NewClientVerifier(f.root.Public().(ed25519.PublicKey), f.auth.Public().(ed25519.PublicKey), f.path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewControlClient(controlclient.Options{SkipStartForTests: true}, ControlClientConfig{
		Edge: f.edge, Verifier: v, Telemetry: NewTelemetryRecorder(f.path+".log", 1<<16)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Shutdown)
	return c
}

func (c *ControlClient) handleServerMessage(data []byte) bool {
	accepted, _ := c.handleWorkerMessage(data)
	return accepted
}

func deliver(t *testing.T, c *ControlClient, m controlServerMsg) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !c.handleServerMessage(raw) && m.Type == "projection" {
		t.Fatal("rejected projection")
	}
}

func (f *cacheFixture) seed(t *testing.T) *ControlClient {
	t.Helper()
	c := f.client(t)
	env, err := SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, c, controlServerMsg{Type: "projection", Envelope: env})
	deliver(t, c, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{&f.rt}})
	if len(c.LastNetMap().Peers) != 1 {
		t.Fatal("missing live peer")
	}
	return c
}

func TestCacheRestartBeforeFirstContact(t *testing.T) {
	f := newCacheFixture(t)
	seed := f.seed(t)
	want := seed.LastNetMap().Peers[0]
	seed.Shutdown()
	c := f.client(t)
	hit := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nm := c.LastNetMap()
		select {
		case hit <- nm != nil && len(nm.Peers) == 1 && nm.Peers[0].Key() == want.Key() && nm.Peers[0].DiscoKey() == want.DiscoKey() && nm.Peers[0].Endpoints().At(0) == want.Endpoints().At(0):
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	f.edge.BaseURL = srv.URL
	c.Start()
	defer c.Shutdown()
	select {
	case ok := <-hit:
		if !ok || c.Connected() {
			t.Fatal("offline map missing or reported connected")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reconnect attempt")
	}
	f.proj.PolicyRevision++
	f.proj.RevokedStableIDs = []string{"peer"}
	env, _ := SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
	deliver(t, c, controlServerMsg{Type: "projection", Envelope: env})
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	if len(c.LastNetMap().Peers) != 0 {
		t.Fatal("live revocation ignored")
	}
	restart := f.client(t)
	restart.restoreCache()
	if nm := restart.LastNetMap(); nm == nil || len(nm.Peers) != 0 {
		t.Fatal("revoked peer restored")
	}
}

func TestCacheLease(t *testing.T) {
	f := newCacheFixture(t)
	f.seed(t)
	for _, ms := range []uint64{f.now - MaxClockSkewMs - 2000, f.proj.NotAfterMs + MaxClockSkewMs + 1, f.proj.NotAfterMs + MaxClockSkewMs + MaxDegradedGraceMs + 1} {
		v := f.client(t).cfg.Verifier
		if _, _, err := v.loadCache(f.edge.ParsedCert, time.UnixMilli(int64(ms)), nil); err == nil || v.ActiveProjection() != nil {
			t.Fatalf("accepted at %d", ms)
		}
	}
	v := f.client(t).cfg.Verifier
	ms := f.proj.NotAfterMs - 1000
	now := time.UnixMilli(int64(ms))
	if _, _, err := v.loadCache(f.edge.ParsedCert, now, nil); err != nil {
		t.Fatal(err)
	}
	if v.acceptedLeaseMs != 1000 || v.LkgStatus(ms, now.Add(6*time.Minute)) != LkgDegradedGrace || v.LkgStatus(ms, now.Add(7*time.Hour)) != LkgFailClosed {
		t.Fatal("restart extended lease")
	}
}

func TestCacheCrashAndRollback(t *testing.T) {
	for _, tc := range []string{"revision", "epoch", "peer", "revoked", "between-files", "server-revoked"} {
		t.Run(tc, func(t *testing.T) {
			f := newCacheFixture(t)
			c := f.seed(t)
			v := c.cfg.Verifier
			switch tc {
			case "peer":
				f.rt.EphemeralKeyCert, _ = SignEphemeralKeyCert(f.peer, "peer", "peer", 1, key.NewNode().Public(), key.NewDisco().Public(), 2, f.now, 60000)
				if _, err := v.VerifyPeerRuntime(&f.proj.Devices[1], &f.rt, f.now); err != nil {
					t.Fatal(err)
				}
			case "server-revoked":
				c.handleRevoked()
			default:
				f.proj.PolicyRevision++
				if tc == "epoch" {
					f.proj.TrustEpoch++
					f.proj.PolicyRevision = 1
				}
				if tc == "revoked" {
					f.proj.RevokedStableIDs = []string{"peer"}
				}
				env, _ := SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
				if _, err := v.VerifyAndCommitProjection(env, nil, f.now, time.Now()); err != nil {
					t.Fatal(err)
				}
				if tc == "between-files" {
					old, err := os.ReadFile(v.cachePath())
					if err != nil {
						t.Fatal(err)
					}
					if err := v.saveCache(c.verifiedPeers, false); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(v.cachePath(), old, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			restart := f.client(t)
			restart.restoreCache()
			if restart.LastNetMap() != nil || restart.cfg.Verifier.ActiveProjection() != nil {
				t.Fatal("restored superseded cache")
			}
			log, err := os.ReadFile(f.path + ".log")
			if err != nil || !bytes.Contains(log, []byte("control_cache_error")) || !bytes.Contains(log, []byte("reason")) {
				t.Fatalf("missing telemetry %s: %v", log, err)
			}
		})
	}
}

func TestCacheRecovery(t *testing.T) {
	f := newCacheFixture(t)
	c := f.seed(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	del, _ := SignEnvelope(RecoveryDelegation{Version: 1, TrustEpoch: 2, RecoverySignerKeyID: "hawk", RecoveryVerifyingKeyHex: hex.EncodeToString(pub), IssuedAtMs: f.now, ExpiresAtMs: f.now + 60000}, DomainRecoveryDelegation, "root", f.root)
	f.proj.TrustEpoch = 2
	env, _ := SignEnvelope(f.proj, DomainProjection, "hawk", priv)
	deliver(t, c, controlServerMsg{Type: "projection", Envelope: env, Delegation: del})
	restart := f.client(t)
	restart.restoreCache()
	if nm := restart.LastNetMap(); nm == nil || len(nm.Peers) != 1 {
		t.Fatal("missing recovery state")
	}
	if _, err := restart.cfg.Verifier.VerifyAndCommitProjection(env, del, f.now, time.Now()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("live recovery replay: %v", err)
	}
	if _, _, err := f.client(t).cfg.Verifier.loadCache(f.edge.ParsedCert, time.UnixMilli(int64(f.now+60001)), nil); err == nil {
		t.Fatal("expired delegation")
	}
}

func TestCacheUnchanged(t *testing.T) {
	f := newCacheFixture(t)
	c := f.seed(t)
	for _, path := range []string{f.path, c.cfg.Verifier.cachePath()} {
		before, err := os.Stat(path)
		if err != nil || before.Mode().Perm() != 0600 {
			t.Fatalf("mode %v: %v", before, err)
		}
		f.rt.LastSeenMs++
		deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
		deliver(t, c, controlServerMsg{Type: "projection", Envelope: c.cfg.Verifier.activeEnvelope})
		f.client(t).restoreCache()
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
			t.Fatalf("rewrote %s", path)
		}
	}
}

func TestCacheParser(t *testing.T) {
	f := newCacheFixture(t)
	v := f.seed(t).cfg.Verifier
	raw, err := os.ReadFile(v.cachePath())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte("damaged"), raw[:len(raw)/2], append(bytes.Clone(raw), '0'), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1), bytes.Replace(raw, []byte(`"peers":`), []byte(`"extra":0,"peers":`), 1), append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxCacheBytes)...)} {
		if _, _, err := parseNetworkCache(bytes.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid cache")
		}
	}
}

func FuzzNetworkCache(f *testing.F) {
	f.Add([]byte(`{"version":1,"projection":{},"peers":{}}`))
	f.Add([]byte(`{"version":1,"peers":{"p":null}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		file, _, err := parseNetworkCache(bytes.NewReader(raw))
		if err == nil && (file.Version != 1 || len(raw) > maxCacheBytes || !json.Valid(raw) || file.Projection == nil || file.Peers == nil) {
			t.Fatal("invalid cache accepted")
		}
	})
}

func TestCacheReverifiesCommittedContent(t *testing.T) {
	for _, tc := range []string{"projection", "peer", "revoked", "epoch-floor", "clock-floor", "expired-peer", "missing", "expired-rollback", "expired-bad-signature"} {
		t.Run(tc, func(t *testing.T) {
			f := newCacheFixture(t)
			v := f.seed(t).cfg.Verifier
			raw, err := os.ReadFile(v.cachePath())
			if err != nil {
				t.Fatal(err)
			}
			var file networkCache
			if err := json.Unmarshal(raw, &file); err != nil {
				t.Fatal(err)
			}
			want := ErrInvalidEphemeralCert
			switch tc {
			case "projection":
				file.Projection.SignatureHex = "bad"
				want = ErrInvalidSignature
			case "peer":
				file.Peers["peer"].EphemeralKeyCert.SignatureHex = "bad"
			case "revoked":
				f.proj.RevokedStableIDs = []string{"peer"}
				file.Projection, _ = SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
			case "epoch-floor":
				f.proj.MinAuthEpochs["peer"] = 2
				file.Projection, _ = SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
			case "clock-floor":
				v.monotonic.LastVerifiedServerMs = f.now + MaxClockSkewMs + 1
				want = ErrWallClockRollback
			case "missing":
				f.proj.Devices = f.proj.Devices[:1]
				file.Projection, _ = SignEnvelope(f.proj, DomainProjection, "auth", f.auth)
			case "expired-rollback":
				file.Peers["peer"].EphemeralKeyCert, _ = SignEphemeralKeyCert(f.peer, "peer", "peer", 1, key.NewNode().Public(), key.NewDisco().Public(), 0, f.now-2000, 1000)
			case "expired-peer", "expired-bad-signature":
				file.Peers["peer"].EphemeralKeyCert, _ = SignEphemeralKeyCert(f.peer, "peer", "peer", 1, key.NewNode().Public(), key.NewDisco().Public(), 2, f.now-2000, 1000)
				if tc == "expired-bad-signature" {
					file.Peers["peer"].EphemeralKeyCert.SignatureHex = "invalid"
				}
			}
			// Match the checksum so the verifier itself must reject the file.
			raw, err = json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(v.cachePath(), raw, 0600); err != nil {
				t.Fatal(err)
			}
			restart := f.client(t).cfg.Verifier
			restart.monotonic.LastVerifiedServerMs = v.monotonic.LastVerifiedServerMs
			_, restart.monotonic.CacheSHA256, err = parseNetworkCache(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			tel := NewTelemetryRecorder("", 0)
			_, peers, err := restart.loadCache(f.edge.ParsedCert, time.UnixMilli(int64(f.now)), tel)
			switch tc {
			case "missing", "expired-peer", "revoked", "epoch-floor":
				if err != nil || restart.ActiveProjection() == nil || len(peers) != 0 || tel.Snapshot().CachePeersSkipped != 1 {
					t.Fatalf("expected one skipped peer and an active projection: %v", err)
				}
				return
			}
			if !errors.Is(err, want) || restart.ActiveProjection() != nil {
				t.Fatalf("got %v, want %v without a partial restore", err, want)
			}
		})
	}
}

func TestCacheSkipsOnlyExpiredPeers(t *testing.T) {
	for _, all := range []bool{false, true} {
		f := newCacheFixture(t)
		other := f.proj.Devices[1]
		other.StableID, other.IPv4 = "other", "100.64.10.3"
		f.proj.Devices = append(f.proj.Devices, other)
		if all {
			f.rt.EphemeralKeyCert, _ = SignEphemeralKeyCert(f.peer, "peer", "peer", 1, key.NewNode().Public(), key.NewDisco().Public(), 1, f.now, 60000)
		}
		c := f.seed(t)
		cert, err := SignEphemeralKeyCert(f.peer, "other", "other", 1, key.NewNode().Public(), key.NewDisco().Public(), 1, f.now, 60000)
		if err != nil {
			t.Fatal(err)
		}
		deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &NodeRuntime{StableID: "other", EphemeralKeyCert: cert}})
		if len(c.LastNetMap().Peers) != 2 {
			t.Fatal("missing initial peers")
		}
		rc := f.client(t)
		proj, peers, err := rc.cfg.Verifier.loadCache(f.edge.ParsedCert, time.UnixMilli(int64(f.now+60000)), rc.cfg.Telemetry)
		want := 1
		if all {
			want = 0
		}
		if err != nil || proj == nil || len(peers) != want || (!all && peers["peer"] == nil) || rc.cfg.Telemetry.Snapshot().CachePeersSkipped != uint64(2-want) {
			t.Fatalf("all expired=%v: peers=%v err=%v", all, peers, err)
		}
	}
}
