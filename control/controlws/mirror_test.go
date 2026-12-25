// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/types/key"
)

func recoveryClient(t *testing.T, f *cacheFixture, rc RecoveryConfig) *ControlClient {
	t.Helper()
	v, err := NewClientVerifier(f.root.Public().(ed25519.PublicKey), f.auth.Public().(ed25519.PublicKey), f.path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewControlClient(controlclient.Options{SkipStartForTests: true}, ControlClientConfig{
		Edge: f.edge, Verifier: v, Recovery: &rc, DiscoPublic: key.NewDisco().Public(), Telemetry: NewTelemetryRecorder("", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Shutdown)
	return c
}

func authorityMessage(t *testing.T, f *cacheFixture) controlServerMsg {
	t.Helper()
	env, err := SignEnvelope(f.proj, DomainProjection, "authority", f.auth)
	if err != nil {
		t.Fatal(err)
	}
	return controlServerMsg{Type: "projection", Envelope: env}
}

func signRecovery(t *testing.T, f *cacheFixture, p SecurityProjection, priv ed25519.PrivateKey) recoveryBundle {
	t.Helper()
	del, err := SignEnvelope(RecoveryDelegation{
		Version: 1, TrustEpoch: p.TrustEpoch, RecoverySignerKeyID: "rec", RecoveryVerifyingKeyHex: hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		IssuedAtMs: f.now - 2000, ExpiresAtMs: f.now + 10*MaxEphemeralKeyCertTTLMs,
	}, DomainRecoveryDelegation, "root", f.root)
	if err != nil {
		t.Fatal(err)
	}
	env, err := SignEnvelope(p, DomainProjection, "rec", priv)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryBundle{env, del}
}

func TestMirrorRetentionAndSnapshot(t *testing.T) {
	f := newCacheFixture(t)
	rc := RecoveryConfig{HawkID: "self", MirrorDir: filepath.Join(t.TempDir(), "mirror")}
	c := recoveryClient(t, f, rc)
	for i := 1; i <= 34; i++ {
		f.proj.PolicyRevision = uint64(i)
		deliver(t, c, authorityMessage(t, f))
	}
	f.proj.IssuedAtMs++
	f.proj.NotAfterMs++
	deliver(t, c, authorityMessage(t, f))
	for _, name := range []string{".interrupted.json", "bundle.basis"} {
		if err := os.WriteFile(filepath.Join(rc.MirrorDir, name), []byte("not a projection"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := c.MirrorSnapshot()
	if err != nil || len(files) != 32 {
		t.Fatalf("snapshot: %d %v", len(files), err)
	}
	for n, raw := range files {
		var env SignedEnvelope
		var p SecurityProjection
		if decodeStrictJSON(raw, &env) != nil || decodeStrictJSON(env.Payload, &p) != nil || p.PolicyRevision < 4 {
			t.Fatal(n)
		}
		if st, err := os.Stat(filepath.Join(rc.MirrorDir, n)); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal(n)
		}
	}
	names, _ := mirrorNames(rc.MirrorDir)
	if err := os.Remove(filepath.Join(rc.MirrorDir, names[31])); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MirrorSnapshot(); err == nil {
		t.Fatal("incomplete snapshot")
	}
	restart := recoveryClient(t, f, rc)
	restart.restoreCache()
	if _, err := restart.MirrorSnapshot(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rc.MirrorDir, names[0]), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := restart.MirrorSnapshot(); err == nil {
		t.Fatal("corruption ignored")
	}
}

func TestMirrorRecoveryAndRustReader(t *testing.T) {
	f := newCacheFixture(t)
	f.proj.Devices = f.proj.Devices[:1] // complete Rust device, including non-null lists
	rc := RecoveryConfig{HawkID: "self", MirrorDir: filepath.Join(t.TempDir(), "mirror")}
	c := recoveryClient(t, f, rc)
	deliver(t, c, authorityMessage(t, f))
	pub, priv, _ := ed25519.GenerateKey(nil)
	f.proj.TrustEpoch++
	f.proj.PolicyRevision++
	b := signRecovery(t, f, f.proj, priv)
	deliver(t, c, controlServerMsg{Type: "projection", Envelope: b.Projection, Delegation: b.Delegation})
	files, err := c.MirrorSnapshot()
	if err != nil || len(files) != 2 {
		t.Fatal(err)
	}
	name, raw, _ := b.mirrorRecord()
	if !bytes.Equal(files[name], raw) {
		t.Fatal("recovery envelope changed")
	}
	checkRustMirror(t, f, rc.MirrorDir, pub, 2)
	deliver(t, c, authorityMessage(t, f))
	if files, err := c.MirrorSnapshot(); err != nil || len(files) != 3 {
		t.Fatalf("authority adoption: %v", err)
	}
}

func checkRustMirror(t *testing.T, f *cacheFixture, dir string, pub ed25519.PublicKey, revision uint64) {
	t.Helper()
	if bin := os.Getenv("TAILNET_RECOVERY_TEST_BIN"); bin != "" {
		// status only reads the public half. No actual private key or passphrase.
		keyFile := filepath.Join(t.TempDir(), "key")
		dummy := fmt.Sprintf(`{"format":"stormbird-tailnet-recovery-key","version":1,"role":"recovery","public_key_hex":"%x","kdf":"argon2id-v19-m262144-t3-p4","aead":"xchacha20poly1305","salt_hex":"%032d","nonce_hex":"%048d","ciphertext_hex":"%096d"}`, pub, 0, 0, 0)
		if err := os.WriteFile(keyFile, []byte(dummy), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "status", "--state", dir, "--root-public", fmt.Sprintf("%x", f.root.Public()), "--authority-public", fmt.Sprintf("%x", f.auth.Public()), "--recovery-key", keyFile, "--delegations", t.TempDir(), "--bundles", t.TempDir()).CombinedOutput()
		// Exit 3 is expected with no spare delegations.
		if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 3 || strings.Contains(string(out), "remove or replace") || !strings.Contains(string(out), fmt.Sprintf("revision %d", revision)) {
			t.Fatalf("%v: %s", err, out)
		}
	}
}

func TestRecoveryFloorsOutliveCache(t *testing.T) {
	f := newCacheFixture(t)
	rc := RecoveryConfig{HawkID: "self"}
	f.proj.RevokedStableIDs = []string{"lost"}
	f.proj.MinAuthEpochs["peer"] = 3
	deliver(t, recoveryClient(t, f, rc), authorityMessage(t, f))
	_, priv, _ := ed25519.GenerateKey(nil)
	f.proj.TrustEpoch = 2
	for _, tc := range []string{"revision", "revoked", "floor"} {
		p := f.proj
		p.PolicyRevision++
		switch tc {
		case "revision":
			p.PolicyRevision--
		case "revoked":
			p.RevokedStableIDs = nil
		case "floor":
			p.MinAuthEpochs = nil
		}
		b := signRecovery(t, f, p, priv)
		if _, err := recoveryClient(t, f, rc).cfg.Verifier.VerifyAndCommitProjection(b.Projection, b.Delegation, f.now, time.Now()); err != ErrRollbackRejected {
			t.Fatalf("%s: %v", tc, err)
		}
	}
}

func TestMirrorWorkerRollback(t *testing.T) {
	f := newCacheFixture(t)
	rc := RecoveryConfig{HawkID: "self", MirrorDir: filepath.Join(t.TempDir(), "mirror"), PublicationDir: t.TempDir()}
	c := recoveryClient(t, f, rc)
	now := time.UnixMilli(int64(f.now))
	c.delivery.now = func() time.Time { return now }
	f.proj.TrustEpoch, f.proj.PolicyRevision = 3, 10
	f.proj.MinAuthEpochs["self"] = 1
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	v := c.cfg.Verifier
	c.sessionReady = true
	peer, nm, anchor, lease, last := c.verifiedPeers["peer"], c.LastNetMap(), v.acceptedAt, v.acceptedLeaseMs, c.delivery.lastWorker
	floor := encoded(t, v.monotonic)
	now = now.Add(time.Second)
	f.proj.TrustEpoch, f.proj.PolicyRevision = 1, 20
	f.proj.RevokedStableIDs = []string{"peer"}
	msg := authorityMessage(t, f)
	_, priv, _ := ed25519.GenerateKey(nil)
	b := signRecovery(t, f, f.proj, priv)
	injected := encoded(t, recoveryBundle{Projection: msg.Envelope, Delegation: b.Delegation})
	if err := c.ImportRecovery(injected); err == nil {
		t.Fatal("authority import")
	}
	if err := os.WriteFile(filepath.Join(rc.PublicationDir, "current.json"), injected, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.recoveryStep(t.Context()); err == nil {
		t.Fatal("authority publication")
	}
	c.applyMu.Lock()
	err := c.importLocked(injected, "projection") // poll response
	c.applyMu.Unlock()
	if err == nil {
		t.Fatal("authority poll")
	}
	if files, err := c.MirrorSnapshot(); err != nil || len(files) != 1 {
		t.Fatalf("non-Worker input mirrored: %d %v", len(files), err)
	}
	// A failed write must not leave an apparently usable stale snapshot.
	if err := os.Chmod(rc.MirrorDir, 0755); err != nil {
		t.Fatal(err)
	}
	c.handleServerMessage(encoded(t, msg))
	if err := os.Chmod(rc.MirrorDir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MirrorSnapshot(); err == nil {
		t.Fatal("snapshot ignored failed authority write")
	}
	if c.handleServerMessage(encoded(t, msg)) {
		t.Fatal("accepted old epoch")
	}
	if !c.sessionReady || last != c.delivery.lastWorker {
		t.Fatal("historical observation changed session state")
	}
	if c.LastNetMap() != nm || peer == nil || c.verifiedPeers["peer"] != peer {
		t.Fatal("historical observation changed network or peer state")
	}
	if anchor != v.acceptedAt || lease != v.acceptedLeaseMs ||
		!bytes.Equal(floor, encoded(t, v.monotonic)) || v.ActiveProjection().TrustEpoch != 3 {
		t.Fatal("historical observation changed lease or verifier state")
	}
	name, raw, err := (recoveryBundle{Projection: msg.Envelope}).mirrorRecord()
	if err != nil {
		t.Fatal(err)
	}
	files, err := c.MirrorSnapshot()
	if err != nil || len(files) != 2 || !bytes.Equal(files[name], raw) {
		t.Fatalf("missing bare authority: %v", err)
	}
	path := filepath.Join(rc.MirrorDir, name)
	mark := time.Unix(100, 0)
	if err := os.Chtimes(path, mark, mark); err != nil {
		t.Fatal(err)
	}
	c.handleServerMessage(encoded(t, msg))
	if st, err := os.Stat(path); err != nil || !st.ModTime().Equal(mark) {
		t.Fatal("rewrote replay")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MirrorSnapshot(); err == nil {
		t.Fatal("missing Worker projection silently ignored")
	}
	c.handleServerMessage(encoded(t, msg)) // repair on redelivery
	// Reject a delegated rollback, invalid signature, bad time, unsupported
	// format, unsafe integer and equal-position conflict.
	c.handleServerMessage(encoded(t, controlServerMsg{Type: "projection", Envelope: b.Projection, Delegation: b.Delegation}))
	msg.Envelope.SignatureHex = "bad"
	c.handleServerMessage(encoded(t, msg))
	base := f.proj
	for _, edit := range []func(*SecurityProjection){
		func(p *SecurityProjection) { p.IssuedAtMs = f.now + MaxClockSkewMs + 2000 },
		func(p *SecurityProjection) {
			p.IssuedAtMs = f.now - 2*MaxClockSkewMs
			p.NotAfterMs = f.now - MaxClockSkewMs - 1
		},
		func(p *SecurityProjection) { p.Version = 2 },
		func(p *SecurityProjection) { p.PolicyRevision = 1 << 53 },
		func(p *SecurityProjection) { p.TrustEpoch, p.PolicyRevision = 3, 10 },
	} {
		f.proj = base
		edit(&f.proj)
		c.handleServerMessage(encoded(t, authorityMessage(t, f)))
	}
	f.proj = base
	f.proj.PolicyRevision++
	now = now.Add(-10 * time.Minute)
	f.proj.IssuedAtMs = uint64(now.UnixMilli())
	c.handleServerMessage(encoded(t, authorityMessage(t, f)))
	if files, err := c.MirrorSnapshot(); err != nil || len(files) != 2 {
		t.Fatalf("invalid input mirrored: %d %v", len(files), err)
	}
}

func TestMirrorAuthorityRetention(t *testing.T) {
	f := newCacheFixture(t)
	f.proj.Devices = f.proj.Devices[:1]
	rc := RecoveryConfig{HawkID: "self", MirrorDir: filepath.Join(t.TempDir(), "mirror")}
	c := recoveryClient(t, f, rc)
	pub, priv, _ := ed25519.GenerateKey(nil)
	f.proj.TrustEpoch = 50
	var floor recoveryBundle
	for i := 100; i < 140; i++ {
		f.proj.PolicyRevision = uint64(i)
		floor = signRecovery(t, f, f.proj, priv)
		if err := c.ImportRecovery(encoded(t, floor)); err != nil {
			t.Fatal(err)
		}
	}
	// A long recovery can skip many epochs without the authority returning.
	// Flood both relevant epochs with revisions in reverse order.
	want := []recoveryBundle{floor}
	f.proj.PolicyRevision = 1
	for epoch := uint64(1); epoch <= 40; epoch++ {
		f.proj.TrustEpoch = epoch
		msg := authorityMessage(t, f)
		c.handleServerMessage(encoded(t, msg))
	}
	for _, epoch := range []uint64{40, 50} {
		f.proj.TrustEpoch = epoch
		for revision := 90; revision > 0; revision-- {
			f.proj.PolicyRevision = uint64(revision)
			msg := authorityMessage(t, f)
			if c.handleServerMessage(encoded(t, msg)) {
				t.Fatal("accepted rollback")
			}
			if revision == 90 {
				want = append(want, recoveryBundle{Projection: msg.Envelope})
			}
		}
	}
	files, err := c.MirrorSnapshot()
	if err != nil || len(files) != 34 {
		t.Fatalf("snapshot: %d %v", len(files), err)
	}
	for _, b := range want {
		name, raw, err := b.mirrorRecord()
		if err != nil || !bytes.Equal(files[name], raw) {
			t.Fatalf("lost %s: %v", name, err)
		}
	}
	checkRustMirror(t, f, rc.MirrorDir, pub, 139)
	// A new recovery epoch makes the former current authority the newest
	// prior authority, even when no authority signed in between.
	f.proj.TrustEpoch, f.proj.PolicyRevision = 60, 140
	if err := c.ImportRecovery(encoded(t, signRecovery(t, f, f.proj, priv))); err != nil {
		t.Fatal(err)
	}
	files, err = c.MirrorSnapshot()
	name, _, _ := want[2].mirrorRecord()
	if err != nil || len(files) != 33 || files[name] == nil {
		t.Fatalf("authority transition: %d %v", len(files), err)
	}
}

// TestRustRebase runs the Rust CLI and Worker state machine on either side
// of the Go client. See README.md for the pinned integration test build.
func TestRustRebase(t *testing.T) {
	bin := os.Getenv("CONTROLWS_REBASE_TEST_BIN")
	if bin == "" {
		t.Skip("set CONTROLWS_REBASE_TEST_BIN to the Rust integration test executable")
	}
	dir := t.TempDir()
	run := func() {
		cmd := exec.Command(bin, "--exact", "rebase")
		cmd.Env = append(os.Environ(), "CONTROLWS_REBASE_DIR="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	worker := func(name string) controlServerMsg {
		var e SignedEnvelope
		if err := decodeStrictJSON(read(name), &e); err != nil {
			t.Fatal(err)
		}
		return controlServerMsg{Type: "projection", Envelope: &e}
	}
	run()
	old := worker("old")
	var p SecurityProjection
	if err := decodeStrictJSON(old.Envelope.Payload, &p); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(int64(p.IssuedAtMs))
	// Public deterministic fixture identities from tests/common/mod.rs.
	seed := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	client := func(id string, n byte, mirror string) *ControlClient {
		d := activeDevice(&p, id)
		cert := &DeviceCert{
			Version: 1, StableID: id, Generation: d.Generation,
			MachineKeyHex: d.MachineKeyHex, AuthEpoch: d.AuthEpoch,
			IssuedAtMs: p.IssuedAtMs, ExpiresAtMs: p.IssuedAtMs + MaxEphemeralKeyCertTTLMs,
		}
		env, err := SignEnvelope(cert, DomainDeviceCert, "authority", seed(0x33))
		if err != nil {
			t.Fatal(err)
		}
		f := &cacheFixture{
			path: filepath.Join(t.TempDir(), "floor"), root: seed(0x31), auth: seed(0x33),
			edge: &EdgeClient{MachinePriv: seed(n), ParsedCert: cert, DeviceCert: env},
		}
		c := recoveryClient(t, f, RecoveryConfig{HawkID: "hawk", MirrorDir: mirror})
		c.delivery.now = func() time.Time { return now }
		deliver(t, c, old)
		return c
	}
	hawk := client("hawk", 0x44, filepath.Join(dir, "mirror"))
	clients := []*ControlClient{hawk, client("falcon", 0x45, "")}
	now = now.Add(time.Hour)
	for _, c := range clients {
		if err := c.ImportRecovery(read("stale")); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(c.cfg.Verifier.ActiveProjection().RevokedStableIDs, "phone") {
			t.Fatal("stale bundle lost the recovery revocation")
		}
		if c.handleServerMessage(encoded(t, worker("newer"))) {
			t.Fatal("Worker rollback accepted")
		}
	}
	files, err := hawk.MirrorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(dir, "snapshot")
	if err := os.Mkdir(snapshot, 0700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(snapshot, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run()
	now = now.Add(time.Hour)
	for _, c := range clients {
		if err := c.ImportRecovery(read("fixed")); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(c.cfg.Verifier.ActiveProjection().RevokedStableIDs, "phone") {
			t.Fatal("fixed bundle lost the recovery revocation")
		}
		if got := c.cfg.Verifier.ActiveProjection().PacketFilter[0].SrcIPs[0]; got != "100.64.0.4/32" {
			t.Fatalf("wrong rebased policy: %s", got)
		}
	}
}
