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
	if bin := os.Getenv("TAILNET_RECOVERY_TEST_BIN"); bin != "" {
		// status only reads the public half. No actual private key or passphrase.
		keyFile := filepath.Join(t.TempDir(), "key")
		dummy := fmt.Sprintf(`{"format":"stormbird-tailnet-recovery-key","version":1,"role":"recovery","public_key_hex":"%x","kdf":"argon2id-v19-m262144-t3-p4","aead":"xchacha20poly1305","salt_hex":"%032d","nonce_hex":"%048d","ciphertext_hex":"%096d"}`, pub, 0, 0, 0)
		if err := os.WriteFile(keyFile, []byte(dummy), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "status", "--state", rc.MirrorDir, "--root-public", fmt.Sprintf("%x", f.root.Public()), "--authority-public", fmt.Sprintf("%x", f.auth.Public()), "--recovery-key", keyFile, "--delegations", t.TempDir(), "--bundles", t.TempDir()).CombinedOutput()
		// Exit 3 is expected with no spare delegations.
		if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 3 || strings.Contains(string(out), "remove or replace") || !strings.Contains(string(out), "revision 2") {
			t.Fatalf("%v: %s", err, out)
		}
	}
	deliver(t, c, authorityMessage(t, f))
	if files, err := c.MirrorSnapshot(); err != nil || len(files) != 3 {
		t.Fatalf("authority adoption: %v", err)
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
