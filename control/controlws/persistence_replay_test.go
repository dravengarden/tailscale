// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func replayFixture(t *testing.T, hawk bool) (*cacheFixture, RecoveryConfig, *ControlClient, recoveryBundle, ed25519.PrivateKey) {
	t.Helper()
	f := newCacheFixture(t)
	rc := RecoveryConfig{HawkID: "peer"}
	if hawk {
		rc.HawkID = "self"
		rc.MirrorDir = filepath.Join(t.TempDir(), "mirror")
	}
	c := recoveryClient(t, f, rc)
	deliver(t, c, authorityMessage(t, f))
	_, priv, _ := ed25519.GenerateKey(nil)
	f.proj.PolicyRevision++
	f.proj.TrustEpoch++
	return f, rc, c, signRecovery(t, f, f.proj, priv), priv
}

func checkRepaired(t *testing.T, f *cacheFixture, rc RecoveryConfig, b recoveryBundle) {
	t.Helper()
	r := recoveryClient(t, f, rc)
	if rc.MirrorDir != "" {
		files, err := r.MirrorSnapshot()
		name, _, _ := b.mirrorRecord()
		if err != nil || files[name] == nil {
			t.Fatalf("mirror not repaired: %v", err)
		}
	}
	r.restoreCache()
	active, _ := r.cfg.Verifier.signedState()
	if r.LastNetMap() == nil || !sameEnvelope(active.Projection, b.Projection) {
		t.Fatal("cache not repaired")
	}
}

func TestRecoveryCrashReplay(t *testing.T) {
	for _, hawk := range []bool{false, true} {
		for _, gap := range []string{"floor", "mirror", "cache commitment", "cache before mirror"} {
			t.Run(fmt.Sprintf("hawk=%t/%s", hawk, gap), func(t *testing.T) {
				f, rc, c, b, priv := replayFixture(t, hawk)
				v := c.cfg.Verifier
				old, err := os.ReadFile(v.cachePath())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := v.VerifyAndCommitProjection(b.Projection, b.Delegation, f.now, time.Now()); err != nil {
					t.Fatal(err)
				}
				if gap == "mirror" || gap == "cache commitment" {
					c.mirrorActive()
				}
				if gap == "cache commitment" || gap == "cache before mirror" {
					if err := v.saveCache(c.verifiedPeers, true); err != nil {
						t.Fatal(err)
					}
					if gap == "cache commitment" {
						if err := os.WriteFile(v.cachePath(), old, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				c.Shutdown()
				restart := recoveryClient(t, f, rc)
				restart.restoreCache()
				if gap != "cache before mirror" && restart.LastNetMap() != nil {
					t.Fatal("restored superseded cache")
				}
				conflict := f.proj
				conflict.RevokedStableIDs = []string{"peer"}
				if err := restart.ImportRecovery(encoded(t, signRecovery(t, f, conflict, priv))); err == nil {
					t.Fatal("allowed different signature at floor")
				}
				if err := restart.ImportRecovery(encoded(t, b)); err != nil {
					t.Fatalf("lost committed bundle: %v", err)
				}
				checkRepaired(t, f, rc, b)
			})
		}
	}
}

func TestRecoveryWriteRetry(t *testing.T) {
	for _, hawk := range []bool{false, true} {
		for _, retry := range []string{"tick", "replay"} {
			t.Run(fmt.Sprintf("hawk=%t/%s", hawk, retry), func(t *testing.T) {
				f, rc, c, b, _ := replayFixture(t, hawk)
				path := c.cfg.Verifier.cachePath()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if hawk {
					if err := os.Chmod(rc.MirrorDir, 0755); err != nil {
						t.Fatal(err)
					}
				}
				raw := encoded(t, b)
				if err := c.ImportRecovery(raw); err != nil {
					t.Fatal(err)
				}
				anchor, nm := c.cfg.Verifier.acceptedAt, c.LastNetMap()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if hawk {
					if err := os.Chmod(rc.MirrorDir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if retry == "tick" {
					if err := c.recoveryStep(t.Context()); err != nil {
						t.Fatal(err)
					}
				} else if err := c.ImportRecovery(raw); err != nil {
					t.Fatal(err)
				}
				if nm != c.LastNetMap() || anchor != c.cfg.Verifier.acceptedAt {
					t.Fatal("repair reset live state")
				}
				checkRepaired(t, f, rc, b)
			})
		}
	}
}

func TestHistoricalMirrorRetry(t *testing.T) {
	f, rc, c, b, _ := replayFixture(t, true)
	if err := c.ImportRecovery(encoded(t, b)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rc.MirrorDir, 0755); err != nil {
		t.Fatal(err)
	}
	f.proj.TrustEpoch--
	f.proj.PolicyRevision++
	msg := authorityMessage(t, f)
	c.handleServerMessage(encoded(t, msg))
	if err := os.Chmod(rc.MirrorDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.recoveryStep(t.Context()); err != nil {
		t.Fatal(err)
	}
	files, err := c.MirrorSnapshot()
	name, _, _ := (recoveryBundle{Projection: msg.Envelope}).mirrorRecord()
	if err != nil || files[name] == nil {
		t.Fatalf("missing Worker retry: %v", err)
	}
}

func TestPeerCacheRetry(t *testing.T) {
	f, rc, c, _, _ := replayFixture(t, true)
	path := c.cfg.Verifier.cachePath()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	raw := encoded(t, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	if err := c.ImportRecovery(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := c.ImportRecovery(raw); err != nil {
		t.Fatal(err)
	}
	restart := recoveryClient(t, f, rc)
	restart.restoreCache()
	if restart.verifiedPeers["peer"] == nil {
		t.Fatal("identical certificate did not repair cache")
	}
}

func TestColdHawkMirrorRetry(t *testing.T) {
	f, rc, c, b, _ := replayFixture(t, true)
	if _, err := c.cfg.Verifier.VerifyAndCommitProjection(b.Projection, b.Delegation, f.now, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.Shutdown()
	restart := recoveryClient(t, f, rc)
	restart.restoreCache()
	if err := os.Chmod(rc.MirrorDir, 0755); err != nil {
		t.Fatal(err)
	}
	f.proj.TrustEpoch--
	f.proj.PolicyRevision++
	msg := authorityMessage(t, f)
	restart.handleServerMessage(encoded(t, msg))
	if err := os.Chmod(rc.MirrorDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := restart.recoveryStep(t.Context()); err != nil {
		t.Fatal(err)
	}
	name, _, _ := (recoveryBundle{Projection: msg.Envelope}).mirrorRecord()
	if _, err := os.Stat(filepath.Join(rc.MirrorDir, name)); err != nil {
		t.Fatalf("Worker state lost without an active map: %v", err)
	}
	if _, err := restart.MirrorSnapshot(); err == nil {
		t.Fatal("missing floor")
	}
}

func TestColdRepairRequiresExactBundle(t *testing.T) {
	f, rc, c, b, _ := replayFixture(t, false)
	if _, err := c.cfg.Verifier.VerifyAndCommitProjection(b.Projection, b.Delegation, f.now, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.Shutdown()
	r := recoveryClient(t, f, rc)
	v := r.cfg.Verifier
	original := v.monotonic
	for _, bad := range []string{"key", "signature", "expiry", "clock", "revocations", "auth epoch", "delegation"} {
		now := f.now
		v.monotonic = original
		floor := *original.Recovery
		v.monotonic.Recovery = &floor
		input := b
		switch bad {
		case "key":
			v.monotonic.ActiveRecoveryKeyID = "spent"
		case "signature":
			floor.Signature = "other"
		case "expiry":
			now = f.proj.NotAfterMs + MaxClockSkewMs + 1
		case "clock":
			now = f.now - MaxClockSkewMs - 2000
		case "revocations":
			floor.Revoked = []string{"peer"}
		case "auth epoch":
			floor.MinAuthEpochs = map[string]uint64{"peer": 3}
		case "delegation":
			input.Delegation = nil
		}
		if _, err := v.VerifyAndCommitProjection(input.Projection, input.Delegation, now, time.Now()); err == nil || v.ActiveProjection() != nil {
			t.Fatalf("repair bypassed %s", bad)
		}
	}
}
