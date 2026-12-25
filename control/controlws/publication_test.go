// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestSupersededPublication(t *testing.T) {
	f := newCacheFixture(t)
	dir := t.TempDir()
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", PublicationDir: dir})
	_, priv, _ := ed25519.GenerateKey(nil)
	f.proj.TrustEpoch++
	f.proj.PolicyRevision++
	b := signRecovery(t, f, f.proj, priv)
	publish := func(b recoveryBundle) {
		t.Helper()
		if err := persistBytesAtomic0600(filepath.Join(dir, "current.json"), encoded(t, b)); err != nil {
			t.Fatal(err)
		}
	}
	step := func() error { return c.recoveryStep(t.Context()) }
	publish(b)
	if err := step(); err != nil {
		t.Fatal(err)
	}
	deliver(t, c, authorityMessage(t, f)) // authority spends the delegation at the same position
	for i := range 2 {
		if i != 0 {
			f.proj.PolicyRevision++
			b = signRecovery(t, f, f.proj, priv)
			publish(b)
		}
		if err := step(); err == nil || !strings.Contains(err.Error(), "superseded") || !strings.Contains(err.Error(), "current.json") {
			t.Errorf("publication %d: %v", i, err)
		}
		publish(b) // identical bytes in a different inode
		if err := step(); err != nil {
			t.Errorf("repeated superseded report: %v", err)
		}
	}
	b.Projection.SignatureHex = "broken"
	publish(b)
	if err := step(); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("forged publication misclassified: %v", err)
	}
	f.proj.TrustEpoch++
	f.proj.PolicyRevision++
	publish(signRecovery(t, f, f.proj, priv))
	if err := step(); err != nil || c.cfg.Verifier.ActiveProjection().TrustEpoch != f.proj.TrustEpoch {
		t.Fatalf("replacement ignored: %v", err)
	}
}
