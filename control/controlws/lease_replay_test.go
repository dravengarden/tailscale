// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"
)

func TestAuthorityReplayCannotReopenExpiredMap(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, adopt := range []bool{false, true} {
			t.Run(fmt.Sprintf("recovery=%t/adopt=%t", enabled, adopt), func(t *testing.T) {
				f := newCacheFixture(t)
				var c *ControlClient
				if enabled {
					c = recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
				} else {
					c = f.client(t)
				}
				msg := authorityMessage(t, f)
				if adopt {
					_, priv, _ := ed25519.GenerateKey(nil)
					b := signRecovery(t, f, f.proj, priv)
					deliver(t, c, controlServerMsg{Type: "projection", Envelope: b.Projection, Delegation: b.Delegation})
				} else {
					deliver(t, c, msg)
				}
				// Simulate a frozen wall clock while monotonic time runs beyond grace.
				v := c.cfg.Verifier
				v.acceptedAt = v.acceptedAt.Add(-12 * time.Hour)
				now := time.Now()
				if c.enforceLkgLease(uint64(now.UnixMilli()), now) != LkgFailClosed {
					t.Fatal("not expired")
				}
				if c.handleServerMessage(encoded(t, msg)) || c.LastNetMap() != nil || !c.lkgFailedClosed {
					t.Fatal("authority replay reopened expired map")
				}
				if adopt && v.monotonic.ActiveRecoveryKeyID == "" {
					t.Fatal("expired adoption spent delegation")
				}
				f.proj.IssuedAtMs++
				f.proj.NotAfterMs++
				deliver(t, c, authorityMessage(t, f))
				if c.LastNetMap() == nil || c.lkgFailedClosed {
					t.Fatal("fresh authority renewal failed")
				}
			})
		}
	}
}
