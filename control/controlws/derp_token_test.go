// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/tailscale/types/key"
)

// Relay tokens expire in real time, also while the device sleeps.
func TestDerpTokenExpiresInWallTime(t *testing.T) {
	var minted atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/edge/challenge" {
			json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
			return
		}
		fmt.Fprintf(w, "token %d", minted.Add(1))
	}))
	defer s.Close()
	f := newCacheFixture(t)
	f.edge.BaseURL = s.URL
	p := NewDerpTokenProvider(f.edge, key.NewNode().Public(), 5*time.Minute)
	get := func(want int32) {
		t.Helper()
		if _, err := p.AuthHeaders(t.Context(), 901, ""); err != nil {
			t.Fatal(err)
		}
		if n := minted.Load(); n != want {
			t.Fatalf("minted %d tokens, want %d", n, want)
		}
	}
	get(1)
	get(1)
	// A test cannot suspend the monotonic clock, so require that the stored
	// time has no monotonic reading and comparisons use the wall clock.
	entry := p.cache[901]
	if entry.expiresAt != entry.expiresAt.Round(0) {
		t.Fatal("expiry depends on the monotonic clock")
	}
	shift := func(d time.Duration) {
		entry := p.cache[901]
		entry.expiresAt = entry.expiresAt.Add(d)
		p.cache[901] = entry
	}
	shift(-5 * time.Minute) // The device slept.
	get(2)
	shift(time.Hour) // The clock was set back.
	get(3)
}
