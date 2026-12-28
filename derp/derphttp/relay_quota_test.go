// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/tailscale/tailcfg"
)

func TestRelayQuotaClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q RelayQuota
		for _, raw := range []string{"", "-1", "+1", "0", "86401", "18446744073709551615", "invalid", time.Now().Add(25 * time.Hour).UTC().Format(http.TimeFormat)} {
			if d := parseRetryAfterHeader(http.Header{"Retry-After": {raw}}); d != 0 {
				t.Fatalf("%q: %v", raw, d)
			}
		}
		for _, raw := range []string{time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat), "30"} {
			delay := parseRetryAfterHeader(http.Header{"Retry-After": {raw}})
			q.refuse(1, delay)
			start := time.Now()
			if q.Wait(t.Context(), 2) || !q.Wait(t.Context(), 1) {
				t.Fatal("wrong region")
			}
			if d := time.Since(start); delay != 30*time.Second || d < time.Minute || d > 66*time.Second {
				t.Fatal(d)
			}
			q.Connected(1)
			time.Sleep(time.Minute)
		}
		var attempts int
		for start := time.Now(); time.Since(start) < time.Hour; time.Sleep(5 * time.Second) {
			if d, _ := q.remaining(1); d > 0 {
				continue
			}
			attempts++
			q.refuse(1, 24*time.Hour)
			if d, _ := q.remaining(1); d < 12*time.Minute || d > 15*time.Minute {
				t.Fatal(d)
			}
		}
		if attempts < 4 || attempts > 5 {
			t.Fatalf("got %d upgrades during first hour", attempts)
		}
		for _, reset := range []bool{true, false} {
			q.refuse(1, time.Hour)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan bool, 1)
			go func() { done <- q.Wait(ctx, 1) }()
			synctest.Wait()
			start := time.Now()
			if reset {
				q.Reset()
			} else {
				cancel()
			}
			if !<-done || (!reset && time.Since(start) != 0) || (reset && time.Since(start) > 15*time.Minute) {
				t.Fatal("wait exceeded deadline")
			}
			cancel()
		}
	})
}

func TestRelayQuotaUpgrade(t *testing.T) {
	for _, status := range []int{429, 401, 503} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "1800")
			w.WriteHeader(status)
		}))
		var q RelayQuota
		for _, id := range []int{1, 1, 2} {
			if _, err := q.dialStormbirdWebsocket(t.Context(), id, "ws"+strings.TrimPrefix(srv.URL, "http")); err == nil {
				t.Fatal("unexpected upgrade")
			}
		}
		srv.Close()
		want := 3
		if status == 429 {
			want = 2
		}
		if int(calls.Load()) != want {
			t.Fatalf("HTTP %d: %d requests, want %d", status, calls.Load(), want)
		}
	}
}

func TestRelayQuotaSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q RelayQuota
		var jump atomic.Int64
		q.wallNow = func() time.Time { return time.Now().Add(time.Duration(jump.Load())).Round(0) }
		q.refuse(1, time.Hour)
		start := time.Now()
		go func() { time.Sleep(time.Second); jump.Store(int64(time.Hour)) }()
		q.Wait(t.Context(), 1)
		if time.Since(start) > time.Minute || q.Blocked(1) {
			t.Fatal("wall clock expiry ignored")
		}
		q.refuse(1, time.Hour)
		jump.Store(0)
		time.Sleep(15 * time.Minute)
		if q.Blocked(1) {
			t.Fatal("backwards jump prolonged wait")
		}
	})
}

func TestRelayQuotaResetFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q RelayQuota
		for i := range 6 {
			q.refuse(1, time.Hour)
			q.Reset()
			d, _ := q.remaining(1)
			if d < min(time.Minute<<i, 12*time.Minute) || d > 15*time.Minute || q.Blocked(2) {
				t.Fatalf("reset %d left %v", i, d)
			}
			time.Sleep(d)
			q.Blocked(1)
			q.Connected(1)
		}
	})
}

func TestRelayQuotaHomeGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer HookWebSocketRegionPolicy.SetForTest(func(int, *tailcfg.DERPNode, string) (string, bool) { return "ws://relay.test/ws", true })()
		reg := &tailcfg.DERPRegion{RegionID: 17}
		for _, suspend := range []bool{false, true} {
			var q RelayQuota
			q.refuse(17, time.Hour)
			q.Reset()
			d, _ := q.remaining(17)
			if suspend {
				q.wallNow = func() time.Time { return time.Now().Add(d).Round(0) }
			} else {
				time.Sleep(d)
			}
			if q.Blocked(17) || !q.Unavailable(reg) {
				t.Fatal("expected grace after shortened deadline")
			}
			time.Sleep(time.Minute)
			if q.Unavailable(reg) {
				t.Fatal("expired grace still suppressed home")
			}
		}
	})
}

func TestRelayQuotaBlockedLegacyRedial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, healthy := range []bool{false, true} {
			var q RelayQuota
			q.refuse(17, time.Hour)
			q.Connected(17)
			if healthy {
				time.Sleep(time.Minute)
			}
			if _, err := q.dialStormbirdWebsocket(t.Context(), 17, "ws://relay.test/ws"); err != ErrRelayQuota {
				t.Fatalf("blocked dial returned %v", err)
			}
			q.Wait(t.Context(), 17)
			q.refuse(17, time.Second)
			want := 2 * time.Minute
			if healthy {
				want = time.Minute
			}
			if got := q.regions[17].minimum; got != want {
				t.Fatalf("healthy=%t: retry minimum = %v, want %v", healthy, got, want)
			}
		}
	})
}
