// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsconst"
)

func TestRuntimeConfirmation(t *testing.T) {
	for _, scenario := range []string{"offline", "manual", "late_echo", "second_silence", "pressure", "renew", "refusals", "drop", "endpoints", "burst", "lost_echo", "replace", "rate", "reject", "reconnect", "close", "normal", "violation", "silent"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			f := newCacheFixture(t)
			c := f.client(t)
			var elapsed atomic.Int64
			if scenario == "offline" {
				c = recoveryClient(t, f, RecoveryConfig{HawkID: "peer", Port: 8723, DialContext: func(context.Context, netip.AddrPort) (net.Conn, error) {
					t.Error("unexpected recovery poll")
					return nil, net.ErrClosed
				}})
				c.delivery.now = func() time.Time { return time.Now().Add(time.Duration(elapsed.Load())) }
				attachHealth(t, c).SetIPNState("Running", true)
				c.awaitingSnapshot = true
			}
			connections := make(chan *websocket.Conn, 8)
			pongs := make(chan struct{}, 16)
			c.cfg.OnKeepalivePong = func() { pongs <- struct{}{} }
			type frame struct {
				ws  *websocket.Conn
				msg controlServerMsg
			}
			frames := make(chan frame, 32)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/edge/challenge" {
					json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
					return
				}
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				connections <- ws
				for {
					_, raw, err := ws.Read(r.Context())
					if err != nil {
						return
					}
					if string(raw) == "ping" {
						ws.Write(r.Context(), websocket.MessageText, []byte("pong"))
						continue
					}
					var m controlServerMsg
					if json.Unmarshal(raw, &m) == nil && m.Type == "runtime_update" {
						frames <- frame{ws, m}
					}
				}
			}))
			defer srv.Close()
			defer c.Shutdown()
			f.edge.BaseURL = srv.URL
			c.Start()
			next := func(wait time.Duration) frame {
				t.Helper()
				select {
				case x := <-frames:
					return x
				case <-time.After(wait):
					t.Fatal("missing runtime update")
					return frame{}
				}
			}
			quiet := func(d time.Duration) {
				t.Helper()
				select {
				case <-frames:
					t.Fatal("unexpected runtime update")
				case <-time.After(d):
				}
			}
			send := func(x frame, v any) {
				t.Helper()
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err := x.ws.Write(t.Context(), websocket.MessageText, raw); err != nil {
					t.Fatal(err)
				}
			}
			first := next(3 * time.Second)
			<-connections
			// The pong is read after all preceding messages on this socket.
			barrier := func(ws *websocket.Conn) {
				t.Helper()
				if err := ws.Write(t.Context(), websocket.MessageText, []byte("pong")); err != nil {
					t.Fatal(err)
				}
				select {
				case <-pongs:
				case <-time.After(time.Second):
					t.Fatal("reader stalled")
				}
			}
			switch scenario {
			case "second_silence":
				// Advance the retry clock past a first outage and a successful
				// reconnect, with the previous hourly cooldown still active.
				send(first, first.msg)
				barrier(first.ws)
				c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 2})
				second := next(time.Second)
				p := &c.publication
				p.mu.Lock()
				p.reconnectAfter = time.Now().Add(time.Hour)
				p.mu.Unlock()
				for i := 1; i <= 4; i++ {
					p.mu.Lock()
					if i == 4 {
						p.reconnectAfter = time.Now().Add(-time.Second)
						p.sent = [5]time.Time{}
					}
					p.schedule(time.Now())
					p.mu.Unlock()
					if same := next(3*time.Second).ws == second.ws; same != (i < 4) {
						t.Fatalf("retry %d: same socket=%v", i, same)
					}
				}
				return
			case "offline", "manual", "late_echo":
				send(first, map[string]any{"type": "runtime_refused", "code": "key_change_not_saved", "retry_after_secs": 3600})
				barrier(first.ws)
				if scenario == "late_echo" {
					c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 2})
					if err := c.SendRuntimeUpdateNow(t.Context()); err != ErrRuntimeDeferred {
						t.Fatal("refusal did not defer replacement")
					}
					send(first, first.msg)
					barrier(first.ws)
					if next(time.Second).msg.Runtime.HomeDERP != 2 {
						t.Fatal("did not release replacement")
					}
					return
				}
				if scenario == "manual" {
					if err := c.SendRuntimeUpdateNow(t.Context()); err != ErrRuntimeDeferred {
						t.Fatal("deferred publication reported success")
					}
					c.publication.mu.Lock()
					scheduled := c.publication.deferred && time.Until(c.publication.due) > 59*time.Minute
					c.publication.mu.Unlock()
					if !scheduled {
						t.Fatal("lost deferred publication")
					}
					return
				}
				first.ws.CloseNow()
				var ws *websocket.Conn
				select {
				case ws = <-connections:
				case <-time.After(3 * time.Second):
					t.Fatal("publication refusal blocked reconnect")
				}
				socket := frame{ws: ws}
				send(socket, authorityMessage(t, f))
				send(socket, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{first.msg.Runtime}})
				send(socket, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
				barrier(ws)
				c.mu.Lock()
				peer, waiting := c.verifiedPeers["peer"], c.awaitingSnapshot
				c.mu.Unlock()
				tracker := c.opts.HealthTracker
				watchdog := NewMigrationWatchdog(ModeCFCanaryGuarded, DefaultWatchdogConfig(), nil)
				for range 12 {
					elapsed.Add(int64(recoveryPeriod))
					barrier(ws)
					if err := c.recoveryStep(t.Context()); err != nil {
						t.Fatal(err)
					}
					if rollback, _ := watchdog.Observe(HealthSample{At: c.now(), ControlConnected: c.Connected(), DerpProbeOK: true, LkgStatus: LkgActive}); rollback {
						t.Error("healthy control triggered rollback")
					}
				}
				for code := range tracker.CurrentState().Warnings {
					if code == tsconst.HealthWarnableMapResponseTimeout || code == tsconst.HealthWarnableNotInMapPoll {
						t.Fatalf("unexpected warning %s", code)
					}
				}
				if peer == nil || waiting || !c.RuntimePublicationPending() || !c.Connected() || !tracker.GetInPollNetMap() {
					t.Fatalf("peer present=%t awaiting snapshot=%t connected=%t", peer != nil, waiting, c.Connected())
				}
				quiet(100 * time.Millisecond)
				ws.Close(ControlCloseRevoked, "revoked")
				select {
				case <-c.done:
				case <-time.After(2 * time.Second):
					t.Fatal("revocation ignored")
				}
				if !c.AuthCantContinue() {
					t.Fatal("missing revocation")
				}
				return
			case "refusals":
				for range 3 {
					send(first, map[string]any{"type": "runtime_refused", "code": "too_many_updates", "retry_after_secs": 1})
					if next(19*time.Second).ws != first.ws {
						t.Fatal("refusal counted as silence")
					}
				}
				return
			case "pressure", "renew":
				send(first, first.msg)
				barrier(first.ws)
				if scenario == "pressure" {
					c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 1})
					next(time.Second)
					c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 2})
				} else if err := c.SendRuntimeUpdateNow(t.Context()); err != nil {
					t.Fatal(err)
				}
				current := next(time.Second)
				weak := *current.msg.Runtime
				weak.EphemeralKeyCert = first.msg.Runtime.EphemeralKeyCert
				weak.LastSeenMs++
				for range 3 {
					send(current, controlServerMsg{Type: "runtime_update", Runtime: &weak})
					barrier(current.ws)
					c.publication.mu.Lock()
					slow := c.publication.pending != nil && time.Until(c.publication.due) > 4*time.Minute
					if slow {
						// Advance past the publication window along with the retry timer.
						c.publication.sent = [5]time.Time{}
						c.publication.schedule(time.Now())
					}
					c.publication.mu.Unlock()
					if !slow {
						t.Fatal("expected slow retry until certificate saved")
					}
					if retry := next(time.Second); retry.ws != current.ws || retry.msg.Runtime.EphemeralKeyCert.SignatureHex != current.msg.Runtime.EphemeralKeyCert.SignatureHex {
						t.Fatal("reconnected or lost renewal")
					}
				}
				send(current, current.msg)
				barrier(current.ws)
				if c.RuntimePublicationPending() {
					t.Fatal("exact echo did not finish renewal")
				}
				return
			case "normal":
				send(first, first.msg)
				quiet(5 * time.Second)
				return
			case "lost_echo":
				send(first, map[string]any{"type": "runtime_snapshot", "runtimes": []*NodeRuntime{first.msg.Runtime}})
			case "endpoints":
				c.UpdateEndpoints([]tailcfg.Endpoint{{Addr: netip.MustParseAddrPort("192.0.2.1:1234")}})
				second := next(3 * time.Second)
				send(first, first.msg)
				first = second
			case "burst":
				for i := 1; i <= 4; i++ {
					c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: i})
					first = next(time.Second)
				}
				c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 5})
				c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 6})
				quiet(9 * time.Second)
				latest := next(4 * time.Second)
				if latest.msg.Runtime.HomeDERP != 6 {
					t.Fatal("did not coalesce burst")
				}
				send(latest, latest.msg)
				return
			case "replace":
				c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 2})
				second := next(time.Second)
				send(first, first.msg)
				first = second
			case "rate", "reject":
				code := "too_many_updates"
				if scenario == "reject" {
					code = "key_change_not_saved"
				}
				send(first, map[string]any{"type": "runtime_refused", "code": code, "retry_after_secs": 6})
				quiet(5500 * time.Millisecond)
			case "violation":
				first.ws.Close(4008, "rate limited")
				select {
				case <-connections:
					t.Fatal("reconnected during violation cooldown")
				case <-time.After(3 * time.Second):
				}
				return
			case "reconnect":
				first.ws.CloseNow()
				old := first
				old.msg.Runtime.HomeDERP++ // A different address cannot even be a weak echo.
				first = next(3 * time.Second)
				send(first, old.msg)
			}
			retry := next(6 * time.Second)
			if retry.ws != first.ws || retry.msg.Runtime.EphemeralKeyCert.SignatureHex != first.msg.Runtime.EphemeralKeyCert.SignatureHex || retry.msg.Runtime.HomeDERP != first.msg.Runtime.HomeDERP {
				t.Fatal("wrong retry session or home")
			}
			if scenario == "silent" {
				next(10 * time.Second)
				replacement := next(19 * time.Second)
				if replacement.ws == first.ws {
					t.Fatal("missing reconnect")
				}
				quiet(6 * time.Second)
				return
			}
			if scenario == "close" {
				c.Shutdown()
				quiet(5 * time.Second)
				return
			}
			send(retry, retry.msg)
			quiet(5 * time.Second)
		})
	}
}

func TestRuntimeRetryBudget(t *testing.T) {
	p := runtimePublication{timer: time.NewTimer(time.Hour)}
	defer p.timer.Stop()
	start := time.Now()
	var retries []time.Time
	for i := range 3 * 3600 {
		now := start.Add(time.Duration(i) * time.Second)
		if p.reserveRetry(now) {
			retries = append(retries, now)
			p.attempts = 0 // A confirmation cannot replenish the hourly budget.
			if n := len(retries); n > 15 && now.Sub(retries[n-16]) < time.Hour {
				t.Fatal("more than 15 retries per hour")
			}
		}
	}
	if len(retries) < 36 {
		t.Fatal("lost slow retries")
	}
}
