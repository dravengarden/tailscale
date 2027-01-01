// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/tailcfg"
)

func TestRuntimeConfirmation(t *testing.T) {
	for _, scenario := range []string{"drop", "endpoints", "burst", "lost_echo", "replace", "rate", "reject", "reconnect", "close", "normal", "violation", "silent"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			f := newCacheFixture(t)
			c := f.client(t)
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
			switch scenario {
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
				quiet(3 * time.Second)
				return
			case "reconnect":
				first.ws.CloseNow()
				old := first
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

func TestRuntimeSavedCertificate(t *testing.T) {
	p := runtimePublication{timer: time.NewTimer(time.Hour)}
	defer p.timer.Stop()
	runtime := func(seq uint64) *NodeRuntime {
		payload, _ := json.Marshal(EphemeralKeyCert{StableID: "self", KeySeq: seq})
		return &NodeRuntime{StableID: "self", LastSeenMs: seq, EphemeralKeyCert: &SignedEnvelope{Payload: payload, SignatureHex: string(rune('a' + seq))}}
	}
	old, current := runtime(1), runtime(2)
	p.published(current, time.Now())
	p.observe(controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{old}})
	p.observe(controlServerMsg{Type: "runtime_update", Runtime: old})
	if p.pending == nil {
		t.Fatal("stale echo confirmed newer update")
	}
	old.LastSeenMs++
	p.observe(controlServerMsg{Type: "runtime_update", Runtime: old})
	if p.pending != nil {
		t.Fatal("ignored fresh address echo with saved keys")
	}
	p.published(runtime(3), time.Now())
	p.published(runtime(4), time.Now())
	old.LastSeenMs++
	p.observe(controlServerMsg{Type: "runtime_update", Runtime: old})
	if p.pending == nil {
		t.Fatal("accepted ambiguous echo after replacement")
	}
}
