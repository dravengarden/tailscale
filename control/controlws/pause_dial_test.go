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

	"github.com/coder/websocket"
)

func TestPauseDuringControlDial(t *testing.T) {
	for _, stage := range []string{"challenge", "dial"} {
		for _, recovery := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/recovery=%v", stage, recovery), func(t *testing.T) {
				t.Parallel()
				f := newCacheFixture(t)
				var c *ControlClient
				if recovery {
					c = recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
				} else {
					c = f.client(t)
				}
				tracker := attachHealth(t, c)
				projection := encoded(t, authorityMessage(t, f))
				entered, release := make(chan struct{}), make(chan struct{})
				first := make(chan error, 1)
				drop := make(chan struct{})
				pongs := make(chan struct{}, 4)
				c.cfg.OnKeepalivePong = func() { pongs <- struct{}{} }
				var sockets atomic.Int32
				var gated atomic.Bool
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					challenge := r.URL.Path == "/v1/edge/challenge"
					if challenge == (stage == "challenge") && gated.CompareAndSwap(false, true) {
						close(entered)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					if challenge {
						json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
						return
					}
					ws, err := websocket.Accept(w, r, nil)
					if err != nil {
						return
					}
					defer ws.CloseNow()
					n := sockets.Add(1)
					ctx := r.Context()
					_, _, err = ws.Read(ctx)
					if n == 1 {
						first <- err
						return
					}
					if err != nil || ws.Write(ctx, websocket.MessageText, projection) != nil || ws.Write(ctx, websocket.MessageText, []byte("pong")) != nil {
						return
					}
					if n == 2 {
						select {
						case <-drop:
						case <-c.ctx.Done():
						}
						return
					}
					for {
						if _, _, err := ws.Read(ctx); err != nil {
							return
						}
					}
				}))
				defer srv.Close()
				f.edge.BaseURL = srv.URL
				c.Start()
				defer c.Shutdown()
				wait := func(ch <-chan struct{}) {
					t.Helper()
					select {
					case <-ch:
					case <-time.After(5 * time.Second):
						t.Fatal("timed out waiting for Worker")
					}
				}
				check := func(want bool) {
					t.Helper()
					c.mu.Lock()
					defer c.mu.Unlock()
					if c.connectedLocked() != want || c.healthConnected != want || tracker.GetInPollNetMap() != want {
						t.Fatalf("want live=%v; session=%v cached=%v health=%v", want, c.connectedLocked(), c.healthConnected, tracker.GetInPollNetMap())
					}
				}
				wait(entered)
				c.SetPaused(true)
				close(release)
				select {
				case err := <-first:
					if err == nil {
						t.Fatal("paused socket published a runtime")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("paused socket not discarded")
				}
				check(false)
				c.SetPaused(false)
				wait(pongs)
				check(true)
				close(drop)
				for deadline := time.Now().Add(3 * time.Second); c.Connected() && time.Now().Before(deadline); {
					time.Sleep(time.Millisecond)
				}
				check(false)
				wait(pongs)
				check(true)
				c.Shutdown()
				check(false)
			})
		}
	}
}
