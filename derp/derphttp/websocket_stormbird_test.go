// Copyright (c) Tailscale Inc & contributors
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
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/tailcfg"
)

func TestStormbirdWebSocketKeepaliveAuthAnd4029Shed(t *testing.T) {
	origInterval := WebSocketKeepaliveInterval.Swap(int64(25 * time.Millisecond))
	t.Cleanup(func() {
		WebSocketKeepaliveInterval.Store(origInterval)
		HookWebSocketRegionPolicy.SetForTest(nil)
		HookWebSocketAuthHeaders.SetForTest(nil)
		HookQuotaShed4029.SetForTest(nil)
		HookWebSocketKeepalivePong.SetForTest(nil)
	})

	var sawToken atomic.Value
	var pongsReceived atomic.Int32
	var shedRegion atomic.Int32
	close4029 := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawToken.Store(r.Header.Get("X-Stormbird-Derp-Token"))
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols: []string{"derp"},
		})
		if err != nil {
			return
		}
		defer c.CloseNow()

		// Echo binary frames, auto-reply TEXT "ping" -> "pong" (emulating Cloudflare Edge),
		// then close with 4029 once signaled.
		go func() {
			<-close4029
			_ = c.Close(WSCloseQuotaShed, "quota_shed_migrate_legacy")
		}()

		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if typ == websocket.MessageText && string(data) == "ping" {
				if err := c.Write(r.Context(), websocket.MessageText, []byte("pong")); err != nil {
					return
				}
				continue
			}
			if typ == websocket.MessageBinary {
				if err := c.Write(r.Context(), websocket.MessageBinary, data); err != nil {
					return
				}
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/derp/901/ws"

	HookWebSocketRegionPolicy.SetForTest(func(regionID int, _ *tailcfg.DERPNode, _ string) (string, bool) {
		if regionID == 901 {
			return wsURL, true
		}
		return "", false
	})
	HookWebSocketAuthHeaders.SetForTest(func(_ context.Context, regionID int, _ string) (http.Header, error) {
		h := make(http.Header)
		h.Set("X-Stormbird-Derp-Token", "signed-token-901")
		return h, nil
	})
	HookWebSocketKeepalivePong.SetForTest(func(regionID int) {
		if regionID == 901 {
			pongsReceived.Add(1)
		}
	})
	HookQuotaShed4029.SetForTest(func(regionID int) {
		shedRegion.Store(int32(regionID))
	})

	// Legacy region 900 must NOT use WebSocket.
	_, _, useLegacyWS := resolveStormbirdWebSocket(&tailcfg.DERPRegion{RegionID: 900}, nil, func(*tailcfg.DERPNode) string { return "" })
	if useLegacyWS {
		t.Fatalf("legacy region 900 unexpectedly opted into WebSocket")
	}

	// CF region 901 opts into WebSocket cleanly.
	rid, target, useCFWS := resolveStormbirdWebSocket(&tailcfg.DERPRegion{RegionID: 901}, nil, func(*tailcfg.DERPNode) string { return "" })
	if !useCFWS || rid != 901 || target != wsURL {
		t.Fatalf("unexpected CF region policy result: rid=%d target=%q use=%v", rid, target, useCFWS)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialStormbirdWebsocket(ctx, 901, target)
	if err != nil {
		t.Fatalf("dialStormbirdWebsocket: %v", err)
	}
	defer conn.Close()

	if got, _ := sawToken.Load().(string); got != "signed-token-901" {
		t.Fatalf("server saw token %q, want signed-token-901", got)
	}

	// Verify binary data passes cleanly while TEXT ping/pong keepalives run concurrently.
	for i := 0; i < 4; i++ {
		want := []byte("binary-derp-frame-payload")
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("write binary %d: %v", i, err)
		}
		buf := make([]byte, len(want))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read binary %d: %v", i, err)
		}
		if string(buf[:n]) != string(want) {
			t.Fatalf("echo mismatch: got %q want %q", buf[:n], want)
		}
		time.Sleep(35 * time.Millisecond)
	}
	if pongsReceived.Load() == 0 {
		t.Fatalf("expected >= 1 zero-wake TEXT pong keepalive, got 0")
	}

	// Trigger 4029 shed from server and verify HookQuotaShed4029 fires cleanly.
	close(close4029)
	buf := make([]byte, 32)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatalf("expected error after 4029 close")
	}
	if got := shedRegion.Load(); got != 901 {
		t.Fatalf("HookQuotaShed4029 recorded region %d, want 901", got)
	}
}

func TestStormbirdWebSocketKeepaliveTimeout(t *testing.T) {
	origInterval := WebSocketKeepaliveInterval.Swap(int64(25 * time.Millisecond))
	origTimeout := WebSocketKeepaliveTimeout.Swap(int64(90 * time.Millisecond))
	t.Cleanup(func() {
		WebSocketKeepaliveInterval.Store(origInterval)
		WebSocketKeepaliveTimeout.Store(origTimeout)
	})

	// Server accepts WS and silently ignores pings (simulating half-open drop).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/derp/901/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialStormbirdWebsocket(ctx, 901, wsURL)
	if err != nil {
		t.Fatalf("dialStormbirdWebsocket: %v", err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, err := conn.Read(buf)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected read error when keepalive pong times out")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("derpWSConn.Read hung despite keepalive timeout")
	}
}
