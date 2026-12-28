// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"bytes"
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
	quota := new(RelayQuota)
	conn, err := quota.dialStormbirdWebsocket(ctx, 901, target)
	if err != nil {
		t.Fatalf("dialStormbirdWebsocket: %v", err)
	}
	defer conn.Close()

	if got, _ := sawToken.Load().(string); got != "signed-token-901" {
		t.Fatalf("server saw token %q, want signed-token-901", got)
	}

	// Verify binary data passes cleanly while TEXT ping/pong keepalives run concurrently.
	// Edge TEXT "pong" frames after the first binary frame synthesize 5-byte DERP
	// FrameKeepAlive ([0x06, 0, 0, 0, 0]) so derp.Client.Recv()'s 120s deadline resets.
	var sawSynthKeepAlive atomic.Int32
	for i := 0; i < 4; i++ {
		want := []byte("binary-derp-frame-payload")
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("write binary %d: %v", i, err)
		}
		for {
			buf := make([]byte, len(want))
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read binary %d: %v", i, err)
			}
			if bytes.Equal(buf[:n], synthFrameKeepAlive) {
				sawSynthKeepAlive.Add(1)
				continue
			}
			if string(buf[:n]) != string(want) {
				t.Fatalf("echo mismatch: got %q want %q", buf[:n], want)
			}
			break
		}
		time.Sleep(35 * time.Millisecond)
	}
	if pongsReceived.Load() == 0 {
		t.Fatalf("expected >= 1 zero-wake TEXT pong keepalive, got 0")
	}

	// Trigger 4029 shed from server and verify HookQuotaShed4029 fires cleanly.
	close(close4029)
	for {
		buf := make([]byte, 32)
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if bytes.Equal(buf[:n], synthFrameKeepAlive) {
			sawSynthKeepAlive.Add(1)
			continue
		}
		t.Fatalf("unexpected non-keepalive payload after 4029 close: %x", buf[:n])
	}
	if d, _ := quota.remaining(901); d < 11*time.Minute || d > 15*time.Minute {
		t.Fatalf("close delay %v", d)
	}
	if got := shedRegion.Load(); got != 901 {
		t.Fatalf("HookQuotaShed4029 recorded region %d, want 901", got)
	}
	if sawSynthKeepAlive.Load() == 0 {
		t.Fatalf("expected >= 1 synthesized DERP FrameKeepAlive from TEXT pong")
	}
}

func TestStormbirdWebSocketHTTP429TriggersRetryAfterShedAndShortReadKeepAlive(t *testing.T) {
	origInterval := WebSocketKeepaliveInterval.Swap(int64(20 * time.Millisecond))
	origTimeout := WebSocketKeepaliveTimeout.Swap(int64(500 * time.Millisecond))
	t.Cleanup(func() {
		WebSocketKeepaliveInterval.Store(origInterval)
		WebSocketKeepaliveTimeout.Store(origTimeout)
		HookQuotaShedRetryAfter.SetForTest(nil)
		HookQuotaShed4029.SetForTest(nil)
	})

	// 1. HTTP 429 on upgrade MUST notify HookQuotaShedRetryAfter with bounded Retry-After.
	var gotRegion atomic.Int32
	var gotRetry atomic.Int64
	HookQuotaShedRetryAfter.SetForTest(func(regionID int, retryAfter time.Duration) {
		gotRegion.Store(int32(regionID))
		gotRetry.Store(int64(retryAfter))
	})

	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv429.Close()

	ws429 := "ws" + strings.TrimPrefix(srv429.URL, "http") + "/v1/derp/901/ws"
	if _, err := new(RelayQuota).dialStormbirdWebsocket(context.Background(), 901, ws429); err == nil {
		t.Fatalf("expected error on HTTP 429 upgrade")
	}
	if gotRegion.Load() != 901 || time.Duration(gotRetry.Load()) != time.Hour {
		t.Fatalf("unexpected 429 shed callback: region=%d retry=%v", gotRegion.Load(), time.Duration(gotRetry.Load()))
	}

	// 2. Synthesized FrameKeepAlive streams cleanly even with 2-byte reads (no framing corruption).
	srvKA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		// Emit initial 1-byte binary frame (simulating handshake), then only TEXT pongs.
		_ = c.Write(r.Context(), websocket.MessageBinary, []byte{0x01})
		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if typ == websocket.MessageText && string(data) == "ping" {
				_ = c.Write(r.Context(), websocket.MessageText, []byte("pong"))
			}
		}
	}))
	defer srvKA.Close()

	wsKA := "ws" + strings.TrimPrefix(srvKA.URL, "http") + "/v1/derp/901/ws"
	conn, err := new(RelayQuota).dialStormbirdWebsocket(context.Background(), 901, wsKA)
	if err != nil {
		t.Fatalf("dialStormbirdWebsocket: %v", err)
	}
	defer conn.Close()

	first := make([]byte, 1)
	if _, err := conn.Read(first); err != nil || first[0] != 0x01 {
		t.Fatalf("initial binary read failed: first=%x err=%v", first, err)
	}
	// Read the 5-byte synthesized FrameKeepAlive in 2-byte chunks.
	var assembled []byte
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for len(assembled) < len(synthFrameKeepAlive) {
		chunk := make([]byte, 2)
		n, err := conn.Read(chunk)
		if err != nil {
			t.Fatalf("short read of synthesized FrameKeepAlive failed: %v", err)
		}
		assembled = append(assembled, chunk[:n]...)
	}
	if !bytes.Equal(assembled, synthFrameKeepAlive) {
		t.Fatalf("synthesized keepalive mismatch: got %x want %x", assembled, synthFrameKeepAlive)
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
	conn, err := new(RelayQuota).dialStormbirdWebsocket(ctx, 901, wsURL)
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
