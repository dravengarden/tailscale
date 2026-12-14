// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/feature"
	"github.com/sagernet/tailscale/tailcfg"
)

// WSCloseQuotaShed is the Cloudflare DerpRegionDO billing-breaker close code
// instructing homed peers to shed this CF region and migrate cleanly to L2/L4 DERP.
const WSCloseQuotaShed websocket.StatusCode = 4029

// DefaultWSKeepaliveInterval matches Cloudflare Edge zero-wake TEXT ping/pong
// keepalives (ctx.setWebSocketAutoResponse("ping", "pong")).
const DefaultWSKeepaliveInterval = 45 * time.Second

// HookWebSocketRegionPolicy allows opt-in per-region WebSocket DERP routing
// without affecting legacy TCP+TLS DERP regions. When nil or returning false,
// standard TCP+TLS DERP transport is used unchanged.
var HookWebSocketRegionPolicy feature.Hook[func(regionID int, node *tailcfg.DERPNode, defaultURL string) (wsURL string, enabled bool)]

// HookWebSocketAuthHeaders injects per-upgrade headers (such as the <=5 min
// Ed25519 X-Stormbird-Derp-Token) before dialing a Cloudflare DerpRegionDO.
var HookWebSocketAuthHeaders feature.Hook[func(ctx context.Context, regionID int, wsURL string) (http.Header, error)]

// HookQuotaShed4029 is invoked when a Cloudflare DerpRegionDO closes a socket
// with status code 4029 so the caller sheds the region and migrates to legacy DERP.
var HookQuotaShed4029 feature.Hook[func(regionID int)]

// HookWebSocketKeepalivePong is invoked when an Edge zero-wake TEXT "pong"
// keepalive reply is observed on a Cloudflare DERP WebSocket.
var HookWebSocketKeepalivePong feature.Hook[func(regionID int)]

// WebSocketKeepaliveInterval controls the TEXT "ping" interval on Stormbird CF
// DERP WebSockets (overridable in tests).
var WebSocketKeepaliveInterval atomic.Int64

func init() {
	WebSocketKeepaliveInterval.Store(int64(DefaultWSKeepaliveInterval))
}

func resolveStormbirdWebSocket(reg *tailcfg.DERPRegion, explicitURL *url.URL, urlString func(*tailcfg.DERPNode) string) (regionID int, wsURL string, useWS bool) {
	if !HookWebSocketRegionPolicy.IsSet() {
		return 0, "", false
	}
	var node *tailcfg.DERPNode
	var defaultURL string
	if reg != nil {
		regionID = reg.RegionID
		if len(reg.Nodes) > 0 {
			node = reg.Nodes[0]
			defaultURL = urlString(node)
		}
	}
	if explicitURL != nil {
		defaultURL = explicitURL.String()
	}
	wsURL, enabled := HookWebSocketRegionPolicy.Get()(regionID, node, defaultURL)
	if !enabled {
		return 0, "", false
	}
	if wsURL == "" {
		wsURL = defaultURL
	}
	return regionID, wsURL, true
}

func stormbirdWebsocketOptions(ctx context.Context, regionID int, wsURL string) (*websocket.DialOptions, error) {
	options := &websocket.DialOptions{Subprotocols: []string{"derp"}}
	if HookWebSocketAuthHeaders.IsSet() {
		hdr, err := HookWebSocketAuthHeaders.Get()(ctx, regionID, wsURL)
		if err != nil {
			return nil, fmt.Errorf("websocket auth headers: %w", err)
		}
		if len(hdr) > 0 {
			options.HTTPHeader = hdr.Clone()
		}
	}
	if !HookDialPolicy.IsSet() && !feature.HookProxyFromEnvironment.IsSet() {
		return options, nil
	}
	client := *http.DefaultClient
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if proxy, ok := feature.HookProxyFromEnvironment.GetOk(); ok {
		standard, ok := base.(*http.Transport)
		if !ok {
			return nil, errors.New("custom WebSocket transport cannot enforce DERP proxy policy")
		}
		transport := standard.Clone()
		transport.Proxy = proxy
		base = transport
	}
	if HookDialPolicy.IsSet() {
		client.Transport = policyRoundTripper{base: base}
	} else {
		client.Transport = base
	}
	options.HTTPClient = &client
	return options, nil
}

func dialStormbirdWebsocket(ctx context.Context, regionID int, wsURL string) (net.Conn, error) {
	options, err := stormbirdWebsocketOptions(ctx, regionID, wsURL)
	if err != nil {
		return nil, err
	}
	c, _, err := websocket.Dial(ctx, wsURL, options)
	if err != nil {
		return nil, err
	}
	// DERP frames can reach 64 KiB + 37-byte header; allow bounded 128 KiB WS messages.
	c.SetReadLimit(128 * 1024)
	interval := time.Duration(WebSocketKeepaliveInterval.Load())
	return newDerpWSConn(c, regionID, wsURL, interval), nil
}

// derpWSConn adapts a *websocket.Conn to net.Conn for Tailscale DERP framing while:
//  1. Sending periodic zero-wake TEXT "ping" frames under writeMu (Cloudflare Edge
//     auto-replies TEXT "pong" with 0 DO wakeups).
//  2. Transparently consuming TEXT "pong" frames on Read without triggering
//     StatusUnsupportedData.
//  3. Detecting WebSocket close code 4029 and notifying HookQuotaShed4029.
type derpWSConn struct {
	c        *websocket.Conn
	regionID int
	remote   wsNetAddr

	ctx    context.Context
	cancel context.CancelFunc

	writeMu      sync.Mutex
	readMu       sync.Mutex
	reader       io.Reader
	readerCancel context.CancelFunc
	eofed        bool

	readDeadline  atomic.Int64 // unix nanos; 0 = none
	writeDeadline atomic.Int64 // unix nanos; 0 = none
	shedNotified  atomic.Bool
	closed        atomic.Bool
}

type wsNetAddr string

func (a wsNetAddr) Network() string { return "websocket" }
func (a wsNetAddr) String() string  { return string(a) }

func newDerpWSConn(c *websocket.Conn, regionID int, remote string, keepalive time.Duration) *derpWSConn {
	ctx, cancel := context.WithCancel(context.Background())
	nc := &derpWSConn{
		c:        c,
		regionID: regionID,
		remote:   wsNetAddr(remote),
		ctx:      ctx,
		cancel:   cancel,
	}
	if keepalive > 0 {
		go nc.keepaliveLoop(keepalive)
	}
	return nc
}

func (nc *derpWSConn) keepaliveLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-nc.ctx.Done():
			return
		case <-ticker.C:
			writeCtx, cancel := context.WithTimeout(nc.ctx, 10*time.Second)
			nc.writeMu.Lock()
			err := nc.c.Write(writeCtx, websocket.MessageText, []byte("ping"))
			nc.writeMu.Unlock()
			cancel()
			if err != nil {
				nc.maybeNotifyQuotaShed(err)
				return
			}
		}
	}
}

func (nc *derpWSConn) maybeNotifyQuotaShed(err error) {
	if err == nil {
		return
	}
	if websocket.CloseStatus(err) == WSCloseQuotaShed && nc.shedNotified.CompareAndSwap(false, true) {
		if HookQuotaShed4029.IsSet() {
			HookQuotaShed4029.Get()(nc.regionID)
		}
	}
}

func (nc *derpWSConn) contextWithDeadline(deadlineNanos int64) (context.Context, context.CancelFunc) {
	if deadlineNanos <= 0 {
		return nc.ctx, func() {}
	}
	return context.WithDeadline(nc.ctx, time.Unix(0, deadlineNanos))
}

func (nc *derpWSConn) Read(p []byte) (int, error) {
	nc.readMu.Lock()
	defer nc.readMu.Unlock()

	if nc.eofed {
		return 0, io.EOF
	}
	for {
		if nc.reader == nil {
			rctx, cancel := nc.contextWithDeadline(nc.readDeadline.Load())
			typ, r, err := nc.c.Reader(rctx)
			if err != nil {
				cancel()
				nc.maybeNotifyQuotaShed(err)
				switch websocket.CloseStatus(err) {
				case websocket.StatusNormalClosure, websocket.StatusGoingAway:
					nc.eofed = true
					return 0, io.EOF
				}
				return 0, err
			}
			if typ == websocket.MessageText {
				// Consume bounded zero-wake Edge TEXT keepalive replies ("pong") silently.
				var buf [64]byte
				n, _ := io.ReadFull(io.LimitReader(r, int64(len(buf))), buf[:])
				_, _ = io.Copy(io.Discard, io.LimitReader(r, 1024))
				cancel()
				if string(buf[:n]) == "pong" && HookWebSocketKeepalivePong.IsSet() {
					HookWebSocketKeepalivePong.Get()(nc.regionID)
				}
				continue
			}
			nc.reader = r
			nc.readerCancel = cancel
		}
		n, err := nc.reader.Read(p)
		if errors.Is(err, io.EOF) {
			if nc.readerCancel != nil {
				nc.readerCancel()
				nc.readerCancel = nil
			}
			nc.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		if err != nil {
			if nc.readerCancel != nil {
				nc.readerCancel()
				nc.readerCancel = nil
			}
			nc.reader = nil
			nc.maybeNotifyQuotaShed(err)
		}
		return n, err
	}
}

func (nc *derpWSConn) Write(p []byte) (int, error) {
	wctx, cancel := nc.contextWithDeadline(nc.writeDeadline.Load())
	defer cancel()

	nc.writeMu.Lock()
	err := nc.c.Write(wctx, websocket.MessageBinary, p)
	nc.writeMu.Unlock()
	if err != nil {
		nc.maybeNotifyQuotaShed(err)
		return 0, err
	}
	return len(p), nil
}

func (nc *derpWSConn) Close() error {
	if nc.closed.CompareAndSwap(false, true) {
		nc.cancel()
	}
	return nc.c.Close(websocket.StatusNormalClosure, "")
}

func (nc *derpWSConn) LocalAddr() net.Addr  { return wsNetAddr("local") }
func (nc *derpWSConn) RemoteAddr() net.Addr { return nc.remote }

func (nc *derpWSConn) SetDeadline(t time.Time) error {
	_ = nc.SetReadDeadline(t)
	return nc.SetWriteDeadline(t)
}

func (nc *derpWSConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		nc.readDeadline.Store(0)
	} else {
		nc.readDeadline.Store(t.UnixNano())
	}
	return nil
}

func (nc *derpWSConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		nc.writeDeadline.Store(0)
	} else {
		nc.writeDeadline.Store(t.UnixNano())
	}
	return nil
}
