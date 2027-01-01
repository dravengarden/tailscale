// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/disco"
	"github.com/sagernet/tailscale/feature"
	"github.com/sagernet/tailscale/tailcfg"
)

// WSCloseQuotaShed is the Cloudflare DerpRegionDO billing-breaker close code
// instructing homed peers to shed this CF region and migrate cleanly to L2/L4 DERP.
const WSCloseQuotaShed websocket.StatusCode = 4029

// DefaultWSKeepaliveInterval matches Cloudflare Edge zero-wake TEXT ping/pong
// keepalives (ctx.setWebSocketAutoResponse("ping", "pong")).
const DefaultWSKeepaliveInterval = 45 * time.Second

// DefaultWSKeepaliveTimeout closes half-open CF DERP WebSockets if no TEXT
// "pong" or binary frame arrives within 90 s.
const DefaultWSKeepaliveTimeout = 90 * time.Second

// HookWebSocketRegionPolicy allows opt-in per-region WebSocket DERP routing
// without affecting legacy TCP+TLS DERP regions. When nil or returning false,
// standard TCP+TLS DERP transport is used unchanged.
var HookWebSocketRegionPolicy feature.Hook[func(regionID int, node *tailcfg.DERPNode, defaultURL string) (wsURL string, enabled bool)]

// HookWebSocketAuthHeaders injects per-upgrade headers (such as the <=5 min
// Ed25519 X-Stormbird-Derp-Token) before dialing a Cloudflare DerpRegionDO.
var HookWebSocketAuthHeaders feature.Hook[func(ctx context.Context, regionID int, wsURL string) (http.Header, error)]

// HookQuotaShed4029 is invoked when a Cloudflare DerpRegionDO closes a socket
// with status code 4029 or rejects upgrade with HTTP 429 so the caller sheds
// the region and migrates to legacy DERP.
var HookQuotaShed4029 feature.Hook[func(regionID int)]

// HookQuotaShedRetryAfter is an optional duration-aware variant of
// HookQuotaShed4029 conveying the server's Retry-After cooldown (e.g., until
// UTC midnight on HTTP 429) when available. When set, it is invoked alongside
// or instead of HookQuotaShed4029.
var HookQuotaShedRetryAfter feature.Hook[func(regionID int, retryAfter time.Duration)]

// HookWebSocketKeepalivePong is invoked when an Edge zero-wake TEXT "pong"
// keepalive reply is observed on a Cloudflare DERP WebSocket.
var HookWebSocketKeepalivePong feature.Hook[func(regionID int)]

// WebSocketKeepaliveInterval controls the TEXT "ping" interval on Stormbird CF
// DERP WebSockets (overridable in tests).
var WebSocketKeepaliveInterval atomic.Int64

// WebSocketKeepaliveTimeout controls the silence timeout on Stormbird CF DERP
// WebSockets before closing a half-open connection (overridable in tests).
var WebSocketKeepaliveTimeout atomic.Int64

func init() {
	WebSocketKeepaliveInterval.Store(int64(DefaultWSKeepaliveInterval))
	WebSocketKeepaliveTimeout.Store(int64(DefaultWSKeepaliveTimeout))
}

func resolveStormbirdWebSocket(reg *tailcfg.DERPRegion, explicitURL *url.URL, urlString func(*tailcfg.DERPNode) string) (regionID int, wsURL string, useWS bool) {
	policyFn, ok := HookWebSocketRegionPolicy.GetOk()
	if !ok || policyFn == nil {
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
	wsURL, enabled := policyFn(regionID, node, defaultURL)
	if !enabled {
		return 0, "", false
	}
	if wsURL == "" {
		wsURL = defaultURL
	}
	return regionID, wsURL, true
}

func stormbirdWebsocketOptions(ctx context.Context, regionID int, wsURL string, watch *relayWatch) (*websocket.DialOptions, error) {
	options := &websocket.DialOptions{Subprotocols: []string{"derp"}}
	if hdrFn, ok := HookWebSocketAuthHeaders.GetOk(); ok && hdrFn != nil {
		hdr, err := hdrFn(ctx, regionID, wsURL)
		if err != nil {
			return nil, fmt.Errorf("websocket auth headers: %w", err)
		}
		if len(hdr) > 0 {
			options.HTTPHeader = hdr.Clone()
		}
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
		base = policyRoundTripper{base: base}
	}
	client.Transport = relayTransport{base, watch}
	options.HTTPClient = &client
	return options, nil
}

const maxQuotaShedRetryAfter = 24 * time.Hour

// synthFrameKeepAlive is the 5-byte DERP wire encoding of FrameKeepAlive
// (FrameType 0x06, 0-byte payload). Synthesized at frame boundaries upon
// receiving an authenticated Cloudflare Edge zero-wake TEXT "pong" so
// derp.Client.Recv()'s 120s read deadline stays satisfied with 0 DO wakes.
var synthFrameKeepAlive = []byte{0x06, 0, 0, 0, 0}

func parseRetryAfterHeader(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.ParseUint(raw, 10, 32); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(raw); err == nil {
		d = time.Until(t)
	}
	if d <= 0 || d > maxQuotaShedRetryAfter {
		return 0
	}
	return d
}

func notifyQuotaShed(regionID int, retryAfter time.Duration) {
	if fn, ok := HookQuotaShedRetryAfter.GetOk(); ok && fn != nil {
		fn(regionID, retryAfter)
		return
	}
	if fn, ok := HookQuotaShed4029.GetOk(); ok && fn != nil {
		fn(regionID)
	}
}

func (q *RelayQuota) dialStormbirdWebsocket(ctx context.Context, regionID int, wsURL string) (net.Conn, error) {
	if q.Blocked(regionID) {
		// A legacy connection may have ended during the upgrade cooldown.
		q.mu.Lock()
		r := q.regions[regionID]
		r.endConnection()
		q.regions[regionID] = r
		q.mu.Unlock()
		return nil, ErrRelayQuota
	}
	watch := new(relayWatch)
	options, err := stormbirdWebsocketOptions(ctx, regionID, wsURL, watch)
	if err != nil {
		return nil, err
	}
	c, resp, err := websocket.Dial(ctx, wsURL, options)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			delay := parseRetryAfterHeader(resp.Header)
			if delay > 0 {
				q.refuse(regionID, delay)
			}
			notifyQuotaShed(regionID, delay)
			if delay > 0 {
				return nil, fmt.Errorf("%w: %w", ErrRelayQuota, err)
			}
		}
		return nil, err
	}
	// DERP frames can reach 64 KiB + 37-byte header; allow bounded 128 KiB WS messages.
	c.SetReadLimit(128 * 1024)
	interval := time.Duration(WebSocketKeepaliveInterval.Load())
	timeout := time.Duration(WebSocketKeepaliveTimeout.Load())
	return q.newDerpWSConn(c, regionID, wsURL, interval, timeout, watch), nil
}

// derpWSConn adapts a *websocket.Conn to net.Conn for Tailscale DERP framing while:
//  1. Sending periodic zero-wake TEXT "ping" frames under writeMu (Cloudflare Edge
//     auto-replies TEXT "pong" with 0 DO wakeups).
//  2. Transparently consuming TEXT "pong" frames on Read without triggering
//     StatusUnsupportedData.
//  3. Detecting WebSocket close code 4029 and notifying HookQuotaShed4029.
type derpWSConn struct {
	quota    *RelayQuota
	c        *websocket.Conn
	regionID int
	remote   wsNetAddr

	ctx    context.Context
	cancel context.CancelFunc

	writeMu      sync.Mutex
	readMu       sync.Mutex
	reader       io.Reader
	readerCancel context.CancelFunc
	seenBinary   bool
	eofed        bool

	readDeadline  atomic.Int64 // unix nanos; 0 = none
	writeDeadline atomic.Int64 // unix nanos; 0 = none
	watch         *relayWatch
	activated     chan struct{}
	shedNotified  atomic.Bool
	closed        atomic.Bool
}

type wsNetAddr string

func (a wsNetAddr) Network() string { return "websocket" }
func (a wsNetAddr) String() string  { return string(a) }

func (q *RelayQuota) newDerpWSConn(c *websocket.Conn, regionID int, remote string, keepalive, timeout time.Duration, watch *relayWatch) *derpWSConn {
	ctx, cancel := context.WithCancel(context.Background())
	nc := &derpWSConn{watch: watch,
		quota:     q,
		c:         c,
		regionID:  regionID,
		remote:    wsNetAddr(remote),
		ctx:       ctx,
		cancel:    cancel,
		activated: make(chan struct{}, 1),
	}
	if keepalive > 0 {
		nc.watch.lastRead = time.Now()
		ping := make(chan struct{}, 1)
		go nc.keepaliveLoop(ping)
		go func() {
			if nc.timedOut(keepalive, timeout, ping) {
				nc.cancel()
				nc.c.CloseNow()
			}
		}()
	}
	return nc
}

const (
	activeInterval = 8 * time.Second
	// Leave room for a ten-second stall and one lost reply. The next ping
	// can elicit a pong before this deadline, but cannot extend it.
	activeTimeout = 15 * time.Second
	activeWindow  = time.Minute

	// At 128 kbit/s this much queued payload takes about four seconds
	// to drain, leaving ten seconds for a stall and a sub-second RTT.
	maxProbeBacklog = 64 << 10
	probeAt         = maxProbeBacklog / 2
	// Even at the active cadence fewer than 16 probes fit in 90 seconds
	// once one is outstanding.
	maxMarks    = 16
	readerGrace = 200 * time.Millisecond
)

type relayWatch struct {
	mu                    sync.Mutex
	activeUntil, lastRead time.Time
	reading               bool // waiting on the network, not the packet consumer
	written, acked        uint64
	marks                 []uint64  // payload offsets of unanswered text pings
	since                 time.Time // last time the FIFO went from empty to nonempty
	pending               time.Time // first unanswered probe with a small backlog
}

// NoteRelayPacket observes peer payloads in either direction. DERP maintenance
// never reaches this hook. Exclude discovery, WireGuard handshakes and empty
// transport packets so background probing cannot keep a phone active.
func (nc *derpWSConn) NoteRelayPacket(p []byte) {
	if disco.LooksLikeDiscoWrapper(p) || len(p) == 0 {
		return
	}
	if len(p) >= 4 {
		typ := binary.LittleEndian.Uint32(p)
		switch {
		case typ == 1 && len(p) == 148, typ == 2 && len(p) == 92, typ == 3 && len(p) == 64, typ == 4 && len(p) == 32:
			return
		}
	}
	w := nc.watch
	w.mu.Lock()
	now := time.Now()
	wake := !now.Before(w.activeUntil)
	w.activeUntil = now.Add(activeWindow)
	w.mu.Unlock()
	if wake {
		nc.wakeWatch()
	}
}

func (nc *derpWSConn) wakeWatch() {
	select {
	case nc.activated <- struct{}{}:
	default:
	}
}

func (w *relayWatch) startRead() {
	w.mu.Lock()
	w.reading = true
	w.mu.Unlock()
}

func (w *relayWatch) endRead(ok bool) {
	w.mu.Lock()
	if ok {
		w.lastRead = time.Now()
	}
	w.reading = false
	w.pending = time.Time{}
	w.mu.Unlock()
}

func (w *relayWatch) due() bool {
	// Above the limit an early ping cannot arm a deadline. Let the
	// regular cadence take over rather than chasing a fast upload.
	backlog := w.written - w.acked
	return len(w.marks) == 0 && backlog >= probeAt && backlog <= maxProbeBacklog
}

func (nc *derpWSConn) wrotePayload(n int) {
	w := nc.watch
	w.mu.Lock()
	wake := !w.due()
	w.written += uint64(n)
	wake = wake && w.due()
	w.mu.Unlock()
	if wake {
		nc.wakeWatch()
	}
}

// Called under writeMu, before Write: a fast reply can race its return.
func (w *relayWatch) markPing() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.marks) == 0 {
		w.since = time.Now()
	}
	if len(w.marks) < maxMarks {
		w.marks = append(w.marks, w.written)
	}
	return w.written-w.acked <= maxProbeBacklog
}

func (nc *derpWSConn) pong() {
	w := nc.watch
	w.mu.Lock()
	// Once saturated we have lost alignment. Freeze credit until resync.
	if n := len(w.marks); n > 0 && n < maxMarks {
		w.acked = w.marks[0]
		copy(w.marks, w.marks[1:])
		w.marks = w.marks[:n-1]
	}
	wake := w.due()
	w.mu.Unlock()
	if wake {
		nc.wakeWatch()
	}
}

// Text replies have no IDs. A missing reply can leave all later credits
// one mark behind. Only a matching protocol pong provides an ordered
// boundary. Retire unmatched marks there without granting byte credit.
// The sole ping writer waits without holding writeMu.
func (nc *derpWSConn) resync() {
	w := nc.watch
	w.mu.Lock()
	now := time.Now()
	need := len(w.marks) > 0 && now.Before(w.activeUntil) && now.Sub(w.since) >= DefaultWSKeepaliveTimeout
	if need {
		w.since = now
	}
	w.mu.Unlock()
	if !need {
		return
	}
	ctx, cancel := context.WithTimeout(nc.ctx, activeInterval)
	defer cancel()
	if nc.c.Ping(ctx) == nil {
		w.mu.Lock()
		w.marks = w.marks[:0]
		w.mu.Unlock()
	}
}

func (w *relayWatch) wrotePing(start time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.reading && w.pending.IsZero() && w.lastRead.Before(start) && now.Before(w.activeUntil) {
		w.pending = now
	}
}

// The codec uses io.ReadFull for frame payloads. Observe the upgraded
// stream instead so even a partial body records progress, and time spent
// with the consumer never counts as waiting for the network.
type relayTransport struct {
	http.RoundTripper
	watch *relayWatch
}

func (t relayTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(r)
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			resp.Body = watchedStream{rw, t.watch}
		}
	}
	return resp, err
}

type watchedStream struct {
	io.ReadWriteCloser
	watch *relayWatch
}

func (s watchedStream) Read(p []byte) (int, error) {
	s.watch.startRead()
	n, err := s.ReadWriteCloser.Read(p)
	s.watch.endRead(n > 0)
	return n, err
}

// Share the fast-close limit across replacement clients. Never alter quota
// deadlines or make an otherwise blocked upgrade eligible.
func (q *RelayQuota) allowEarlyClose(region int, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if now.Sub(q.lastEarlyClose[region]) < time.Minute {
		return false
	}
	if q.lastEarlyClose == nil {
		q.lastEarlyClose = make(map[int]time.Time)
	}
	q.lastEarlyClose[region] = now
	return true
}

func (nc *derpWSConn) keepaliveLoop(ping <-chan struct{}) {
	for {
		select {
		case <-nc.ctx.Done():
			return
		case <-ping:
			nc.resync()
			nc.writeMu.Lock()
			writeCtx, cancel := context.WithTimeout(nc.ctx, DefaultWSKeepaliveTimeout)
			early := nc.watch.markPing()
			start := time.Now()
			err := nc.c.Write(writeCtx, websocket.MessageText, []byte("ping"))
			if err == nil && early {
				nc.watch.wrotePing(start)
			}
			cancel()
			nc.writeMu.Unlock()
			if err != nil {
				nc.maybeNotifyQuotaShed(err)
				return
			}
		}
	}
}

// Run independently of writeMu. A wedged writer must not stall detection.
func (nc *derpWSConn) timedOut(interval, timeout time.Duration, ping chan<- struct{}) bool {
	lastPing := time.Now()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-nc.ctx.Done():
			return false
		case <-nc.activated:
		case <-timer.C:
		}
		nc.watch.mu.Lock()
		now := time.Now()
		active := now.Before(nc.watch.activeUntil)
		due := active && nc.watch.due()
		read, pending := nc.watch.lastRead, nc.watch.pending
		nc.watch.mu.Unlock()
		if timeout > 0 && now.Sub(read) >= timeout {
			return true
		}
		if timeout > 0 && !pending.IsZero() && now.Sub(pending) >= activeTimeout {
			// On resume the timer can run before a reader with a buffered pong.
			// Give that reader a scheduling turn and revalidate the same probe.
			time.Sleep(readerGrace)
			nc.watch.mu.Lock()
			expired := nc.watch.pending == pending
			if expired {
				nc.watch.pending = time.Time{}
			}
			nc.watch.mu.Unlock()
			if expired && nc.ctx.Err() == nil && nc.quota.allowEarlyClose(nc.regionID, time.Now()) {
				return true
			}
			pending = time.Time{}
		}
		period := interval
		if active || !pending.IsZero() {
			period = min(period, activeInterval)
		}
		if due {
			period = min(period, time.Second)
		}
		if now.Sub(lastPing) >= period {
			select {
			case ping <- struct{}{}:
			default:
			}
			lastPing = now
		}
		wait := period - now.Sub(lastPing)
		if timeout > 0 {
			wait = min(wait, timeout-now.Sub(read))
			if !pending.IsZero() {
				wait = min(wait, activeTimeout-now.Sub(pending))
			}
		}
		timer.Reset(wait)
	}
}

func (nc *derpWSConn) maybeNotifyQuotaShed(err error) {
	if err == nil {
		return
	}
	if websocket.CloseStatus(err) == WSCloseQuotaShed && nc.shedNotified.CompareAndSwap(false, true) {
		nc.quota.refuse(nc.regionID, 15*time.Minute)
		notifyQuotaShed(nc.regionID, 0)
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
				// Consume bounded zero-wake Edge TEXT keepalive replies ("pong").
				var buf [64]byte
				n, _ := io.ReadFull(io.LimitReader(r, int64(len(buf))), buf[:])
				_, _ = io.Copy(io.Discard, io.LimitReader(r, 1024))
				cancel()
				if string(buf[:n]) == "pong" {
					nc.pong()
					if fn, ok := HookWebSocketKeepalivePong.GetOk(); ok && fn != nil {
						fn(nc.regionID)
					}
					// Only synthesize DERP FrameKeepAlive after the initial binary
					// handshake frame has been seen, and stream via bytes.Reader so
					// even callers with len(p) < 5 never corrupt frame boundaries.
					if nc.seenBinary {
						nc.reader = bytes.NewReader(synthFrameKeepAlive)
						nc.readerCancel = nil
					}
				}
				if nc.reader == nil {
					continue
				}
			} else {
				nc.seenBinary = true
				nc.reader = r
				nc.readerCancel = cancel
			}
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
	if err == nil {
		nc.wrotePayload(len(p))
	}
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
