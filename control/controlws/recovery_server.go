// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/tailscale/net/tsaddr"
	"golang.org/x/net/netutil"
	"golang.org/x/time/rate"
)

const recoveryTimeout = 5 * time.Second

func deviceAt(p *SecurityProjection, ip netip.Addr) string {
	if p == nil || !tsaddr.IsTailscaleIP(ip) {
		return ""
	}
	var id string
	for _, d := range p.Devices {
		for _, addr := range []string{d.IPv4, d.IPv6} {
			if v, err := netip.ParseAddr(addr); err == nil && v == ip {
				if id != "" {
					return ""
				}
				id = d.StableID
			}
		}
	}
	if activeDevice(p, id) == nil {
		return ""
	}
	return id
}

func (c *ControlClient) canServe(addr netip.AddrPort, now time.Time) bool {
	rc := c.cfg.Recovery
	if rc == nil || !c.usable() || rc.Port == 0 || addr.Port() != rc.Port {
		return false
	}
	_, self := c.cfg.Edge.Credentials()
	return self.StableID == rc.HawkID && deviceAt(c.cfg.Verifier.ActiveProjection(), addr.Addr()) == rc.HawkID &&
		c.cfg.Verifier.LkgStatus(uint64(now.UnixMilli()), now) == LkgActive
}

// Limit idle connections before parsing any HTTP. The outer listener
// bounds the total and the size of this map, including unknown sources.
type sourceListener struct {
	net.Listener
	mu     sync.Mutex
	active map[netip.Addr]int
}

type sourceConn struct {
	net.Conn
	release func()
}

func (c *sourceConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func (l *sourceListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			conn.Close()
			continue
		}
		ip := remote.Addr().Unmap().WithZone("")
		l.mu.Lock()
		if l.active[ip] >= 2 {
			l.mu.Unlock()
			conn.Close()
			continue
		}
		l.active[ip]++
		l.mu.Unlock()
		return &sourceConn{conn, sync.OnceFunc(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.active[ip]--
			if l.active[ip] == 0 {
				delete(l.active, ip)
			}
		})}, nil
	}
}

// ServeRecovery takes ownership of ln, an exact-IP tailnet listener supplied
// by Hawk's tsnet.Server. It blocks until the listener closes or service stops.
func (c *ControlClient) ServeRecovery(ln net.Listener) error {
	if ln == nil {
		return errors.New("controlws: missing recovery listener")
	}
	addr, err := netip.ParseAddrPort(ln.Addr().String())
	c.applyMu.Lock()
	if err != nil || !c.canServe(addr, c.now()) || c.delivery.server.Load() != nil {
		c.applyMu.Unlock()
		ln.Close()
		return ErrRecoveryDisabled
	}
	h := &recoveryHandler{c: c, local: addr, byPeer: make(map[string]requestWindow)}
	s := &http.Server{Handler: h, ReadHeaderTimeout: time.Second, ReadTimeout: recoveryTimeout, WriteTimeout: recoveryTimeout,
		MaxHeaderBytes: 8 << 10, DisableGeneralOptionsHandler: true}
	s.SetKeepAlivesEnabled(false)
	c.delivery.server.Store(s)
	c.delivery.local = addr
	c.checkListenerLocked()
	c.applyMu.Unlock()
	stop := context.AfterFunc(c.ctx, func() { s.Close() })
	sources := &sourceListener{Listener: ln, active: make(map[netip.Addr]int)}
	err = s.Serve(netutil.LimitListener(sources, 8))
	stop()
	s.Close()
	c.applyMu.Lock()
	c.delivery.server.Store(nil)
	c.applyMu.Unlock()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (c *ControlClient) checkListenerLocked() {
	d := c.delivery
	if d != nil {
		if s := d.server.Load(); s != nil && !c.canServe(d.local, c.now()) {
			s.Close()
		}
	}
}

type requestWindow struct {
	start time.Time
	count int
}

func (w *requestWindow) allow(now time.Time, duration time.Duration, n int) bool {
	if w.start.IsZero() || now.Sub(w.start) >= duration {
		*w = requestWindow{start: now}
	}
	if w.count >= n {
		return false
	}
	w.count++
	return true
}

type recoveryHandler struct {
	c     *ControlClient
	local netip.AddrPort
	// Protected by c.applyMu. Only authenticated projection members get entries.
	global *rate.Limiter
	byPeer map[string]requestWindow
}

func (h *recoveryHandler) authorize(remote netip.Addr, charge bool) (string, int) {
	c := h.c
	now := c.now()
	if !c.canServe(h.local, now) {
		return "", http.StatusForbidden
	}
	id := deviceAt(c.cfg.Verifier.ActiveProjection(), remote)
	if id == "" || id == c.cfg.Recovery.HawkID {
		return "", http.StatusForbidden
	}
	c.mu.Lock()
	peer := c.verifiedPeers[id]
	c.mu.Unlock()
	if peer == nil || peer.expiresAtMs <= uint64(now.UnixMilli()) {
		return "", http.StatusForbidden
	}
	if charge {
		w := h.byPeer[id]
		// Keep the sustained 20 requests/s limit, with room for a
		// synchronized three-request poll from all 50 devices.
		if h.global == nil {
			h.global = rate.NewLimiter(20, 50*3)
		}
		if !w.allow(now, time.Minute, 12) || !h.global.AllowN(now, 1) {
			return "", http.StatusTooManyRequests
		}
		h.byPeer[id] = w
	}
	return id, 0
}

func (h *recoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	c := h.c
	c.applyMu.Lock()
	id, status := h.authorize(remote.Addr(), true)
	c.applyMu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if r.Header.Get("Content-Encoding") != "" || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var data []byte
	switch {
	case r.Method == "GET" && (r.URL.Path == "/bundle" || r.URL.Path == "/runtime_snapshot"):
		if r.ContentLength != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	case r.Method == "POST" && r.URL.Path == "/runtime_update":
		data, err = readBounded(r.Body, maxUpload)
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// Never hold the commit lock across network I/O. Recheck after the read
	// in case the peer was revoked or its address was reassigned.
	c.applyMu.Lock()
	out, status := h.respond(remote.Addr(), id, r.URL.Path, data)
	c.applyMu.Unlock()
	if len(out) > 0 {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if len(out) > 0 {
		_, _ = w.Write(out)
	}
}

func (h *recoveryHandler) respond(remote netip.Addr, id, path string, raw []byte) ([]byte, int) {
	c := h.c
	if current, status := h.authorize(remote, false); status != 0 || current != id {
		return nil, http.StatusForbidden
	}
	var out []byte
	var err error
	switch path {
	case "/bundle":
		b, _ := c.cfg.Verifier.signedState()
		if b.Delegation == nil || b.Projection == nil {
			return nil, http.StatusNoContent
		}
		out, err = encodeRecovery(b)
	case "/runtime_snapshot":
		out, err = c.runtimeSnapshot(id, c.now())
	case "/runtime_update":
		msg, e := parseDelivery(raw)
		if e != nil || msg.Type != "runtime_update" || msg.Runtime.StableID != id {
			return nil, http.StatusBadRequest
		}
		if e := c.applyRuntimes([]*NodeRuntime{msg.Runtime}, c.now(), runtimeUpload); e != nil {
			return nil, http.StatusBadRequest
		}
		return nil, http.StatusNoContent
	}
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	return out, http.StatusOK
}

func (c *ControlClient) runtimeSnapshot(exclude string, now time.Time) ([]byte, error) {
	self, err := c.ownRuntime(now)
	if err != nil {
		return nil, err
	}
	rts := []*NodeRuntime{self}
	c.mu.Lock()
	for id, p := range c.verifiedPeers {
		if id != exclude && p.expiresAtMs > uint64(now.UnixMilli()) {
			rts = append(rts, &NodeRuntime{StableID: id, Endpoints: []string{}, EphemeralKeyCert: p.runtime.EphemeralKeyCert})
		}
	}
	c.mu.Unlock()
	return encodeRecovery(controlServerMsg{Type: "runtime_snapshot", Runtimes: rts})
}
