// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type inboundListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *inboundListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("100.64.10.1:8723"))
}
func (l *inboundListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ch:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *inboundListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

type inboundConn struct {
	net.Conn
	addr net.Addr
}

func (c *inboundConn) RemoteAddr() net.Addr { return c.addr }

func TestHawkConnectionLimits(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", Port: 8723})
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	ln := &inboundListener{ch: make(chan net.Conn), done: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- c.ServeRecovery(ln) }()
	defer func() {
		c.SetPaused(true)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dial := func(from string) net.Conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		select {
		case ln.ch <- &inboundConn{a, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(from))}:
		case <-time.After(2 * time.Second):
			t.Fatal("listener saturated")
		}
		return b
	}
	first := dial("100.64.10.3:1")
	dial("100.64.10.3:2")
	third := dial("100.64.10.3:3")
	third.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := third.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("third idle connection not rejected: %v", err)
	}
	other := dial("100.64.10.2:4")
	other.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(other, "GET /bundle HTTP/1.0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(other); err != nil || !bytes.Contains(b, []byte("204 No Content")) {
		t.Fatalf("other peer blocked: %s %v", b, err)
	}
	first.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("idle header timeout: %v", err)
	}
}
