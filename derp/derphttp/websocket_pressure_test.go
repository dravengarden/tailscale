// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

// Use the real WebSocket codec over an in-memory link so synctest can
// advance both link and watchdog time without an external network.
type relayUpgrade struct {
	*httptest.ResponseRecorder
	server net.Conn
	client net.Conn
	ws     *websocket.Conn
}

func (p *relayUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return p.server, bufio.NewReadWriter(bufio.NewReader(p.server), bufio.NewWriter(p.server)), nil
}

func (p *relayUpgrade) RoundTrip(r *http.Request) (*http.Response, error) {
	r.ProtoMajor, r.ProtoMinor = 1, 1
	var err error
	p.ws, err = websocket.Accept(p, r, nil)
	if err != nil {
		return nil, err
	}
	resp := p.Result()
	resp.Body = p.client
	return resp, nil
}

// Writes finish when queued locally. At 1 Mbit/s a
// 4 MiB upload holds a subsequent ping for over 33 seconds.
type bufferedUplink struct {
	net.Conn
	rate  int // bytes per second
	stall func() time.Duration
	queue chan []byte
	done  chan struct{}
}

func (u *bufferedUplink) Write(b []byte) (int, error) {
	select {
	case u.queue <- append([]byte(nil), b...):
		return len(b), nil
	case <-u.done:
		return 0, net.ErrClosed
	}
}

func (u *bufferedUplink) drain() {
	for {
		select {
		case <-u.done:
			return
		case b := <-u.queue:
			delay := time.Duration(len(b)) * time.Second / time.Duration(u.rate)
			if u.stall != nil {
				delay += u.stall()
			}
			select {
			case <-u.done:
				return
			case <-time.After(delay):
			}
			if _, err := u.Conn.Write(b); err != nil {
				return
			}
		}
	}
}

// Hold already delivered bytes until the reader is scheduled again.
type suspendedReader struct {
	net.Conn
	resume <-chan struct{}
}

func (s suspendedReader) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		<-s.resume
	}
	return n, err
}

func pressureSocket(t *testing.T, wrap func(net.Conn) net.Conn) (*derpWSConn, *websocket.Conn) {
	t.Helper()
	a, b := net.Pipe()
	if wrap != nil {
		b = wrap(b)
	}
	watch := new(relayWatch)
	p := &relayUpgrade{ResponseRecorder: httptest.NewRecorder(), server: a, client: b}
	ws, _, err := websocket.Dial(t.Context(), "ws://relay.test/", &websocket.DialOptions{HTTPClient: &http.Client{Transport: relayTransport{p, watch}}})
	if err != nil {
		t.Fatal(err)
	}
	p.ws.SetReadLimit(128 << 10)
	c := new(RelayQuota).newDerpWSConn(ws, 1, "pipe", DefaultWSKeepaliveInterval, DefaultWSKeepaliveTimeout, watch)
	t.Cleanup(func() { p.ws.CloseNow(); c.Close() })
	synctest.Wait()
	return c, p.ws
}

func servePings(ctx context.Context, s *websocket.Conn, replyFor time.Duration) *atomic.Int32 {
	answers := new(atomic.Int32)
	until := time.Now().Add(replyFor)
	go func() {
		for {
			typ, data, err := s.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageText && string(data) == "ping" && time.Now().Before(until) {
				answers.Add(1)
				if s.Write(ctx, websocket.MessageText, []byte("pong")) != nil {
					return
				}
			}
		}
	}()
	return answers
}

func checkLink(t *testing.T, c *derpWSConn, up bool) {
	t.Helper()
	synctest.Wait()
	if (c.ctx.Err() == nil) != up {
		t.Fatalf("wanted connected=%t at %v", up, time.Now())
	}
}

func TestRelayBufferedUpload(t *testing.T) {
	for _, mode := range []string{"live", "live-with-inbound", "dead"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				done := make(chan struct{})
				defer close(done)
				c, s := pressureSocket(t, func(b net.Conn) net.Conn {
					u := &bufferedUplink{Conn: b, rate: 125000, queue: make(chan []byte, 4096), done: done}
					go u.drain()
					return u
				})
				go io.Copy(io.Discard, c)
				var replyFor time.Duration
				if mode != "dead" {
					replyFor = 40 * time.Second
				}
				answered := servePings(t.Context(), s, replyFor)
				payload := make([]byte, 64<<10)
				for range 64 {
					c.NoteRelayPacket(payload)
					if _, err := c.Write(payload); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "live-with-inbound" {
					time.Sleep(100 * time.Millisecond)
					if err := s.Write(t.Context(), websocket.MessageBinary, []byte("unrelated")); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(30 * time.Second)
				checkLink(t, c, true)
				if answered.Load() != 0 {
					t.Fatal("ping overtook upload")
				}
				time.Sleep(10 * time.Second)
				checkLink(t, c, true)
				if mode == "dead" {
					time.Sleep(49 * time.Second)
					checkLink(t, c, true)
					time.Sleep(2 * time.Second)
					checkLink(t, c, false)
					return
				}
				if answered.Load() == 0 {
					t.Fatal("server never answered")
				}
				// Stop answering after the upload drains. A real reply must
				// have restored the early deadline without a new connection.
				time.Sleep(25 * time.Second)
				checkLink(t, c, false)
			})
		})
	}
}

func TestRelayBlockedConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pressureSocket(t, nil)
		answered := servePings(t.Context(), s, 2*time.Minute)
		go s.Write(t.Context(), websocket.MessageBinary, []byte("packet"))
		if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
			t.Fatal(err)
		}
		c.NoteRelayPacket([]byte("packet"))
		// The caller owns the packet and does not request another for a minute.
		time.Sleep(time.Minute)
		checkLink(t, c, true)
		if answered.Load() == 0 {
			t.Fatal("no queued reply")
		}
		go io.Copy(io.Discard, c)
		time.Sleep(35 * time.Second)
		checkLink(t, c, true)
	})
}

func TestRelayResumeWithUnreadPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		frozen, resume := context.WithCancel(t.Context())
		defer resume()
		c, s := pressureSocket(t, func(b net.Conn) net.Conn { return suspendedReader{b, frozen.Done()} })
		stop := context.AfterFunc(c.ctx, resume)
		defer stop()
		answered := servePings(t.Context(), s, 2*time.Minute)
		go io.Copy(io.Discard, c)
		c.NoteRelayPacket([]byte("payload"))
		// Reproduce the worst resume order: the first expired timer gets
		// scheduled before the reader holding an already delivered pong.
		time.Sleep(activeInterval + activeTimeout)
		synctest.Wait()
		resume()
		if answered.Load() == 0 {
			t.Fatal("no queued reply")
		}
		time.Sleep(20 * time.Second)
		checkLink(t, c, true)
	})
}

func TestRelayPipeSilence(t *testing.T) {
	for _, mode := range []string{"interactive", "receive-only", "idle"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := pressureSocket(t, nil)
				servePings(t.Context(), s, 0)
				go io.Copy(io.Discard, c)
				if mode == "idle" {
					time.Sleep(89 * time.Second)
					checkLink(t, c, true)
					time.Sleep(2 * time.Second)
					checkLink(t, c, false)
					return
				}
				msg := []byte("small packet")
				if mode == "receive-only" {
					if err := s.Write(t.Context(), websocket.MessageBinary, msg); err != nil {
						t.Fatal(err)
					}
					c.NoteRelayPacket(msg)
				}
				for range 22 {
					if mode == "interactive" {
						c.NoteRelayPacket(msg)
						if _, err := c.Write(msg); err != nil {
							t.Fatal(err)
						}
					}
					time.Sleep(time.Second)
				}
				checkLink(t, c, true)
				time.Sleep(2 * time.Second)
				checkLink(t, c, false)
			})
		})
	}
}

func TestRelayDelayedPingWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pressureSocket(t, nil)
		c.NoteRelayPacket([]byte("payload"))
		go io.Copy(io.Discard, c)
		// The unbuffered link cannot complete any writes for 27 seconds.
		time.Sleep(27 * time.Second)
		checkLink(t, c, true)
		servePings(t.Context(), s, 0)
		time.Sleep(14 * time.Second)
		checkLink(t, c, true)
		time.Sleep(2 * time.Second)
		checkLink(t, c, false)
	})
}
