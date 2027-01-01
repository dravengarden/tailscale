// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

func streamLink(t *testing.T, rate int, stall func() time.Duration) (*derpWSConn, *websocket.Conn) {
	c, s := pressureSocket(t, func(b net.Conn) net.Conn {
		u := &bufferedUplink{Conn: b, rate: rate, queue: make(chan []byte, 4096), done: make(chan struct{}), stall: stall}
		t.Cleanup(func() { close(u.done) })
		go u.drain()
		return u
	})
	go io.Copy(io.Discard, c)
	return c, s
}

func sendPayload(t *testing.T, c *derpWSConn, b []byte) {
	t.Helper()
	c.NoteRelayPacket(b)
	if _, err := c.Write(b); err != nil && c.ctx.Err() == nil {
		t.Fatal(err)
	}
}

func TestRelayOneWay(t *testing.T) {
	for _, rate := range []int{0, 16000, 125000} {
		for _, kb := range []int{2, 6, 10, 50} {
			t.Run(fmt.Sprintf("uplink%d/stream%d", rate, kb), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := streamLink(t, max(rate, 16000), nil)
					var reply time.Duration
					if rate != 0 {
						reply = 2 * time.Minute
					}
					servePings(t.Context(), s, reply)
					buf := make([]byte, kb*100)
					start := time.Now()
					closed := make(chan time.Duration, 1)
					stop := context.AfterFunc(c.ctx, func() { closed <- time.Since(start) })
					defer stop()
					for range 1000 {
						if c.ctx.Err() != nil {
							break
						}
						sendPayload(t, c, buf)
						time.Sleep(100 * time.Millisecond)
					}
					if rate == 0 {
						checkLink(t, c, false)
						elapsed := <-closed
						t.Logf("%d kB/s detected after %v", kb, elapsed)
						if elapsed > 24*time.Second || elapsed < 15*time.Second {
							t.Fatal("outside active timeout window")
						}
					} else {
						checkLink(t, c, true)
					}
				})
			})
		}
	}
}

// Split one binary WebSocket frame after the first 700 payload bytes.
// Leave its tail outstanding or let it arrive in seven slow pieces.
type splitBody struct {
	net.Conn
	left int
	slow bool
	done <-chan struct{}
}

func (b *splitBody) Read(p []byte) (int, error) {
	if b.left > 0 {
		n, err := b.Conn.Read(p[:min(len(p), b.left)])
		b.left -= n
		return n, err
	}
	if !b.slow {
		<-b.done
		return 0, net.ErrClosed
	}
	select {
	case <-b.done:
		return 0, net.ErrClosed
	case <-time.After(4 * time.Second):
	}
	return b.Conn.Read(p[:min(len(p), 100)])
}

func TestRelayPartialBody(t *testing.T) {
	for _, mode := range []string{"silent", "slow"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, release := context.WithCancel(t.Context())
				defer release()
				c, s := pressureSocket(t, func(b net.Conn) net.Conn {
					return &splitBody{b, 4 + 700, mode == "slow", ctx.Done()}
				})
				stop := context.AfterFunc(c.ctx, release)
				defer stop()
				servePings(t.Context(), s, time.Minute)
				c.NoteRelayPacket([]byte("request"))
				go s.Write(t.Context(), websocket.MessageBinary, make([]byte, 1400))
				read := make(chan error, 1)
				go func() { _, err := io.ReadFull(c, make([]byte, 1400)); read <- err }()
				time.Sleep(24 * time.Second)
				checkLink(t, c, mode == "slow")
				if mode == "slow" {
					if err := <-read; err != nil {
						t.Fatal(err)
					}
					checkLink(t, c, true)
				}
			})
		})
	}
}

func TestRelayBulk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := streamLink(t, 1000000, nil)
		count := servePings(t.Context(), s, 11*time.Minute)
		buf := make([]byte, 16000)
		for range 6000 {
			sendPayload(t, c, buf)
			if err := s.Write(t.Context(), websocket.MessageBinary, buf); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		checkLink(t, c, true)
		time.Sleep(100 * time.Millisecond) // Let the last ping drain.
		t.Logf("ten minutes, %d pings", count.Load())
		if count.Load() < 74 || count.Load() > 76 {
			t.Fatal("unbounded or missing pings")
		}
	})
}

func TestRelayRandomLink(t *testing.T) {
	for seed := range 32 {
		synctest.Test(t, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(1, uint64(seed)))
			rate := 16000 + rng.IntN(109001)
			rtt := time.Duration(50+rng.IntN(701)) * time.Millisecond
			// One stall in the middle of a burst. Keep the wire FIFO ordered.
			stall := time.Duration(rng.IntN(10001)) * time.Millisecond
			stallAt := time.Now().Add(time.Duration(1+rng.IntN(25)) * time.Second)
			var dead atomic.Bool
			c, s := streamLink(t, rate, func() time.Duration {
				if dead.Load() {
					return 2 * time.Minute // Block protocol pings too.
				}
				if time.Now().Before(stallAt) {
					return 0
				}
				d := stall
				stall = 0
				return d
			})
			go func() {
				for {
					typ, _, err := s.Read(t.Context())
					if err != nil {
						return
					}
					if typ == websocket.MessageText {
						time.AfterFunc(rtt, func() {
							if !dead.Load() {
								s.Write(t.Context(), websocket.MessageText, []byte("pong"))
							}
						})
					}
				}
			}()
			buf := make([]byte, 32000)
			for second := range 60 {
				if second == 0 || rng.IntN(5) == 0 {
					for range 1 + rng.IntN(8) {
						sendPayload(t, c, buf[:1+rng.IntN(len(buf))])
					}
				}
				if rng.IntN(4) == 0 {
					if err := s.Write(t.Context(), websocket.MessageBinary, []byte("incoming")); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(time.Second)
				checkLink(t, c, true)
			}
			dead.Store(true)
			sendPayload(t, c, []byte("last"))
			time.Sleep(90 * time.Second)
			checkLink(t, c, false)
		})
	}
}

// The second reply may confirm only the first snapshot when the first
// reply is missing. Neither other input nor a stray pong grants credit.
func TestRelayPongOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pressureSocket(t, nil)
		go io.Copy(io.Discard, c)
		go func() {
			dropped := false
			for {
				typ, _, err := s.Read(t.Context())
				if err != nil {
					return
				}
				if typ != websocket.MessageText {
					continue
				}
				if !dropped {
					dropped = true
					continue
				}
				if s.Write(t.Context(), websocket.MessageText, []byte("pong")) != nil {
					return
				}
			}
		}()
		expect := func(acked uint64, n int) {
			t.Helper()
			synctest.Wait()
			c.watch.mu.Lock()
			defer c.watch.mu.Unlock()
			if c.watch.acked != acked || len(c.watch.marks) != n {
				t.Fatalf("credit %d, queued %d; want %d, %d", c.watch.acked, len(c.watch.marks), acked, n)
			}
		}
		sendPayload(t, c, make([]byte, 100))
		if err := s.Write(t.Context(), websocket.MessageText, []byte("pong")); err != nil {
			t.Fatal(err)
		}
		expect(0, 0)
		time.Sleep(9 * time.Second)
		expect(0, 1)
		sendPayload(t, c, make([]byte, 200))
		if err := s.Write(t.Context(), websocket.MessageBinary, []byte("data")); err != nil {
			t.Fatal(err)
		}
		expect(0, 1)
		time.Sleep(8 * time.Second)
		expect(100, 1)
		for range 10 {
			sendPayload(t, c, []byte("x"))
			time.Sleep(9 * time.Second)
		}
		expect(309, 1)
		checkLink(t, c, true)
	})
}

// A lost text pong must not introduce a shorter write timeout on later pings.
func TestRelayStalledWriteAfterLostPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pressureSocket(t, nil)
		start := time.Now()
		closed := make(chan time.Duration, 1)
		go func() {
			io.Copy(io.Discard, c)
			closed <- time.Since(start)
		}()
		c.NoteRelayPacket([]byte("payload"))
		for i := 1; i <= 12; i++ {
			typ, data, err := s.Read(t.Context())
			if err != nil || typ != websocket.MessageText || string(data) != "ping" {
				t.Fatalf("ping %d: %v %q %v", i, typ, data, err)
			}
			if i == 1 {
				continue
			}
			c.NoteRelayPacket([]byte("payload"))
			if err := s.Write(t.Context(), websocket.MessageText, []byte("pong")); err != nil {
				t.Fatal(err)
			}
		}
		// Stop draining the unbuffered pipe from t=103 through t=113.
		time.Sleep(time.Until(start.Add(103 * time.Second)))
		select {
		case elapsed := <-closed:
			t.Fatalf("socket closed during write stall at %v", elapsed)
		case <-time.After(10 * time.Second):
		}
		answers := servePings(t.Context(), s, time.Minute)
		checkLink(t, c, true)
		if answers.Load() == 0 {
			t.Fatal("no ping delivered after write stall")
		}
	})
}
