// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package derphttp

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/tailscale/derp"
	"github.com/sagernet/tailscale/disco"
	"github.com/sagernet/tailscale/types/key"
)

// Exercise the production timer loop under a virtual clock. No socket or
// scheduler sleeps are needed to drive a full idle timeout.
func watchRelay(ctx context.Context, q *RelayQuota, id int) (*derpWSConn, <-chan struct{}, <-chan bool) {
	ctx, cancel := context.WithCancel(ctx)
	c := &derpWSConn{watch: new(relayWatch), ctx: ctx, cancel: cancel, regionID: id, quota: q, activated: make(chan struct{}, 1)}
	c.watch.endRead(true)
	c.watch.startRead()
	pings := make(chan struct{}, 32)
	done := make(chan bool, 1)
	requests := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-requests:
				c.watch.wrotePing(time.Now())
				pings <- struct{}{}
			}
		}
	}()
	go func() { done <- c.timedOut(DefaultWSKeepaliveInterval, DefaultWSKeepaliveTimeout, requests) }()
	synctest.Wait()
	return c, pings, done
}

func TestActiveRelaySilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q RelayQuota
		a, _, ad := watchRelay(t.Context(), &q, 1)
		b, _, bd := watchRelay(t.Context(), &q, 2)
		// Drive both directions through the DERP codec rather than calling
		// the activity hook directly. Only the second relay receives a packet.
		peer := key.NewNode().Public()
		client := func(conn *derpWSConn, input io.Reader) *derp.Client {
			brw := bufio.NewReadWriter(bufio.NewReader(input), bufio.NewWriter(io.Discard))
			dc, err := derp.NewClient(key.NewNode(), conn, brw, t.Logf, derp.ServerPublicKey(peer))
			if err != nil {
				t.Fatal(err)
			}
			return dc
		}
		var input bytes.Buffer
		if err := derp.WriteFrame(bufio.NewWriter(&input), derp.FrameRecvPacket, append(peer.AppendTo(nil), []byte("payload")...)); err != nil {
			t.Fatal(err)
		}
		if err := client(a, bytes.NewReader(nil)).Send(peer, []byte("payload")); err != nil {
			t.Fatal(err)
		}
		if _, err := client(b, &input).Recv(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(22 * time.Second)
		synctest.Wait()
		if len(ad)+len(bd) != 0 {
			t.Fatal("early timeout")
		}
		time.Sleep(time.Second + readerGrace)
		synctest.Wait()
		if len(ad) != 1 || len(bd) != 1 || !<-ad || !<-bd {
			t.Fatal("expected independent timeouts")
		}
		q.refuse(1, 2*time.Minute)
		if q.allowEarlyClose(1, time.Now()) || !q.Blocked(1) {
			t.Fatal("close limit or retry deadline lost")
		}
		c, _, cd := watchRelay(t.Context(), &q, 2)
		defer c.cancel()
		c.NoteRelayPacket([]byte("payload"))
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if len(cd) != 0 {
			t.Fatal("second early close within a minute")
		}
	})
}

func TestRelayIdleAndWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, pings, done := watchRelay(t.Context(), new(RelayQuota), 1)
		for range 44 {
			c.NoteRelayPacket(append([]byte(disco.Magic), make([]byte, 100)...))
			c.NoteRelayPacket(append([]byte{4}, make([]byte, 31)...))
			c.NoteRelayPacket(append([]byte{1}, make([]byte, 147)...))
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if len(pings) != 0 {
			t.Fatal("background traffic activated the relay")
		}
		time.Sleep(45 * time.Second)
		synctest.Wait()
		if len(pings) != 1 || len(done) != 0 {
			t.Fatal("idle cadence changed")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(done) != 1 || !<-done {
			t.Fatal("idle timeout missing")
		}

		c, pings, done = watchRelay(t.Context(), new(RelayQuota), 1)
		defer c.cancel()
		c.NoteRelayPacket([]byte("payload"))
		for range 7 {
			time.Sleep(activeInterval)
			synctest.Wait()
			if len(pings) != 1 {
				t.Fatal("missing active ping")
			}
			<-pings
			c.watch.endRead(true)
			c.watch.startRead()
		}
		time.Sleep(44 * time.Second)
		synctest.Wait()
		if len(pings) != 0 {
			t.Fatal("pongs kept relay active")
		}
		c.NoteRelayPacket([]byte("payload"))
		synctest.Wait()
		if len(pings) != 1 {
			t.Fatal("traffic did not wake relay")
		}
		c.cancel()
		synctest.Wait()
		if <-done {
			t.Fatal("sleep counted as timeout")
		}
	})
}

func TestActiveRelaySlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, pings, done := watchRelay(t.Context(), new(RelayQuota), 1)
		defer c.cancel()
		// Every twentieth reply is lost. A subsequent ping is still answered.
		for i := range 100 {
			c.NoteRelayPacket([]byte("payload"))
			select {
			case <-done:
				t.Fatal("closed a moving connection")
			case <-pings:
			}
			if i%20 == 0 {
				continue
			}
			delay := 650 * time.Millisecond
			if i%20 == 4 {
				delay += 10 * time.Second
			}
			if i%20 == 7 {
				delay = 14335 * time.Millisecond
			}
			if i%20 == 9 {
				delay += 3 * time.Second
			}
			time.AfterFunc(delay, func() { c.watch.endRead(true); c.watch.startRead() })
		}
		// A stream of binary frames alone must also satisfy the watchdog.
		for range 120 {
			c.watch.endRead(true)
			c.watch.startRead()
			c.NoteRelayPacket([]byte("payload"))
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("binary frames ignored")
		}
	})
}
