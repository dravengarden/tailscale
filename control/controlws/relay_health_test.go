// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/util/eventbus"
)

func attachHealth(t *testing.T, c *ControlClient) *health.Tracker {
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	c.opts.HealthTracker = health.NewTracker(bus)
	t.Cleanup(c.Shutdown)
	return c.opts.HealthTracker
}

func TestHomeUpdateAndHealth(t *testing.T) {
	f := newCacheFixture(t)
	c := f.client(t)
	tracker := attachHealth(t, c)
	c.endpointDebounce = time.Hour
	projection := encoded(t, authorityMessage(t, f))
	updates := make(chan *NodeRuntime, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/edge/challenge" {
			json.NewEncoder(w).Encode(ChallengeToken{Body: ChallengeBody{Version: 1, HostOrigin: r.Host}})
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		if ws.Write(ctx, websocket.MessageText, projection) != nil {
			return
		}
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var msg controlServerMsg
			if json.Unmarshal(data, &msg) == nil && msg.Type == "runtime_update" {
				updates <- msg.Runtime
			}
		}
	}))
	defer srv.Close()
	f.edge.BaseURL = srv.URL
	c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 17})
	c.Start()
	defer c.Shutdown()
	wait := func(home uint16) *NodeRuntime {
		t.Helper()
		select {
		case rt := <-updates:
			if rt.HomeDERP != home {
				t.Fatalf("home %d want %d", rt.HomeDERP, home)
			}
			return rt
		case <-time.After(2 * time.Second):
			t.Fatal("home update stuck behind endpoint debounce")
			return nil
		}
	}
	wait(17)
	deadline := time.Now().Add(2 * time.Second)
	for !c.Connected() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !tracker.GetInPollNetMap() || !c.Connected() {
		t.Error("working session missing from health")
	}
	c.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: 901})
	rt := wait(901)
	// Forward the exact runtime to a peer and check its resulting DERP route.
	peer := newCacheFixture(t)
	d := f.proj.Devices[1]
	cert := DeviceCert{Version: 1, StableID: d.StableID, Generation: d.Generation, AuthEpoch: d.AuthEpoch,
		MachineKeyHex: d.MachineKeyHex, IssuedAtMs: f.now, ExpiresAtMs: f.now + 3600000}
	env, err := SignEnvelope(cert, DomainDeviceCert, "authority", f.auth)
	if err != nil {
		t.Fatal(err)
	}
	peer.edge = &EdgeClient{MachinePriv: f.peer, DeviceCert: env, ParsedCert: &cert}
	peer.auth, peer.root, peer.proj = f.auth, f.root, f.proj
	other := peer.client(t)
	deliver(t, other, authorityMessage(t, peer))
	deliver(t, other, controlServerMsg{Type: "runtime_update", Runtime: rt})
	if nm := other.LastNetMap(); len(nm.Peers) != 1 || nm.Peers[0].HomeDERP() != 901 {
		t.Fatal("peer missed new home")
	}
	c.SetPaused(true)
	if tracker.GetInPollNetMap() || c.Connected() {
		t.Fatal("paused session still live")
	}
	c.SetPaused(false)
	wait(901)
	for deadline := time.Now().Add(2 * time.Second); !c.Connected() && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if !tracker.GetInPollNetMap() {
		t.Fatal("reconnect missing")
	}
	c.Shutdown()
	if tracker.GetInPollNetMap() {
		t.Fatal("closed session still live")
	}
}
