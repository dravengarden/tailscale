// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/tailscale/types/key"
)

func testRuntime(t *testing.T, f *cacheFixture, id string, seq, issued, ttl uint64) *NodeRuntime {
	t.Helper()
	env, err := SignEphemeralKeyCert(f.peer, id, id, 1, key.NewNode().Public(), key.NewDisco().Public(), seq, issued, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return &NodeRuntime{StableID: id, EphemeralKeyCert: env}
}

func TestPollSkipsUnusablePeer(t *testing.T) {
	for _, issue := range []string{"future", "expired", "older", "revoked", "inactive", "absent", "self", "duplicate", "nil", "missing cert", "malformed cert"} {
		t.Run(issue, func(t *testing.T) {
			f := newCacheFixture(t)
			other := f.proj.Devices[1]
			other.StableID, other.IPv4 = "other", "100.64.10.3"
			if issue != "absent" {
				f.proj.Devices = append(f.proj.Devices, other)
			}
			if issue == "revoked" {
				f.proj.RevokedStableIDs = []string{"other"}
			}
			if issue == "inactive" {
				f.proj.MinAuthEpochs["other"] = 2
			}
			c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
			c.delivery.now = func() time.Time { return time.UnixMilli(int64(f.now)) }
			deliver(t, c, authorityMessage(t, f))
			deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
			good := testRuntime(t, f, "peer", 2, f.now, 0)
			bad := testRuntime(t, f, "other", 1, f.now, 0)
			fatal := false
			switch issue {
			case "future":
				bad = testRuntime(t, f, "other", 1, f.now+EphemeralKeySkewMs+1, 0)
			case "expired":
				bad = testRuntime(t, f, "other", 1, f.now-5000, 5000)
			case "older":
				deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: testRuntime(t, f, "other", 3, f.now, 0)})
			case "self":
				bad.StableID = "self"
				fatal = true
			case "duplicate":
				bad = good
				fatal = true
			case "nil":
				bad = nil
				fatal = true
			case "missing cert":
				bad.EphemeralKeyCert = nil
				fatal = true
			case "malformed cert":
				bad.EphemeralKeyCert.Payload = []byte(`{"unknown":1}`)
				fatal = true
			}
			raw := encoded(t, controlServerMsg{Type: "runtime_snapshot", Runtimes: []*NodeRuntime{good, bad}})
			if err := c.ImportRecovery(raw); err == nil {
				t.Fatal("file import should remain strict")
			}
			c.applyMu.Lock()
			err := c.importLocked(raw, "runtime_snapshot")
			c.applyMu.Unlock()
			want := uint64(2)
			if fatal {
				want = 1
			}
			if (err != nil) != fatal || c.verifiedPeers["peer"].KeySeq != want {
				t.Fatalf("seq %d, err %v", c.verifiedPeers["peer"].KeySeq, err)
			}
			if rt := c.verifiedPeers["other"]; rt != nil && rt.KeySeq != 3 {
				t.Fatal("accepted invalid entry")
			}
		})
	}
}

// A client on an older projection must still renew known peers when Hawk
// already serves several newly enrolled devices.
func TestPollSkipsManyUnknownPeers(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "peer"})
	c.delivery.now = func() time.Time { return time.UnixMilli(int64(f.now)) }
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	rts := []*NodeRuntime{testRuntime(t, f, "new1", 1, f.now, 0), testRuntime(t, f, "new2", 1, f.now, 0),
		testRuntime(t, f, "new3", 1, f.now, 0), testRuntime(t, f, "peer", 2, f.now, 0)}
	raw := encoded(t, controlServerMsg{Type: "runtime_snapshot", Runtimes: rts})
	c.applyMu.Lock()
	err := c.importLocked(raw, "runtime_snapshot")
	c.applyMu.Unlock()
	if err != nil || c.verifiedPeers["peer"].KeySeq != 2 || len(c.verifiedPeers) != 1 {
		t.Fatalf("peers %v, err %v", c.verifiedPeers, err)
	}
}

func TestHawkUploadLifetime(t *testing.T) {
	f := newCacheFixture(t)
	c := recoveryClient(t, f, RecoveryConfig{HawkID: "self", Port: 8723})
	c.delivery.now = func() time.Time { return time.UnixMilli(int64(f.now)) }
	deliver(t, c, authorityMessage(t, f))
	deliver(t, c, controlServerMsg{Type: "runtime_update", Runtime: &f.rt})
	h := recoveryHandler{c: c, local: netip.MustParseAddrPort("100.64.10.1:8723")}
	for _, tc := range []struct {
		issued, ttl uint64
		status      int
	}{
		{f.now + 6000, 0, 400}, {f.now - 3600000, 3601000, 400}, {f.now + 3000, 0, 204},
	} {
		rt := testRuntime(t, f, "peer", 2, tc.issued, tc.ttl)
		raw := encoded(t, controlServerMsg{Type: "runtime_update", Runtime: rt})
		_, status := h.respond(netip.MustParseAddr("100.64.10.2"), "peer", "/runtime_update", raw)
		if status != tc.status {
			t.Errorf("issued %d ttl %d: got %d", tc.issued, tc.ttl, status)
		}
	}
}
