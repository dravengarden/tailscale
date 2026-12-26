// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package health

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/tailscale/util/eventbus"
)

func TestControlWSHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := eventbus.New()
		defer bus.Close()
		h := NewTracker(bus)
		h.SetIPNState("Running", true)
		h.SetControlWSConnected(1, true)
		for range 5 {
			time.Sleep(45 * time.Second)
			h.SetControlWSConnected(1, true)
			if !h.GetInPollNetMap() || h.IsUnhealthy(mapResponseTimeoutWarnable) || h.IsUnhealthy(notInMapPollWarnable) {
				t.Fatal("keepalive did not refresh control health")
			}
		}
		time.Sleep(126 * time.Second)
		h.OverallError()
		if !h.IsUnhealthy(mapResponseTimeoutWarnable) {
			t.Fatal("missing idle warning")
		}
		h.SetControlWSConnected(1, true)
		h.SetControlWSConnected(1, false)
		if h.GetInPollNetMap() || h.IsUnhealthy(mapResponseTimeoutWarnable) || h.IsUnhealthy(notInMapPollWarnable) {
			t.Fatal("disconnect must clear connectivity but retain warning grace")
		}
		time.Sleep(11 * time.Second)
		h.OverallError()
		if !h.IsUnhealthy(notInMapPollWarnable) {
			t.Fatal("missing disconnected warning")
		}
		h.SetControlWSConnected(2, true)
		h.SetControlWSConnected(1, false)
		if !h.GetInPollNetMap() {
			t.Fatal("late shutdown cleared replacement")
		}
		h.GotStreamedMapResponse()
		h.SetControlWSConnected(2, false)
		if up, ws := h.MapPollState(); !up || ws {
			t.Fatal("fallback to ordinary poll lost")
		}
		h.SetOutOfPollNetMap()
		if h.GetInPollNetMap() {
			t.Fatal("ordinary poll not cleared")
		}
	})
}
