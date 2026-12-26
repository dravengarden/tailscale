// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"testing"

	"github.com/sagernet/tailscale/types/key"
)

func TestResumeNextDelayedRelay(t *testing.T) {
	var q []resumePeer
	for i := range 50 {
		q = append(q, resumePeer{key.NewNode().Public(), i%2 + 1})
	}
	seen := map[key.NodePublic]bool{}
	for tick := range 225 {
		sent := 0
		q = resumeNext(q, func(p resumePeer) bool {
			if p.home == 1 && tick < 200 {
				return false
			}
			if seen[p.key] {
				t.Fatal("duplicate initiation")
			}
			seen[p.key] = true
			sent++
			return true
		})
		if sent > 1 || (tick == 24 && len(seen) != 25) {
			t.Fatalf("tick %d: sent %d, total %d", tick, sent, len(seen))
		}
	}
	if len(q) != 0 || len(seen) != 50 {
		t.Fatalf("sent %d, pending %d", len(seen), len(q))
	}
}
