// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
)

func TestBuildReport(t *testing.T) {
	const log = `{"at":"2026-01-01T00:00:00Z","kind":"start"}
{"at":"2026-01-01T00:00:05Z","kind":"control_up"}
{"at":"2026-01-01T00:00:05Z","kind":"derp_up"}
{"at":"2026-01-01T00:10:00Z","kind":"probe_ok","rtt_ms":40}
{"at":"2026-01-01T00:20:00Z","kind":"probe_ok","rtt_ms":80}
{"at":"2026-01-01T00:30:00Z","kind":"derp_down"}
{"at":"2026-01-01T00:30:10Z","kind":"derp_up"}
{"at":"2026-01-01T00:40:00Z","kind":"probe_failed"}
{"at":"2026-01-01T00:50:00Z","kind":"start"}
{"at":"2026-01-01T00:50:05Z","kind":"control_up"}
{"at":"2026-01-01T00:50:05Z","kind":"derp_up"}
{"at":"2026-01-01T02:00:00Z","kind":"revoked"}
`
	r, err := buildReport(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if r.Hours != 2 || r.Starts != 2 || r.ProbesOK != 2 || r.ProbesFailed != 1 || !r.Revoked {
		t.Fatalf("unexpected totals: %+v", r)
	}
	if r.RTTp50 != 40 || r.RTTp95 != 80 {
		t.Fatalf("unexpected RTTs: %v %v", r.RTTp50, r.RTTp95)
	}
	// The process was gone from the last event at 00:40:00 until 00:50:05.
	if r.Control.Count != 1 || r.Control.MaxSec != 605 {
		t.Fatalf("unexpected control outages: %+v", r.Control)
	}
	if r.Derp.Count != 2 || r.Derp.TotalSec != 615 {
		t.Fatalf("unexpected DERP outages: %+v", r.Derp)
	}
	if _, err := buildReport(strings.NewReader("")); err == nil {
		t.Fatal("an empty log must not pass as a report")
	}
}
