// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// event is one line of events.jsonl. It never carries key material.
type event struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Peer   string    `json:"peer,omitempty"`
	Count  int       `json:"count,omitempty"`
	RTTMs  float64   `json:"rtt_ms,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

type eventLog struct {
	mu sync.Mutex
	f  *os.File
}

func openEventLog(path string) (*eventLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &eventLog{f: f}, nil
}

func (l *eventLog) Write(e event) {
	e.At = time.Now().UTC()
	line, err := json.Marshal(e)
	if err != nil {
		log.Printf("encode event: %v", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(line, '\n')); err != nil && !errors.Is(err, os.ErrClosed) {
		log.Printf("write event: %v", err)
	}
}

func (l *eventLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

type outages struct {
	Count    int     `json:"count"`
	TotalSec float64 `json:"total_seconds"`
	MaxSec   float64 `json:"max_seconds"`

	since time.Time
}

func (o *outages) down(at time.Time) {
	if o.since.IsZero() {
		o.since = at
		o.Count++
	}
}

func (o *outages) up(at time.Time) {
	if o.since.IsZero() {
		return
	}
	d := at.Sub(o.since).Seconds()
	o.TotalSec += d
	o.MaxSec = max(o.MaxSec, d)
	o.since = time.Time{}
}

type report struct {
	First        time.Time `json:"first"`
	Last         time.Time `json:"last"`
	Hours        float64   `json:"hours"`
	Starts       int       `json:"starts"`
	ProbesOK     int       `json:"probes_ok"`
	ProbesFailed int       `json:"probes_failed"`
	RTTp50       float64   `json:"rtt_p50_ms"`
	RTTp95       float64   `json:"rtt_p95_ms"`
	Control      outages   `json:"control_outages"`
	Derp         outages   `json:"derp_outages"`
	CertRenewals int       `json:"cert_renewals"`
	QuotaSheds   int       `json:"quota_sheds"`
	Revoked      bool      `json:"revoked"`
}

// buildReport counts a stopped process as an outage of both connections, from
// its last recorded event until each connection is up again.
func buildReport(r io.Reader) (*report, error) {
	out := &report{}
	var rtts []float64
	dec := json.NewDecoder(r)
	for {
		var e event
		if err := dec.Decode(&e); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		if out.First.IsZero() {
			out.First = e.At
		}
		switch e.Kind {
		case "start":
			out.Starts++
			if out.Starts > 1 {
				out.Control.down(out.Last)
				out.Derp.down(out.Last)
			}
		case "control_up":
			out.Control.up(e.At)
		case "control_down":
			out.Control.down(e.At)
		case "derp_up":
			out.Derp.up(e.At)
		case "derp_down":
			out.Derp.down(e.At)
		case "probe_ok":
			out.ProbesOK++
			rtts = append(rtts, e.RTTMs)
		case "probe_failed":
			out.ProbesFailed++
		case "cert_renewed":
			out.CertRenewals++
		case "derp_quota_shed":
			out.QuotaSheds++
		case "revoked":
			out.Revoked = true
		}
		out.Last = e.At
	}
	if out.First.IsZero() {
		return nil, errors.New("no events")
	}
	out.Control.up(out.Last)
	out.Derp.up(out.Last)
	out.Hours = out.Last.Sub(out.First).Hours()
	if len(rtts) > 0 {
		slices.Sort(rtts)
		out.RTTp50 = rtts[(len(rtts)*50+99)/100-1]
		out.RTTp95 = rtts[(len(rtts)*95+99)/100-1]
	}
	return out, nil
}

func printReport(state string) error {
	f, err := os.Open(filepath.Join(state, eventsFile))
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := buildReport(bufio.NewReader(f))
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
