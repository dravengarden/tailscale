// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

const (
	workerSilence  = 5 * time.Minute
	recoveryPeriod = 30 * time.Second
)

// The Worker retry loop can block on a socket or a 401 backoff. Run recovery
// independently, and join it on every exit from runLoop.
func (c *ControlClient) startRecovery() func() {
	ctx, cancel := context.WithCancel(c.ctx)
	done := make(chan struct{})
	c.applyMu.Lock()
	c.delivery.lastWorker = c.now()
	c.applyMu.Unlock()
	go func() {
		defer close(done)
		period := recoveryPeriod
		if c.cfg.Recovery.PublicationDir != "" {
			period = 5 * time.Second
		}
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			if err := c.recoveryStep(ctx); err != nil && ctx.Err() == nil {
				c.logf("controlws: recovery: %v", err)
				if c.cfg.Telemetry != nil {
					c.cfg.Telemetry.emitJSONL("control_recovery_error", map[string]any{"reason": err.Error()})
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (c *ControlClient) workerPong() {
	if c.delivery == nil {
		return
	}
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	// A reachable Worker stuck below the floor cannot renew this network.
	// Keep polling Hawk until that session supplies a compatible projection.
	if c.Connected() {
		c.delivery.lastWorker = c.now()
	}
}

func (c *ControlClient) recoveryStep(ctx context.Context) error {
	if !c.usable() {
		return nil
	}
	rc := c.cfg.Recovery
	var publicationErr error
	if rc.PublicationDir != "" {
		raw, err := readRecoveryFile(filepath.Join(rc.PublicationDir, "current.json"))
		if err == nil {
			c.applyMu.Lock()
			// Monotonic floors can never make a superseded bundle useful
			// again. Deduplicate by contents across atomic replacements.
			// Transient errors must still retry on every tick.
			digest := sha256.Sum256(raw)
			if digest != c.delivery.supersededPublication {
				err = c.importLocked(raw, "projection")
				if errors.Is(err, errSupersededBundle) {
					c.delivery.supersededPublication = digest
					err = fmt.Errorf("current.json: %w", err)
				}
			}
			c.applyMu.Unlock()
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			publicationErr = err
		}
	}
	c.applyMu.Lock()
	if !c.usable() {
		c.applyMu.Unlock()
		return publicationErr
	}
	// A Worker history write may need repair even when a crash left
	// only the durable floor and no active projection.
	c.retryPersistence()
	if c.cfg.Verifier.ActiveProjection() == nil {
		c.applyMu.Unlock()
		return publicationErr
	}
	now := c.now()
	ms := uint64(now.UnixMilli())
	status := c.enforceLeaseLocked(ms, now)
	if status == LkgActive {
		c.expirePeers(ms)
	}
	addr, ok := c.hawkAddress(now)
	c.applyMu.Unlock()
	if !ok {
		return publicationErr
	}
	return errors.Join(publicationErr, c.pollHawk(ctx, addr))
}

func (c *ControlClient) expirePeers(ms uint64) {
	c.mu.Lock()
	changed := false
	for id, rt := range c.verifiedPeers {
		if ms >= rt.expiresAtMs {
			delete(c.verifiedPeers, id)
			changed = true
		}
	}
	c.mu.Unlock()
	if changed {
		c.rebuildAndPublish(c.cfg.Verifier.ActiveProjection())
	}
}

// Caller holds applyMu. Derive a literal address from the signed identity,
// never from a URL, DNS, a route announcement or an upload.
func (c *ControlClient) hawkAddress(now time.Time) (netip.AddrPort, bool) {
	rc := c.cfg.Recovery
	ms := uint64(now.UnixMilli())
	if rc.DialContext == nil || rc.Port == 0 || !c.usable() || now.Sub(c.delivery.lastWorker) < workerSilence || c.cfg.Verifier.LkgStatus(ms, now) != LkgActive {
		return netip.AddrPort{}, false
	}
	c.mu.Lock()
	h := c.verifiedPeers[rc.HawkID]
	c.mu.Unlock()
	if h == nil || h.expiresAtMs <= ms {
		return netip.AddrPort{}, false
	}
	p := c.cfg.Verifier.ActiveProjection()
	if dev := activeDevice(p, rc.HawkID); dev != nil {
		for _, s := range []string{dev.IPv4, dev.IPv6} {
			if ip, err := netip.ParseAddr(s); err == nil && deviceAt(p, ip) == rc.HawkID {
				return netip.AddrPortFrom(ip, rc.Port), true
			}
		}
	}
	return netip.AddrPort{}, false
}

func (c *ControlClient) pollHawk(ctx context.Context, addr netip.AddrPort) error {
	// No proxy, redirect, compression, automatic retry or host-network dial.
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// net/http may detach the dial from the request deadline.
			ctx, cancel := context.WithTimeout(ctx, recoveryTimeout)
			defer cancel()
			stop := context.AfterFunc(c.ctx, cancel)
			defer stop()
			return c.cfg.Recovery.DialContext(ctx, addr)
		}}
	defer tr.CloseIdleConnections()
	request := func(path string, body []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, recoveryTimeout)
		defer cancel()
		method := "GET"
		if body != nil {
			method = "POST"
		}
		r, err := http.NewRequestWithContext(ctx, method, "http://"+addr.String()+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := tr.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode == http.StatusNoContent && path != "/runtime_snapshot" {
			return nil, nil
		}
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" || body != nil {
			return nil, fmt.Errorf("invalid Hawk response %s (%d)", path, res.StatusCode)
		}
		return readBounded(res.Body, maxCacheBytes)
	}
	apply := func(raw []byte, want string) error {
		c.applyMu.Lock()
		defer c.applyMu.Unlock()
		if current, ok := c.hawkAddress(c.now()); !ok || addr != current {
			return errors.New("controlws: recovery path changed")
		}
		if raw != nil {
			if err := c.importLocked(raw, want); err != nil {
				return err
			}
			if current, ok := c.hawkAddress(c.now()); !ok || current != addr {
				return errors.New("controlws: Hawk is no longer reachable")
			}
		}
		return nil
	}
	raw, err := request("/bundle", nil)
	if err != nil {
		return err
	}
	if err := apply(raw, "projection"); err != nil {
		return err
	}
	own, err := c.ExportRuntime()
	if err != nil {
		return err
	}
	_, postErr := request("/runtime_update", own)
	raw, err = request("/runtime_snapshot", nil)
	if err != nil {
		return err
	}
	return errors.Join(postErr, apply(raw, "runtime_snapshot"))
}
