// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"
)

// Allow one maximum-size projection plus a runtime snapshot.
const maxCacheBytes = 8 << 20

type networkCache struct {
	Version    int                     `json:"version"`
	Projection *SignedEnvelope         `json:"projection"`
	Delegation *SignedEnvelope         `json:"delegation,omitempty"`
	Peers      map[string]*NodeRuntime `json:"peers"`
}

func parseNetworkCache(r io.Reader) (*networkCache, string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxCacheBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxCacheBytes {
		return nil, "", errors.New("network cache exceeds size limit")
	}
	var file networkCache
	if err := decodeStrictJSON(raw, &file); err != nil {
		return nil, "", err
	}
	if !json.Valid(raw) || file.Version != 1 || file.Projection == nil || file.Peers == nil {
		return nil, "", errors.New("invalid network cache format or version")
	}
	return &file, fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func (cv *ClientVerifier) cachePath() string { return cv.storePath + ".lkg.json" }

// The floor is already durable. Bind the exact snapshot (including unsigned
// endpoint hints) to that floor before replacing the file. A crash in either
// gap leaves an empty commitment or a mismatch, never an older usable cache.
func (cv *ClientVerifier) saveCache(peers map[string]*VerifiedPeerRuntime, peerCertChanged bool) error {
	if cv.storePath == "" {
		return nil
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	if cv.activeEnvelope == nil || (!peerCertChanged && cv.monotonic.CacheSHA256 != "") {
		return nil
	}
	now := uint64(time.Now().UnixMilli())
	file := networkCache{1, cv.activeEnvelope, cv.delegation, make(map[string]*NodeRuntime, len(peers))}
	for id, peer := range peers {
		// A disconnected peer may have aged out before this refresh.
		if peer.expiresAtMs > now {
			file.Peers[id] = peer.runtime
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// HTML escaping would change bytes covered by Rust signatures.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(file); err != nil {
		return err
	}
	if buf.Len() > maxCacheBytes {
		return errors.New("network cache exceeds size limit")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	if hash == cv.monotonic.CacheSHA256 {
		return nil
	}
	next := cv.monotonic
	next.CacheSHA256 = hash
	if err := persistFileAtomic0600(cv.storePath, next); err != nil {
		return err
	}
	if err := persistBytesAtomic0600(cv.cachePath(), buf.Bytes()); err != nil {
		// The new digest is durable, but no cache is known to match it.
		// Never suppress a retry or re-persist the previous digest.
		cv.monotonic.CacheSHA256 = ""
		return err
	}
	cv.monotonic = next
	return nil
}

func (cv *ClientVerifier) invalidateCache() error {
	if cv.storePath == "" {
		return nil
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.monotonic.CacheSHA256 = ""
	if err := persistFileAtomic0600(cv.storePath, cv.monotonic); err != nil {
		return errors.Join(err, os.Remove(cv.cachePath()))
	}
	return nil
}

func activeDevice(p *SecurityProjection, id string) *AuthoritativeDevice {
	if slices.Contains(p.RevokedStableIDs, id) {
		return nil
	}
	for i := range p.Devices {
		d := &p.Devices[i]
		if d.StableID == id && d.AuthEpoch >= p.MinAuthEpochs[id] {
			return d
		}
	}
	return nil
}

func (cv *ClientVerifier) loadCache(self *DeviceCert, now time.Time, telemetry *TelemetryRecorder) (*SecurityProjection, map[string]*VerifiedPeerRuntime, error) {
	f, err := os.Open(cv.cachePath())
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	file, hash, err := parseNetworkCache(f)
	if err != nil {
		return nil, nil, err
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	if cv.active != nil || hash != cv.monotonic.CacheSHA256 {
		return nil, nil, ErrRollbackRejected
	}
	// Stage all verification without disk writes or changes to live state.
	// Grace only preserves existing sessions. A restart has none.
	tmp := &ClientVerifier{trackRecovery: cv.trackRecovery, authorityPub: cv.authorityPub, offlineRootPub: cv.offlineRootPub, monotonic: cv.monotonic}
	tmp.monotonic.PeerKeySeqs = maps.Clone(cv.monotonic.PeerKeySeqs)
	ms := uint64(now.UnixMilli())
	p, err := tmp.verifyProjectionLocked(file.Projection, file.Delegation, ms, now, true)
	if err != nil {
		return nil, nil, err
	}
	if p.TrustEpoch != cv.monotonic.TrustEpoch || p.PolicyRevision != cv.monotonic.PolicyRevision ||
		tmp.monotonic.ActiveRecoveryKeyID != cv.monotonic.ActiveRecoveryKeyID {
		return nil, nil, ErrRollbackRejected
	}
	if self == nil {
		return nil, nil, ErrSelfDeviceNotFound
	}
	dev := activeDevice(p, self.StableID)
	if dev == nil || dev.Generation != self.Generation || dev.MachineKeyHex != self.MachineKeyHex || self.AuthEpoch < p.MinAuthEpochs[self.StableID] {
		return nil, nil, ErrSelfDeviceNotFound
	}
	peers := make(map[string]*VerifiedPeerRuntime, len(file.Peers))
	devices := make(map[string]*AuthoritativeDevice, len(p.Devices))
	for i := range p.Devices {
		devices[p.Devices[i].StableID] = &p.Devices[i]
	}
	for id, rt := range file.Peers {
		if id == self.StableID || rt == nil || rt.StableID != id || rt.EphemeralKeyCert == nil {
			return nil, nil, ErrInvalidEphemeralCert
		}
		dev := devices[id]
		if dev == nil {
			// The projection no longer supplies a verification key for this peer.
			continue
		}
		peer, err := tmp.VerifyPeerRuntime(dev, rt, ms)
		if errors.Is(err, errExpiredPeerCert) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(p.RevokedStableIDs, id) && dev.AuthEpoch >= p.MinAuthEpochs[id] {
			peers[id] = peer
		}
	}
	if skipped := len(file.Peers) - len(peers); skipped > 0 && telemetry != nil {
		telemetry.cachePeersSkipped.Add(uint64(skipped))
		telemetry.emitJSONL("control_cache_peers_skipped", map[string]any{"count": skipped})
	}
	if cv.trackRecovery && (cv.monotonic.Recovery == nil || cv.monotonic.Recovery.Signature != file.Projection.SignatureHex) {
		next := cv.monotonic
		next.Recovery = tmp.monotonic.Recovery
		if err := persistFileAtomic0600(cv.storePath, next); err != nil {
			return nil, nil, err
		}
		cv.monotonic = next
	}
	cv.active, cv.activeEnvelope, cv.delegation = tmp.active, tmp.activeEnvelope, tmp.delegation
	cv.acceptedAt, cv.acceptedLeaseMs = tmp.acceptedAt, tmp.acceptedLeaseMs
	return p, peers, nil
}

func (c *ControlClient) cacheError(op string, err error) {
	c.logf("controlws: network cache %s: %v", op, err)
	if c.cfg.Telemetry != nil {
		c.cfg.Telemetry.emitJSONL("control_cache_error", map[string]any{"operation": op, "reason": err.Error()})
	}
}

func (c *ControlClient) restoreCache() {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if c.cfg.Verifier.storePath == "" {
		return
	}
	_, self := c.cfg.Edge.Credentials()
	p, peers, err := c.cfg.Verifier.loadCache(self, time.Now(), c.cfg.Telemetry)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.cacheError("restore", err)
		}
		return
	}
	c.mu.Lock()
	c.verifiedPeers = peers
	c.mu.Unlock()
	c.mirrorActive()
	c.rebuildAndPublish(p)
}

// Both functions run under applyMu. A persistence retry must not publish
// another network map, allocate peer sequences or restart the lease.
func (c *ControlClient) persistCache(peers map[string]*VerifiedPeerRuntime) {
	c.mu.Lock()
	changed := c.peerCertChanged
	c.peerCertChanged = false
	c.mu.Unlock()
	if err := c.cfg.Verifier.saveCache(peers, changed); err != nil {
		c.mu.Lock()
		c.peerCertChanged = true
		c.mu.Unlock()
		c.cacheError("save", err)
	}
}

func (c *ControlClient) retryPersistence() {
	if c.delivery != nil {
		for _, b := range maps.Clone(c.delivery.mirrorPending) {
			if err := c.writeMirror(b); err != nil {
				c.cacheError("mirror", err)
			}
		}
	}
	c.mu.Lock()
	if !c.peerCertChanged || c.lastNetMap == nil || c.revoked {
		c.mu.Unlock()
		return
	}
	peers := maps.Clone(c.verifiedPeers)
	c.mu.Unlock()
	c.persistCache(peers)
}
