// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/tailscale/types/key"
)

const maxUpload = 16 << 10

// deliveryState is protected by applyMu. The self certificate is shared with
// the Worker writer under certMu so the two transports cannot fork key_seq.
type deliveryState struct {
	server                atomic.Pointer[http.Server]
	local                 netip.AddrPort
	now                   func() time.Time
	lastWorker            time.Time
	mirrorExpected        mirrorAuthorities
	mirrorPending         map[string]recoveryBundle
	supersededPublication [32]byte
	self                  *SignedEnvelope
	node                  key.NodePublic
	disco                 key.DiscoPublic
	issued                uint64
}

func (c *ControlClient) now() time.Time {
	if c.delivery != nil {
		return c.delivery.now()
	}
	return time.Now()
}

func (c *ControlClient) usable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.paused && !c.closed && !c.revoked
}

func (c *ControlClient) signRuntime(cert *DeviceCert, node key.NodePublic, disco key.DiscoPublic, ms uint64, force bool) (*SignedEnvelope, error) {
	c.certMu.Lock()
	defer c.certMu.Unlock()
	d := c.delivery
	if d != nil && !force && d.self != nil && d.node == node && d.disco == disco && ms >= d.issued && ms-d.issued < MaxEphemeralKeyCertTTLMs/2 {
		return d.self, nil
	}
	seq, err := c.cfg.Verifier.NextSelfKeySeq(cert.StableID, cert.Generation)
	if err != nil {
		return nil, fmt.Errorf("allocate monotonic key_seq: %w", err)
	}
	env, err := SignEphemeralKeyCert(c.cfg.Edge.MachinePriv, fmt.Sprintf("%s-gen-%d", cert.StableID, cert.Generation), cert.StableID, cert.Generation, node, disco, seq, ms, MaxEphemeralKeyCertTTLMs)
	if err == nil && d != nil {
		d.self, d.node, d.disco, d.issued = env, node, disco, ms
	}
	return env, err
}

func (c *ControlClient) ownRuntime(now time.Time) (*NodeRuntime, error) {
	_, cert := c.cfg.Edge.Credentials()
	c.mu.Lock()
	node, disco := c.nodePriv.Public(), c.discoPub
	c.mu.Unlock()
	if cert == nil || disco.IsZero() {
		return nil, ErrInvalidEphemeralCert
	}
	env, err := c.signRuntime(cert, node, disco, uint64(now.UnixMilli()), false)
	if err != nil {
		return nil, err
	}
	return &NodeRuntime{StableID: cert.StableID, EphemeralKeyCert: env, Endpoints: []string{}}, nil
}

// ExportRuntime returns a machine-signed runtime_update for offline transfer.
func (c *ControlClient) ExportRuntime() ([]byte, error) {
	if c.delivery == nil {
		return nil, ErrRecoveryDisabled
	}
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	now := c.now()
	if !c.usable() || c.cfg.Verifier.LkgStatus(uint64(now.UnixMilli()), now) != LkgActive {
		return nil, ErrStaleOrClockSkew
	}
	rt, err := c.ownRuntime(now)
	if err != nil {
		return nil, err
	}
	return encodeRecovery(controlServerMsg{Type: "runtime_update", Runtime: rt})
}

// ImportRecovery accepts one delegated bundle, runtime_update or runtime_snapshot.
// The daemon never opens a path provided by a client.
func (c *ControlClient) ImportRecovery(raw []byte) error {
	if c.delivery == nil {
		return ErrRecoveryDisabled
	}
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	return c.importLocked(raw, "")
}

func parseDelivery(raw []byte) (controlServerMsg, error) {
	var msg controlServerMsg
	if len(raw) > maxCacheBytes || !json.Valid(raw) {
		return msg, ErrUnknownField
	}
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return msg, err
	}
	switch header.Type {
	case "":
		var b recoveryBundle
		if err := decodeStrictJSON(raw, &b); err != nil || b.Projection == nil || b.Delegation == nil {
			return msg, ErrUnknownField
		}
		msg = controlServerMsg{Type: "projection", Envelope: b.Projection, Delegation: b.Delegation}
	case "runtime_update":
		var u struct {
			Type    string       `json:"type"`
			Runtime *NodeRuntime `json:"runtime"`
		}
		if len(raw) > maxUpload || decodeStrictJSON(raw, &u) != nil || u.Runtime == nil {
			return msg, ErrUnknownField
		}
		msg.Type, msg.Runtime = u.Type, u.Runtime
	case "runtime_snapshot":
		var s struct {
			Type     string         `json:"type"`
			Runtimes []*NodeRuntime `json:"runtimes"`
		}
		if decodeStrictJSON(raw, &s) != nil || s.Runtimes == nil {
			return msg, ErrUnknownField
		}
		msg.Type, msg.Runtimes = s.Type, s.Runtimes
	default:
		return msg, ErrUnknownField
	}
	return msg, nil
}

func (c *ControlClient) importLocked(raw []byte, want string) error {
	if !c.usable() {
		return ErrRecoveryDisabled
	}
	msg, err := parseDelivery(raw)
	if err != nil {
		return err
	}
	if want != "" && want != msg.Type {
		return ErrUnknownField
	}
	now := c.now()
	if msg.Type == "projection" {
		// Offline inputs may only use the root-delegated recovery path.
		if VerifyEnvelope(msg.Envelope, DomainProjection, c.cfg.Verifier.authorityPub) == nil {
			return ErrInvalidSignature
		}
		return c.applyProjection(msg, now, false)
	}
	if msg.Runtime != nil {
		msg.Runtimes = []*NodeRuntime{msg.Runtime}
	}
	source := runtimeImport
	if want == "runtime_snapshot" {
		source = runtimePoll
	}
	return c.applyRuntimes(msg.Runtimes, now, source)
}

func sameEnvelope(a, b *SignedEnvelope) bool {
	return a == b || a != nil && b != nil && a.SignerKeyID == b.SignerKeyID && a.SignatureHex == b.SignatureHex && bytes.Equal(a.Payload, b.Payload)
}

// All three sources enter here with applyMu held. Only exact active replays
// are idempotent. They never reset the lease or consume another delegation.
func (c *ControlClient) applyProjection(msg controlServerMsg, now time.Time, worker bool) error {
	cv := c.cfg.Verifier
	ms := uint64(now.UnixMilli())
	if c.delivery != nil {
		active, _ := cv.signedState()
		if active.Projection != nil && sameEnvelope(active.Projection, msg.Envelope) && sameEnvelope(active.Delegation, msg.Delegation) {
			if c.enforceLeaseLocked(ms, now) != LkgActive {
				return ErrStaleOrClockSkew
			}
			c.retryPersistence()
			return nil
		}
	}
	proj, err := cv.VerifyAndCommitProjection(msg.Envelope, msg.Delegation, ms, now)
	if err != nil {
		if errors.Is(err, ErrStaleOrClockSkew) && cv.ActiveProjection() != nil {
			c.enforceLeaseLocked(ms, now)
		}
		return err
	}
	if c.enforceLeaseLocked(ms, now) != LkgActive {
		return ErrStaleOrClockSkew
	}
	c.mirrorActive()
	c.checkListenerLocked()
	if c.delivery != nil {
		_, cert := c.cfg.Edge.Credentials()
		dev := activeDevice(proj, cert.StableID)
		if dev == nil || dev.Generation != cert.Generation || dev.MachineKeyHex != cert.MachineKeyHex || cert.AuthEpoch < proj.MinAuthEpochs[cert.StableID] {
			c.revokeLocked()
			return ErrControlRevoked
		}
	}
	c.mu.Lock()
	c.lkgFailedClosed = false
	if !worker {
		// A local recovery can overtake an already healthy socket.
		if c.sessionReady && c.activeConn != nil {
			c.sessionBelowFloor = true
			c.awaitingSnapshot = true
		}
		c.sessionReady = false
		c.syncHealthLocked(false)
	}
	c.mu.Unlock()
	if c.cfg.Telemetry != nil {
		c.cfg.Telemetry.RecordControlProjection(proj.TrustEpoch, proj.PolicyRevision, len(proj.Devices))
	}
	c.pruneAndRebuildLocked(proj)
	c.signalMaintenance()
	return nil
}

type runtimeSource uint8

const (
	runtimeWorker runtimeSource = iota
	runtimeImport
	runtimePoll
	runtimeUpload
)

// Stage offline snapshots before the normal commit path. Do not let an
// invalid later item advance earlier peers' floors. Only Worker messages
// can change unsigned endpoint hints.
func (c *ControlClient) applyRuntimes(rts []*NodeRuntime, now time.Time, source runtimeSource) error {
	ms := uint64(now.UnixMilli())
	cv := c.cfg.Verifier
	p := cv.ActiveProjection()
	if p == nil || c.enforceLeaseLocked(ms, now) != LkgActive {
		return ErrStaleOrClockSkew
	}
	if source != runtimeWorker {
		_, self := c.cfg.Edge.Credentials()
		// Hawk's newer projection can list devices this client does not
		// know yet. parseDelivery already bounds the size of a poll.
		if source != runtimePoll && len(rts) > len(p.Devices) {
			return ErrInvalidEphemeralCert
		}
		cv.mu.Lock()
		tmp := ClientVerifier{monotonic: MonotonicStore{PeerKeySeqs: maps.Clone(cv.monotonic.PeerKeySeqs)}}
		cv.mu.Unlock()
		seen := make(map[string]bool, len(rts))
		for i, rt := range rts {
			if rt == nil || rt.EphemeralKeyCert == nil || rt.StableID == "" || rt.StableID == self.StableID || seen[rt.StableID] {
				return ErrInvalidEphemeralCert
			}
			seen[rt.StableID] = true
			var cert EphemeralKeyCert
			if decodeStrictJSON(rt.EphemeralKeyCert.Payload, &cert) != nil || cert.Version != 1 || cert.StableID != rt.StableID {
				return ErrInvalidEphemeralCert
			}
			// Leave enough life for clients on different clocks to poll.
			if source == runtimeUpload && (cert.IssuedAtMs > ms+5000 || cert.ExpiresAtMs < ms+MaxClockSkewMs) {
				return ErrInvalidEphemeralCert
			}
			clean := &NodeRuntime{StableID: rt.StableID, EphemeralKeyCert: rt.EphemeralKeyCert}
			if _, err := tmp.VerifyPeerRuntime(activeDevice(p, rt.StableID), clean, ms); err != nil {
				// A polled peer can be stale, unknown or invalid locally.
				// Never let it suppress renewals of unrelated identities.
				if source == runtimePoll {
					rts[i] = nil
					continue
				}
				return err
			}
			c.mu.Lock()
			prev := c.verifiedPeers[rt.StableID]
			c.mu.Unlock()
			if prev != nil && prev.runtime != nil {
				if sameEnvelope(prev.runtime.EphemeralKeyCert, clean.EphemeralKeyCert) {
					rts[i] = nil
					continue
				}
				clean.Endpoints = prev.runtime.Endpoints
				clean.HomeDERP = prev.runtime.HomeDERP
				clean.LastSeenMs = prev.runtime.LastSeenMs
			}
			rts[i] = clean
		}
	}
	changed := false
	var result error
	for _, rt := range rts {
		if rt == nil {
			continue
		}
		if c.ingestPeerRuntime(p, rt, ms) {
			changed = true
		} else if source != runtimeWorker {
			result = errors.New("controlws: peer commit failed")
		}
	}
	if changed {
		c.rebuildAndPublish(p)
	} else {
		c.retryPersistence()
	}
	return result
}
