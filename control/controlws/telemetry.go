// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// TelemetrySnapshot exposes structured counters for VictoriaMetrics / Clio AI diagnosis
// ($0 Cloudflare cost: persisted locally with rotation, never spammed to CF).
type TelemetrySnapshot struct {
	DiscoKeyErrors      uint64            `json:"disco_key_errors"`
	CachePeersSkipped   uint64            `json:"cache_peers_skipped"`
	NatMapping          string            `json:"nat_mapping"`
	NatFiltering        string            `json:"nat_filtering"`
	StunProxyLeakEvents uint64            `json:"stun_proxy_leak_events"`
	PortmapProtocol     string            `json:"portmap_protocol"`
	PunchAttempts       uint64            `json:"punch_attempts"`
	PunchSuccesses      uint64            `json:"punch_successes"`
	DerpTxBytes         uint64            `json:"derp_tx_bytes"`
	DerpRxBytes         uint64            `json:"derp_rx_bytes"`
	Derp4029Sheds       uint64            `json:"derp_4029_sheds"`
	WSKeepalivePongs    uint64            `json:"ws_keepalive_pongs"`
	WatchdogRollbacks   uint64            `json:"watchdog_rollbacks"`
	PathTierCounts      map[string]uint64 `json:"path_tier_counts"`
}

// TelemetryRecorder writes rotating Clio-compatible JSONL events locally and keeps
// atomic in-memory counters for Prometheus/VictoriaMetrics scraping.
type TelemetryRecorder struct {
	logPath      string
	maxLogBytes  int64
	mu           sync.Mutex
	natMapping   string
	natFiltering string
	portmapProto string
	tierCounts   map[string]uint64

	discoKeyErrors    atomic.Uint64
	cachePeersSkipped atomic.Uint64
	stunProxyLeaks    atomic.Uint64
	punchAttempts     atomic.Uint64
	punchSuccesses    atomic.Uint64
	derpTxBytes       atomic.Uint64
	derpRxBytes       atomic.Uint64
	derp4029Sheds     atomic.Uint64
	wsKeepalivePongs  atomic.Uint64
	watchdogRollbacks atomic.Uint64
}

func NewTelemetryRecorder(logPath string, maxLogBytes int64) *TelemetryRecorder {
	if maxLogBytes <= 0 {
		maxLogBytes = 8 * 1024 * 1024 // 8 MiB rotating local ring
	}
	return &TelemetryRecorder{
		logPath:      logPath,
		maxLogBytes:  maxLogBytes,
		natMapping:   "unknown",
		natFiltering: "unknown",
		portmapProto: "none",
		tierCounts:   make(map[string]uint64),
	}
}

func (t *TelemetryRecorder) RecordNatProfile(mapping, filtering, portmap string) {
	t.mu.Lock()
	t.natMapping = mapping
	t.natFiltering = filtering
	t.portmapProto = portmap
	t.mu.Unlock()
	t.emitJSONL("nat_profile", map[string]any{
		"nat_mapping":   mapping,
		"nat_filtering": filtering,
		"portmap":       portmap,
	})
}

func (t *TelemetryRecorder) RecordStunProxyLeak(observedIP string) {
	t.stunProxyLeaks.Add(1)
	t.emitJSONL("stun_proxy_leak", map[string]any{"observed_ip": observedIP})
}

func (t *TelemetryRecorder) RecordPunch(peerID, tier string, success bool, latencyMs int64) {
	t.punchAttempts.Add(1)
	if success {
		t.punchSuccesses.Add(1)
	}
	t.mu.Lock()
	t.tierCounts[tier]++
	t.mu.Unlock()
	t.emitJSONL("punch_result", map[string]any{
		"peer":       peerID,
		"tier":       tier,
		"success":    success,
		"latency_ms": latencyMs,
	})
}

func (t *TelemetryRecorder) RecordDerpBytes(tx, rx uint64) {
	t.derpTxBytes.Add(tx)
	t.derpRxBytes.Add(rx)
}

func (t *TelemetryRecorder) RecordQuotaShed4029(regionID int) {
	t.derp4029Sheds.Add(1)
	t.emitJSONL("derp_quota_shed_4029", map[string]any{"region_id": regionID})
}

func (t *TelemetryRecorder) RecordWSKeepalivePong(regionID int) {
	t.wsKeepalivePongs.Add(1)
}

func (t *TelemetryRecorder) RecordControlProjection(trustEpoch, policyRevision uint64, peerCount int) {
	t.emitJSONL("control_projection_verified", map[string]any{
		"trust_epoch":     trustEpoch,
		"policy_revision": policyRevision,
		"peer_count":      peerCount,
	})
}

func (t *TelemetryRecorder) RecordControlRevoked(stableID string) {
	t.emitJSONL("control_revoked_4003", map[string]any{
		"stable_id": stableID,
	})
}

func (t *TelemetryRecorder) RecordWatchdogRollback(rec *RollbackReceipt) {
	t.watchdogRollbacks.Add(1)
	t.emitJSONL("watchdog_rollback", map[string]any{
		"previous_mode":  rec.PreviousMode,
		"new_mode":       rec.NewMode,
		"reason":         rec.Reason,
		"cooldown_until": rec.CooldownUntil.UTC().Format(time.RFC3339),
	})
}

func (t *TelemetryRecorder) Snapshot() TelemetrySnapshot {
	t.mu.Lock()
	tiers := make(map[string]uint64, len(t.tierCounts))
	for k, v := range t.tierCounts {
		tiers[k] = v
	}
	natMap := t.natMapping
	natFilt := t.natFiltering
	pm := t.portmapProto
	t.mu.Unlock()

	return TelemetrySnapshot{
		DiscoKeyErrors:      t.discoKeyErrors.Load(),
		CachePeersSkipped:   t.cachePeersSkipped.Load(),
		NatMapping:          natMap,
		NatFiltering:        natFilt,
		StunProxyLeakEvents: t.stunProxyLeaks.Load(),
		PortmapProtocol:     pm,
		PunchAttempts:       t.punchAttempts.Load(),
		PunchSuccesses:      t.punchSuccesses.Load(),
		DerpTxBytes:         t.derpTxBytes.Load(),
		DerpRxBytes:         t.derpRxBytes.Load(),
		Derp4029Sheds:       t.derp4029Sheds.Load(),
		WSKeepalivePongs:    t.wsKeepalivePongs.Load(),
		WatchdogRollbacks:   t.watchdogRollbacks.Load(),
		PathTierCounts:      tiers,
	}
}

// RenderPrometheus formats metrics for local VictoriaMetrics scraping.
func (t *TelemetryRecorder) RenderPrometheus() string {
	s := t.Snapshot()
	return fmt.Sprintf(
		"stormbird_tailnet_punch_attempts_total %d\n"+
			"stormbird_tailnet_punch_successes_total %d\n"+
			"stormbird_tailnet_stun_proxy_leak_total %d\n"+
			"stormbird_tailnet_derp_tx_bytes_total %d\n"+
			"stormbird_tailnet_derp_rx_bytes_total %d\n"+
			"stormbird_tailnet_derp_4029_sheds_total %d\n"+
			"stormbird_tailnet_ws_keepalive_pongs_total %d\n"+
			"stormbird_tailnet_watchdog_rollbacks_total %d\n"+
			"stormbird_tailnet_cache_peers_skipped_total %d\n"+
			"stormbird_tailnet_disco_key_errors_total %d\n",
		s.PunchAttempts,
		s.PunchSuccesses,
		s.StunProxyLeakEvents,
		s.DerpTxBytes,
		s.DerpRxBytes,
		s.Derp4029Sheds,
		s.WSKeepalivePongs,
		s.WatchdogRollbacks,
		s.CachePeersSkipped,
		s.DiscoKeyErrors,
	)
}

func (t *TelemetryRecorder) emitJSONL(event string, fields map[string]any) {
	if t.logPath == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(t.logPath), 0o700); err != nil {
		return
	}
	if info, err := os.Stat(t.logPath); err == nil && info.Size() >= t.maxLogBytes {
		_ = os.Rename(t.logPath, t.logPath+".1")
	}
	rec := map[string]any{
		"ts":     time.Now().UTC().Format(time.RFC3339Nano),
		"domain": "stormbird.tailnet",
		"event":  event,
		"fields": fields,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(t.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}
