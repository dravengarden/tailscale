// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// RolloutMode governs gradual, compatible migration from legacy Headscale+DERP
// to Cloudflare stormbird-tailnet with automatic watchdog rollback.
type RolloutMode string

const (
	// ModeLegacyOnly is the default: 100% existing Headscale + legacy DERP, zero CF activation.
	ModeLegacyOnly RolloutMode = "legacy_only"
	// ModeCFShadow observes CF control/DERP health in parallel without switching active traffic.
	ModeCFShadow RolloutMode = "cf_shadow"
	// ModeCFCanaryGuarded activates CF tailnet under continuous watchdog supervision with auto-rollback.
	ModeCFCanaryGuarded RolloutMode = "cf_canary_guarded"
	// ModeCFPrimary runs CF tailnet as primary while keeping unmodified legacy DERP fallback.
	ModeCFPrimary RolloutMode = "cf_primary"
)

type HealthSample struct {
	At                 time.Time `json:"at"`
	ControlConnected   bool      `json:"control_connected"`
	LkgStatus          LkgStatus `json:"lkg_status"`
	DerpProbeOK        bool      `json:"derp_probe_ok"`
	DerpProbeRTTMs     int64     `json:"derp_probe_rtt_ms"`
	DirectPunchSuccess bool      `json:"direct_punch_success"`
	QuotaShed4029Count int       `json:"quota_shed_4029_count"`
}

type WatchdogConfig struct {
	MaxConsecutiveFailures int           `json:"max_consecutive_failures"`
	MaxDerpProbeRTTMs      int64         `json:"max_derp_probe_rtt_ms"`
	MaxQuotaShedsPerWindow int           `json:"max_quota_sheds_per_window"`
	RollbackCooldown       time.Duration `json:"rollback_cooldown"`
	ReceiptPath            string        `json:"receipt_path,omitempty"`
}

func DefaultWatchdogConfig() WatchdogConfig {
	return WatchdogConfig{
		MaxConsecutiveFailures: 3,
		MaxDerpProbeRTTMs:      600,
		MaxQuotaShedsPerWindow: 2,
		RollbackCooldown:       30 * time.Minute,
	}
}

type RollbackReceipt struct {
	TriggeredAt   time.Time   `json:"triggered_at"`
	PreviousMode  RolloutMode `json:"previous_mode"`
	NewMode       RolloutMode `json:"new_mode"`
	Reason        string      `json:"reason"`
	CooldownUntil time.Time   `json:"cooldown_until"`
}

// MigrationWatchdog observes CF tailnet health continuously during canary rollout
// and automatically rolls back to ModeLegacyOnly on sustained anomalies.
type MigrationWatchdog struct {
	mu                    sync.Mutex
	mode                  RolloutMode
	cfg                   WatchdogConfig
	consecutiveFailures   int
	rollbackCount         uint64
	lastReceipt           *RollbackReceipt
	pendingReceiptPersist bool
	telemetry             *TelemetryRecorder
}

func isValidRollbackReceipt(rec *RollbackReceipt) bool {
	return rec != nil &&
		!rec.TriggeredAt.IsZero() &&
		!rec.CooldownUntil.IsZero() &&
		rec.CooldownUntil.After(rec.TriggeredAt) &&
		rec.Reason != ""
}

func NewMigrationWatchdog(initial RolloutMode, cfg WatchdogConfig, telemetry *TelemetryRecorder) *MigrationWatchdog {
	if initial == "" {
		initial = ModeLegacyOnly
	}
	if cfg.MaxConsecutiveFailures <= 0 {
		cfg.MaxConsecutiveFailures = 3
	}
	if cfg.MaxDerpProbeRTTMs <= 0 {
		cfg.MaxDerpProbeRTTMs = 600
	}
	if cfg.RollbackCooldown <= 0 {
		cfg.RollbackCooldown = 30 * time.Minute
	}
	w := &MigrationWatchdog{
		mode:      initial,
		cfg:       cfg,
		telemetry: telemetry,
	}
	if initial == ModeCFCanaryGuarded && cfg.ReceiptPath != "" {
		raw, err := os.ReadFile(cfg.ReceiptPath)
		if err == nil {
			var rec RollbackReceipt
			if json.Unmarshal(raw, &rec) == nil && isValidRollbackReceipt(&rec) {
				if time.Now().Before(rec.CooldownUntil) {
					w.mode = ModeLegacyOnly
					w.lastReceipt = &rec
				}
			} else {
				// Fail-closed: corrupt/empty/null rollback receipt prevents bypassing cooldown.
				w.mode = ModeLegacyOnly
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			// Fail-closed on unreadable receipt file.
			w.mode = ModeLegacyOnly
		}
	}
	return w
}

// RetryPendingReceipt retries persisting the rollback receipt if a previous
// atomic write failed transiently.
func (w *MigrationWatchdog) RetryPendingReceipt() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.pendingReceiptPersist || w.lastReceipt == nil || w.cfg.ReceiptPath == "" {
		return nil
	}
	if err := persistFileAtomic0600(w.cfg.ReceiptPath, w.lastReceipt); err != nil {
		return err
	}
	w.pendingReceiptPersist = false
	return nil
}

func (w *MigrationWatchdog) Mode() RolloutMode {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.mode
}

func (w *MigrationWatchdog) LastRollback() *RollbackReceipt {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lastReceipt == nil {
		return nil
	}
	cp := *w.lastReceipt
	return &cp
}

func (w *MigrationWatchdog) RollbackCount() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rollbackCount
}

// Observe evaluates one health sample. If running in ModeCFCanaryGuarded and
// failures persist for MaxConsecutiveFailures windows, it automatically reverts
// to ModeLegacyOnly, persists a RollbackReceipt, and records Clio telemetry.
func (w *MigrationWatchdog) Observe(s HealthSample) (rolledBack bool, receipt *RollbackReceipt) {
	w.mu.Lock()
	defer w.mu.Unlock()

	reason := w.diagnoseSampleLocked(s)
	if reason == "" {
		w.consecutiveFailures = 0
		return false, nil
	}
	w.consecutiveFailures++
	if w.mode != ModeCFCanaryGuarded || w.consecutiveFailures < w.cfg.MaxConsecutiveFailures {
		return false, nil
	}

	now := s.At
	if now.IsZero() {
		now = time.Now()
	}
	rec := &RollbackReceipt{
		TriggeredAt:   now,
		PreviousMode:  w.mode,
		NewMode:       ModeLegacyOnly,
		Reason:        reason,
		CooldownUntil: now.Add(w.cfg.RollbackCooldown),
	}
	w.mode = ModeLegacyOnly
	w.consecutiveFailures = 0
	w.rollbackCount++
	w.lastReceipt = rec
	if w.cfg.ReceiptPath != "" {
		if err := persistFileAtomic0600(w.cfg.ReceiptPath, rec); err != nil {
			w.pendingReceiptPersist = true
		} else {
			w.pendingReceiptPersist = false
		}
	}
	if w.telemetry != nil {
		w.telemetry.RecordWatchdogRollback(rec)
	}
	cp := *rec
	return true, &cp
}

func (w *MigrationWatchdog) diagnoseSampleLocked(s HealthSample) string {
	if !s.ControlConnected {
		return "cf_control_disconnected"
	}
	if s.LkgStatus == LkgFailClosed {
		return "cf_projection_lkg_fail_closed"
	}
	if !s.DerpProbeOK {
		return "cf_derp_probe_failed"
	}
	if s.DerpProbeRTTMs > w.cfg.MaxDerpProbeRTTMs {
		return "cf_derp_probe_rtt_exceeded"
	}
	if w.cfg.MaxQuotaShedsPerWindow > 0 && s.QuotaShed4029Count >= w.cfg.MaxQuotaShedsPerWindow {
		return "cf_derp_quota_4029_storm"
	}
	return ""
}
