// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientVerifierRollbackFreezeBreakGlassAndMonotonicPersistence(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(nil)
	authPub, authPriv, _ := ed25519.GenerateKey(nil)
	hawkRecPub, hawkRecPriv, _ := ed25519.GenerateKey(nil)

	storePath := filepath.Join(t.TempDir(), "monotonic.json")
	cv, err := NewClientVerifier(rootPub, authPub, storePath)
	if err != nil {
		t.Fatalf("NewClientVerifier: %v", err)
	}

	nowMs := uint64(1_800_000_000_000)
	monoStart := time.Unix(1000, 0)

	proj2 := SecurityProjection{
		Version:        1,
		TrustEpoch:     1,
		PolicyRevision: 2,
		IssuedAtMs:     nowMs,
		NotAfterMs:     nowMs + 24*60*60*1000,
		Devices: []AuthoritativeDevice{{
			StableID:      "hawk",
			GivenName:     "hawk",
			Generation:    1,
			MachineKeyHex: strings.Repeat("aa", 32),
			IPv4:          "100.64.0.4",
			IPv6:          "fd7a:115c:a1e0::4",
			AllowedIPs:    []string{"100.64.0.4/32"},
			AuthEpoch:     1,
		}},
		RevokedStableIDs: []string{"mba"},
		MinAuthEpochs:    map[string]uint64{"hawk": 1, "mba": 9007199254740991},
		SSHPolicy:        SshPolicySnapshot{Enabled: true, RulesDigestHex: strings.Repeat("11", 32)},
		DNSConfig:        DnsConfigSnapshot{MagicDNSSuffix: "hs.stormbird.xyz", Resolvers: []string{"100.100.100.100"}},
		DERPMap:          DerpMapSnapshot{Regions: map[string]DerpRegionSnapshot{}},
	}
	env2, err := SignEnvelope(proj2, DomainProjection, "auth-k1", authPriv)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	if _, err := cv.VerifyAndCommitProjection(env2, nil, nowMs+1000, monoStart); err != nil {
		t.Fatalf("VerifyAndCommitProjection rev 2: %v", err)
	}

	// Mutating signer_key_id in flight MUST fail signature verification.
	tamperedKeyID := *env2
	tamperedKeyID.SignerKeyID = "forged-key-id"
	if _, err := cv.VerifyAndCommitProjection(&tamperedKeyID, nil, nowMs+2000, monoStart.Add(time.Second)); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature on tampered signer_key_id, got %v", err)
	}

	// Reload from disk (simulating process restart where LKG was deleted) and verify rollback fails.
	cv2, err := NewClientVerifier(rootPub, authPub, storePath)
	if err != nil {
		t.Fatalf("reload verifier: %v", err)
	}
	proj1 := proj2
	proj1.PolicyRevision = 1
	env1, _ := SignEnvelope(proj1, DomainProjection, "auth-k1", authPriv)
	if _, err := cv2.VerifyAndCommitProjection(env1, nil, nowMs+2000, monoStart.Add(time.Second)); err != ErrRollbackRejected {
		t.Fatalf("expected ErrRollbackRejected, got %v", err)
	}

	// Wall-clock freeze attack: wall clock stays fixed while monotonic clock advances 35h -> FailClosed.
	if st := cv.LkgStatus(nowMs+1000, monoStart.Add(35*time.Hour)); st != LkgFailClosed {
		t.Fatalf("expected LkgFailClosed on freeze, got %s", st)
	}
	// Wall-clock rollback behind persisted server time floor -> FailClosed.
	if st := cv.LkgStatus(nowMs-600_000, monoStart.Add(time.Minute)); st != LkgFailClosed {
		t.Fatalf("expected LkgFailClosed on wall rollback, got %s", st)
	}

	// Post-24h Hawk break-glass recovery at trust_epoch=2 succeeds with root-signed delegation.
	laterMs := nowMs + 26*60*60*1000
	del := RecoveryDelegation{
		Version:                 1,
		TrustEpoch:              2,
		RecoverySignerKeyID:     "hawk-rec-1",
		RecoveryVerifyingKeyHex: hex.EncodeToString(hawkRecPub),
		IssuedAtMs:              nowMs,
		ExpiresAtMs:             laterMs + 7*24*60*60*1000,
	}
	delEnv, _ := SignEnvelope(del, DomainRecoveryDelegation, "offline-root", rootPriv)
	bgProj := proj2
	bgProj.TrustEpoch = 2
	bgProj.PolicyRevision = 3
	bgProj.IssuedAtMs = laterMs
	bgProj.NotAfterMs = laterMs + 24*60*60*1000
	bgEnv, _ := SignEnvelope(bgProj, DomainProjection, "hawk-rec-1", hawkRecPriv)

	if _, err := cv.VerifyAndCommitProjection(bgEnv, delEnv, laterMs+1000, monoStart.Add(26*time.Hour)); err != nil {
		t.Fatalf("break-glass projection failed: %v", err)
	}
	if st := cv.LkgStatus(laterMs+2000, monoStart.Add(26*time.Hour+time.Second)); st != LkgActive {
		t.Fatalf("expected LkgActive after break-glass, got %s", st)
	}
}

func TestMigrationWatchdogAutoRollbackAndClioTelemetry(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "tailnet-telemetry.jsonl")
	receiptPath := filepath.Join(dir, "rollback-receipt.json")

	tel := NewTelemetryRecorder(logPath, 64*1024)
	tel.RecordNatProfile("easy", "eif", "pcp")
	tel.RecordPunch("hawk", "l1_direct_v6", true, 12)
	tel.RecordQuotaShed4029(901)
	tel.RecordWSKeepalivePong(901)

	cfg := DefaultWatchdogConfig()
	cfg.ReceiptPath = receiptPath
	wd := NewMigrationWatchdog(ModeCFCanaryGuarded, cfg, tel)

	now := time.Now()
	// 2 consecutive failures should NOT roll back yet (threshold = 3).
	for i := 0; i < 2; i++ {
		rolled, _ := wd.Observe(HealthSample{
			At:               now.Add(time.Duration(i) * time.Minute),
			ControlConnected: true,
			LkgStatus:        LkgActive,
			DerpProbeOK:      false,
		})
		if rolled {
			t.Fatalf("rolled back prematurely on sample %d", i+1)
		}
	}

	// 3rd consecutive failure MUST automatically roll back to ModeLegacyOnly!
	rolled, rec := wd.Observe(HealthSample{
		At:               now.Add(3 * time.Minute),
		ControlConnected: true,
		LkgStatus:        LkgActive,
		DerpProbeOK:      false,
	})
	if !rolled || rec == nil {
		t.Fatalf("expected automatic rollback on 3rd consecutive failure")
	}
	if wd.Mode() != ModeLegacyOnly || rec.NewMode != ModeLegacyOnly || rec.Reason != "cf_derp_probe_failed" {
		t.Fatalf("unexpected rollback state: mode=%s rec=%+v", wd.Mode(), rec)
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("rollback receipt not persisted: %v", err)
	}
	prom := tel.RenderPrometheus()
	if !strings.Contains(prom, "stormbird_tailnet_watchdog_rollbacks_total 1") ||
		!strings.Contains(prom, "stormbird_tailnet_derp_4029_sheds_total 1") ||
		!strings.Contains(prom, "stormbird_tailnet_ws_keepalive_pongs_total 1") {
		t.Fatalf("missing expected Prometheus metrics:\n%s", prom)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logBytes), `"event":"watchdog_rollback"`) {
		t.Fatalf("missing Clio JSONL rollback event: err=%v body=%s", err, string(logBytes))
	}
}
