// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	MaxClockSkewMs     uint64 = 5 * 60 * 1000
	MaxDegradedGraceMs uint64 = 6 * 60 * 60 * 1000
)

var (
	ErrInvalidSignature  = errors.New("controlws: invalid signature")
	ErrRollbackRejected  = errors.New("controlws: projection rollback rejected")
	errSupersededBundle  = fmt.Errorf("%w: recovery bundle superseded by a newer projection or a spent delegation", ErrRollbackRejected)
	ErrStaleOrClockSkew  = errors.New("controlws: projection stale or outside clock skew")
	ErrWallClockRollback = errors.New("controlws: wall clock regressed behind persisted floor")
	ErrUnknownField      = errors.New("controlws: strict JSON schema violation")
)

type LkgStatus string

const (
	LkgActive        LkgStatus = "active"
	LkgDegradedGrace LkgStatus = "degraded_grace"
	LkgFailClosed    LkgStatus = "fail_closed"
)

// PeerKeyRecord binds accepted ephemeral WireGuard/Disco keys to a monotonic key_seq.
type PeerKeyRecord struct {
	KeySeq      uint64 `json:"key_seq"`
	NodeKeyHex  string `json:"node_key_hex"`
	DiscoKeyHex string `json:"disco_key_hex"`
}

// recoveryFloor keeps revocations independent of the expiring network cache.
type recoveryFloor struct {
	Signature     string            `json:"signature"`
	Revoked       []string          `json:"revoked,omitempty"`
	MinAuthEpochs map[string]uint64 `json:"min_auth_epochs,omitempty"`
}

// MonotonicStore is persisted independently of the LKG cache (mode 0600) so
// deleting the LKG file cannot permit rollback to an older policy revision.
type MonotonicStore struct {
	Recovery             *recoveryFloor           `json:"recovery,omitempty"`
	CacheSHA256          string                   `json:"cache_sha256,omitempty"`
	TrustEpoch           uint64                   `json:"trust_epoch"`
	PolicyRevision       uint64                   `json:"policy_revision"`
	LastVerifiedServerMs uint64                   `json:"last_verified_server_ts_ms"`
	ActiveRecoveryKeyID  string                   `json:"active_recovery_key_id,omitempty"`
	PeerKeySeqs          map[string]PeerKeyRecord `json:"peer_key_seqs,omitempty"`
	SelfKeySeqs          map[string]uint64        `json:"self_key_seqs,omitempty"`
}

// VerifyEnvelope checks a domain-separated Ed25519 SignedEnvelope matching
// `tailnet_crypto::SignedEnvelope::verify` byte-for-byte:
//
//	message = domain_prefix || u32_be(len(signer_key_id)) || signer_key_id || compact_json(payload)
func VerifyEnvelope(env *SignedEnvelope, domainPrefix string, pub ed25519.PublicKey) error {
	if env == nil || len(pub) != ed25519.PublicKeySize {
		return ErrInvalidSignature
	}
	sig, err := hex.DecodeString(env.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return ErrInvalidSignature
	}
	msg := make([]byte, 0, len(domainPrefix)+4+len(env.SignerKeyID)+compact.Len())
	msg = append(msg, domainPrefix...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(env.SignerKeyID)))
	msg = append(msg, lenBuf[:]...)
	msg = append(msg, env.SignerKeyID...)
	msg = append(msg, compact.Bytes()...)
	if !ed25519.Verify(pub, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// SignEnvelope creates a domain-separated Ed25519 SignedEnvelope compatible with Rust `tailnet-crypto`.
func SignEnvelope(payload any, domainPrefix, signerKeyID string, priv ed25519.PrivateKey) (*SignedEnvelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(domainPrefix)+4+len(signerKeyID)+compact.Len())
	msg = append(msg, domainPrefix...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(signerKeyID)))
	msg = append(msg, lenBuf[:]...)
	msg = append(msg, signerKeyID...)
	msg = append(msg, compact.Bytes()...)
	sig := ed25519.Sign(priv, msg)
	return &SignedEnvelope{
		Payload:      json.RawMessage(compact.Bytes()),
		SignerKeyID:  signerKeyID,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// SignChallengeProof signs the operation-bound Edge challenge proof matching
// `tailnet_control_core::verify_control_edge_auth` byte-for-byte.
// `purpose` is `"control-ws"` for ControlPlaneDO upgrades or
// `"derp-token:<region_id>:<node_key_hex>"` for stateless Edge DERP token minting.
func SignChallengeProof(machinePriv ed25519.PrivateKey, ch *ChallengeToken, cert *DeviceCert, purpose string) string {
	proof := fmt.Sprintf("%s|%s|%s|%s|%d|%d",
		purpose,
		ch.Body.NonceHex,
		ch.Body.HostOrigin,
		cert.StableID,
		cert.Generation,
		cert.AuthEpoch,
	)
	msg := make([]byte, 0, len(DomainChallenge)+len(proof))
	msg = append(msg, DomainChallenge...)
	msg = append(msg, proof...)
	return hex.EncodeToString(ed25519.Sign(machinePriv, msg))
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrUnknownField, err)
	}
	return nil
}

// ClientVerifier mirrors `tailnet_control_core::ClientVerifier` in Go.
type ClientVerifier struct {
	mu              sync.Mutex
	offlineRootPub  ed25519.PublicKey
	authorityPub    ed25519.PublicKey
	storePath       string
	monotonic       MonotonicStore
	active          *SecurityProjection
	activeEnvelope  *SignedEnvelope
	delegation      *SignedEnvelope
	trackRecovery   bool
	acceptedAt      time.Time
	acceptedLeaseMs uint64
}

func NewClientVerifier(offlineRootPub, authorityPub ed25519.PublicKey, storePath string) (*ClientVerifier, error) {
	cv := &ClientVerifier{
		offlineRootPub: offlineRootPub,
		authorityPub:   authorityPub,
		storePath:      storePath,
		monotonic: MonotonicStore{
			PeerKeySeqs: make(map[string]PeerKeyRecord),
			SelfKeySeqs: make(map[string]uint64),
		},
	}
	if storePath != "" {
		if data, err := os.ReadFile(storePath); err == nil {
			var loaded MonotonicStore
			if err := decodeStrictJSON(data, &loaded); err != nil {
				return nil, fmt.Errorf("corrupt monotonic store: %w", err)
			}
			if loaded.PeerKeySeqs == nil {
				loaded.PeerKeySeqs = make(map[string]PeerKeyRecord)
			}
			if loaded.SelfKeySeqs == nil {
				loaded.SelfKeySeqs = make(map[string]uint64)
			}
			cv.monotonic = loaded
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return cv, nil
}

func (cv *ClientVerifier) VerifyAndCommitProjection(
	env *SignedEnvelope,
	recoveryDelegation *SignedEnvelope,
	wallNowMs uint64,
	monoNow time.Time,
) (*SecurityProjection, error) {
	cv.mu.Lock()
	defer cv.mu.Unlock()

	return cv.verifyProjectionLocked(env, recoveryDelegation, wallNowMs, monoNow, false)
}

// restoring is only set after matching the complete file to the durable
// commitment. A cold verifier can also repair an interrupted cache write
// from the exact recovery signature committed in the durable floor.
func (cv *ClientVerifier) verifyProjectionLocked(env, recoveryDelegation *SignedEnvelope, wallNowMs uint64, monoNow time.Time, restoring bool) (*SecurityProjection, error) {
	if env == nil {
		return nil, ErrInvalidSignature
	}
	var p SecurityProjection
	if err := decodeStrictJSON(env.Payload, &p); err != nil {
		return nil, err
	}
	if p.Version != 1 || p.NotAfterMs <= p.IssuedAtMs {
		return nil, ErrStaleOrClockSkew
	}

	// Do not use restoring for live repair: it would skip persisting the
	// invalidation of a stale or missing cache. Signature, delegation, clock,
	// lease, revocation and key checks below still apply.
	floor := cv.monotonic.Recovery
	repair := cv.trackRecovery && cv.active == nil && floor != nil &&
		floor.Signature == env.SignatureHex && p.TrustEpoch == cv.monotonic.TrustEpoch &&
		p.PolicyRevision == cv.monotonic.PolicyRevision &&
		cv.monotonic.ActiveRecoveryKeyID != "" && cv.monotonic.ActiveRecoveryKeyID == env.SignerKeyID
	verifiedByAuthority := VerifyEnvelope(env, DomainProjection, cv.authorityPub) == nil
	verifiedByRecovery := false
	if !verifiedByAuthority && recoveryDelegation != nil {
		if VerifyEnvelope(recoveryDelegation, DomainRecoveryDelegation, cv.offlineRootPub) == nil {
			var del RecoveryDelegation
			if decodeStrictJSON(recoveryDelegation.Payload, &del) == nil {
				epochAllowed := del.TrustEpoch > cv.monotonic.TrustEpoch ||
					(del.TrustEpoch == cv.monotonic.TrustEpoch &&
						cv.monotonic.ActiveRecoveryKeyID == del.RecoverySignerKeyID &&
						(p.PolicyRevision > cv.monotonic.PolicyRevision || repair || (restoring && p.PolicyRevision == cv.monotonic.PolicyRevision)))
				if del.Version == 1 &&
					del.TrustEpoch == p.TrustEpoch &&
					(!cv.trackRecovery || p.NotAfterMs <= del.ExpiresAtMs) &&
					del.RecoverySignerKeyID == env.SignerKeyID {
					// Authenticate both signatures before distinguishing a spent
					// delegation from a forged bundle. Neither can advance state.
					rk, err := hex.DecodeString(del.RecoveryVerifyingKeyHex)
					if err == nil && VerifyEnvelope(env, DomainProjection, ed25519.PublicKey(rk)) == nil {
						if cv.trackRecovery && !epochAllowed {
							return nil, errSupersededBundle
						}
						verifiedByRecovery = epochAllowed && wallNowMs+MaxClockSkewMs >= del.IssuedAtMs && wallNowMs < del.ExpiresAtMs
					}
				}
			}
		}
	}
	if !verifiedByAuthority && !verifiedByRecovery {
		return nil, ErrInvalidSignature
	}

	if p.TrustEpoch < cv.monotonic.TrustEpoch ||
		(p.TrustEpoch == cv.monotonic.TrustEpoch && p.PolicyRevision < cv.monotonic.PolicyRevision) {
		return nil, ErrRollbackRejected
	}
	if wallNowMs+MaxClockSkewMs < p.IssuedAtMs || wallNowMs > p.NotAfterMs+MaxClockSkewMs {
		return nil, ErrStaleOrClockSkew
	}
	if wallNowMs+MaxClockSkewMs < cv.monotonic.LastVerifiedServerMs {
		return nil, ErrWallClockRollback
	}

	if cv.trackRecovery {
		const maxSafe = 1<<53 - 1
		if p.TrustEpoch == 0 || p.TrustEpoch > maxSafe || p.PolicyRevision > maxSafe || p.NotAfterMs > maxSafe {
			return nil, ErrStaleOrClockSkew
		}
		for _, n := range p.MinAuthEpochs {
			if n > maxSafe {
				return nil, ErrStaleOrClockSkew
			}
		}
		if verifiedByRecovery && !restoring && !repair && p.PolicyRevision <= cv.monotonic.PolicyRevision {
			return nil, ErrRollbackRejected
		}
		if floor := cv.monotonic.Recovery; floor != nil {
			for _, id := range floor.Revoked {
				if !slices.Contains(p.RevokedStableIDs, id) {
					return nil, ErrRollbackRejected
				}
			}
			for id, n := range floor.MinAuthEpochs {
				if p.MinAuthEpochs[id] < n {
					return nil, ErrRollbackRejected
				}
			}
		}
	}

	isNewerFreshness := cv.active == nil ||
		p.TrustEpoch > cv.active.TrustEpoch ||
		(p.TrustEpoch == cv.active.TrustEpoch && p.PolicyRevision > cv.active.PolicyRevision) ||
		(p.IssuedAtMs > cv.active.IssuedAtMs && p.NotAfterMs > cv.active.NotAfterMs)

	// Adoption and repeated authority messages cannot renew an expired
	// monotonic lease even if the wall clock still accepts the signature.
	if !isNewerFreshness && cv.lkgStatusLocked(wallNowMs, monoNow) != LkgActive {
		return nil, ErrStaleOrClockSkew
	}
	next := cv.monotonic
	next.TrustEpoch = p.TrustEpoch
	next.PolicyRevision = p.PolicyRevision
	next.LastVerifiedServerMs = max(next.LastVerifiedServerMs, p.IssuedAtMs)
	next.ActiveRecoveryKeyID = ""
	if verifiedByRecovery {
		next.ActiveRecoveryKeyID = env.SignerKeyID
	} else {
		recoveryDelegation = nil
	}
	if cv.trackRecovery && !isNewerFreshness && (cv.activeEnvelope == nil || !bytes.Equal(cv.activeEnvelope.Payload, env.Payload)) {
		return nil, ErrRollbackRejected
	}
	// Authority adoption can retire a recovery key without renewing the
	// signed lease. Preserve the old monotonic anchor on such transitions.
	if !isNewerFreshness && next.ActiveRecoveryKeyID == cv.monotonic.ActiveRecoveryKeyID &&
		next.LastVerifiedServerMs == cv.monotonic.LastVerifiedServerMs {
		cp := *cv.active
		return &cp, nil
	}
	if cv.trackRecovery {
		next.Recovery = &recoveryFloor{Signature: env.SignatureHex, Revoked: p.RevokedStableIDs, MinAuthEpochs: p.MinAuthEpochs}
	}
	if !restoring && cv.storePath != "" {
		next.CacheSHA256 = ""
		if err := persistFileAtomic0600(cv.storePath, next); err != nil {
			return nil, err
		}
	}
	cv.monotonic = next
	if isNewerFreshness {
		cv.activeEnvelope, cv.delegation = env, recoveryDelegation
		baseMs := max(wallNowMs, p.IssuedAtMs)
		cv.acceptedAt = monoNow
		if p.NotAfterMs > baseMs {
			cv.acceptedLeaseMs = p.NotAfterMs - baseMs
		} else {
			// Charge elapsed skew even if the wall clock freezes after restart.
			cv.acceptedLeaseMs = 0
			cv.acceptedAt = monoNow.Add(-time.Duration(baseMs-p.NotAfterMs) * time.Millisecond)
		}
		cv.active = &p
	} else if cv.delegation != nil && verifiedByAuthority {
		cv.delegation = nil
		if bytes.Equal(cv.activeEnvelope.Payload, env.Payload) {
			cv.activeEnvelope = env
		} else {
			// Never persist the retired recovery signature or an envelope
			// whose payload differs from the still-active projection.
			cv.activeEnvelope = nil
		}
	}
	cp := *cv.active
	return &cp, nil
}

func (cv *ClientVerifier) LkgStatus(wallNowMs uint64, monoNow time.Time) LkgStatus {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	return cv.lkgStatusLocked(wallNowMs, monoNow)
}

func (cv *ClientVerifier) lkgStatusLocked(wallNowMs uint64, monoNow time.Time) LkgStatus {
	if cv.active == nil {
		return LkgFailClosed
	}
	if wallNowMs+MaxClockSkewMs < cv.monotonic.LastVerifiedServerMs {
		return LkgFailClosed
	}
	var wallExpiredBy uint64
	if wallNowMs > cv.active.NotAfterMs+MaxClockSkewMs {
		wallExpiredBy = wallNowMs - (cv.active.NotAfterMs + MaxClockSkewMs)
	}
	var monoExpiredBy uint64
	if !cv.acceptedAt.IsZero() && monoNow.After(cv.acceptedAt) {
		elapsedMs := uint64(monoNow.Sub(cv.acceptedAt).Milliseconds())
		if elapsedMs > cv.acceptedLeaseMs+MaxClockSkewMs {
			monoExpiredBy = elapsedMs - (cv.acceptedLeaseMs + MaxClockSkewMs)
		}
	}
	expiredBy := wallExpiredBy
	if monoExpiredBy > expiredBy {
		expiredBy = monoExpiredBy
	}
	if expiredBy == 0 {
		return LkgActive
	}
	if expiredBy <= MaxDegradedGraceMs {
		return LkgDegradedGrace
	}
	return LkgFailClosed
}

func (cv *ClientVerifier) ActiveProjection() *SecurityProjection {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	if cv.active == nil {
		return nil
	}
	cp := *cv.active
	return &cp
}

// NextSelfKeySeq allocates and durably persists the next strictly monotonic
// EphemeralKeyCert key_seq for (stableID, generation) so process restarts
// never regress key_seq and get rejected by ControlPlaneDO or peers.
func (cv *ClientVerifier) NextSelfKeySeq(stableID string, generation uint64) (uint64, error) {
	cv.mu.Lock()
	defer cv.mu.Unlock()

	if cv.monotonic.SelfKeySeqs == nil {
		cv.monotonic.SelfKeySeqs = make(map[string]uint64)
	}
	key := fmt.Sprintf("%s#%d", stableID, generation)
	prev := cv.monotonic.SelfKeySeqs[key]
	next := prev + 1
	cv.monotonic.SelfKeySeqs[key] = next
	if cv.storePath != "" {
		if err := persistFileAtomic0600(cv.storePath, cv.monotonic); err != nil {
			if prev == 0 {
				delete(cv.monotonic.SelfKeySeqs, key)
			} else {
				cv.monotonic.SelfKeySeqs[key] = prev
			}
			return 0, err
		}
	}
	return next, nil
}

func persistFileAtomic0600(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return persistBytesAtomic0600(path, data)
}

func persistBytesAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".stormbird-atomic-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return syncParentDir(dir)
}

func syncParentDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open parent dir for fsync: %w", err)
	}
	return syncAndCloseDir(d)
}

func syncAndCloseDir(d interface {
	Sync() error
	Close() error
}) error {
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !isDirSyncUnsupported(syncErr) {
		return fmt.Errorf("fsync parent dir: %w", syncErr)
	}
	if closeErr != nil {
		return closeErr
	}
	return nil
}

func isDirSyncUnsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EROFS)
}
