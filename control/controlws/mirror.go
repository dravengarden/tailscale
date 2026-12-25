// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// RecoveryConfig enables recovery for one CF client. Only Hawk has directories.
// DialContext must use this client's own tunnel and the supplied literal address.
type RecoveryConfig struct {
	HawkID         string
	Port           uint16
	DialContext    func(context.Context, netip.AddrPort) (net.Conn, error)
	MirrorDir      string
	PublicationDir string
}

var ErrRecoveryDisabled = errors.New("controlws: recovery disabled")

// recoveryBundle matches tailnet-recovery's Bundle. The unsigned .basis record
// belongs exclusively to the operator's archive.
type recoveryBundle struct {
	Projection *SignedEnvelope `json:"projection"`
	Delegation *SignedEnvelope `json:"delegation,omitempty"`
}

func encodeRecovery(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if buf.Len() > maxCacheBytes {
		return nil, errors.New("controlws: recovery document exceeds 8 MiB")
	}
	return buf.Bytes(), nil
}

func readRecoveryFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCacheBytes {
		return nil, errors.New("controlws: invalid recovery file type or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, maxCacheBytes)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("controlws: recovery input too large")
	}
	return b, err
}

func (cv *ClientVerifier) signedState() (recoveryBundle, MonotonicStore) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	return recoveryBundle{cv.activeEnvelope, cv.delegation}, cv.monotonic
}

func (b recoveryBundle) mirrorRecord() (string, []byte, error) {
	if b.Projection == nil {
		return "", nil, errors.New("controlws: missing signed projection")
	}
	var p SecurityProjection
	if err := decodeStrictJSON(b.Projection.Payload, &p); err != nil {
		return "", nil, err
	}
	var v any = b.Projection
	// Resolve ties in favor of authority adoption at the same position.
	kind := "authority"
	if b.Delegation != nil {
		v = b
		kind = "0-recovery"
	}
	raw, err := encodeRecovery(v)
	name := fmt.Sprintf("%020d-%020d-%020d-%s-%x.json", p.TrustEpoch, p.PolicyRevision, p.IssuedAtMs, kind, sha256.Sum256(raw))
	return name, raw, err
}

// mirrorActive runs under applyMu. The durable floor is committed first so a
// crash or disk failure cannot make an old snapshot look current.
func (c *ControlClient) mirrorActive() {
	if c.cfg.Recovery == nil || c.cfg.Recovery.MirrorDir == "" {
		return
	}
	b, _ := c.cfg.Verifier.signedState()
	if err := c.writeMirror(b); err != nil {
		c.cacheError("mirror", err)
	}
}

// mirrorWorkerRollback runs only on the Worker socket under applyMu. Retry
// on an isolated verifier with the local clock floor but no policy floors.
// The Worker cannot know recovery-only revocations. The signer unions them
// at rebase. Supply no delegation, so only the authority can sign.
// Even a failed disk write must leave the live session untouched.
func (c *ControlClient) mirrorWorkerRollback(env *SignedEnvelope, now time.Time) bool {
	if c.cfg.Recovery == nil || c.cfg.Recovery.MirrorDir == "" {
		return false
	}
	cv := c.cfg.Verifier
	_, floor := cv.signedState()
	tmp := ClientVerifier{
		trackRecovery: true, authorityPub: cv.authorityPub,
		monotonic: MonotonicStore{LastVerifiedServerMs: floor.LastVerifiedServerMs},
	}
	p, err := tmp.VerifyAndCommitProjection(env, nil, uint64(now.UnixMilli()), now)
	if err != nil || p.TrustEpoch > floor.TrustEpoch ||
		(p.TrustEpoch == floor.TrustEpoch && p.PolicyRevision >= floor.PolicyRevision) {
		return false
	}
	if err := c.writeMirror(recoveryBundle{Projection: env}); err != nil {
		c.cacheError("mirror", err)
	}
	return true
}

const (
	mirrorHistory  = 32
	maxMirrorFiles = mirrorHistory + 2
)

// Keep the highest authority revision in the current epoch (including a
// spent delegation) and the newest preceding authority epoch (the basis for
// a running recovery). Several recovery epochs can separate these two.
// Within each epoch the names order by revision, then issue time.
type mirrorAuthorities struct {
	current, prior string
}

func (a *mirrorAuthorities) observe(currentEpoch, name string) {
	if !strings.Contains(name, "-authority-") {
		return
	}
	epoch, _, _ := strings.Cut(name, "-")
	if epoch == currentEpoch {
		a.current = max(a.current, name)
	} else if epoch < currentEpoch {
		a.prior = max(a.prior, name)
	}
}

func mirrorObsolete(names []string) []string {
	if len(names) <= mirrorHistory {
		return nil
	}
	current, _, _ := strings.Cut(names[len(names)-1], "-")
	var keep mirrorAuthorities
	for _, n := range names {
		keep.observe(current, n)
	}
	var obsolete []string
	for _, n := range names[:len(names)-mirrorHistory] {
		if n != keep.current && n != keep.prior {
			obsolete = append(obsolete, n)
		}
	}
	return obsolete
}

func mirrorNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		n := entry.Name()
		if !strings.HasPrefix(n, ".") && strings.HasSuffix(n, ".json") {
			names = append(names, n)
		}
	}
	return names, nil // ReadDir sorts the zero-padded signed positions.
}

func (c *ControlClient) writeMirror(b recoveryBundle) (err error) {
	name, raw, err := b.mirrorRecord()
	// Remember what the operator needs even if persistence fails. When
	// recovery advances, the former current authority becomes historical.
	active, floor := c.cfg.Verifier.signedState()
	epoch := fmt.Sprintf("%020d", floor.TrustEpoch)
	prev := c.delivery.mirrorExpected
	var expected mirrorAuthorities
	for _, n := range []string{prev.current, prev.prior, name} {
		expected.observe(epoch, n)
	}
	c.delivery.mirrorExpected = expected
	if err != nil {
		return err
	}
	// Bound failed writes to the live projection and the two authority
	// records. A newer observation supersedes a pending historical one.
	d := c.delivery
	needed := func(n string, entry recoveryBundle) bool {
		return n == expected.current || n == expected.prior || entry.Projection == active.Projection
	}
	for n, entry := range d.mirrorPending {
		if !needed(n, entry) {
			delete(d.mirrorPending, n)
		}
	}
	defer func() {
		if err == nil {
			delete(d.mirrorPending, name)
		} else if needed(name, b) {
			if d.mirrorPending == nil {
				d.mirrorPending = make(map[string]recoveryBundle)
			}
			d.mirrorPending[name] = b
		}
	}()
	dir := c.cfg.Recovery.MirrorDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("controlws: mirror directory must be private")
	}
	names, err := mirrorNames(dir)
	if err != nil {
		return err
	}
	// Complete a prune interrupted after the previous atomic rename before
	// adding another file. A persistent unlink error cannot grow the mirror.
	if len(names) > maxMirrorFiles {
		if err := c.pruneMirror(mirrorObsolete(names)); err != nil {
			return err
		}
		names, err = mirrorNames(dir)
		if err != nil {
			return err
		}
	}
	i, exists := slices.BinarySearch(names, name)
	if !exists {
		names = slices.Insert(names, i, name)
	}
	obsolete := mirrorObsolete(names)
	if !exists && slices.Contains(obsolete, name) {
		return nil // Already outside the window. Don't rewrite a pruned replay.
	}
	path := filepath.Join(dir, name)
	if exists {
		old, err := readRecoveryFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(old, raw) {
			return errors.New("controlws: damaged mirror entry")
		}
		if _, retry := d.mirrorPending[name]; retry {
			// A prior rename or prune may have failed its directory sync.
			if err := syncParentDir(dir); err != nil {
				return err
			}
		}
	} else {
		if err := persistBytesAtomic0600(path, raw); err != nil {
			return err
		}
	}
	return c.pruneMirror(obsolete)
}

func (c *ControlClient) pruneMirror(obsolete []string) error {
	dir := c.cfg.Recovery.MirrorDir
	if len(obsolete) == 0 {
		return nil
	}
	for _, n := range obsolete {
		// Never discard an unrecognized or damaged entry.
		if _, _, err := c.checkMirrorEntry(n); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return syncParentDir(dir)
}

func (c *ControlClient) checkMirrorEntry(name string) ([]byte, recoveryBundle, error) {
	var b recoveryBundle
	raw, err := readRecoveryFile(filepath.Join(c.cfg.Recovery.MirrorDir, name))
	if err != nil {
		return nil, b, err
	}
	if err := decodeStrictJSON(raw, &b); err != nil {
		b = recoveryBundle{Projection: new(SignedEnvelope)}
		if err := decodeStrictJSON(raw, b.Projection); err != nil {
			return nil, b, err
		}
	}
	expected, canonical, err := b.mirrorRecord()
	if err != nil || name != expected || !bytes.Equal(raw, canonical) {
		return nil, b, errors.New("controlws: invalid mirror entry")
	}
	// Like Rust Mirror::add, authenticate historical entries at issue time.
	var p SecurityProjection
	if err := decodeStrictJSON(b.Projection.Payload, &p); err != nil {
		return nil, b, err
	}
	cv := c.cfg.Verifier
	tmp := ClientVerifier{trackRecovery: true, offlineRootPub: cv.offlineRootPub, authorityPub: cv.authorityPub}
	if _, err := tmp.VerifyAndCommitProjection(b.Projection, b.Delegation, p.IssuedAtMs, time.Time{}); err != nil {
		return nil, b, err
	}
	if b.Delegation != nil && tmp.delegation == nil {
		return nil, b, ErrInvalidSignature
	}
	return raw, b, nil
}

// MirrorSnapshot returns a detached, consistent set of files for --state.
// The caller must discard the whole result on error. Expired state is useful
// to the offline signer even when the client has no active network map.
func (c *ControlClient) MirrorSnapshot() (map[string][]byte, error) {
	if c.cfg.Recovery == nil || c.cfg.Recovery.MirrorDir == "" {
		return nil, ErrRecoveryDisabled
	}
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if len(c.delivery.mirrorPending) != 0 {
		return nil, errors.New("controlws: mirror persistence pending")
	}
	names, err := mirrorNames(c.cfg.Recovery.MirrorDir)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 || len(names) > maxMirrorFiles || len(mirrorObsolete(names)) != 0 {
		return nil, errors.New("controlws: incomplete mirror")
	}
	files := make(map[string][]byte, len(names))
	var latest recoveryBundle
	_, floor := c.cfg.Verifier.signedState()
	epoch := fmt.Sprintf("%020d", floor.TrustEpoch)
	var authorities mirrorAuthorities
	for _, name := range names {
		raw, b, err := c.checkMirrorEntry(name)
		if err != nil {
			return nil, err
		}
		files[name] = raw
		latest = b
		authorities.observe(epoch, name)
	}
	want := c.delivery.mirrorExpected
	if authorities.current < want.current || authorities.prior < want.prior {
		return nil, errors.New("controlws: mirror missing Worker authority state")
	}
	if floor.Recovery == nil || latest.Projection.SignatureHex != floor.Recovery.Signature {
		return nil, errors.New("controlws: mirror differs from durable projection")
	}
	c.delivery.mirrorExpected = authorities
	return files, nil
}
