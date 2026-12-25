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
	if err := c.writeMirror(); err != nil {
		c.cacheError("mirror", err)
	}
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

func (c *ControlClient) writeMirror() error {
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
	b, _ := c.cfg.Verifier.signedState()
	name, raw, err := b.mirrorRecord()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	old, err := readRecoveryFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := persistBytesAtomic0600(path, raw); err != nil {
			return err
		}
	case err != nil:
		return err
	case !bytes.Equal(old, raw):
		return errors.New("controlws: damaged mirror entry")
	}
	names, err := mirrorNames(dir)
	if err != nil || len(names) <= 32 {
		return err
	}
	// Never prune an unrecognized or damaged file. It might contain the
	// only copy of a revocation. The Rust reader also fails closed here.
	for _, n := range names[:len(names)-32] {
		if _, _, err := c.checkMirrorEntry(n); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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
	names, err := mirrorNames(c.cfg.Recovery.MirrorDir)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 || len(names) > 32 {
		return nil, errors.New("controlws: incomplete mirror")
	}
	files := make(map[string][]byte, len(names))
	var latest recoveryBundle
	for _, name := range names {
		raw, b, err := c.checkMirrorEntry(name)
		if err != nil {
			return nil, err
		}
		files[name] = raw
		latest = b
	}
	_, floor := c.cfg.Verifier.signedState()
	if floor.Recovery == nil || latest.Projection.SignatureHex != floor.Recovery.Signature {
		return nil, errors.New("controlws: mirror differs from durable projection")
	}
	return files, nil
}
