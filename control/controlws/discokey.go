// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sagernet/tailscale/types/key"
	"go4.org/mem"
)

// DiscoKeyStore persists a discovery key for a single enrollment. Install it
// on tsnet.Server before Start, only when using the CF control client.
type DiscoKeyStore struct {
	path      string
	identity  string
	telemetry *TelemetryRecorder
}

// NewDiscoKeyStore binds the key to the enrollment, not the certificate's
// renewal timestamps. An empty monotonic path keeps the key memory-only.
func NewDiscoKeyStore(cv *ClientVerifier, edge *EdgeClient, telemetry *TelemetryRecorder) *DiscoKeyStore {
	s := &DiscoKeyStore{telemetry: telemetry}
	_, cert := edge.Credentials()
	if cv.storePath != "" && cert != nil {
		s.path = cv.storePath + ".disco"
		s.identity = fmt.Sprintf("%q/%d/%d/%q", cert.StableID, cert.Generation, cert.AuthEpoch, cert.MachineKeyHex)
	}
	return s
}

// The fixed-size v1 record is a random private key and a checksum covering
// both it and the enrollment. The checksum detects corruption and key reuse
// across enrollments. File permissions protect the secret.
func (s *DiscoKeyStore) checksum(raw []byte) [32]byte {
	return sha256.Sum256(append([]byte("cf-tailnet-disco-v1/"+s.identity+"/"), raw...))
}

func (s *DiscoKeyStore) read() (key.DiscoPrivate, error) {
	// Reject links and special files before opening (a FIFO could stall startup).
	info, err := os.Lstat(s.path)
	if err != nil {
		return key.DiscoPrivate{}, err
	}
	var data [32 + sha256.Size]byte
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(data)) {
		return key.DiscoPrivate{}, errors.New("invalid discovery key file mode or size")
	}
	f, err := os.Open(s.path)
	if err != nil {
		return key.DiscoPrivate{}, err
	}
	defer f.Close()
	if _, err := io.ReadFull(f, data[:]); err != nil {
		return key.DiscoPrivate{}, err
	}
	sum := s.checksum(data[:32])
	if !bytes.Equal(sum[:], data[32:]) {
		return key.DiscoPrivate{}, errors.New("discovery key damaged or enrollment changed")
	}
	k := key.DiscoPrivateFromRaw32(mem.B(data[:32]))
	if k.IsZero() {
		return key.DiscoPrivate{}, errors.New("empty discovery key")
	}
	return k, nil
}

func (s *DiscoKeyStore) record(op string, err error) {
	if s.telemetry != nil {
		s.telemetry.discoKeyErrors.Add(1)
		s.telemetry.emitJSONL("control_disco_key_error", map[string]any{"operation": op, "reason": err.Error()})
	}
}

// LoadOrCreate always returns a usable key, even if storage is unavailable.
func (s *DiscoKeyStore) LoadOrCreate() key.DiscoPrivate {
	if s.path == "" {
		return key.NewDisco()
	}
	k, err := s.read()
	if err == nil {
		return k
	}
	if !errors.Is(err, os.ErrNotExist) {
		s.record("load", err)
	}
	k, _ = s.Rotate()
	return k
}

// Rotate prepares a replacement before magicsock publishes its public key.
// On a failed write the caller keeps the running key, except during startup.
func (s *DiscoKeyStore) Rotate() (key.DiscoPrivate, error) {
	if s.path == "" {
		return key.NewDisco(), nil
	}
	var data [32 + sha256.Size]byte
	rand.Read(data[:32])
	// Match key.NewDisco's Curve25519 clamping before importing the bytes.
	data[0] &= 248
	data[31] = (data[31] & 127) | 64
	sum := s.checksum(data[:32])
	copy(data[32:], sum[:])
	k := key.DiscoPrivateFromRaw32(mem.B(data[:32]))
	if err := persistBytesAtomic0600(s.path, data[:]); err != nil {
		s.record("save", err)
		// A directory sync error can occur after the rename succeeded.
		if stored, readErr := s.read(); readErr != nil || !stored.Equal(k) {
			return k, err
		}
	}
	return k, nil
}
