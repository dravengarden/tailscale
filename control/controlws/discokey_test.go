// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"bytes"
	"os"
	"testing"

	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/util/eventbus"
	"github.com/sagernet/tailscale/util/usermetric"
	"github.com/sagernet/tailscale/wgengine/magicsock"
)

func TestDiscoKeyEnrollment(t *testing.T) {
	f := newCacheFixture(t)
	c := f.client(t)
	store := func() *DiscoKeyStore { return NewDiscoKeyStore(c.cfg.Verifier, f.edge, c.cfg.Telemetry) }
	first := store().LoadOrCreate()
	info, err := os.Stat(store().path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("key mode: %v %v", info, err)
	}
	cert := *f.edge.ParsedCert
	cert.IssuedAtMs++
	cert.ExpiresAtMs++
	f.edge.UpdateDeviceCert(f.edge.DeviceCert, &cert)
	if !store().LoadOrCreate().Equal(first) {
		t.Fatal("renewal replaced key")
	}
	for _, change := range []func(*DeviceCert){
		func(c *DeviceCert) { c.Generation++ },
		func(c *DeviceCert) { c.MachineKeyHex = "replacement" },
		func(c *DeviceCert) { c.AuthEpoch++ },
		func(c *DeviceCert) { c.StableID = "new-device" },
	} {
		next := cert
		change(&next)
		f.edge.UpdateDeviceCert(f.edge.DeviceCert, &next)
		k := store().LoadOrCreate()
		if k.Equal(first) || !k.Equal(store().LoadOrCreate()) {
			t.Fatal("wrong key after enrollment change")
		}
		first, cert = k, next
	}
}

func TestDiscoKeyStorageFailure(t *testing.T) {
	for _, tc := range []string{"damaged", "truncated", "unreadable"} {
		t.Run(tc, func(t *testing.T) {
			f := newCacheFixture(t)
			c := f.client(t)
			s := NewDiscoKeyStore(c.cfg.Verifier, f.edge, c.cfg.Telemetry)
			before := s.LoadOrCreate()
			raw, err := os.ReadFile(s.path)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "damaged":
				raw[0] ^= 1
				err = os.WriteFile(s.path, raw, 0600)
			case "truncated":
				err = os.Truncate(s.path, 3)
			case "unreadable":
				if err := os.Rename(s.path, s.path+".old"); err != nil {
					t.Fatal(err)
				}
				err = os.Mkdir(s.path, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			after := s.LoadOrCreate()
			if after.IsZero() || after.Equal(before) {
				t.Fatal("failed to generate replacement")
			}
			if tc != "unreadable" && !after.Equal(s.LoadOrCreate()) {
				t.Fatal("replacement not persisted")
			}
			log, err := os.ReadFile(f.path + ".log")
			if err != nil || c.cfg.Telemetry.Snapshot().DiscoKeyErrors == 0 || !bytes.Contains(log, []byte("control_disco_key_error")) {
				t.Fatalf("missing telemetry: %v", err)
			}
		})
	}
}

func TestMagicsockDiscoRotation(t *testing.T) {
	f := newCacheFixture(t)
	c := f.client(t)
	s := NewDiscoKeyStore(c.cfg.Verifier, f.edge, c.cfg.Telemetry)
	initial := s.LoadOrCreate()
	bus := eventbus.New()
	defer bus.Close()
	m, err := magicsock.NewConn(magicsock.Options{
		Logf: t.Logf, NetMon: netmon.NewStatic(), EventBus: bus, TestOnlyPacketListener: loopbackListener{},
		DisablePortMapper: true, Metrics: new(usermetric.Registry), ForceDiscoKey: initial, RotateDiscoKey: s.Rotate,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.RotateDiscoKey(); err != nil {
		t.Fatal(err)
	}
	current := m.DiscoPublicKey()
	if current == initial.Public() || current != s.LoadOrCreate().Public() {
		t.Fatal("rotation lost on disk")
	}
	// Fail the write without changing the actual saved file.
	path := s.path
	s.path = path + "/not-a-directory"
	if err := m.RotateDiscoKey(); err == nil {
		t.Fatal("rotation succeeded without persistence")
	}
	s.path = path
	if current != m.DiscoPublicKey() || current != s.LoadOrCreate().Public() {
		t.Fatal("rotation failure split disk and running keys")
	}
}
