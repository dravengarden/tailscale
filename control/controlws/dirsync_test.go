// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"errors"
	"syscall"
	"testing"
)

type testDir struct {
	syncErr, closeErr error
	closed            bool
}

func (d *testDir) Sync() error  { return d.syncErr }
func (d *testDir) Close() error { d.closed = true; return d.closeErr }

func TestMirrorPruneDirSync(t *testing.T) {
	for _, tc := range []struct{ sync, close, want error }{
		{syscall.EINVAL, nil, nil},
		{syscall.ENOTSUP, nil, nil},
		{syscall.EIO, nil, syscall.EIO},
		{syscall.EINVAL, syscall.EIO, syscall.EIO},
	} {
		d := &testDir{syncErr: tc.sync, closeErr: tc.close}
		if err := syncAndCloseDir(d); !errors.Is(err, tc.want) || !d.closed {
			t.Errorf("sync %v close %v: got %v, closed %v", tc.sync, tc.close, err, d.closed)
		}
	}
}
