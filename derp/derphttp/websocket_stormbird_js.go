// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build js

package derphttp

import (
	"context"
	"errors"
	"net"
	"net/url"

	"github.com/sagernet/tailscale/tailcfg"
)

func resolveStormbirdWebSocket(_ *tailcfg.DERPRegion, _ *url.URL, _ func(*tailcfg.DERPNode) string) (int, string, bool) {
	return 0, "", false
}

func (*RelayQuota) dialStormbirdWebsocket(_ context.Context, _ int, _ string) (net.Conn, error) {
	return nil, errors.New("stormbird native websocket disabled on js")
}
