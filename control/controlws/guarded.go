// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"errors"
	"sync"

	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
)

// GuardedControlClient wraps a Cloudflare `ControlClient` so a runtime
// `MigrationWatchdog` can atomically roll back an active `cf_canary_guarded`
// session to legacy Headscale (`controlclient.New`) without replacing the
// pointer identity held by `LocalBackend` (`b.cc == c`).
type GuardedControlClient struct {
	id              int64
	origOpts        controlclient.Options
	fallbackFactory func(controlclient.Options) (controlclient.Client, error)

	// dispatchMu serializes legacy state replay during FallbackToLegacy against
	// concurrent post-rollback LocalBackend mutator calls so updates are never
	// lost or reordered. Never held across fallbackFactory or old.Shutdown().
	dispatchMu     sync.Mutex
	mu             sync.Mutex
	active         controlclient.Client
	primaryCF      *ControlClient
	rolledBack     bool
	closed         bool
	loggedIn       bool
	loginFlags     controlclient.LoginFlags
	paused         bool
	hostinfo       *tailcfg.Hostinfo
	netinfo        *tailcfg.NetInfo
	tkaHead        string
	endpoints      []tailcfg.Endpoint
	discoPub       key.DiscoPublic
	ipFwdBroken    bool
	hasIPFwdBroken bool
	hasSetPaused   bool
}

var _ controlclient.Client = (*GuardedControlClient)(nil)

type guardedObserver struct {
	parent   *GuardedControlClient
	isLegacy bool
}

func (o *guardedObserver) SetControlClientStatus(_ controlclient.Client, st controlclient.Status) {
	if o.parent.origOpts.Observer == nil {
		return
	}
	if o.parent.isPhaseActive(o.isLegacy) {
		o.parent.origOpts.Observer.SetControlClientStatus(o.parent, st)
	}
}

// NewGuardedControlClient creates a guarded `controlclient.Client` starting on
// `ControlPlaneDO` and capable of one-way runtime fallback via `FallbackToLegacy`.
// When `fallbackFactory` is nil, `controlclient.New` (standard Headscale/ts2021) is used.
func NewGuardedControlClient(
	opts controlclient.Options,
	cfg ControlClientConfig,
	fallbackFactory func(controlclient.Options) (controlclient.Client, error),
) (*GuardedControlClient, error) {
	if fallbackFactory == nil {
		fallbackFactory = func(o controlclient.Options) (controlclient.Client, error) {
			return controlclient.New(o)
		}
	}
	g := &GuardedControlClient{
		id:              nextClientID.Add(1),
		origOpts:        opts,
		fallbackFactory: fallbackFactory,
		paused:          opts.StartPaused,
		discoPub:        opts.DiscoPublicKey,
	}

	cfObs := &guardedObserver{parent: g, isLegacy: false}
	cfOpts := opts
	cfOpts.Observer = cfObs
	// Keep outer Shutdown exclusively on GuardedControlClient.Shutdown so
	// rolling back CF -> legacy never tears down LocalBackend prematurely.
	cfOpts.Shutdown = nil
	cfOpts.SkipStartForTests = true

	cfClient, err := NewControlClient(cfOpts, cfg)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.active = cfClient
	g.primaryCF = cfClient
	g.mu.Unlock()
	if !opts.SkipStartForTests {
		cfClient.Start()
	}
	return g, nil
}

func (g *GuardedControlClient) isPhaseActive(isLegacy bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && g.rolledBack == isLegacy
}

// Connected reports whether the active CF control client is connected. Once
// rolled back to legacy Headscale, it returns false for CF connectivity.
func (g *GuardedControlClient) Connected() bool {
	g.mu.Lock()
	cf := g.primaryCF
	rb := g.rolledBack
	closed := g.closed
	g.mu.Unlock()
	if rb || closed || cf == nil {
		return false
	}
	return cf.Connected()
}

// IsRolledBack reports whether FallbackToLegacy has switched the delegate to legacy.
func (g *GuardedControlClient) IsRolledBack() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rolledBack
}

// NodePublic returns the initial CF control client's WireGuard NodePublic key.
func (g *GuardedControlClient) NodePublic() key.NodePublic {
	g.mu.Lock()
	cf := g.primaryCF
	g.mu.Unlock()
	if cf == nil {
		return key.NodePublic{}
	}
	return cf.NodePublic()
}

// FallbackToLegacy atomically switches from Cloudflare `controlws` to the
// legacy Headscale `controlclient.Client`, replaying the exact latest cached
// state serialized against concurrent mutators, and shutting down the old CF
// client without holding any locks. Safe to call multiple times.
func (g *GuardedControlClient) FallbackToLegacy() error {
	g.mu.Lock()
	if g.rolledBack || g.closed {
		g.mu.Unlock()
		return nil
	}
	legacyObs := &guardedObserver{parent: g, isLegacy: true}
	legacyOpts := g.origOpts
	legacyOpts.Observer = legacyObs
	legacyOpts.Shutdown = nil
	legacyOpts.StartPaused = true
	if !g.discoPub.IsZero() {
		legacyOpts.DiscoPublicKey = g.discoPub
	}
	g.mu.Unlock()

	legacy, err := g.fallbackFactory(legacyOpts)
	if err != nil {
		return err
	}

	g.dispatchMu.Lock()
	g.mu.Lock()
	if g.rolledBack || g.closed {
		g.mu.Unlock()
		g.dispatchMu.Unlock()
		legacy.Shutdown()
		return nil
	}
	// Capture the EXACT latest state at the moment of flipping rolledBack = true
	// so no update that arrived while fallbackFactory ran can be lost.
	hostinfo := g.hostinfo
	netinfo := g.netinfo
	tkaHead := g.tkaHead
	endpoints := append([]tailcfg.Endpoint(nil), g.endpoints...)
	discoPub := g.discoPub
	ipFwdBroken := g.ipFwdBroken
	hasIPFwdBroken := g.hasIPFwdBroken
	paused := g.paused
	hasSetPaused := g.hasSetPaused
	loggedIn := g.loggedIn
	loginFlags := g.loginFlags
	old := g.active

	g.rolledBack = true
	g.active = legacy
	g.mu.Unlock()

	// Replay cached LocalBackend state onto legacy while holding dispatchMu so
	// post-flip mutators strictly execute after replay finishes.
	if hostinfo != nil {
		legacy.SetHostinfo(hostinfo)
	}
	if netinfo != nil {
		legacy.SetNetInfo(netinfo)
	}
	if tkaHead != "" {
		legacy.SetTKAHead(tkaHead)
	}
	if len(endpoints) > 0 {
		legacy.UpdateEndpoints(endpoints)
	}
	if !discoPub.IsZero() {
		legacy.SetDiscoPublicKey(discoPub)
	}
	if hasIPFwdBroken {
		legacy.SetIPForwardingBroken(ipFwdBroken)
	}
	if hasSetPaused {
		legacy.SetPaused(paused)
	} else {
		legacy.SetPaused(g.origOpts.StartPaused)
	}
	if loggedIn {
		legacy.Login(loginFlags)
	}
	g.dispatchMu.Unlock()

	if old != nil {
		old.Shutdown()
	}
	return nil
}

func (g *GuardedControlClient) activeClient() controlclient.Client {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

func (g *GuardedControlClient) ClientID() int64 { return g.id }

func (g *GuardedControlClient) Shutdown() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	cur := g.active
	g.mu.Unlock()

	if g.origOpts.Shutdown != nil {
		g.origOpts.Shutdown()
	}
	if cur != nil {
		cur.Shutdown()
	}
}

func (g *GuardedControlClient) Login(flags controlclient.LoginFlags) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.loggedIn = true
	g.loginFlags = flags
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.Login(flags)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) Logout(ctx context.Context) error {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.loggedIn = false
	cur := g.active
	g.mu.Unlock()
	g.dispatchMu.Unlock()
	if cur == nil {
		return errors.New("controlws: guarded client has no active delegate")
	}
	return cur.Logout(ctx)
}

func (g *GuardedControlClient) SetPaused(paused bool) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.paused = paused
	g.hasSetPaused = true
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetPaused(paused)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) AuthCantContinue() bool {
	cur := g.activeClient()
	if cur == nil {
		return false
	}
	return cur.AuthCantContinue()
}

func (g *GuardedControlClient) SetHostinfo(hi *tailcfg.Hostinfo) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.hostinfo = hi
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetHostinfo(hi)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) SetNetInfo(ni *tailcfg.NetInfo) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.netinfo = ni
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetNetInfo(ni)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) SetTKAHead(headHash string) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.tkaHead = headHash
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetTKAHead(headHash)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) UpdateEndpoints(endpoints []tailcfg.Endpoint) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.endpoints = append([]tailcfg.Endpoint(nil), endpoints...)
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.UpdateEndpoints(endpoints)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) SetDiscoPublicKey(dk key.DiscoPublic) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.discoPub = dk
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetDiscoPublicKey(dk)
	}
	g.dispatchMu.Unlock()
}

func (g *GuardedControlClient) SetIPForwardingBroken(broken bool) {
	g.dispatchMu.Lock()
	g.mu.Lock()
	g.ipFwdBroken = broken
	g.hasIPFwdBroken = true
	cur := g.active
	g.mu.Unlock()
	if cur != nil {
		cur.SetIPForwardingBroken(broken)
	}
	g.dispatchMu.Unlock()
}
