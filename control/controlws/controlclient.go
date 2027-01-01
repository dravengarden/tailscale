// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package controlws

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/logger"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/types/persist"
)

const (
	// DefaultControlKeepaliveInterval drives Cloudflare zero-wake TEXT ping/pong.
	DefaultControlKeepaliveInterval = 45 * time.Second
	// DefaultControlKeepaliveTimeout enforces client-driven liveness (chg-y2eyh0: 90 s).
	DefaultControlKeepaliveTimeout = 90 * time.Second
	// DefaultRefreshRetryCooldown avoids waking ControlPlaneDO repeatedly if a
	// projection_refresh or cert_renew request is retried before server rotation.
	DefaultRefreshRetryCooldown = 5 * time.Minute
	// DefaultEndpointDebounce coalesces rapid endpoint churn (chg-y2eyh0: >= 1 s).
	DefaultEndpointDebounce = 1 * time.Second
	// DefaultUnauthorizedMinBackoff / MaxBackoff prevent hammering /v1/control/ws
	// every 30 s when a device's 7-day DeviceCert has expired while offline.
	DefaultUnauthorizedMinBackoff = 1 * time.Minute
	DefaultUnauthorizedMaxBackoff = 15 * time.Minute
	// ControlCloseRevoked matches `ControlPlaneDO` close code 4003.
	ControlCloseRevoked websocket.StatusCode = 4003
)

var (
	errRefreshWorkerPeers  = errors.New("controlws: reconnecting for a fresh Worker peer snapshot after adoption")
	ErrControlRevoked      = errors.New("controlws: device revoked by control plane (4003)")
	ErrControlUnauthorized = errors.New("controlws: device credentials rejected by edge/control (401)")
	ErrKeepaliveTimeout    = errors.New("controlws: keepalive pong timeout")
	nextClientID           atomic.Int64
)

// ControlClientConfig configures a Cloudflare `ControlPlaneDO` WebSocket
// `controlclient.Client` implementation.
type ControlClientConfig struct {
	Recovery                *RecoveryConfig
	Edge                    *EdgeClient
	Verifier                *ClientVerifier
	Telemetry               *TelemetryRecorder
	KeepaliveInterval       time.Duration
	KeepaliveTimeout        time.Duration
	RefreshRetryCooldown    time.Duration
	EndpointDebounce        time.Duration
	UnauthorizedMinBackoff  time.Duration
	UnauthorizedMaxBackoff  time.Duration
	BackoffLkgCheckInterval time.Duration
	DeviceCertPath          string
	NodePrivate             key.NodePrivate
	DiscoPublic             key.DiscoPublic
	MachinePublic           key.MachinePublic
	SelfHomeDERP            int
	// OnNetMap is an optional callback invoked alongside Observer.SetControlClientStatus
	// (useful for shadow mode observers and integration tests).
	OnNetMap func(*netmap.NetworkMap)
	// OnKeepalivePong is invoked when a zero-wake Edge TEXT "pong" arrives.
	OnKeepalivePong func()
	// OnDeviceCertRenewed is invoked after a renewed DeviceCert is verified and applied.
	OnDeviceCertRenewed func(*DeviceCert)
	// OnRevoked is invoked when the server terminates the socket with 4003.
	OnRevoked func()
}

type controlServerMsg struct {
	RetryAfter int             `json:"retry_after_secs,omitempty"`
	Type       string          `json:"type"`
	Envelope   *SignedEnvelope `json:"envelope,omitempty"`
	Delegation *SignedEnvelope `json:"delegation,omitempty"`
	Runtime    *NodeRuntime    `json:"runtime,omitempty"`
	Runtimes   []*NodeRuntime  `json:"runtimes,omitempty"`
}

// ControlClient implements `controlclient.Client` against Cloudflare
// `ControlPlaneDO` (`/v1/control/ws`), verifying signed projections and
// machine-key-certified peer `EphemeralKeyCert`s before pushing `*netmap.NetworkMap`
// updates to `LocalBackend` (`controlclient.Observer`).
type publishedRuntimeSnapshot struct {
	valid     bool
	nodePub   key.NodePublic
	discoPub  key.DiscoPublic
	homeDERP  int
	endpoints []netip.AddrPort
	sentAtMs  uint64
}

type ControlClient struct {
	id                      int64
	cfg                     ControlClientConfig
	opts                    controlclient.Options
	logf                    logger.Logf
	keepalive               time.Duration
	keepaliveTimeout        time.Duration
	refreshRetryCooldown    time.Duration
	endpointDebounce        time.Duration
	unauthorizedMinBackoff  time.Duration
	unauthorizedMaxBackoff  time.Duration
	backoffLkgCheckInterval time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	delivery           *deliveryState
	certMu             sync.Mutex
	applyMu            sync.Mutex // serializes control, recovery and cache commits
	mu                 sync.Mutex
	started            bool
	paused             bool
	revoked            bool
	closed             bool
	lkgFailedClosed    bool
	healthConnected    bool
	sessionReady       bool
	sessionPublished   bool // first runtime written on activeConn
	sessionBelowFloor  bool // Worker projection refused; scoped to activeConn
	awaitingSnapshot   bool // survives reconnect until the new initial list is processed
	activeConn         *websocket.Conn
	activeWriteMu      sync.Mutex
	nodePriv           key.NodePrivate
	discoPub           key.DiscoPublic
	machinePub         key.MachinePublic
	selfHomeDERP       int
	selfEndpoints      []netip.AddrPort
	publication        runtimePublication
	lastPublished      publishedRuntimeSnapshot
	verifiedPeers      map[string]*VerifiedPeerRuntime
	peerCertChanged    bool
	lastNetMap         *netmap.NetworkMap
	lastProjReqAt      time.Time
	lastCertReqAt      time.Time
	pendingCertPersist *SignedEnvelope
	pendingCertParsed  *DeviceCert
	updateNotifyCh     chan struct{}
	maintNotifyCh      chan struct{}
	unpauseNotifyCh    chan struct{}
}

var _ controlclient.Client = (*ControlClient)(nil)

// NewControlClient creates a `controlclient.Client` backed by `ControlPlaneDO`.
// Call `Login(...)` (or `Start()`) to begin the background WebSocket loop.
func NewControlClient(opts controlclient.Options, cfg ControlClientConfig) (*ControlClient, error) {
	if cfg.Edge == nil {
		return nil, errors.New("controlws: incomplete EdgeClient credentials")
	}
	devCert, parsedCert := cfg.Edge.Credentials()
	if parsedCert == nil || devCert == nil || len(cfg.Edge.MachinePriv) != ed25519.PrivateKeySize {
		return nil, errors.New("controlws: incomplete EdgeClient credentials")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("controlws: ClientVerifier is required")
	}
	if cfg.Recovery != nil {
		rc := *cfg.Recovery
		if rc.HawkID == "" || cfg.Verifier.storePath == "" || (rc.HawkID != parsedCert.StableID && (rc.MirrorDir != "" || rc.PublicationDir != "")) {
			return nil, errors.New("controlws: invalid recovery configuration")
		}
		cfg.Recovery = &rc
		cfg.Verifier.mu.Lock()
		cfg.Verifier.trackRecovery = true
		cfg.Verifier.mu.Unlock()
	}
	nodePriv := cfg.NodePrivate
	if nodePriv.IsZero() && !opts.Persist.PrivateNodeKey.IsZero() {
		nodePriv = opts.Persist.PrivateNodeKey
	}
	if nodePriv.IsZero() {
		nodePriv = key.NewNode()
	}
	discoPub := cfg.DiscoPublic
	if discoPub.IsZero() {
		discoPub = opts.DiscoPublicKey
	}
	machinePub := cfg.MachinePublic
	if machinePub.IsZero() && opts.GetMachinePrivateKey != nil {
		if mpriv, err := opts.GetMachinePrivateKey(); err == nil {
			machinePub = mpriv.Public()
		}
	}
	logf := opts.Logf
	if logf == nil {
		logf = logger.Discard
	}
	keepalive := cfg.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = DefaultControlKeepaliveInterval
	}
	keepaliveTimeout := cfg.KeepaliveTimeout
	if keepaliveTimeout <= 0 {
		if keepalive == DefaultControlKeepaliveInterval {
			keepaliveTimeout = DefaultControlKeepaliveTimeout
		} else {
			keepaliveTimeout = 2*keepalive + keepalive/2
		}
	}
	refreshCooldown := cfg.RefreshRetryCooldown
	if refreshCooldown <= 0 {
		refreshCooldown = DefaultRefreshRetryCooldown
	}
	endpointDebounce := cfg.EndpointDebounce
	if endpointDebounce == 0 {
		endpointDebounce = DefaultEndpointDebounce
	} else if endpointDebounce < 0 {
		endpointDebounce = 0
	}
	unauthMin := cfg.UnauthorizedMinBackoff
	if unauthMin <= 0 {
		unauthMin = DefaultUnauthorizedMinBackoff
	}
	unauthMax := cfg.UnauthorizedMaxBackoff
	if unauthMax <= 0 {
		unauthMax = DefaultUnauthorizedMaxBackoff
	}
	if unauthMax < unauthMin {
		unauthMax = unauthMin
	}
	lkgCheckInterval := cfg.BackoffLkgCheckInterval
	if lkgCheckInterval <= 0 {
		lkgCheckInterval = 30 * time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &ControlClient{
		id:                      nextClientID.Add(1),
		cfg:                     cfg,
		opts:                    opts,
		logf:                    logf,
		keepalive:               keepalive,
		keepaliveTimeout:        keepaliveTimeout,
		refreshRetryCooldown:    refreshCooldown,
		endpointDebounce:        endpointDebounce,
		unauthorizedMinBackoff:  unauthMin,
		unauthorizedMaxBackoff:  unauthMax,
		backoffLkgCheckInterval: lkgCheckInterval,
		ctx:                     ctx,
		cancel:                  cancel,
		done:                    make(chan struct{}),
		paused:                  opts.StartPaused,
		nodePriv:                nodePriv,
		discoPub:                discoPub,
		machinePub:              machinePub,
		selfHomeDERP:            cfg.SelfHomeDERP,
		verifiedPeers:           make(map[string]*VerifiedPeerRuntime),
		updateNotifyCh:          make(chan struct{}, 1),
		maintNotifyCh:           make(chan struct{}, 1),
		unpauseNotifyCh:         make(chan struct{}, 1),
	}
	if cfg.Recovery != nil {
		c.delivery = &deliveryState{now: time.Now, lastWorker: time.Now()}
	}
	if !opts.SkipStartForTests {
		c.Start()
	}
	return c, nil
}

// Start begins the background control-plane WebSocket loop (idempotent).
func (c *ControlClient) Start() {
	c.mu.Lock()
	if c.started || c.closed {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.mu.Unlock()
	go c.runLoop()
}

func (c *ControlClient) ClientID() int64 { return c.id }

func (c *ControlClient) AuthCantContinue() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revoked
}

func (c *ControlClient) Login(_ controlclient.LoginFlags) {
	c.Start()
	c.SetPaused(false)
}

func (c *ControlClient) Logout(_ context.Context) error {
	c.Shutdown()
	return nil
}

func (c *ControlClient) SetPaused(paused bool) {
	c.mu.Lock()
	wasPaused := c.paused
	c.paused = paused
	if paused {
		c.sessionReady = false
	}
	c.syncHealthLocked(false)
	conn := c.activeConn
	c.mu.Unlock()
	// LocalBackend can pause us while holding its own lock. Never wait
	// for applyMu here: a concurrent commit may be notifying that backend.
	if paused && c.delivery != nil {
		if srv := c.delivery.server.Load(); srv != nil {
			srv.Close()
		}
	}
	if paused && conn != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "paused")
	}
	if wasPaused && !paused {
		select {
		case c.unpauseNotifyCh <- struct{}{}:
		default:
		}
	}
}

func (c *ControlClient) Shutdown() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.syncHealthLocked(false)
	started := c.started
	conn := c.activeConn
	c.mu.Unlock()

	if c.opts.Shutdown != nil {
		c.opts.Shutdown()
	}
	c.cancel()
	if conn != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "shutdown")
	}
	if started {
		<-c.done
	}
}

func (c *ControlClient) SetHostinfo(_ *tailcfg.Hostinfo) {}

func (c *ControlClient) SetNetInfo(ni *tailcfg.NetInfo) {
	if ni == nil {
		return
	}
	c.mu.Lock()
	changed := ni.PreferredDERP != c.selfHomeDERP
	c.selfHomeDERP = ni.PreferredDERP
	c.mu.Unlock()
	if changed {
		c.signalRuntimeUpdate()
	}
}

func (c *ControlClient) SetTKAHead(_ string) {}

func (c *ControlClient) UpdateEndpoints(endpoints []tailcfg.Endpoint) {
	aps := make([]netip.AddrPort, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep.Addr.IsValid() {
			aps = append(aps, ep.Addr)
		}
	}
	c.mu.Lock()
	changed := !slices.Equal(c.selfEndpoints, aps)
	if changed {
		c.selfEndpoints = aps
	}
	c.mu.Unlock()
	if changed {
		c.signalRuntimeUpdate()
	}
}

func (c *ControlClient) SetDiscoPublicKey(dk key.DiscoPublic) {
	c.mu.Lock()
	changed := dk != c.discoPub
	c.discoPub = dk
	c.mu.Unlock()
	if changed {
		c.signalRuntimeUpdate()
	}
}

func (c *ControlClient) SetIPForwardingBroken(_ bool) {}

// Connected reports whether the control-plane WebSocket is currently live,
// has published this session's initial runtime_update, and has committed a
// verified NetworkMap without being revoked, fail-closed, or closed.
func (c *ControlClient) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectedLocked()
}

// Serialize the signal with every change in Connected, including session
// teardown. A pong can refresh a usable session but never revive one.
func (c *ControlClient) syncHealthLocked(pong bool) {
	connected := c.connectedLocked()
	if c.opts.HealthTracker != nil && (connected != c.healthConnected || (pong && connected)) {
		c.healthConnected = connected
		c.opts.HealthTracker.SetControlWSConnected(c.id, connected)
	}
}

func (c *ControlClient) connectedLocked() bool {
	return !c.paused && c.activeConn != nil && c.sessionReady && c.sessionPublished && !c.awaitingSnapshot && !c.revoked && !c.closed && !c.lkgFailedClosed && c.lastNetMap != nil
}

// LastNetMap returns the most recently verified and built `*netmap.NetworkMap`.
func (c *ControlClient) LastNetMap() *netmap.NetworkMap {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastNetMap
}

// NodePublic returns this control client's active WireGuard NodePublic key.
func (c *ControlClient) NodePublic() key.NodePublic {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodePriv.Public()
}

// ErrRuntimeDeferred means publication is scheduled but has not been written.
var ErrRuntimeDeferred = errors.New("controlws: runtime publication deferred")

// SendRuntimeUpdateNow signs and transmits a fresh `runtime_update` over the
// active control WebSocket. ErrRuntimeDeferred leaves the update scheduled.
func (c *ControlClient) SendRuntimeUpdateNow(ctx context.Context) error {
	c.mu.Lock()
	conn := c.activeConn
	c.mu.Unlock()
	if conn == nil {
		return errors.New("controlws: not connected")
	}
	c.publication.mu.Lock()
	defer c.publication.mu.Unlock()
	return c.publishLocked(ctx, conn, true, false)
}

func (c *ControlClient) signalRuntimeUpdate() {
	select {
	case c.updateNotifyCh <- struct{}{}:
	default:
	}
}

func (c *ControlClient) signalMaintenance() {
	select {
	case c.maintNotifyCh <- struct{}{}:
	default:
	}
}

func (c *ControlClient) runLoop() {
	defer close(c.done)
	const minBackoff = 500 * time.Millisecond
	const maxBackoff = 30 * time.Second
	backoff := minBackoff
	authBackoff := c.unauthorizedMinBackoff
	first := true

	for {
		if c.ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		paused := c.paused
		revoked := c.revoked
		c.mu.Unlock()
		if revoked {
			return
		}
		if paused {
			select {
			case <-c.ctx.Done():
				return
			case <-c.unpauseNotifyCh:
				continue
			}
		}

		if first {
			first = false
			c.restoreCache()
			if c.delivery != nil {
				stop := c.startRecovery()
				defer stop()
			}
			continue
		}
		sessionStart := time.Now()
		healthy, err := c.runOneSession()
		if c.ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrControlRevoked) {
			return
		}
		if healthy || time.Since(sessionStart) >= maxBackoff {
			backoff = minBackoff
			authBackoff = c.unauthorizedMinBackoff
		}
		waitFor := backoff
		// Violations survive reconnects. Ordinary publication refusals
		// must never prevent the client from receiving control messages.
		if websocket.CloseStatus(err) == 4008 {
			waitFor = max(waitFor, 5*time.Minute)
		}
		if errors.Is(err, errRefreshWorkerPeers) {
			// Adoption is broadcast to the whole fleet at once.
			waitFor += rand.N(backoff)
		}
		if errors.Is(err, ErrControlUnauthorized) {
			// Avoid hammering the Edge every 30s with an expired DeviceCert;
			// back off up to 15m and re-check disk in case an operator refreshed it.
			waitFor = authBackoff
			authBackoff *= 2
			if authBackoff > c.unauthorizedMaxBackoff {
				authBackoff = c.unauthorizedMaxBackoff
			}
		} else {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
		if err != nil {
			c.logf("controlws: session ended: %v (reconnecting in %v)", err, waitFor)
		}
		// Wait in <=30s slices so offline LKG fail-closed eviction is never delayed
		// by a long 401 backoff, and wake early if an operator refreshed DeviceCertPath.
		if !c.sleepBackoffWithLkgCheck(waitFor, errors.Is(err, ErrControlUnauthorized)) {
			return
		}
	}
}

func (c *ControlClient) sleepBackoffWithLkgCheck(waitFor time.Duration, checkCertReload bool) bool {
	maxSlice := c.backoffLkgCheckInterval
	if maxSlice <= 0 {
		maxSlice = 30 * time.Second
	}
	deadline := time.Now().Add(waitFor)
	for {
		c.enforceLkgLease(uint64(time.Now().UnixMilli()), time.Now())
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return true
		}
		slice := remaining
		if slice > maxSlice {
			slice = maxSlice
		}
		timer := time.NewTimer(slice)
		select {
		case <-c.ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
		c.enforceLkgLease(uint64(time.Now().UnixMilli()), time.Now())
		if checkCertReload && c.tryReloadDeviceCertFromDisk() {
			return true
		}
	}
}

func (c *ControlClient) controlWSURL() string {
	u := strings.TrimRight(c.cfg.Edge.BaseURL, "/")
	if strings.HasPrefix(u, "https://") {
		u = "wss://" + strings.TrimPrefix(u, "https://")
	} else if strings.HasPrefix(u, "http://") {
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u + "/v1/control/ws"
}

func (c *ControlClient) tryReloadDeviceCertFromDisk() bool {
	if c.cfg.DeviceCertPath == "" {
		return false
	}
	raw, err := os.ReadFile(c.cfg.DeviceCertPath)
	if err != nil {
		return false
	}
	var env SignedEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return false
	}
	if VerifyEnvelope(&env, DomainDeviceCert, c.cfg.Verifier.authorityPub) != nil {
		return false
	}
	var reloaded DeviceCert
	if decodeStrictJSON(env.Payload, &reloaded) != nil {
		return false
	}
	_, cur := c.cfg.Edge.Credentials()
	if cur == nil ||
		reloaded.Version != 1 ||
		reloaded.StableID != cur.StableID ||
		reloaded.Generation != cur.Generation ||
		reloaded.MachineKeyHex != cur.MachineKeyHex ||
		reloaded.AuthEpoch < cur.AuthEpoch ||
		reloaded.ExpiresAtMs <= reloaded.IssuedAtMs ||
		reloaded.ExpiresAtMs <= cur.ExpiresAtMs {
		return false
	}
	c.cfg.Edge.UpdateDeviceCert(&env, &reloaded)
	return true
}

func (c *ControlClient) runOneSession() (bool, error) {
	dialCtx, dialCancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer dialCancel()

	// If local DeviceCert is expired, check whether an operator refreshed it on disk.
	if _, cur := c.cfg.Edge.Credentials(); cur != nil && uint64(time.Now().UnixMilli()) >= cur.ExpiresAtMs {
		c.tryReloadDeviceCertFromDisk()
	}

	ch, err := c.cfg.Edge.FetchChallenge(dialCtx)
	if err != nil {
		return false, fmt.Errorf("fetch challenge: %w", err)
	}
	deviceCert, parsedCert := c.cfg.Edge.Credentials()
	sigHex := SignChallengeProof(c.cfg.Edge.MachinePriv, ch, parsedCert, "control-ws")
	certBytes, err := json.Marshal(deviceCert)
	if err != nil {
		return false, err
	}
	chBytes, err := json.Marshal(ch)
	if err != nil {
		return false, err
	}
	hdr := http.Header{}
	hdr.Set("X-Stormbird-Device-Cert", base64.StdEncoding.EncodeToString(certBytes))
	hdr.Set("X-Stormbird-Challenge", base64.StdEncoding.EncodeToString(chBytes))
	hdr.Set("X-Stormbird-Challenge-Sig", sigHex)

	conn, resp, err := websocket.Dial(dialCtx, c.controlWSURL(), &websocket.DialOptions{
		HTTPClient: c.cfg.Edge.httpClient(),
		HTTPHeader: hdr,
	})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			c.handleRevoked()
			return false, ErrControlRevoked
		}
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			c.tryReloadDeviceCertFromDisk()
			return false, fmt.Errorf("%w: %v", ErrControlUnauthorized, err)
		}
		return false, fmt.Errorf("dial control ws: %w", err)
	}
	conn.SetReadLimit(4 * 1024 * 1024)

	c.mu.Lock()
	// Pause or shutdown can race either the challenge or the upgrade.
	// Never install a socket whose initial projection would be dropped.
	if c.paused || c.closed || c.revoked {
		c.mu.Unlock()
		conn.CloseNow()
		return false, nil
	}
	c.activeConn = conn
	c.sessionPublished = false
	c.sessionReady = false
	c.sessionBelowFloor = false
	c.syncHealthLocked(false)
	c.mu.Unlock()
	refreshPeers := false
	defer func() {
		c.mu.Lock()
		if c.activeConn == conn {
			c.activeConn = nil
			c.sessionReady = false
			c.syncHealthLocked(false)
		}
		c.mu.Unlock()
		if refreshPeers {
			// Close waits up to 5 s for the Worker's close frame. The
			// device lacks peers until it has reconnected, so do not wait.
			go conn.Close(websocket.StatusNormalClosure, "refresh")
			return
		}
		_ = conn.Close(websocket.StatusNormalClosure, "session end")
	}()

	sessCtx, sessCancel := context.WithCancel(c.ctx)
	defer sessCancel()

	var sessionHealthy atomic.Bool
	retry := time.NewTimer(time.Hour)
	retry.Stop()
	c.publication.mu.Lock()
	c.publication.timer = retry
	c.publication.pending = nil
	c.publication.deferred = false
	c.publication.mu.Unlock()
	defer func() {
		c.publication.mu.Lock()
		retry.Stop()
		c.publication.timer = nil
		c.publication.mu.Unlock()
	}()

	// A deferred publication must not block incoming projections or peers.
	// sessionReady gates reads; sessionPublished separately gates health.
	if err := c.sendRuntimeUpdate(sessCtx, conn, true); err != nil {
		return false, fmt.Errorf("initial runtime_update: %w", err)
	}
	c.mu.Lock()
	if c.activeConn == conn && c.delivery == nil {
		c.sessionReady = true
		c.syncHealthLocked(false)
	}
	c.mu.Unlock()
	// Proactively check cert/projection renewal immediately on connect (e.g., if
	// the device was offline for days and its 7-day DeviceCert is past 50% TTL).
	c.signalMaintenance()

	// Keepalive, exact monotonic pong-deadline timer, maintenance, and debounced
	// runtime_update writer goroutine.
	writeErrCh := make(chan error, 1)
	pongCh := make(chan struct{}, 1)
	go func() {
		pingTicker := time.NewTicker(c.keepalive)
		defer pingTicker.Stop()
		livenessTimer := time.NewTimer(c.keepaliveTimeout)
		defer livenessTimer.Stop()
		var debounceTimer *time.Timer
		var debounceCh <-chan time.Time
		stopDebounce := func() {
			if debounceTimer != nil {
				if !debounceTimer.Stop() {
					select {
					case <-debounceTimer.C:
					default:
					}
				}
				debounceTimer = nil
				debounceCh = nil
			}
		}
		defer stopDebounce()

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-retry.C:
				if err := c.retryRuntime(sessCtx, conn); err != nil {
					writeErrCh <- err
					sessCancel()
					return
				}
			case <-pongCh:
				if !livenessTimer.Stop() {
					select {
					case <-livenessTimer.C:
					default:
					}
				}
				livenessTimer.Reset(c.keepaliveTimeout)
			case <-livenessTimer.C:
				writeErrCh <- ErrKeepaliveTimeout
				sessCancel()
				return
			case <-pingTicker.C:
				wctx, wcancel := context.WithTimeout(sessCtx, 5*time.Second)
				c.activeWriteMu.Lock()
				err := conn.Write(wctx, websocket.MessageText, []byte("ping"))
				c.activeWriteMu.Unlock()
				wcancel()
				if err != nil {
					writeErrCh <- err
					sessCancel()
					return
				}
				if err := c.maybeSendMaintenance(sessCtx, conn); err != nil {
					writeErrCh <- err
					sessCancel()
					return
				}
			case <-c.maintNotifyCh:
				if err := c.maybeSendMaintenance(sessCtx, conn); err != nil {
					writeErrCh <- err
					sessCancel()
					return
				}
			case <-c.updateNotifyCh:
				c.mu.Lock()
				homeChanged := c.selfHomeDERP != c.lastPublished.homeDERP
				c.mu.Unlock()
				if homeChanged || c.endpointDebounce <= 0 {
					stopDebounce()
					if err := c.sendRuntimeUpdate(sessCtx, conn, false); err != nil {
						writeErrCh <- err
						sessCancel()
						return
					}
					continue
				}
				stopDebounce()
				debounceTimer = time.NewTimer(c.endpointDebounce)
				debounceCh = debounceTimer.C
			case <-debounceCh:
				debounceTimer = nil
				debounceCh = nil
				if err := c.sendRuntimeUpdate(sessCtx, conn, false); err != nil {
					writeErrCh <- err
					sessCancel()
					return
				}
			}
		}
	}()

	for {
		msgType, data, err := conn.Read(sessCtx)
		if err != nil {
			if websocket.CloseStatus(err) == 4008 {
				return sessionHealthy.Load(), err
			}
			if websocket.CloseStatus(err) == ControlCloseRevoked {
				c.handleRevoked()
				return false, ErrControlRevoked
			}
			select {
			case werr := <-writeErrCh:
				return sessionHealthy.Load(), werr
			default:
				return sessionHealthy.Load(), err
			}
		}
		if msgType != websocket.MessageText {
			continue
		}
		if string(data) == "pong" {
			c.mu.Lock()
			c.syncHealthLocked(true)
			c.mu.Unlock()
			c.workerPong()
			select {
			case pongCh <- struct{}{}:
			default:
			}
			if c.cfg.Telemetry != nil {
				c.cfg.Telemetry.RecordWSKeepalivePong(0)
			}
			if c.cfg.OnKeepalivePong != nil {
				c.cfg.OnKeepalivePong()
			}
			continue
		}
		accepted, refresh := c.handleWorkerMessage(data)
		if refresh {
			refreshPeers = true
			return true, errRefreshWorkerPeers
		}
		if accepted {
			sessionHealthy.Store(true)
		}
	}
}

func (c *ControlClient) sendControlTextJSON(ctx context.Context, conn *websocket.Conn, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	c.activeWriteMu.Lock()
	err = conn.Write(wctx, websocket.MessageText, raw)
	c.activeWriteMu.Unlock()
	return err
}

func (c *ControlClient) enforceLkgLease(wallNowMs uint64, monoNow time.Time) LkgStatus {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	status := c.enforceLeaseLocked(wallNowMs, monoNow)
	if status == LkgActive && c.usable() {
		c.retryPersistence()
	}
	return status
}

func (c *ControlClient) enforceLeaseLocked(wallNowMs uint64, monoNow time.Time) LkgStatus {
	status := c.cfg.Verifier.LkgStatus(wallNowMs, monoNow)
	if status != LkgActive {
		c.checkListenerLocked()
	}
	if status != LkgFailClosed {
		return status
	}
	c.mu.Lock()
	alreadyFailed := c.lkgFailedClosed
	prevNetMap := c.lastNetMap
	c.lkgFailedClosed = true
	clear(c.verifiedPeers)
	c.lastNetMap = nil
	c.syncHealthLocked(false)
	c.mu.Unlock()
	if !alreadyFailed {
		c.emitFailClosedStatus(prevNetMap, errors.New("controlws: LKG lease expired (fail-closed)"))
	}
	return status
}

func (c *ControlClient) maybeSendMaintenance(ctx context.Context, conn *websocket.Conn) error {
	now := time.Now()
	nowMs := uint64(now.UnixMilli())

	// Enforce LKG lease expiry even while the WebSocket stays connected.
	c.enforceLkgLease(nowMs, now)

	// Retry any pending DeviceCert atomic persistence after a transient disk error.
	c.mu.Lock()
	pendEnv := c.pendingCertPersist
	pendParsed := c.pendingCertParsed
	c.mu.Unlock()
	if pendEnv != nil && c.cfg.DeviceCertPath != "" {
		if err := persistFileAtomic0600(c.cfg.DeviceCertPath, pendEnv); err == nil {
			c.mu.Lock()
			if c.pendingCertPersist == pendEnv {
				c.pendingCertPersist = nil
				c.pendingCertParsed = nil
			}
			c.mu.Unlock()
			if c.cfg.OnDeviceCertRenewed != nil && pendParsed != nil {
				cp := *pendParsed
				c.cfg.OnDeviceCertRenewed(&cp)
			}
		} else {
			c.logf("controlws: retry persisting renewed device_cert failed: %v", err)
		}
	}

	var needProjRefresh, needCertRenew, needKeyCertRenew bool

	if proj := c.cfg.Verifier.ActiveProjection(); proj != nil && proj.NotAfterMs > proj.IssuedAtMs {
		leaseMs := proj.NotAfterMs - proj.IssuedAtMs
		if nowMs >= proj.IssuedAtMs+leaseMs/2 {
			c.mu.Lock()
			if c.lastProjReqAt.IsZero() || now.Sub(c.lastProjReqAt) >= c.refreshRetryCooldown {
				c.lastProjReqAt = now
				needProjRefresh = true
			}
			c.mu.Unlock()
		}
	}

	if _, cert := c.cfg.Edge.Credentials(); cert != nil && cert.ExpiresAtMs > cert.IssuedAtMs {
		ttlMs := cert.ExpiresAtMs - cert.IssuedAtMs
		if nowMs >= cert.IssuedAtMs+ttlMs/2 {
			c.mu.Lock()
			if c.lastCertReqAt.IsZero() || now.Sub(c.lastCertReqAt) >= c.refreshRetryCooldown {
				c.lastCertReqAt = now
				needCertRenew = true
			}
			c.mu.Unlock()
		}
	}

	c.mu.Lock()
	if c.lastPublished.valid && nowMs >= c.lastPublished.sentAtMs+MaxEphemeralKeyCertTTLMs/2 {
		needKeyCertRenew = true
	}
	c.mu.Unlock()

	if needProjRefresh {
		if err := c.sendControlTextJSON(ctx, conn, map[string]string{"type": "projection_refresh"}); err != nil {
			return err
		}
	}
	if needCertRenew {
		if err := c.sendControlTextJSON(ctx, conn, map[string]string{"type": "cert_renew"}); err != nil {
			return err
		}
	}
	if needKeyCertRenew {
		if err := c.sendRuntimeUpdate(ctx, conn, true); err != nil {
			return err
		}
	}
	return nil
}

func (c *ControlClient) sendRuntimeUpdate(ctx context.Context, conn *websocket.Conn, force bool) error {
	c.publication.mu.Lock()
	defer c.publication.mu.Unlock()
	err := c.publishLocked(ctx, conn, force, false)
	if err == ErrRuntimeDeferred {
		return nil
	}
	return err
}

func (c *ControlClient) publishLocked(ctx context.Context, conn *websocket.Conn, force, retry bool) error {
	p := &c.publication
	c.mu.Lock()
	active := c.activeConn == conn && !c.closed && !c.paused
	c.mu.Unlock()
	if !active || p.timer == nil {
		return context.Canceled
	}
	_, cert := c.cfg.Edge.Credentials()
	if cert == nil {
		return errors.New("controlws: missing parsed DeviceCert")
	}

	c.mu.Lock()
	nodePub := c.nodePriv.Public()
	discoPub := c.discoPub
	homeDERP := c.selfHomeDERP
	selfEps := append([]netip.AddrPort(nil), c.selfEndpoints...)
	same := c.lastPublished.valid &&
		c.lastPublished.nodePub == nodePub &&
		c.lastPublished.discoPub == discoPub &&
		c.lastPublished.homeDERP == homeDERP &&
		slices.Equal(c.lastPublished.endpoints, selfEps)
	c.mu.Unlock()
	if !force && same {
		return nil
	}

	if at := p.allowed(); time.Now().Before(at) {
		p.deferred = true
		p.schedule(at)
		return ErrRuntimeDeferred
	}
	// An identical retry can reuse the durable sequence. A change racing
	// the timer must publish the current state, even before debounce fires.
	rt := p.pending
	if !retry || !same || rt == nil {
		eps := make([]string, 0, len(selfEps))
		for _, ap := range selfEps {
			eps = append(eps, ap.String())
		}

		nowMs := uint64(c.now().UnixMilli())
		keyCert, err := c.signRuntime(cert, nodePub, discoPub, nowMs, true)
		if err != nil {
			return err
		}
		rt = &NodeRuntime{StableID: cert.StableID, Endpoints: eps, HomeDERP: uint16(homeDERP), EphemeralKeyCert: keyCert, LastSeenMs: nowMs}
	}
	msg := controlServerMsg{Type: "runtime_update", Runtime: rt}
	if err := c.sendControlTextJSON(ctx, conn, msg); err != nil {
		return err
	}
	c.mu.Lock()
	p.published(rt, time.Now())
	if c.activeConn == conn && !c.sessionPublished {
		c.sessionPublished = true
		c.syncHealthLocked(false)
	}
	c.lastPublished = publishedRuntimeSnapshot{
		valid:     true,
		nodePub:   nodePub,
		discoPub:  discoPub,
		homeDERP:  homeDERP,
		endpoints: selfEps,
		sentAtMs:  rt.LastSeenMs,
	}
	c.mu.Unlock()
	return nil
}

// Only a compatible projection can end a below-floor session. Take
// the reconnect decision under the same lock as poll and file import.
func (c *ControlClient) handleWorkerMessage(data []byte) (accepted, refresh bool) {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	accepted = c.handleServerMessageLocked(data)
	if accepted {
		c.mu.Lock()
		refresh = c.sessionBelowFloor
		c.mu.Unlock()
	}
	return accepted, refresh
}

func (c *ControlClient) handleServerMessageLocked(data []byte) bool {
	if c.delivery != nil && !c.usable() {
		return false
	}
	var msg controlServerMsg
	if err := json.Unmarshal(data, &msg); err != nil {
		c.logf("controlws: ignoring malformed server message: %v", err)
		return false
	}
	if msg.Type == "runtime_refused" {
		// Refusals carry no sequence. Respect the delay across replacements.
		c.publication.refuse(time.Duration(min(max(msg.RetryAfter, 1), 86400)) * time.Second)
	}
	if msg.Type == "runtime_update" {
		c.publication.observe(msg.Runtime)
	}
	now := c.now()
	switch msg.Type {
	case "projection":
		err := c.applyProjection(msg, now, true)
		mirrored := errors.Is(err, ErrRollbackRejected) && c.mirrorWorkerRollback(msg.Envelope, now)
		if c.delivery != nil {
			c.mu.Lock()
			if !mirrored {
				c.sessionReady = err == nil && c.activeConn != nil && !c.sessionBelowFloor
			}
			// Whatever the reason, for example an expired projection after a
			// long outage, this session now drops the Worker's only list.
			if err != nil && c.activeConn != nil && !c.sessionReady {
				c.sessionBelowFloor = true
				c.awaitingSnapshot = true
			}
			c.syncHealthLocked(false)
			c.mu.Unlock()
			if err == nil {
				c.delivery.lastWorker = now
			}
		}
		if err != nil {
			if c.delivery != nil && errors.Is(err, ErrRollbackRejected) && c.cfg.Telemetry != nil {
				_, floor := c.cfg.Verifier.signedState()
				c.cfg.Telemetry.emitJSONL("control_worker_below_floor", map[string]any{"epoch": floor.TrustEpoch, "revision": floor.PolicyRevision})
			}
			c.logf("controlws: rejected projection: %v", err)
			return false
		}
		return true
	case "runtime_snapshot", "runtime_update":
		if msg.Type == "runtime_update" {
			msg.Runtimes = []*NodeRuntime{msg.Runtime}
		}
		if c.delivery != nil {
			c.mu.Lock()
			blocked := c.activeConn != nil && !c.sessionReady
			c.mu.Unlock()
			if blocked {
				return false
			}
			c.delivery.lastWorker = now
		}
		if err := c.applyRuntimes(msg.Runtimes, now, runtimeWorker); err == nil && c.delivery != nil {
			// The Worker omits empty snapshots. It echoes our initial
			// runtime_update after sending any nonempty snapshot.
			_, self := c.cfg.Edge.Credentials()
			if (msg.Type == "runtime_snapshot" && msg.Runtimes != nil) ||
				(msg.Type == "runtime_update" && msg.Runtime != nil && msg.Runtime.StableID == self.StableID) {
				c.mu.Lock()
				c.awaitingSnapshot = false
				c.syncHealthLocked(false)
				c.mu.Unlock()
			}
		}
	case "device_cert":
		if msg.Envelope == nil {
			return false
		}
		if VerifyEnvelope(msg.Envelope, DomainDeviceCert, c.cfg.Verifier.authorityPub) != nil {
			c.logf("controlws: rejected renewed device_cert with invalid signature")
			return false
		}
		var renewed DeviceCert
		if decodeStrictJSON(msg.Envelope.Payload, &renewed) != nil {
			return false
		}
		_, curCert := c.cfg.Edge.Credentials()
		if curCert == nil ||
			renewed.Version != 1 ||
			renewed.StableID != curCert.StableID ||
			renewed.Generation != curCert.Generation ||
			renewed.MachineKeyHex != curCert.MachineKeyHex ||
			renewed.AuthEpoch < curCert.AuthEpoch ||
			renewed.ExpiresAtMs <= renewed.IssuedAtMs ||
			renewed.ExpiresAtMs <= curCert.ExpiresAtMs {
			c.logf("controlws: rejected renewed device_cert failing identity/expiry invariants")
			return false
		}
		persisted := true
		if c.cfg.DeviceCertPath != "" {
			if err := persistFileAtomic0600(c.cfg.DeviceCertPath, msg.Envelope); err != nil {
				persisted = false
				c.logf("controlws: failed to persist renewed device_cert to %s (will retry): %v", c.cfg.DeviceCertPath, err)
				c.mu.Lock()
				c.pendingCertPersist = msg.Envelope
				cp := renewed
				c.pendingCertParsed = &cp
				c.mu.Unlock()
			} else {
				c.mu.Lock()
				c.pendingCertPersist = nil
				c.pendingCertParsed = nil
				c.mu.Unlock()
			}
		}
		c.cfg.Edge.UpdateDeviceCert(msg.Envelope, &renewed)
		if persisted && c.cfg.OnDeviceCertRenewed != nil {
			cp := renewed
			c.cfg.OnDeviceCertRenewed(&cp)
		}
	}
	return false
}

func (c *ControlClient) ingestPeerRuntime(proj *SecurityProjection, rt *NodeRuntime, wallNowMs uint64) bool {
	_, curCert := c.cfg.Edge.Credentials()
	if rt == nil || curCert == nil || rt.StableID == curCert.StableID {
		return false
	}
	dev := activeDevice(proj, rt.StableID)
	if dev == nil {
		return false
	}
	verified, err := c.cfg.Verifier.VerifyPeerRuntime(dev, rt, wallNowMs)
	if err != nil {
		c.logf("controlws: rejected runtime_update for %s: %v", rt.StableID, err)
		return false
	}
	c.mu.Lock()
	// Endpoint-only changes remain live but do not rewrite the signed cache.
	if prev := c.verifiedPeers[rt.StableID]; prev == nil || prev.runtime == nil ||
		prev.runtime.EphemeralKeyCert.SignatureHex != rt.EphemeralKeyCert.SignatureHex {
		c.peerCertChanged = true
	}
	c.verifiedPeers[rt.StableID] = verified
	c.mu.Unlock()
	return true
}

func (c *ControlClient) pruneAndRebuildLocked(proj *SecurityProjection) {
	type activeIdentity struct {
		gen           uint64
		machineKeyHex string
	}
	activeByID := make(map[string]activeIdentity, len(proj.Devices))
	revoked := make(map[string]struct{}, len(proj.RevokedStableIDs))
	for _, r := range proj.RevokedStableIDs {
		revoked[r] = struct{}{}
	}
	for _, d := range proj.Devices {
		if _, isRev := revoked[d.StableID]; isRev {
			continue
		}
		if minEpoch, ok := proj.MinAuthEpochs[d.StableID]; ok && d.AuthEpoch < minEpoch {
			continue
		}
		activeByID[d.StableID] = activeIdentity{gen: d.Generation, machineKeyHex: d.MachineKeyHex}
	}
	c.mu.Lock()
	for id, rt := range c.verifiedPeers {
		ident, ok := activeByID[id]
		if !ok || rt.Generation != ident.gen || rt.MachineKeyHex != ident.machineKeyHex || (c.delivery != nil && rt.expiresAtMs <= uint64(c.now().UnixMilli())) {
			delete(c.verifiedPeers, id)
		}
	}
	c.mu.Unlock()
	c.rebuildAndPublish(proj)
}

func (c *ControlClient) rebuildAndPublish(proj *SecurityProjection) {
	c.mu.Lock()
	nodePub := c.nodePriv.Public()
	discoPub := c.discoPub
	machinePub := c.machinePub
	homeDERP := c.selfHomeDERP
	selfEps := append([]netip.AddrPort(nil), c.selfEndpoints...)
	peersCopy := make(map[string]*VerifiedPeerRuntime, len(c.verifiedPeers))
	for k, v := range c.verifiedPeers {
		peersCopy[k] = v
	}
	nodePriv := c.nodePriv
	c.mu.Unlock()

	_, curCert := c.cfg.Edge.Credentials()
	if curCert == nil {
		return
	}
	nm, err := BuildNetworkMap(
		curCert.StableID,
		proj,
		peersCopy,
		nodePub,
		discoPub,
		machinePub,
		homeDERP,
		selfEps,
	)
	if err != nil {
		if errors.Is(err, ErrSelfDeviceNotFound) {
			c.revokeLocked()
		}
		return
	}

	c.mu.Lock()
	c.lastNetMap = nm
	c.syncHealthLocked(false)
	c.mu.Unlock()
	c.persistCache(peersCopy)

	if c.cfg.OnNetMap != nil {
		c.cfg.OnNetMap(nm)
	}
	if c.opts.Observer != nil {
		p := persist.Persist{PrivateNodeKey: nodePriv}
		c.opts.Observer.SetControlClientStatus(c, controlclient.Status{
			LoggedIn:  true,
			InMapPoll: true,
			NetMap:    nm,
			Persist:   p.View(),
		})
	}
}

func (c *ControlClient) handleRevoked() {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	c.revokeLocked()
}

func (c *ControlClient) revokeLocked() {
	c.mu.Lock()
	if c.revoked {
		c.mu.Unlock()
		return
	}
	prevNetMap := c.lastNetMap
	c.revoked = true
	clear(c.verifiedPeers)
	c.lastNetMap = nil
	c.syncHealthLocked(false)
	c.mu.Unlock()

	c.checkListenerLocked()
	if c.delivery != nil {
		c.cancel()
	}
	if err := c.cfg.Verifier.invalidateCache(); err != nil {
		c.cacheError("invalidate", err)
	}
	c.emitFailClosedStatus(prevNetMap, ErrControlRevoked)
	if c.cfg.Telemetry != nil {
		if _, curCert := c.cfg.Edge.Credentials(); curCert != nil {
			c.cfg.Telemetry.RecordControlRevoked(curCert.StableID)
		}
	}
	if c.cfg.OnRevoked != nil {
		c.cfg.OnRevoked()
	}
}

func (c *ControlClient) emitFailClosedStatus(prevNetMap *netmap.NetworkMap, err error) {
	if c.opts.Observer == nil {
		return
	}
	// LocalBackend returns early when st.Err != nil without applying st.NetMap.
	// First publish an Err==nil peerless NetMap to evict all active WireGuard
	// peers immediately, then publish the error status.
	if prevNetMap != nil {
		evicted := *prevNetMap
		evicted.Peers = nil
		c.opts.Observer.SetControlClientStatus(c, controlclient.Status{
			LoggedIn:  true,
			InMapPoll: false,
			NetMap:    &evicted,
		})
	}
	c.opts.Observer.SetControlClientStatus(c, controlclient.Status{
		Err:       err,
		LoggedIn:  false,
		InMapPoll: false,
	})
}

// DerpTokenProvider caches <= 5 min Edge-minted DERP admission tokens per region
// (0 ControlPlaneDO wakes!) for `derphttp.HookWebSocketAuthHeaders`.
type DerpTokenProvider struct {
	edge    *EdgeClient
	nodePub key.NodePublic
	ttl     time.Duration

	mu    sync.Mutex
	cache map[int]cachedDerpToken
}

type cachedDerpToken struct {
	b64       string
	expiresAt time.Time
}

func NewDerpTokenProvider(edge *EdgeClient, nodePub key.NodePublic, ttl time.Duration) *DerpTokenProvider {
	if ttl <= 0 || ttl > 5*time.Minute {
		ttl = 5 * time.Minute
	}
	return &DerpTokenProvider{
		edge:    edge,
		nodePub: nodePub,
		ttl:     ttl,
		cache:   make(map[int]cachedDerpToken),
	}
}

// AuthHeaders returns an `http.Header` carrying a fresh `X-Stormbird-Derp-Token`
// suitable for passing directly to `derphttp.HookWebSocketAuthHeaders`.
func (p *DerpTokenProvider) AuthHeaders(ctx context.Context, regionID int, _ string) (http.Header, error) {
	// The relay checks the token against real time. Strip the monotonic
	// reading, which stands still while the device sleeps.
	now := time.Now().Round(0)
	p.mu.Lock()
	if entry, ok := p.cache[regionID]; ok {
		// More than a full lifetime left means that the clock was set back.
		if left := entry.expiresAt.Sub(now); left > 45*time.Second && left <= p.ttl {
			p.mu.Unlock()
			hdr := http.Header{}
			hdr.Set("X-Stormbird-Derp-Token", entry.b64)
			return hdr, nil
		}
	}
	p.mu.Unlock()

	rawNode := p.nodePub.Raw32()
	b64, err := p.edge.MintDerpAdmissionToken(ctx, hex.EncodeToString(rawNode[:]), uint16(regionID), uint64(p.ttl.Milliseconds()))
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.cache[regionID] = cachedDerpToken{
		b64:       b64,
		expiresAt: now.Add(p.ttl),
	}
	p.mu.Unlock()

	hdr := http.Header{}
	hdr.Set("X-Stormbird-Derp-Token", b64)
	return hdr, nil
}
