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
	"net/http"
	"net/netip"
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
	// ControlCloseRevoked matches `ControlPlaneDO` close code 4003.
	ControlCloseRevoked websocket.StatusCode = 4003
)

var (
	ErrControlRevoked = errors.New("controlws: device revoked by control plane (4003)")
	nextClientID      atomic.Int64
)

// ControlClientConfig configures a Cloudflare `ControlPlaneDO` WebSocket
// `controlclient.Client` implementation.
type ControlClientConfig struct {
	Edge              *EdgeClient
	Verifier          *ClientVerifier
	Telemetry         *TelemetryRecorder
	KeepaliveInterval time.Duration
	NodePrivate       key.NodePrivate
	DiscoPublic       key.DiscoPublic
	MachinePublic     key.MachinePublic
	SelfHomeDERP      int
	// OnNetMap is an optional callback invoked alongside Observer.SetControlClientStatus
	// (useful for shadow mode observers and integration tests).
	OnNetMap func(*netmap.NetworkMap)
	// OnKeepalivePong is invoked when a zero-wake Edge TEXT "pong" arrives.
	OnKeepalivePong func()
	// OnRevoked is invoked when the server terminates the socket with 4003.
	OnRevoked func()
}

type controlServerMsg struct {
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
type ControlClient struct {
	id        int64
	cfg       ControlClientConfig
	opts      controlclient.Options
	logf      logger.Logf
	keepalive time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu              sync.Mutex
	started         bool
	paused          bool
	revoked         bool
	closed          bool
	activeConn      *websocket.Conn
	activeWriteMu   sync.Mutex
	nodePriv        key.NodePrivate
	discoPub        key.DiscoPublic
	machinePub      key.MachinePublic
	selfHomeDERP    int
	selfEndpoints   []netip.AddrPort
	selfKeySeq      uint64
	verifiedPeers   map[string]*VerifiedPeerRuntime
	lastNetMap      *netmap.NetworkMap
	updateNotifyCh  chan struct{}
	unpauseNotifyCh chan struct{}
}

var _ controlclient.Client = (*ControlClient)(nil)

// NewControlClient creates a `controlclient.Client` backed by `ControlPlaneDO`.
// Call `Login(...)` (or `Start()`) to begin the background WebSocket loop.
func NewControlClient(opts controlclient.Options, cfg ControlClientConfig) (*ControlClient, error) {
	if cfg.Edge == nil || cfg.Edge.ParsedCert == nil || cfg.Edge.DeviceCert == nil || len(cfg.Edge.MachinePriv) != ed25519.PrivateKeySize {
		return nil, errors.New("controlws: incomplete EdgeClient credentials")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("controlws: ClientVerifier is required")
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

	ctx, cancel := context.WithCancel(context.Background())
	c := &ControlClient{
		id:              nextClientID.Add(1),
		cfg:             cfg,
		opts:            opts,
		logf:            logf,
		keepalive:       keepalive,
		ctx:             ctx,
		cancel:          cancel,
		done:            make(chan struct{}),
		paused:          opts.StartPaused,
		nodePriv:        nodePriv,
		discoPub:        discoPub,
		machinePub:      machinePub,
		selfHomeDERP:    cfg.SelfHomeDERP,
		verifiedPeers:   make(map[string]*VerifiedPeerRuntime),
		updateNotifyCh:  make(chan struct{}, 1),
		unpauseNotifyCh: make(chan struct{}, 1),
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
	conn := c.activeConn
	c.mu.Unlock()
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
	c.selfEndpoints = aps
	c.mu.Unlock()
	c.signalRuntimeUpdate()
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

// SendRuntimeUpdateNow signs and transmits a fresh `runtime_update` over the
// active control WebSocket (if connected).
func (c *ControlClient) SendRuntimeUpdateNow(ctx context.Context) error {
	c.mu.Lock()
	conn := c.activeConn
	c.mu.Unlock()
	if conn == nil {
		return errors.New("controlws: not connected")
	}
	return c.sendRuntimeUpdate(ctx, conn)
}

func (c *ControlClient) signalRuntimeUpdate() {
	select {
	case c.updateNotifyCh <- struct{}{}:
	default:
	}
}

func (c *ControlClient) runLoop() {
	defer close(c.done)
	backoff := 500 * time.Millisecond
	const maxBackoff = 30 * time.Second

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

		err := c.runOneSession()
		if c.ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrControlRevoked) {
			return
		}
		if err != nil {
			c.logf("controlws: session ended: %v (reconnecting in %v)", err, backoff)
		}
		// Check LKG grace/fail-closed boundary while offline.
		if c.cfg.Verifier.LkgStatus(uint64(time.Now().UnixMilli()), time.Now()) == LkgFailClosed {
			c.emitFailClosedStatus(errors.New("controlws: LKG lease expired (fail-closed)"))
		}
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(backoff):
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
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

func (c *ControlClient) runOneSession() error {
	dialCtx, dialCancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer dialCancel()

	ch, err := c.cfg.Edge.FetchChallenge(dialCtx)
	if err != nil {
		return fmt.Errorf("fetch challenge: %w", err)
	}
	sigHex := SignChallengeProof(c.cfg.Edge.MachinePriv, ch, c.cfg.Edge.ParsedCert, "control-ws")
	certBytes, err := json.Marshal(c.cfg.Edge.DeviceCert)
	if err != nil {
		return err
	}
	chBytes, err := json.Marshal(ch)
	if err != nil {
		return err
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
			return ErrControlRevoked
		}
		return fmt.Errorf("dial control ws: %w", err)
	}
	conn.SetReadLimit(4 * 1024 * 1024)

	c.mu.Lock()
	c.activeConn = conn
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.activeConn == conn {
			c.activeConn = nil
		}
		c.mu.Unlock()
		_ = conn.Close(websocket.StatusNormalClosure, "session end")
	}()

	sessCtx, sessCancel := context.WithCancel(c.ctx)
	defer sessCancel()

	// Publish our current signed EphemeralKeyCert & endpoints immediately.
	if err := c.sendRuntimeUpdate(sessCtx, conn); err != nil {
		c.logf("controlws: initial runtime_update failed: %v", err)
	}

	// Keepalive + runtime_update writer goroutine.
	writeErrCh := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(c.keepalive)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				wctx, wcancel := context.WithTimeout(sessCtx, 5*time.Second)
				c.activeWriteMu.Lock()
				err := conn.Write(wctx, websocket.MessageText, []byte("ping"))
				c.activeWriteMu.Unlock()
				wcancel()
				if err != nil {
					writeErrCh <- err
					return
				}
			case <-c.updateNotifyCh:
				if err := c.sendRuntimeUpdate(sessCtx, conn); err != nil {
					writeErrCh <- err
					return
				}
			}
		}
	}()

	for {
		msgType, data, err := conn.Read(sessCtx)
		if err != nil {
			if websocket.CloseStatus(err) == ControlCloseRevoked {
				c.handleRevoked()
				return ErrControlRevoked
			}
			select {
			case werr := <-writeErrCh:
				return werr
			default:
				return err
			}
		}
		if msgType != websocket.MessageText {
			continue
		}
		if string(data) == "pong" {
			if c.cfg.Telemetry != nil {
				c.cfg.Telemetry.RecordWSKeepalivePong(0)
			}
			if c.cfg.OnKeepalivePong != nil {
				c.cfg.OnKeepalivePong()
			}
			continue
		}
		c.handleServerMessage(data)
	}
}

func (c *ControlClient) sendRuntimeUpdate(ctx context.Context, conn *websocket.Conn) error {
	c.mu.Lock()
	c.selfKeySeq++
	seq := c.selfKeySeq
	nodePub := c.nodePriv.Public()
	discoPub := c.discoPub
	homeDERP := c.selfHomeDERP
	eps := make([]string, 0, len(c.selfEndpoints))
	for _, ap := range c.selfEndpoints {
		eps = append(eps, ap.String())
	}
	c.mu.Unlock()

	nowMs := uint64(time.Now().UnixMilli())
	cert := c.cfg.Edge.ParsedCert
	keyCert, err := SignEphemeralKeyCert(
		c.cfg.Edge.MachinePriv,
		fmt.Sprintf("%s-gen-%d", cert.StableID, cert.Generation),
		cert.StableID,
		cert.Generation,
		nodePub,
		discoPub,
		seq,
		nowMs,
		MaxEphemeralKeyCertTTLMs,
	)
	if err != nil {
		return err
	}
	msg := map[string]any{
		"type": "runtime_update",
		"runtime": NodeRuntime{
			StableID:         cert.StableID,
			Endpoints:        eps,
			HomeDERP:         uint16(homeDERP),
			EphemeralKeyCert: keyCert,
			LastSeenMs:       nowMs,
		},
	}
	raw, err := json.Marshal(msg)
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

func (c *ControlClient) handleServerMessage(data []byte) {
	var msg controlServerMsg
	if err := json.Unmarshal(data, &msg); err != nil {
		c.logf("controlws: ignoring malformed server message: %v", err)
		return
	}
	wallNowMs := uint64(time.Now().UnixMilli())
	monoNow := time.Now()

	switch msg.Type {
	case "projection":
		if msg.Envelope == nil {
			return
		}
		proj, err := c.cfg.Verifier.VerifyAndCommitProjection(msg.Envelope, msg.Delegation, wallNowMs, monoNow)
		if err != nil {
			c.logf("controlws: rejected projection: %v", err)
			return
		}
		if c.cfg.Telemetry != nil {
			c.cfg.Telemetry.RecordControlProjection(proj.TrustEpoch, proj.PolicyRevision, len(proj.Devices))
		}
		c.pruneAndRebuildLocked(proj)
	case "runtime_snapshot":
		proj := c.cfg.Verifier.ActiveProjection()
		if proj == nil {
			return
		}
		changed := false
		for _, rt := range msg.Runtimes {
			if c.ingestPeerRuntime(proj, rt, wallNowMs) {
				changed = true
			}
		}
		if changed {
			c.rebuildAndPublish(proj)
		}
	case "device_cert":
		if msg.Envelope == nil {
			return
		}
		if VerifyEnvelope(msg.Envelope, DomainDeviceCert, c.cfg.Verifier.authorityPub) != nil {
			c.logf("controlws: rejected renewed device_cert with invalid signature")
			return
		}
		var renewed DeviceCert
		if decodeStrictJSON(msg.Envelope.Payload, &renewed) != nil {
			return
		}
		if renewed.StableID != c.cfg.Edge.ParsedCert.StableID || renewed.Generation != c.cfg.Edge.ParsedCert.Generation {
			return
		}
		c.mu.Lock()
		c.cfg.Edge.DeviceCert = msg.Envelope
		c.cfg.Edge.ParsedCert = &renewed
		c.mu.Unlock()
	case "runtime_update":
		proj := c.cfg.Verifier.ActiveProjection()
		if proj == nil || msg.Runtime == nil {
			return
		}
		if c.ingestPeerRuntime(proj, msg.Runtime, wallNowMs) {
			c.rebuildAndPublish(proj)
		}
	}
}

func (c *ControlClient) ingestPeerRuntime(proj *SecurityProjection, rt *NodeRuntime, wallNowMs uint64) bool {
	if rt == nil || rt.StableID == c.cfg.Edge.ParsedCert.StableID {
		return false
	}
	var dev *AuthoritativeDevice
	for i := range proj.Devices {
		if proj.Devices[i].StableID == rt.StableID {
			dev = &proj.Devices[i]
			break
		}
	}
	if dev == nil {
		return false
	}
	verified, err := c.cfg.Verifier.VerifyPeerRuntime(dev, rt, wallNowMs)
	if err != nil {
		c.logf("controlws: rejected runtime_update for %s: %v", rt.StableID, err)
		return false
	}
	c.mu.Lock()
	c.verifiedPeers[rt.StableID] = verified
	c.mu.Unlock()
	return true
}

func (c *ControlClient) pruneAndRebuildLocked(proj *SecurityProjection) {
	activeByID := make(map[string]uint64, len(proj.Devices))
	revoked := make(map[string]struct{}, len(proj.RevokedStableIDs))
	for _, r := range proj.RevokedStableIDs {
		revoked[r] = struct{}{}
	}
	for _, d := range proj.Devices {
		if _, isRev := revoked[d.StableID]; !isRev {
			activeByID[d.StableID] = d.Generation
		}
	}
	c.mu.Lock()
	for id := range c.verifiedPeers {
		if _, ok := activeByID[id]; !ok {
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

	nm, err := BuildNetworkMap(
		c.cfg.Edge.ParsedCert.StableID,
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
			c.handleRevoked()
		}
		return
	}

	c.mu.Lock()
	c.lastNetMap = nm
	c.mu.Unlock()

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
	c.mu.Lock()
	if c.revoked {
		c.mu.Unlock()
		return
	}
	c.revoked = true
	clear(c.verifiedPeers)
	c.lastNetMap = nil
	c.mu.Unlock()

	c.emitFailClosedStatus(ErrControlRevoked)
	if c.cfg.Telemetry != nil {
		c.cfg.Telemetry.RecordControlRevoked(c.cfg.Edge.ParsedCert.StableID)
	}
	if c.cfg.OnRevoked != nil {
		c.cfg.OnRevoked()
	}
}

func (c *ControlClient) emitFailClosedStatus(err error) {
	if c.opts.Observer != nil {
		c.opts.Observer.SetControlClientStatus(c, controlclient.Status{
			Err:       err,
			LoggedIn:  false,
			InMapPoll: false,
		})
	}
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
	now := time.Now()
	p.mu.Lock()
	if entry, ok := p.cache[regionID]; ok && now.Add(45*time.Second).Before(entry.expiresAt) {
		p.mu.Unlock()
		hdr := http.Header{}
		hdr.Set("X-Stormbird-Derp-Token", entry.b64)
		return hdr, nil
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
