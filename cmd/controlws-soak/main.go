// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

// Command controlws-soak runs one long-lived test peer against a Cloudflare
// tailnet Worker, using the same control and DERP clients a real device uses.
// It creates no TUN device and changes no host networking.
//
//	controlws-soak init   -state DIR -id ID -ipv4 ADDR -ipv6 ADDR
//	controlws-soak run    -state DIR -url URL -public-keys FILE
//	controlws-soak report -state DIR
//
// init creates the keys and prints the enrollment input for Cardea. Save the
// approved certificate as DIR/device-cert.json before run. One process is one
// peer, run two of them so that they can probe each other.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/derp"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
)

const (
	machineKeyFile = "machine.key"
	nodeKeyFile    = "node.key"
	certFile       = "device-cert.json"
	eventsFile     = "events.jsonl"
	soakTag        = "tag:staging-soak"

	probeTimeout   = 10 * time.Second
	stateInterval  = 5 * time.Second
	minDerpBackoff = time.Second
	maxDerpBackoff = 30 * time.Second
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: controlws-soak init|run|report [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	state := fs.String("state", "", "private state directory of this peer")
	var err error
	switch os.Args[1] {
	case "init":
		id := fs.String("id", "", "stable device ID")
		ipv4 := fs.String("ipv4", "", "tailnet IPv4 address")
		ipv6 := fs.String("ipv6", "", "tailnet IPv6 address")
		fs.Parse(os.Args[2:])
		err = initPeer(*state, *id, *ipv4, *ipv6)
	case "run":
		url := fs.String("url", "", "Worker origin")
		keys := fs.String("public-keys", "", "public-keys.json of the environment")
		region := fs.Int("region", 901, "DERP region")
		probe := fs.Duration("probe", 10*time.Minute, "interval between relay probes")
		fs.Parse(os.Args[2:])
		if *probe <= probeTimeout {
			log.Fatalf("-probe must be longer than %v", probeTimeout)
		}
		err = runPeer(*state, strings.TrimRight(*url, "/"), *keys, *region, *probe)
	case "report":
		fs.Parse(os.Args[2:])
		err = printReport(*state)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func initPeer(state, id, ipv4, ipv6 string) error {
	if state == "" || id == "" || ipv4 == "" || ipv6 == "" {
		return fmt.Errorf("init needs -state, -id, -ipv4 and -ipv6")
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	node, err := key.NewNode().MarshalText()
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(state, machineKeyFile), []byte(hex.EncodeToString(priv.Seed()))); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(state, nodeKeyFile), node); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"kind":             "enroll_device",
		"stable_id":        id,
		"given_name":       id,
		"cardea_device_id": "cd-" + id,
		"machine_key_hex":  hex.EncodeToString(pub),
		"ipv4":             ipv4,
		"ipv6":             ipv6,
		"allowed_ips":      []string{ipv4 + "/32"},
		"primary_routes":   []string{},
		"tags":             []string{soakTag},
		"cap_map":          map[string][]string{},
	})
}

// writeNew never replaces an existing key.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readJSON(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func readPublicKey(h string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key")
	}
	return b, nil
}

type peer struct {
	events *eventLog
	derp   *derphttp.Client

	mu      sync.Mutex
	targets map[key.NodePublic]string
	pending map[string]pendingProbe
}

type pendingProbe struct {
	dst    key.NodePublic
	sentAt time.Time
}

func runPeer(state, url, keysPath string, region int, probeEvery time.Duration) error {
	var pub struct {
		Authority   string `json:"authority_vk_hex"`
		OfflineRoot string `json:"offline_root_vk_hex"`
	}
	if err := readJSON(keysPath, &pub); err != nil {
		return err
	}
	authority, err := readPublicKey(pub.Authority)
	if err != nil {
		return fmt.Errorf("authority key: %w", err)
	}
	root, err := readPublicKey(pub.OfflineRoot)
	if err != nil {
		return fmt.Errorf("offline root key: %w", err)
	}
	seedHex, err := os.ReadFile(filepath.Join(state, machineKeyFile))
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("invalid %s", machineKeyFile)
	}
	nodeText, err := os.ReadFile(filepath.Join(state, nodeKeyFile))
	if err != nil {
		return err
	}
	var node key.NodePrivate
	if err := node.UnmarshalText([]byte(strings.TrimSpace(string(nodeText)))); err != nil {
		return fmt.Errorf("invalid %s", nodeKeyFile)
	}
	certPath := filepath.Join(state, certFile)
	var env controlws.SignedEnvelope
	if err := readJSON(certPath, &env); err != nil {
		return err
	}
	if err := controlws.VerifyEnvelope(&env, controlws.DomainDeviceCert, authority); err != nil {
		return fmt.Errorf("verify device certificate: %w", err)
	}
	var cert controlws.DeviceCert
	if err := json.Unmarshal(env.Payload, &cert); err != nil {
		return err
	}
	verifier, err := controlws.NewClientVerifier(root, authority, filepath.Join(state, "monotonic.json"))
	if err != nil {
		return err
	}
	events, err := openEventLog(filepath.Join(state, eventsFile))
	if err != nil {
		return err
	}
	defer events.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	edge := &controlws.EdgeClient{
		BaseURL:     url,
		HTTPClient:  &http.Client{Timeout: 20 * time.Second},
		DeviceCert:  &env,
		ParsedCert:  &cert,
		MachinePriv: ed25519.NewKeyFromSeed(seed),
	}

	// The hooks are process-wide, which is why one process is one peer.
	tokens := controlws.NewDerpTokenProvider(edge, node.Public(), 5*time.Minute)
	wsURL := "ws" + strings.TrimPrefix(url, "http") + fmt.Sprintf("/v1/derp/%d/ws", region)
	derphttp.HookWebSocketRegionPolicy.Set(func(id int, _ *tailcfg.DERPNode, _ string) (string, bool) {
		return wsURL, id == region
	})
	derphttp.HookWebSocketAuthHeaders.Set(tokens.AuthHeaders)
	derphttp.HookQuotaShedRetryAfter.Set(func(id int, after time.Duration) {
		events.Write(event{Kind: "derp_quota_shed", Detail: after.String()})
	})

	derpRegion := &tailcfg.DERPRegion{
		RegionID:   region,
		RegionCode: "cf",
		Nodes: []*tailcfg.DERPNode{{
			Name: fmt.Sprintf("%da", region), RegionID: region, DERPPort: 443, STUNPort: -1,
			HostName: strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://"),
		}},
	}
	p := &peer{
		events:  events,
		derp:    derphttp.NewRegionClient(node, log.Printf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return derpRegion }),
		targets: make(map[key.NodePublic]string),
		pending: make(map[string]pendingProbe),
	}
	defer p.derp.Close()

	revoked := make(chan struct{})
	var revokeOnce sync.Once
	events.Write(event{Kind: "start", Peer: cert.StableID})
	control, err := controlws.NewControlClient(controlclient.Options{
		Logf:           log.Printf,
		DiscoPublicKey: key.NewDisco().Public(),
	}, controlws.ControlClientConfig{
		Edge:           edge,
		Verifier:       verifier,
		DeviceCertPath: certPath,
		NodePrivate:    node,
		SelfHomeDERP:   region,
		OnNetMap:       p.onNetMap,
		OnDeviceCertRenewed: func(c *controlws.DeviceCert) {
			events.Write(event{Kind: "cert_renewed", Detail: time.UnixMilli(int64(c.ExpiresAtMs)).UTC().Format(time.RFC3339)})
		},
		OnRevoked: func() { revokeOnce.Do(func() { close(revoked) }) },
	})
	if err != nil {
		return err
	}
	defer control.Shutdown()

	go p.receive(ctx)

	stateTick := time.NewTicker(stateInterval)
	defer stateTick.Stop()
	probeTick := time.NewTicker(probeEvery)
	defer probeTick.Stop()
	connected := false
	for {
		select {
		case <-ctx.Done():
			events.Write(event{Kind: "stop"})
			return nil
		case <-revoked:
			events.Write(event{Kind: "revoked"})
			return nil
		case <-stateTick.C:
			if now := control.Connected(); now != connected {
				connected = now
				events.Write(event{Kind: map[bool]string{true: "control_up", false: "control_down"}[now]})
			}
			p.expireProbes()
		case <-probeTick.C:
			p.probe()
		}
	}
}

// onNetMap keeps only other soak peers. A nil map means that the client failed
// closed, so nothing may be probed or answered.
func (p *peer) onNetMap(nm *netmap.NetworkMap) {
	targets := make(map[key.NodePublic]string)
	if nm != nil {
		for _, n := range nm.Peers {
			if n.Tags().ContainsFunc(func(t string) bool { return t == soakTag }) {
				targets[n.Key()] = string(n.StableID())
			}
		}
	}
	p.mu.Lock()
	changed := len(targets) != len(p.targets)
	p.targets = targets
	p.mu.Unlock()
	if changed {
		p.events.Write(event{Kind: "peers", Count: len(targets)})
	}
}

func (p *peer) receive(ctx context.Context) {
	backoff := minDerpBackoff
	up := false
	for ctx.Err() == nil {
		msg, err := p.derp.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if up {
				up = false
				p.events.Write(event{Kind: "derp_down", Detail: err.Error()})
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxDerpBackoff)
			continue
		}
		backoff = minDerpBackoff
		if !up {
			up = true
			p.events.Write(event{Kind: "derp_up"})
		}
		if pkt, ok := msg.(derp.ReceivedPacket); ok {
			p.handlePacket(pkt)
		}
	}
}

const (
	pingPrefix = "controlws-soak ping "
	pongPrefix = "controlws-soak pong "
	nonceLen   = 32
)

func (p *peer) handlePacket(pkt derp.ReceivedPacket) {
	data := string(pkt.Data)
	p.mu.Lock()
	name, known := p.targets[pkt.Source]
	p.mu.Unlock()
	if !known {
		return
	}
	if nonce, ok := strings.CutPrefix(data, pingPrefix); ok && len(nonce) == nonceLen {
		if err := p.derp.Send(pkt.Source, []byte(pongPrefix+nonce)); err != nil {
			p.events.Write(event{Kind: "reply_failed", Peer: name, Detail: err.Error()})
		}
		return
	}
	nonce, ok := strings.CutPrefix(data, pongPrefix)
	if !ok {
		return
	}
	p.mu.Lock()
	sent, ok := p.pending[nonce]
	if ok && sent.dst == pkt.Source {
		delete(p.pending, nonce)
	} else {
		ok = false
	}
	p.mu.Unlock()
	if ok {
		p.events.Write(event{Kind: "probe_ok", Peer: name, RTTMs: float64(time.Since(sent.sentAt).Microseconds()) / 1000})
	}
}

func (p *peer) probe() {
	p.mu.Lock()
	targets := make(map[key.NodePublic]string, len(p.targets))
	for k, v := range p.targets {
		targets[k] = v
	}
	p.mu.Unlock()
	if len(targets) == 0 {
		p.events.Write(event{Kind: "probe_failed", Detail: "no verified soak peer"})
		return
	}
	for dst, name := range targets {
		var raw [nonceLen / 2]byte
		rand.Read(raw[:])
		nonce := hex.EncodeToString(raw[:])
		p.mu.Lock()
		p.pending[nonce] = pendingProbe{dst: dst, sentAt: time.Now()}
		p.mu.Unlock()
		if err := p.derp.Send(dst, []byte(pingPrefix+nonce)); err != nil {
			p.mu.Lock()
			delete(p.pending, nonce)
			p.mu.Unlock()
			p.events.Write(event{Kind: "probe_failed", Peer: name, Detail: err.Error()})
		}
	}
}

func (p *peer) expireProbes() {
	p.mu.Lock()
	expired := 0
	for nonce, sent := range p.pending {
		if time.Since(sent.sentAt) > probeTimeout {
			delete(p.pending, nonce)
			expired++
		}
	}
	p.mu.Unlock()
	for range expired {
		p.events.Write(event{Kind: "probe_failed", Detail: "timeout"})
	}
}
