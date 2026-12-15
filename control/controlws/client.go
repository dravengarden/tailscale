// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type edgeCredHolder struct {
	mu         sync.RWMutex
	deviceCert *SignedEnvelope
	parsedCert *DeviceCert
}

// EdgeClient talks to the stateless Cloudflare Worker edge endpoints
// (`/v1/edge/challenge`, `/v1/edge/derp-token`, `/derp/latency-check`)
// without waking `ControlPlaneDO` on routine DERP token refreshes.
type EdgeClient struct {
	BaseURL     string
	HTTPClient  *http.Client
	DeviceCert  *SignedEnvelope
	ParsedCert  *DeviceCert
	MachinePriv ed25519.PrivateKey

	credMu sync.RWMutex
	shared *edgeCredHolder
}

func (c *EdgeClient) ensureHolder() *edgeCredHolder {
	c.credMu.Lock()
	defer c.credMu.Unlock()
	if c.shared == nil {
		c.shared = &edgeCredHolder{
			deviceCert: c.DeviceCert,
			parsedCert: c.ParsedCert,
		}
	}
	return c.shared
}

// Credentials returns the active DeviceCert envelope and parsed payload safely.
func (c *EdgeClient) Credentials() (*SignedEnvelope, *DeviceCert) {
	h := c.ensureHolder()
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.deviceCert, h.parsedCert
}

// UpdateDeviceCert atomically replaces the active DeviceCert after signature
// and monotonicity verification, visible to this EdgeClient and all Clones.
func (c *EdgeClient) UpdateDeviceCert(env *SignedEnvelope, parsed *DeviceCert) {
	h := c.ensureHolder()
	h.mu.Lock()
	h.deviceCert = env
	h.parsedCert = parsed
	h.mu.Unlock()
}

// Clone returns a fresh EdgeClient sharing the same synchronized credential
// holder (so DeviceCert renewals propagate across reconnects and DERP token
// providers) while optionally overriding HTTPClient.
func (c *EdgeClient) Clone(httpClient *http.Client) *EdgeClient {
	h := c.ensureHolder()
	hc := c.HTTPClient
	if httpClient != nil {
		hc = httpClient
	}
	h.mu.RLock()
	env, parsed := h.deviceCert, h.parsedCert
	h.mu.RUnlock()
	return &EdgeClient{
		BaseURL:     c.BaseURL,
		HTTPClient:  hc,
		DeviceCert:  env,
		ParsedCert:  parsed,
		MachinePriv: c.MachinePriv,
		shared:      h,
	}
}

func (c *EdgeClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *EdgeClient) LatencyCheck(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/derp/latency-check", nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("latency-check status %d", resp.StatusCode)
	}
	return time.Since(start), nil
}

func (c *EdgeClient) FetchChallenge(ctx context.Context) (*ChallengeToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/v1/edge/challenge", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("edge challenge status %d: %s", resp.StatusCode, string(body))
	}
	var tok ChallengeToken
	if err := decodeStrictJSON(body, &tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

// MintDerpAdmissionToken fetches a <= 5 min Ed25519 DERP admission token from
// the stateless Edge worker (0 ControlPlaneDO wakes) and returns the base64
// header value ready for `X-Stormbird-Derp-Token`.
func (c *EdgeClient) MintDerpAdmissionToken(ctx context.Context, nodeKeyHex string, regionID uint16, ttlMs uint64) (string, error) {
	ch, err := c.FetchChallenge(ctx)
	if err != nil {
		return "", err
	}
	deviceCert, parsedCert := c.Credentials()
	purpose := fmt.Sprintf("derp-token:%d:%s", regionID, nodeKeyHex)
	sigHex := SignChallengeProof(c.MachinePriv, ch, parsedCert, purpose)
	payload := map[string]any{
		"device_cert":    deviceCert,
		"challenge":      ch,
		"client_sig_hex": sigHex,
		"node_key_hex":   nodeKeyHex,
		"region_id":      regionID,
		"ttl_ms":         ttlMs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/v1/edge/derp-token", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("edge derp-token status %d: %s", resp.StatusCode, string(body))
	}
	return base64.StdEncoding.EncodeToString(body), nil
}
