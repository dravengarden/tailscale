// Copyright (c) Stormbird Contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package controlws implements the opt-in Cloudflare Tailnet control-plane
// WebSocket client, Ed25519 domain-separated SecurityProjection verifier,
// migration watchdog with automatic rollback to legacy Headscale, and
// Clio-compatible local observability (`chg-y2eyh0`).
package controlws

import "encoding/json"

const (
	DomainProjection         = "stormbird-tailnet-v1:projection:"
	DomainDeviceCert         = "stormbird-tailnet-v1:device-cert:"
	DomainKeyCert            = "stormbird-tailnet-v1:key-cert:"
	DomainChallenge          = "stormbird-tailnet-v1:challenge:"
	DomainDerpToken          = "stormbird-tailnet-v1:derp-token:"
	DomainRecoveryDelegation = "stormbird-tailnet-v1:recovery-delegation:"
)

// SignedEnvelope matches `tailnet_crypto::SignedEnvelope<T>` byte-for-byte.
// `RawPayload` preserves exact canonical JSON bytes for signature verification
// without Go struct field-reordering drift.
type SignedEnvelope struct {
	Payload       json.RawMessage `json:"payload"`
	SignerKeyID   string          `json:"signer_key_id"`
	SignatureHex  string          `json:"signature_hex"`
}

type ChallengeBody struct {
	Version     uint8  `json:"version"`
	NonceHex    string `json:"nonce_hex"`
	HostOrigin  string `json:"host_origin"`
	IssuedAtMs  uint64 `json:"issued_at_ms"`
	ExpiresAtMs uint64 `json:"expires_at_ms"`
}

type ChallengeToken struct {
	Body   ChallengeBody `json:"body"`
	MacHex string        `json:"mac_hex"`
}

type DeviceCert struct {
	Version       uint8  `json:"version"`
	StableID      string `json:"stable_id"`
	Generation    uint64 `json:"gen"`
	MachineKeyHex string `json:"machine_key_hex"`
	AuthEpoch     uint64 `json:"auth_epoch"`
	IssuedAtMs    uint64 `json:"issued_at_ms"`
	ExpiresAtMs   uint64 `json:"expires_at_ms"`
}

type EphemeralKeyCert struct {
	Version     uint8  `json:"version"`
	StableID    string `json:"stable_id"`
	Generation  uint64 `json:"gen"`
	NodeKeyHex  string `json:"node_key_hex"`
	DiscoKeyHex string `json:"disco_key_hex"`
	KeySeq      uint64 `json:"key_seq"`
	IssuedAtMs  uint64 `json:"issued_at_ms"`
	ExpiresAtMs uint64 `json:"expires_at_ms"`
}

type DerpAdmissionToken struct {
	Version     uint8  `json:"version"`
	StableID    string `json:"stable_id"`
	NodeKeyHex  string `json:"node_key_hex"`
	RegionID    uint16 `json:"region_id"`
	AuthEpoch   uint64 `json:"auth_epoch"`
	RateTier    string `json:"rate_tier"`
	IssuedAtMs  uint64 `json:"issued_at_ms"`
	ExpiresAtMs uint64 `json:"expires_at_ms"`
}

type RecoveryDelegation struct {
	Version                 uint8  `json:"version"`
	TrustEpoch              uint64 `json:"trust_epoch"`
	RecoverySignerKeyID     string `json:"recovery_signer_key_id"`
	RecoveryVerifyingKeyHex string `json:"recovery_verifying_key_hex"`
	IssuedAtMs              uint64 `json:"issued_at_ms"`
	ExpiresAtMs             uint64 `json:"expires_at_ms"`
}

type AuthoritativeDevice struct {
	StableID      string              `json:"stable_id"`
	GivenName     string              `json:"given_name"`
	Generation    uint64              `json:"gen"`
	MachineKeyHex string              `json:"machine_key_hex"`
	IPv4          string              `json:"ipv4"`
	IPv6          string              `json:"ipv6"`
	AllowedIPs    []string            `json:"allowed_ips"`
	PrimaryRoutes []string            `json:"primary_routes"`
	Tags          []string            `json:"tags"`
	CapMap        map[string][]string `json:"cap_map"`
	AuthEpoch     uint64              `json:"auth_epoch"`
}

type PacketFilterRule struct {
	SrcIPs   []string `json:"src_ips"`
	DstPorts []string `json:"dst_ports"`
	IPProto  []uint8  `json:"ip_proto"`
}

type SshPolicySnapshot struct {
	Enabled        bool   `json:"enabled"`
	RulesDigestHex string `json:"rules_digest_hex"`
}

type DnsConfigSnapshot struct {
	MagicDNSSuffix string              `json:"magic_dns_suffix"`
	Resolvers      []string            `json:"resolvers"`
	SplitDNS       map[string][]string `json:"split_dns"`
}

type DerpNodeSnapshot struct {
	Name        string `json:"name"`
	HostName    string `json:"host_name"`
	DerpPort    uint16 `json:"derp_port"`
	StunPort    int32  `json:"stun_port"`
	DerpOnly    bool   `json:"derp_only"`
	StunOnly    bool   `json:"stun_only"`
	WSTransport bool   `json:"ws_transport"`
}

type DerpRegionSnapshot struct {
	RegionID   uint16             `json:"region_id"`
	RegionCode string             `json:"region_code"`
	Avoid      bool               `json:"avoid"`
	Nodes      []DerpNodeSnapshot `json:"nodes"`
}

type DerpMapSnapshot struct {
	Regions map[string]DerpRegionSnapshot `json:"regions"`
}

type SecurityProjection struct {
	Version          uint8                 `json:"version"`
	TrustEpoch       uint64                `json:"trust_epoch"`
	PolicyRevision   uint64                `json:"policy_revision"`
	IssuedAtMs       uint64                `json:"issued_at_ms"`
	NotAfterMs       uint64                `json:"not_after_ms"`
	Devices          []AuthoritativeDevice `json:"devices"`
	RevokedStableIDs []string              `json:"revoked_stable_ids"`
	MinAuthEpochs    map[string]uint64     `json:"min_auth_epochs"`
	PacketFilter     []PacketFilterRule    `json:"packet_filter"`
	SSHPolicy        SshPolicySnapshot     `json:"ssh_policy"`
	DNSConfig        DnsConfigSnapshot     `json:"dns_config"`
	DERPMap          DerpMapSnapshot       `json:"derp_map"`
}
