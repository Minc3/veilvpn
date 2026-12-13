package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Minc3/veilvpn/server/internal/crypto"
	"gopkg.in/yaml.v3"
)

// Config is the top-level VeilTLS HTTPS/443 server configuration.
type Config struct {
	ListenAddr string         `yaml:"listen_addr"`
	TLS        TLSConfig      `yaml:"tls"`
	Protocol   ProtocolConfig `yaml:"protocol"`
	Tunnel     TunnelSettings `yaml:"tunnel"`
	Security   SecurityConfig `yaml:"security"`
	Decoy      DecoyConfig    `yaml:"decoy"`
	PrivDrop   PrivDropConfig `yaml:"priv_drop"`
	Peers      []PeerConfig   `yaml:"peers"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type ProtocolConfig struct {
	ServerPrivateKey string        `yaml:"server_private_key"`
	UpgradePath       string        `yaml:"upgrade_path"`
	TokenHeader       string        `yaml:"token_header"`
	ResponseHeader    string        `yaml:"response_header"`
	MaxClockSkew      time.Duration `yaml:"max_clock_skew"`
	MaxPadding        *int          `yaml:"max_padding"`
	KeepaliveInterval time.Duration `yaml:"keepalive_interval"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
}

type TunnelSettings struct {
	InterfaceName string   `yaml:"interface_name"`
	ServerCIDR    string   `yaml:"server_cidr"` // e.g. "10.88.0.1/24"
	MTU           int      `yaml:"mtu"`
	DNS           string   `yaml:"dns"` // e.g. "1.1.1.1"
	EnableNAT     bool     `yaml:"enable_nat"`
	EgressIface   string   `yaml:"egress_interface"` // optional, auto-detected if empty
	AllowPeerToPeer bool   `yaml:"allow_peer_to_peer"`
	BlockedEgressCIDRs []string `yaml:"blocked_egress_cidrs"`
}

type SecurityConfig struct {
	MaxActiveConnections   int           `yaml:"max_active_connections"`
	MaxConnsPerIP          int           `yaml:"max_conns_per_ip"`
	ConnRatePerIPPerMin    float64       `yaml:"conn_rate_per_ip_per_min"`
	ConnBurstPerIP         int           `yaml:"conn_burst_per_ip"`
	AuthFailRatePerIPPerMin float64      `yaml:"auth_fail_rate_per_ip_per_min"`
	AuthFailBurstPerIP     int           `yaml:"auth_fail_burst_per_ip"`
	ReplayCacheMaxEntries  int           `yaml:"replay_cache_max_entries"`
	HandshakeTimeout       time.Duration `yaml:"handshake_timeout"`
	ReadHeaderTimeout      time.Duration `yaml:"read_header_timeout"`
	MaxHeaderBytes         int           `yaml:"max_header_bytes"`
}

type DecoyConfig struct {
	SiteTitle    string `yaml:"site_title"`
	StaticDir    string `yaml:"static_dir"`
	UpstreamURL  string `yaml:"upstream_url"`
	ServerHeader string `yaml:"server_header"`
}

type PrivDropConfig struct {
	Enabled bool `yaml:"enabled"`
	UID     int  `yaml:"uid"`
	GID     int  `yaml:"gid"`
}

type PeerConfig struct {
	Name         string `yaml:"name"`
	PublicKey    string `yaml:"public_key"`
	PresharedKey string `yaml:"preshared_key"`
	AssignedIP   string `yaml:"assigned_ip"`
}

// ParsedConfig holds validated, strongly-typed configuration ready for runtime.
type ParsedConfig struct {
	Raw          Config
	ServerPriv   crypto.Key
	ServerPub    crypto.Key
	MaxPadding   int
	ServerPrefix netip.Prefix
	DNSAddr      netip.Addr
	BlockedCIDRs []netip.Prefix
	PeersByPub   map[crypto.Key]*ParsedPeer
	PeersByIP    map[netip.Addr]*ParsedPeer
}

// LoadOptions tunes config validation for serving vs peer provisioning.
type LoadOptions struct {
	AllowEmptyPeers bool
}

type ParsedPeer struct {
	Name       string
	PublicKey  crypto.Key
	PSK        crypto.Key
	AssignedIP netip.Addr
}

// DefaultBlockedEgressCIDRs prevents VPN clients from pivoting to host/container/LAN/cloud-metadata/bogon networks.
var DefaultBlockedEgressCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// Load reads and strictly validates a YAML config file for serving (requires >= 1 peer).
func Load(path string) (*ParsedConfig, error) {
	return LoadWithOptions(path, LoadOptions{})
}

// LoadWithOptions reads and validates a YAML config file with the given options,
// scrubbing raw YAML bytes from memory on return.
func LoadWithOptions(path string, opts LoadOptions) (*ParsedConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	defer crypto.ZeroBytes(data)
	return ParseWithOptions(data, opts)
}

// Parse unmarshals and validates YAML bytes for serving.
func Parse(data []byte) (*ParsedConfig, error) {
	return ParseWithOptions(data, LoadOptions{})
}

// ParseWithOptions unmarshals and validates YAML bytes with options, reading directly
// from data without creating an un-scrubbable immutable string copy of secret keys.
func ParseWithOptions(data []byte, opts LoadOptions) (*ParsedConfig, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	applyDefaults(&cfg)
	return ValidateWithOptions(cfg, opts)
}

func applyDefaults(cfg *Config) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":443"
	}
	if cfg.Protocol.UpgradePath == "" {
		cfg.Protocol.UpgradePath = "/api/v1/sync"
	}
	if cfg.Protocol.TokenHeader == "" {
		cfg.Protocol.TokenHeader = "X-Veil-Token"
	}
	if cfg.Protocol.ResponseHeader == "" {
		cfg.Protocol.ResponseHeader = "X-Veil-Session"
	}
	if cfg.Protocol.MaxClockSkew == 0 {
		cfg.Protocol.MaxClockSkew = 60 * time.Second
	}
	if cfg.Protocol.MaxPadding == nil {
		defPad := 48
		cfg.Protocol.MaxPadding = &defPad
	}
	if cfg.Protocol.KeepaliveInterval == 0 {
		cfg.Protocol.KeepaliveInterval = 25 * time.Second
	}
	if cfg.Protocol.IdleTimeout == 0 {
		cfg.Protocol.IdleTimeout = 90 * time.Second
	}

	if cfg.Tunnel.InterfaceName == "" {
		cfg.Tunnel.InterfaceName = "veiltun0"
	}
	if cfg.Tunnel.ServerCIDR == "" {
		cfg.Tunnel.ServerCIDR = "10.88.0.1/24"
	}
	if cfg.Tunnel.MTU == 0 {
		cfg.Tunnel.MTU = 1360
	}
	if cfg.Tunnel.DNS == "" {
		cfg.Tunnel.DNS = "1.1.1.1"
	}
	if cfg.Tunnel.BlockedEgressCIDRs == nil {
		cfg.Tunnel.BlockedEgressCIDRs = append([]string(nil), DefaultBlockedEgressCIDRs...)
	}

	if cfg.Security.MaxActiveConnections == 0 {
		cfg.Security.MaxActiveConnections = 512
	}
	if cfg.Security.MaxConnsPerIP == 0 {
		cfg.Security.MaxConnsPerIP = 16
	}
	if cfg.Security.ConnRatePerIPPerMin == 0 {
		cfg.Security.ConnRatePerIPPerMin = 60
	}
	if cfg.Security.ConnBurstPerIP == 0 {
		cfg.Security.ConnBurstPerIP = 20
	}
	if cfg.Security.AuthFailRatePerIPPerMin == 0 {
		cfg.Security.AuthFailRatePerIPPerMin = 10
	}
	if cfg.Security.AuthFailBurstPerIP == 0 {
		cfg.Security.AuthFailBurstPerIP = 5
	}
	if cfg.Security.ReplayCacheMaxEntries == 0 {
		cfg.Security.ReplayCacheMaxEntries = 65536
	}
	if cfg.Security.HandshakeTimeout == 0 {
		cfg.Security.HandshakeTimeout = 10 * time.Second
	}
	if cfg.Security.ReadHeaderTimeout == 0 {
		cfg.Security.ReadHeaderTimeout = 10 * time.Second
	}
	if cfg.Security.MaxHeaderBytes == 0 {
		cfg.Security.MaxHeaderBytes = 8192
	}

	if cfg.Decoy.SiteTitle == "" {
		cfg.Decoy.SiteTitle = "Edge Status"
	}
	if cfg.Decoy.ServerHeader == "" {
		cfg.Decoy.ServerHeader = "nginx"
	}

	if cfg.PrivDrop.UID == 0 && cfg.PrivDrop.Enabled {
		cfg.PrivDrop.UID = 65532
	}
	if cfg.PrivDrop.GID == 0 && cfg.PrivDrop.Enabled {
		cfg.PrivDrop.GID = 65532
	}
}

// Validate checks all fields for serving (requires >= 1 peer).
func Validate(cfg Config) (*ParsedConfig, error) {
	return ValidateWithOptions(cfg, LoadOptions{})
}

// ValidateWithOptions checks all fields and converts them into a ParsedConfig,
// scrubbing parsed secrets on any error path.
func ValidateWithOptions(cfg Config, opts LoadOptions) (parsed *ParsedConfig, retErr error) {
	var serverPriv crypto.Key
	peersByPub := make(map[crypto.Key]*ParsedPeer, len(cfg.Peers))
	peersByIP := make(map[netip.Addr]*ParsedPeer, len(cfg.Peers))

	defer func() {
		if retErr != nil {
			serverPriv.Zero()
			for _, p := range peersByPub {
				p.PSK.Zero()
			}
		}
	}()

	if cfg.TLS.CertFile == "" || cfg.TLS.KeyFile == "" {
		return nil, errors.New("tls.cert_file and tls.key_file are required")
	}
	var err error
	serverPriv, err = crypto.ParseKey(cfg.Protocol.ServerPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("protocol.server_private_key: %w", err)
	}
	serverPub, err := crypto.PublicKeyFromPrivate(serverPriv)
	if err != nil {
		return nil, fmt.Errorf("derive server public key: %w", err)
	}
	if !strings.HasPrefix(cfg.Protocol.UpgradePath, "/") ||
		!isPrintableASCII(cfg.Protocol.UpgradePath) ||
		strings.ContainsAny(cfg.Protocol.UpgradePath, "?#") {
		return nil, errors.New("protocol.upgrade_path must start with '/', be printable ASCII, and contain no '?', '#', whitespace, or control characters")
	}
	if !isValidHeaderName(cfg.Protocol.TokenHeader) {
		return nil, fmt.Errorf("protocol.token_header %q is not a valid HTTP header name", cfg.Protocol.TokenHeader)
	}
	if !isValidHeaderName(cfg.Protocol.ResponseHeader) {
		return nil, fmt.Errorf("protocol.response_header %q is not a valid HTTP header name", cfg.Protocol.ResponseHeader)
	}
	if !isPrintableHeaderValue(cfg.Decoy.ServerHeader) {
		return nil, errors.New("decoy.server_header must contain only printable ASCII characters")
	}
	if cfg.Protocol.MaxClockSkew < 5*time.Second || cfg.Protocol.MaxClockSkew > 5*time.Minute {
		return nil, errors.New("protocol.max_clock_skew must be between 5s and 5m")
	}
	maxPad := 48
	if cfg.Protocol.MaxPadding != nil {
		maxPad = *cfg.Protocol.MaxPadding
	}
	if maxPad < 0 || maxPad > crypto.MaxPaddingLen {
		return nil, fmt.Errorf("protocol.max_padding must be 0..%d", crypto.MaxPaddingLen)
	}
	if cfg.Protocol.IdleTimeout < 15*time.Second {
		return nil, errors.New("protocol.idle_timeout must be >= 15s")
	}
	if cfg.Protocol.KeepaliveInterval < 5*time.Second || cfg.Protocol.KeepaliveInterval >= cfg.Protocol.IdleTimeout {
		return nil, errors.New("protocol.keepalive_interval must be >= 5s and < idle_timeout")
	}

	if cfg.Security.MaxActiveConnections <= 0 || cfg.Security.MaxConnsPerIP <= 0 ||
		cfg.Security.ConnRatePerIPPerMin <= 0 || cfg.Security.ConnBurstPerIP <= 0 ||
		cfg.Security.AuthFailRatePerIPPerMin <= 0 || cfg.Security.AuthFailBurstPerIP <= 0 ||
		cfg.Security.ReplayCacheMaxEntries <= 0 || cfg.Security.HandshakeTimeout <= 0 ||
		cfg.Security.ReadHeaderTimeout <= 0 || cfg.Security.MaxHeaderBytes < 1024 {
		return nil, errors.New("all security limits and timeouts must be positive (max_header_bytes >= 1024)")
	}
	if cfg.PrivDrop.Enabled && (cfg.PrivDrop.UID <= 0 || cfg.PrivDrop.GID <= 0) {
		return nil, errors.New("priv_drop.uid and priv_drop.gid must be > 0 when priv_drop.enabled is true")
	}

	serverPrefix, err := netip.ParsePrefix(cfg.Tunnel.ServerCIDR)
	if err != nil || !serverPrefix.Addr().Is4() {
		return nil, fmt.Errorf("tunnel.server_cidr must be a valid IPv4 CIDR: %q", cfg.Tunnel.ServerCIDR)
	}
	if serverPrefix.Bits() < 16 || serverPrefix.Bits() > 30 {
		return nil, errors.New("tunnel.server_cidr prefix length must be between /16 and /30")
	}
	if serverPrefix.Addr() == serverPrefix.Masked().Addr() || isBroadcast(serverPrefix.Addr(), serverPrefix.Masked()) {
		return nil, fmt.Errorf("tunnel.server_cidr host IP %s cannot be subnet network or broadcast address", serverPrefix.Addr())
	}
	if cfg.Tunnel.MTU < 576 || cfg.Tunnel.MTU > 1500 {
		return nil, errors.New("tunnel.mtu must be between 576 and 1500")
	}
	dnsAddr, err := netip.ParseAddr(cfg.Tunnel.DNS)
	if err != nil || !dnsAddr.Is4() {
		return nil, fmt.Errorf("tunnel.dns must be a valid IPv4 address: %q", cfg.Tunnel.DNS)
	}

	blocked := make([]netip.Prefix, 0, len(cfg.Tunnel.BlockedEgressCIDRs))
	for _, s := range cfg.Tunnel.BlockedEgressCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("invalid tunnel.blocked_egress_cidrs entry %q", s)
		}
		blocked = append(blocked, p.Masked())
	}

	if len(cfg.Peers) == 0 && !opts.AllowEmptyPeers {
		return nil, errors.New("at least one authorized peer must be configured")
	}

	netPrefix := serverPrefix.Masked()

	for i, p := range cfg.Peers {
		pub, err := crypto.ParseKey(p.PublicKey)
		if err != nil || pub.IsZero() {
			return nil, fmt.Errorf("peers[%d] (%s): invalid public_key", i, p.Name)
		}
		if pub == serverPub {
			return nil, fmt.Errorf("peers[%d] (%s): peer public_key cannot equal server public key", i, p.Name)
		}
		// Reject Curve25519 low-order points early at config load time
		if ssCheck, err := crypto.X25519(serverPriv, pub); err != nil {
			return nil, fmt.Errorf("peers[%d] (%s): weak/low-order public_key rejected: %w", i, p.Name, err)
		} else {
			ssCheck.Zero()
		}
		if _, dup := peersByPub[pub]; dup {
			return nil, fmt.Errorf("peers[%d] (%s): duplicate public_key", i, p.Name)
		}
		var psk crypto.Key
		if strings.TrimSpace(p.PresharedKey) != "" {
			psk, err = crypto.ParseKey(p.PresharedKey)
			if err != nil || psk.IsZero() {
				return nil, fmt.Errorf("peers[%d] (%s): invalid preshared_key", i, p.Name)
			}
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(p.AssignedIP))
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("peers[%d] (%s): invalid assigned_ip %q", i, p.Name, p.AssignedIP)
		}
		if !netPrefix.Contains(ip) || ip == serverPrefix.Addr() || ip == netPrefix.Addr() {
			return nil, fmt.Errorf("peers[%d] (%s): assigned_ip %s must be a host address within %s (and not server IP)", i, p.Name, ip, serverPrefix)
		}
		if isBroadcast(ip, netPrefix) {
			return nil, fmt.Errorf("peers[%d] (%s): assigned_ip %s cannot be subnet broadcast address", i, p.Name, ip)
		}
		if _, dup := peersByIP[ip]; dup {
			return nil, fmt.Errorf("peers[%d] (%s): duplicate assigned_ip %s", i, p.Name, ip)
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = fmt.Sprintf("peer-%d", i+1)
		}
		if !IsValidDisplayName(name) {
			return nil, fmt.Errorf("peers[%d]: invalid peer name (must be valid printable UTF-8 <= 64 chars with no control/BiDi characters)", i)
		}
		parsedPeer := &ParsedPeer{
			Name:       name,
			PublicKey:  pub,
			PSK:        psk,
			AssignedIP: ip,
		}
		peersByPub[pub] = parsedPeer
		peersByIP[ip] = parsedPeer
	}

	// Scrub raw plaintext secret strings so they do not linger in cfg.Raw on heap
	cfg.Protocol.ServerPrivateKey = ""
	for i := range cfg.Peers {
		cfg.Peers[i].PresharedKey = ""
	}

	return &ParsedConfig{
		Raw:          cfg,
		ServerPriv:   serverPriv,
		ServerPub:    serverPub,
		MaxPadding:   maxPad,
		ServerPrefix: serverPrefix,
		DNSAddr:      dnsAddr,
		BlockedCIDRs: blocked,
		PeersByPub:   peersByPub,
		PeersByIP:    peersByIP,
	}, nil
}

func isBroadcast(ip netip.Addr, prefix netip.Prefix) bool {
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	val := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	hostBits := 32 - prefix.Bits()
	if hostBits <= 0 {
		return false
	}
	hostMask := (uint32(1) << hostBits) - 1
	return (val & hostMask) == hostMask
}

func isValidHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isPrintableASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func isPrintableHeaderValue(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// IsValidDisplayName validates that s is valid UTF-8, 1..64 runes, with no control or BiDi override runes.
func IsValidDisplayName(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	count := 0
	for _, r := range s {
		count++
		if count > 64 {
			return false
		}
		if unicode.IsControl(r) || r == '\u200e' || r == '\u200f' ||
			(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			return false
		}
	}
	return count > 0
}
