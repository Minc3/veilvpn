package configio

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"github.com/google/uuid"
)

const (
	MaxBundleBytes   = 262_144
	MaxBundleCount   = 64
	MaxConfBytes     = 8192
	MaxUriBytes      = 4096
	MaxWgAllowedIPs  = 128
	MaxWgAddresses   = 16
	MaxQueryParams   = 32
)

func SanitizeDisplayName(raw, fallback string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("profile name must be valid UTF-8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || r == '\u200e' || r == '\u200f' ||
			(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			return "", errors.New("profile name cannot contain control or BiDi override characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = fallback
	}
	runes := []rune(trimmed)
	if len(runes) > 64 {
		runes = runes[:64]
	}
	return string(runes), nil
}

func SanitizeFileSlug(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.TrimSpace(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(unicode.ToLower(r))
			lastDash = false
		case r == '-' || r == '_' || r == ' ':
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 48 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func IsValidSpkiPin(pin string) bool {
	trimmed := strings.TrimSpace(pin)
	if trimmed == "" {
		return true
	}
	if !strings.HasPrefix(trimmed, "sha256/") {
		return false
	}
	b64 := strings.TrimPrefix(trimmed, "sha256/")
	if !isStrictPrintableASCII(b64) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	return err == nil && len(raw) == 32
}

func IsValidHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func isStrictPrintableASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7F {
			return false
		}
	}
	return true
}

func ValidateAndNormalizeProfile(p model.VpnProfile) (model.VpnProfile, error) {
	name, err := SanitizeDisplayName(p.Name, "VPN Profile")
	if err != nil {
		return model.VpnProfile{}, err
	}
	p.Name = name
	if strings.TrimSpace(p.ID) == "" {
		p.ID = uuid.NewString()
	}

	r, err := ValidateAndNormalizeRouting(p.Routing)
	if err != nil {
		return model.VpnProfile{}, err
	}
	p.Routing = r

	switch p.Type {
	case model.VpnTypeWireGuard:
		if p.WireGuard == nil {
			return model.VpnProfile{}, errors.New("wireGuard configuration is required")
		}
		wg, err := validateWireGuard(*p.WireGuard)
		if err != nil {
			return model.VpnProfile{}, err
		}
		p.WireGuard = &wg
		p.VeilTls = nil
	case model.VpnTypeVeilTLS:
		if p.VeilTls == nil {
			return model.VpnProfile{}, errors.New("veilTls configuration is required")
		}
		vt, err := validateVeilTls(*p.VeilTls)
		if err != nil {
			return model.VpnProfile{}, err
		}
		p.VeilTls = &vt
		p.WireGuard = nil
	default:
		return model.VpnProfile{}, fmt.Errorf("unsupported VPN type %q", p.Type)
	}
	return p, nil
}

func ValidateAndNormalizeRouting(r model.RoutingConfig) (model.RoutingConfig, error) {
	if r.AppRoutingMode == "" {
		r.AppRoutingMode = model.AppRoutingAllApps
	}
	if r.SelectedPackages == nil {
		r.SelectedPackages = []string{}
	}
	incCidrs, err := routing.ParseListStrict(r.IncludedCidrs)
	if err != nil {
		return r, fmt.Errorf("includedCidrs: %w", err)
	}
	if len(incCidrs) == 0 {
		r.IncludedCidrs = []string{"0.0.0.0/0"}
	} else {
		r.IncludedCidrs = make([]string, len(incCidrs))
		for i, c := range incCidrs {
			r.IncludedCidrs[i] = c.String()
		}
	}

	excCidrs, err := routing.ParseListStrict(r.ExcludedCidrs)
	if err != nil {
		return r, fmt.Errorf("excludedCidrs: %w", err)
	}
	r.ExcludedCidrs = make([]string, len(excCidrs))
	for i, c := range excCidrs {
		r.ExcludedCidrs[i] = c.String()
	}

	switch r.DnsRoutingMode {
	case "", model.DnsRoutingVpnServer:
		r.DnsRoutingMode = model.DnsRoutingVpnServer
	case model.DnsRoutingVpnCustom, model.DnsRoutingBypassVpn:
	default:
		return r, fmt.Errorf("invalid dnsRoutingMode %q", r.DnsRoutingMode)
	}

	var customDns []string
	seenDns := make(map[string]struct{})
	for _, raw := range r.CustomDnsServers {
		for _, tok := range strings.FieldsFunc(raw, func(ch rune) bool { return ch == ',' || ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t' }) {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			if _, ok := routing.ParseIPv4(t); !ok {
				return r, fmt.Errorf("invalid custom DNS IPv4 %q", t)
			}
			if _, dup := seenDns[t]; !dup {
				seenDns[t] = struct{}{}
				customDns = append(customDns, t)
			}
		}
	}
	if len(customDns) == 0 {
		customDns = []string{"1.1.1.1", "9.9.9.9"}
	}
	r.CustomDnsServers = customDns

	switch r.PortRoutingMode {
	case "", model.PortRoutingDisabled:
		r.PortRoutingMode = model.PortRoutingDisabled
	case model.PortRoutingOnlySelected, model.PortRoutingIncludeWithCidrs:
	default:
		return r, fmt.Errorf("invalid portRoutingMode %q", r.PortRoutingMode)
	}
	canonPorts, err := routing.CanonicalPortRuleStrings(r.RoutedPorts)
	if err != nil {
		return r, fmt.Errorf("routedPorts: %w", err)
	}
	if canonPorts == nil {
		canonPorts = []string{}
	}
	r.RoutedPorts = canonPorts
	if r.PortRoutingMode != model.PortRoutingDisabled && len(r.RoutedPorts) == 0 {
		return r, errors.New("port-based routing requires at least one port rule (e.g. tcp/22)")
	}

	r.AutoDisableSsids = cleanStringList(r.AutoDisableSsids, 32)
	r.AutoSwitchSsids = cleanStringList(r.AutoSwitchSsids, 32)

	disSubnets, err := routing.ParseListStrict(r.AutoDisableSubnets)
	if err != nil {
		return r, fmt.Errorf("autoDisableSubnets: %w", err)
	}
	r.AutoDisableSubnets = cidrsToStrings(disSubnets)

	swSubnets, err := routing.ParseListStrict(r.AutoSwitchSubnets)
	if err != nil {
		return r, fmt.Errorf("autoSwitchSubnets: %w", err)
	}
	r.AutoSwitchSubnets = cidrsToStrings(swSubnets)

	if r.AutoSwitchProfileId != nil && strings.TrimSpace(*r.AutoSwitchProfileId) == "" {
		r.AutoSwitchProfileId = nil
	}
	return r, nil
}

func validateWireGuard(wg model.WireGuardConfig) (model.WireGuardConfig, error) {
	wg.PrivateKey = strings.TrimSpace(wg.PrivateKey)
	wg.Addresses = strings.TrimSpace(wg.Addresses)
	wg.DNS = strings.TrimSpace(wg.DNS)
	wg.PeerPublicKey = strings.TrimSpace(wg.PeerPublicKey)
	wg.PresharedKey = strings.TrimSpace(wg.PresharedKey)
	wg.Endpoint = strings.TrimSpace(wg.Endpoint)

	privKey, err := crypto.ParseKey(wg.PrivateKey)
	if err != nil {
		return wg, fmt.Errorf("invalid WireGuard PrivateKey: %w", err)
	}
	defer privKey.Zero()
	if _, err := crypto.PublicKeyFromPrivate(privKey); err != nil {
		return wg, fmt.Errorf("invalid WireGuard PrivateKey: %w", err)
	}
	wg.PrivateKey = privKey.String()

	pubKey, err := crypto.ParseKey(wg.PeerPublicKey)
	if err != nil || pubKey.IsZero() {
		return wg, errors.New("invalid or all-zero WireGuard PeerPublicKey")
	}
	wg.PeerPublicKey = pubKey.String()
	if wg.PresharedKey != "" {
		psk, err := crypto.ParseKey(wg.PresharedKey)
		if err != nil || psk.IsZero() {
			psk.Zero()
			return wg, errors.New("invalid or all-zero WireGuard PresharedKey")
		}
		wg.PresharedKey = psk.String()
		psk.Zero()
	}

	addrParts := splitTrimNonEmpty(wg.Addresses, ',')
	if len(addrParts) == 0 || len(addrParts) > MaxWgAddresses {
		return wg, errors.New("WireGuard Addresses must contain 1..16 valid CIDRs")
	}
	hasV4 := false
	canonAddrs := make([]string, 0, len(addrParts))
	for _, a := range addrParts {
		if pfx, err := netip.ParsePrefix(a); err == nil {
			if pfx.Addr().Is4() {
				hasV4 = true
			}
			canonAddrs = append(canonAddrs, pfx.String())
		} else if addr, err2 := netip.ParseAddr(a); err2 == nil && addr.Zone() == "" {
			if addr.Is4() {
				hasV4 = true
			}
			canonAddrs = append(canonAddrs, addr.String())
		} else {
			return wg, fmt.Errorf("invalid WireGuard Address %q", a)
		}
	}
	if !hasV4 {
		return wg, errors.New("WireGuard Addresses must include at least one IPv4 address")
	}
	wg.Addresses = strings.Join(canonAddrs, ", ")

	// Strictly validate & canonicalize WireGuard IPv4 DNS entries (matches Android & prevents INI/PostUp injection)
	if wg.DNS != "" {
		dnsParts := splitTrimNonEmpty(wg.DNS, ',')
		seenWgDns := make(map[string]struct{}, len(dnsParts))
		canonDns := make([]string, 0, len(dnsParts))
		for _, d := range dnsParts {
			addr, err := netip.ParseAddr(d)
			if err != nil || !addr.Is4() || addr.Zone() != "" {
				return wg, fmt.Errorf("invalid WireGuard DNS IPv4 address %q", d)
			}
			s := addr.String()
			if _, dup := seenWgDns[s]; !dup {
				seenWgDns[s] = struct{}{}
				canonDns = append(canonDns, s)
			}
		}
		wg.DNS = strings.Join(canonDns, ", ")
	}

	host, portStr, err := net.SplitHostPort(wg.Endpoint)
	if err != nil || strings.TrimSpace(host) == "" {
		return wg, fmt.Errorf("invalid WireGuard Endpoint %q (expected host:port)", wg.Endpoint)
	}
	if !isStrictPrintableASCII(host) || strings.ContainsAny(host, "/@?#[]%") {
		return wg, fmt.Errorf("invalid WireGuard Endpoint host %q", host)
	}
	if strings.Contains(host, ":") {
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() || addr.Zone() != "" {
			return wg, fmt.Errorf("invalid WireGuard IPv6 Endpoint host %q", host)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return wg, fmt.Errorf("invalid WireGuard Endpoint port %q", portStr)
	}
	wg.Endpoint = net.JoinHostPort(host, strconv.Itoa(port))

	if wg.MTU == 0 {
		wg.MTU = 1420
	}
	if wg.MTU < 576 {
		wg.MTU = 576
	}
	if wg.MTU > 1500 {
		wg.MTU = 1500
	}
	if wg.PersistentKeepalive < 0 {
		wg.PersistentKeepalive = 0
	}
	if wg.PersistentKeepalive > 65535 {
		wg.PersistentKeepalive = 65535
	}
	return wg, nil
}

func validateVeilTls(vt model.VeilTlsConfig) (model.VeilTlsConfig, error) {
	vt.ServerHost = strings.TrimSpace(vt.ServerHost)
	vt.SniHost = strings.TrimSpace(vt.SniHost)
	vt.UpgradePath = strings.TrimSpace(vt.UpgradePath)
	if vt.UpgradePath == "" {
		vt.UpgradePath = "/api/v1/sync"
	}
	vt.TokenHeader = strings.TrimSpace(vt.TokenHeader)
	if vt.TokenHeader == "" {
		vt.TokenHeader = "X-Veil-Token"
	}
	vt.ResponseHeader = strings.TrimSpace(vt.ResponseHeader)
	if vt.ResponseHeader == "" {
		vt.ResponseHeader = "X-Veil-Session"
	}
	vt.ServerPublicKey = strings.TrimSpace(vt.ServerPublicKey)
	vt.ClientPrivateKey = strings.TrimSpace(vt.ClientPrivateKey)
	vt.PresharedKey = strings.TrimSpace(vt.PresharedKey)
	vt.SpkiPin = strings.TrimSpace(vt.SpkiPin)

	if !isStrictPrintableASCII(vt.ServerHost) || strings.ContainsAny(vt.ServerHost, "/@?#[]%") {
		return vt, errors.New("invalid VeilTLS serverHost")
	}
	if strings.Contains(vt.ServerHost, ":") {
		if addr, err := netip.ParseAddr(vt.ServerHost); err != nil || !addr.Is6() || addr.Zone() != "" {
			return vt, errors.New("invalid VeilTLS IPv6 serverHost")
		}
	}
	if vt.ServerPort == 0 {
		vt.ServerPort = 443
	}
	if vt.ServerPort < 1 || vt.ServerPort > 65535 {
		return vt, errors.New("invalid VeilTLS serverPort (1..65535)")
	}
	if vt.SniHost != "" {
		if !isStrictPrintableASCII(vt.SniHost) || strings.ContainsAny(vt.SniHost, "/@?#[]%") {
			return vt, errors.New("invalid VeilTLS sniHost")
		}
		if strings.Contains(vt.SniHost, ":") {
			if addr, err := netip.ParseAddr(vt.SniHost); err != nil || !addr.Is6() || addr.Zone() != "" {
				return vt, errors.New("invalid VeilTLS IPv6 sniHost")
			}
		}
	}
	if !strings.HasPrefix(vt.UpgradePath, "/") || !isStrictPrintableASCII(vt.UpgradePath) || strings.ContainsAny(vt.UpgradePath, "?#") {
		return vt, errors.New("invalid VeilTLS upgradePath")
	}
	if !IsValidHeaderName(vt.TokenHeader) {
		return vt, errors.New("invalid VeilTLS tokenHeader")
	}
	if !IsValidHeaderName(vt.ResponseHeader) {
		return vt, errors.New("invalid VeilTLS responseHeader")
	}
	if !IsValidSpkiPin(vt.SpkiPin) {
		return vt, errors.New("invalid VeilTLS spkiPin (expected sha256/<32-byte-base64>)")
	}
	if vt.MaxPadding < 0 || vt.MaxPadding > crypto.MaxPaddingLen {
		return vt, fmt.Errorf("maxPadding must be 0..%d", crypto.MaxPaddingLen)
	}

	pubKey, err := crypto.ParseKey(vt.ServerPublicKey)
	if err != nil || pubKey.IsZero() {
		return vt, errors.New("invalid or all-zero VeilTLS serverPublicKey")
	}
	vt.ServerPublicKey = pubKey.String()
	privKey, err := crypto.ParseKey(vt.ClientPrivateKey)
	if err != nil {
		return vt, fmt.Errorf("invalid VeilTLS clientPrivateKey: %w", err)
	}
	defer privKey.Zero()
	if _, err := crypto.PublicKeyFromPrivate(privKey); err != nil {
		return vt, fmt.Errorf("invalid VeilTLS clientPrivateKey: %w", err)
	}
	vt.ClientPrivateKey = privKey.String()
	if vt.PresharedKey != "" {
		psk, err := crypto.ParseKey(vt.PresharedKey)
		if err != nil || psk.IsZero() {
			psk.Zero()
			return vt, errors.New("invalid or all-zero VeilTLS presharedKey")
		}
		vt.PresharedKey = psk.String()
		psk.Zero()
	}
	return vt, nil
}

// ExportBundleJSON encodes one or more profiles to a portable `.veilvpn.json` bundle.
func ExportBundleJSON(profiles []model.VpnProfile) ([]byte, error) {
	if len(profiles) == 0 {
		return nil, errors.New("at least one profile is required")
	}
	if len(profiles) > MaxBundleCount {
		return nil, fmt.Errorf("too many profiles (max %d)", MaxBundleCount)
	}
	idSet := make(map[string]struct{}, len(profiles))
	for _, p := range profiles {
		idSet[p.ID] = struct{}{}
	}
	cleaned := make([]model.VpnProfile, len(profiles))
	for i, p := range profiles {
		cp := p
		if cp.Routing.AutoSwitchProfileId != nil {
			target := *cp.Routing.AutoSwitchProfileId
			if target == cp.ID {
				cp.Routing.AutoSwitchProfileId = nil
			} else if _, ok := idSet[target]; !ok {
				cp.Routing.AutoSwitchProfileId = nil
			}
		}
		cleaned[i] = cp
	}
	bundle := model.ExportBundle{
		Format:     model.BundleFormatV1,
		Version:    model.BundleVersionV1,
		ExportedAt: model.NowISO8601(),
		Profiles:   cleaned,
	}
	return json.MarshalIndent(bundle, "", "  ")
}

// ExportWireGuardConf encodes a WireGuard profile as a standard `[Interface]` / `[Peer]` INI file.
func ExportWireGuardConf(profile model.VpnProfile) (string, error) {
	if profile.Type != model.VpnTypeWireGuard || profile.WireGuard == nil {
		return "", errors.New("profile is not a WireGuard profile")
	}
	wg, err := validateWireGuard(*profile.WireGuard)
	if err != nil {
		return "", err
	}
	inc, err := routing.ParseListStrict(profile.Routing.IncludedCidrs)
	if err != nil {
		return "", err
	}
	exc, err := routing.ParseListStrict(profile.Routing.ExcludedCidrs)
	if err != nil {
		return "", err
	}
	eff := routing.ComputeEffectiveRoutes(inc, exc, nil)
	if len(eff) == 0 {
		return "", errors.New("effective WireGuard AllowedIPs is empty after subtracting excluded CIDRs")
	}
	parts := make([]string, len(eff))
	for i, c := range eff {
		parts[i] = c.String()
	}
	allowed := strings.Join(parts, ", ")

	var dnsVal string
	switch profile.Routing.DnsRoutingMode {
	case model.DnsRoutingVpnServer, "":
		dnsVal = strings.TrimSpace(wg.DNS)
	case model.DnsRoutingVpnCustom:
		var validCustom []string
		for _, d := range profile.Routing.CustomDnsServers {
			t := strings.TrimSpace(d)
			if _, ok := routing.ParseIPv4(t); !ok {
				return "", fmt.Errorf("invalid custom DNS %q", d)
			}
			validCustom = append(validCustom, t)
		}
		dnsVal = strings.Join(validCustom, ", ")
	case model.DnsRoutingBypassVpn:
		dnsVal = ""
	}

	// Defense-in-depth: never emit any CR/LF inside INI values
	for _, field := range []string{wg.PrivateKey, wg.Addresses, dnsVal, wg.PeerPublicKey, wg.PresharedKey, wg.Endpoint, allowed} {
		if strings.ContainsAny(field, "\r\n") {
			return "", errors.New("invalid newline character in WireGuard configuration field")
		}
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(wg.PrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(wg.Addresses))
	if dnsVal != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dnsVal)
	}
	if wg.MTU >= 576 && wg.MTU <= 1500 {
		fmt.Fprintf(&b, "MTU = %d\n", wg.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(wg.PeerPublicKey))
	if strings.TrimSpace(wg.PresharedKey) != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", strings.TrimSpace(wg.PresharedKey))
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", strings.TrimSpace(wg.Endpoint))
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	if wg.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", wg.PersistentKeepalive)
	}
	return b.String(), nil
}

// ExportVeilTlsURI encodes a VeilTLS profile into a canonical `veiltls://v1/` provisioning URI.
func ExportVeilTlsURI(profile model.VpnProfile) (string, error) {
	if profile.Type != model.VpnTypeVeilTLS || profile.VeilTls == nil {
		return "", errors.New("profile is not a VeilTLS (HTTPS/443) profile")
	}
	vt, err := validateVeilTls(*profile.VeilTls)
	if err != nil {
		return "", err
	}
	hostPort := net.JoinHostPort(vt.ServerHost, strconv.Itoa(vt.ServerPort))
	q := url.Values{}
	q.Set("pub", vt.ServerPublicKey)
	q.Set("priv", vt.ClientPrivateKey)
	if vt.PresharedKey != "" {
		q.Set("psk", vt.PresharedKey)
	}
	if vt.SniHost != "" && vt.SniHost != vt.ServerHost {
		q.Set("sni", vt.SniHost)
	}
	if vt.SpkiPin != "" {
		q.Set("pin", vt.SpkiPin)
	}
	if vt.UpgradePath != "" && vt.UpgradePath != "/api/v1/sync" {
		q.Set("path", vt.UpgradePath)
	}
	if vt.TokenHeader != "" && vt.TokenHeader != "X-Veil-Token" {
		q.Set("th", vt.TokenHeader)
	}
	if vt.ResponseHeader != "" && vt.ResponseHeader != "X-Veil-Session" {
		q.Set("rh", vt.ResponseHeader)
	}
	if vt.MaxPadding != 48 {
		q.Set("pad", strconv.Itoa(vt.MaxPadding))
	}
	if cleanName, err := SanitizeDisplayName(profile.Name, ""); err == nil && cleanName != "" {
		q.Set("name", cleanName)
	}
	u := &url.URL{
		Scheme:   "veiltls",
		Host:     "v1",
		Path:     "/" + hostPort,
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

// ParseAnyConfig auto-detects `.veilvpn.json`, `veiltls://v1/...`, or WireGuard `.conf`.
func ParseAnyConfig(suggestedName, raw string) ([]model.VpnProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("configuration content is empty")
	}
	switch {
	case strings.HasPrefix(trimmed, "{"):
		return ParseBundleJSON([]byte(trimmed))
	case strings.HasPrefix(strings.ToLower(trimmed), "veiltls://"):
		p, err := ParseVeilTlsURI(trimmed)
		if err != nil {
			return nil, err
		}
		return []model.VpnProfile{p}, nil
	default:
		p, err := ParseWireGuardConf(suggestedName, trimmed)
		if err != nil {
			return nil, err
		}
		return []model.VpnProfile{p}, nil
	}
}

func ParseBundleJSON(data []byte) ([]model.VpnProfile, error) {
	if len(data) == 0 {
		return nil, errors.New("bundle is empty")
	}
	if len(data) > MaxBundleBytes {
		return nil, errors.New("config bundle exceeds 256 KB limit")
	}
	var bundle model.ExportBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("invalid VeilVPN JSON bundle: %w", err)
	}
	if bundle.Format != model.BundleFormatV1 {
		return nil, fmt.Errorf("unsupported bundle format %q", bundle.Format)
	}
	if bundle.Version != model.BundleVersionV1 {
		return nil, fmt.Errorf("unsupported bundle version %d", bundle.Version)
	}
	if len(bundle.Profiles) == 0 {
		return nil, errors.New("bundle contains no profiles")
	}
	if len(bundle.Profiles) > MaxBundleCount {
		return nil, fmt.Errorf("bundle has too many profiles (max %d)", MaxBundleCount)
	}

	idMap := make(map[string]string, len(bundle.Profiles))
	for _, raw := range bundle.Profiles {
		if raw.ID != "" {
			if _, exists := idMap[raw.ID]; exists {
				return nil, fmt.Errorf("duplicate profile id %q in config bundle", raw.ID)
			}
			idMap[raw.ID] = uuid.NewString()
		}
	}

	seenDefault := false
	out := make([]model.VpnProfile, 0, len(bundle.Profiles))
	for _, raw := range bundle.Profiles {
		origID := raw.ID
		p, err := ValidateAndNormalizeProfile(raw)
		if err != nil {
			return nil, err
		}
		newID, ok := idMap[origID]
		if !ok {
			newID = uuid.NewString()
		}
		p.ID = newID
		if p.Routing.AutoSwitchProfileId != nil {
			if mapped, ok := idMap[*p.Routing.AutoSwitchProfileId]; ok && mapped != newID {
				m := mapped
				p.Routing.AutoSwitchProfileId = &m
			} else {
				p.Routing.AutoSwitchProfileId = nil
			}
		}
		if p.IsDefault {
			if seenDefault {
				p.IsDefault = false
			} else {
				seenDefault = true
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func ParseVeilTlsURI(rawURI string) (model.VpnProfile, error) {
	if len(rawURI) > MaxUriBytes {
		return model.VpnProfile{}, errors.New("VeilTLS URI exceeds 4 KB limit")
	}
	for i := 0; i < len(rawURI); i++ {
		if rawURI[i] < 0x20 || rawURI[i] == 0x7F {
			return model.VpnProfile{}, errors.New("VeilTLS URI contains control characters")
		}
	}
	trimmed := strings.TrimSpace(rawURI)
	if strings.Contains(trimmed, "#") {
		return model.VpnProfile{}, errors.New("unexpected fragment in VeilTLS URI")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "veiltls") || !strings.EqualFold(u.Host, "v1") {
		return model.VpnProfile{}, errors.New("expected veiltls://v1/<host>:<port>?...")
	}
	hostPort := strings.TrimPrefix(u.Path, "/")
	if hostPort == "" || strings.Contains(hostPort, "/") {
		return model.VpnProfile{}, errors.New("invalid host path in VeilTLS URI")
	}
	host, port, err := splitHostPortDefault(hostPort, 443)
	if err != nil {
		return model.VpnProfile{}, err
	}

	params, err := parseStrictQuery(u.RawQuery)
	if err != nil {
		return model.VpnProfile{}, err
	}
	maxPad := 48
	if padStr := params["pad"]; padStr != "" {
		v, err := strconv.Atoi(padStr)
		if err != nil {
			return model.VpnProfile{}, errors.New("invalid pad query parameter")
		}
		maxPad = v
	}
	name, err := SanitizeDisplayName(params["name"], fmt.Sprintf("HTTPS/443 (%s)", host))
	if err != nil {
		return model.VpnProfile{}, err
	}

	vt := model.VeilTlsConfig{
		ServerHost:       host,
		ServerPort:       port,
		SniHost:          params["sni"],
		UpgradePath:      firstNonEmpty(params["path"], "/api/v1/sync"),
		TokenHeader:      firstNonEmpty(params["th"], "X-Veil-Token"),
		ResponseHeader:   firstNonEmpty(params["rh"], "X-Veil-Session"),
		ServerPublicKey:  params["pub"],
		ClientPrivateKey: params["priv"],
		PresharedKey:     params["psk"],
		SpkiPin:          params["pin"],
		MaxPadding:       maxPad,
	}
	p := model.VpnProfile{
		ID:      uuid.NewString(),
		Name:    name,
		Type:    model.VpnTypeVeilTLS,
		VeilTls: &vt,
		Routing: model.DefaultRoutingConfig(),
	}
	return ValidateAndNormalizeProfile(p)
}

func ParseWireGuardConf(name, confText string) (model.VpnProfile, error) {
	if len(confText) > MaxConfBytes {
		return model.VpnProfile{}, errors.New("WireGuard configuration exceeds 8 KB limit")
	}
	cleanName, err := SanitizeDisplayName(name, "Imported WireGuard")
	if err != nil {
		return model.VpnProfile{}, err
	}

	var section string
	peerCount := 0
	wg := model.DefaultWireGuardConfig()
	wg.Addresses = ""
	wg.DNS = ""
	var allowedIPs []string

	for _, rawLine := range strings.Split(confText, "\n") {
		line := rawLine
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peerCount++
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				wg.PrivateKey = v
			case "address":
				if wg.Addresses == "" {
					wg.Addresses = v
				} else {
					wg.Addresses += ", " + v
				}
			case "dns":
				if wg.DNS == "" {
					wg.DNS = v
				} else {
					wg.DNS += ", " + v
				}
			case "mtu":
				if m, err := strconv.Atoi(v); err == nil {
					wg.MTU = m
				}
			}
		case "peer":
			if peerCount == 1 {
				switch k {
				case "publickey":
					wg.PeerPublicKey = v
				case "presharedkey":
					wg.PresharedKey = v
				case "endpoint":
					wg.Endpoint = v
				case "allowedips":
					toks := splitTrimNonEmpty(v, ',')
					if len(allowedIPs)+len(toks) > MaxWgAllowedIPs {
						return model.VpnProfile{}, fmt.Errorf("too many AllowedIPs entries (max %d)", MaxWgAllowedIPs)
					}
					allowedIPs = append(allowedIPs, toks...)
				case "persistentkeepalive":
					if ka, err := strconv.Atoi(v); err == nil {
						wg.PersistentKeepalive = ka
					}
				}
			}
		}
	}

	var parsedV4 []routing.IPv4Cidr
	for _, tok := range allowedIPs {
		if strings.Contains(tok, ":") {
			continue
		}
		c, ok := routing.ParseIPv4Cidr(tok)
		if !ok {
			return model.VpnProfile{}, fmt.Errorf("invalid IPv4 AllowedIPs entry %q", tok)
		}
		parsedV4 = append(parsedV4, c)
	}
	coalesced := routing.Coalesce(parsedV4)
	isFullTunnel := len(coalesced) == 0
	for _, c := range coalesced {
		if c.PrefixLen == 0 {
			isFullTunnel = true
			break
		}
	}
	incStrs := cidrsToStrings(parsedV4)
	if len(incStrs) == 0 {
		incStrs = []string{"0.0.0.0/0"}
	}

	var dnsIPs []string
	for _, tok := range splitTrimNonEmpty(wg.DNS, ',') {
		if _, ok := routing.ParseIPv4(tok); ok {
			dnsIPs = append(dnsIPs, tok)
		}
	}

	r := model.DefaultRoutingConfig()
	r.IncludedCidrs = incStrs
	if !isFullTunnel && len(dnsIPs) == 0 {
		r.DnsRoutingMode = model.DnsRoutingBypassVpn
		wg.DNS = ""
	} else {
		r.DnsRoutingMode = model.DnsRoutingVpnServer
		if len(dnsIPs) == 0 {
			wg.DNS = "1.1.1.1"
		} else {
			wg.DNS = strings.Join(dnsIPs, ", ")
			r.CustomDnsServers = dnsIPs
		}
	}

	p := model.VpnProfile{
		ID:        uuid.NewString(),
		Name:      cleanName,
		Type:      model.VpnTypeWireGuard,
		WireGuard: &wg,
		Routing:   r,
	}
	return ValidateAndNormalizeProfile(p)
}

func splitHostPortDefault(hostPort string, defPort int) (string, int, error) {
	if strings.HasPrefix(hostPort, "[") {
		closeIdx := strings.IndexByte(hostPort, ']')
		if closeIdx <= 1 {
			return "", 0, errors.New("invalid IPv6 host literal")
		}
		host := hostPort[1:closeIdx]
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return "", 0, errors.New("bracketed host must be a valid IPv6 literal")
		}
		rest := hostPort[closeIdx+1:]
		if rest == "" {
			return host, defPort, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, errors.New("invalid host:port syntax")
		}
		port, err := strconv.Atoi(rest[1:])
		if err != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("invalid port")
		}
		return host, port, nil
	}
	if colon := strings.LastIndexByte(hostPort, ':'); colon >= 0 {
		if colon == 0 {
			return "", 0, errors.New("missing server host before port")
		}
		host := hostPort[:colon]
		if strings.Contains(host, ":") {
			return "", 0, errors.New("IPv6 addresses must be enclosed in [brackets]")
		}
		port, err := strconv.Atoi(hostPort[colon+1:])
		if err != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("invalid port")
		}
		return host, port, nil
	}
	return hostPort, defPort, nil
}

func parseStrictQuery(rawQuery string) (map[string]string, error) {
	if rawQuery == "" {
		return map[string]string{}, nil
	}
	pairs := strings.Split(rawQuery, "&")
	if len(pairs) > MaxQueryParams {
		return nil, errors.New("too many query parameters")
	}
	out := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			return nil, errors.New("malformed query parameter")
		}
		k, err := url.QueryUnescape(pair[:eq])
		if err != nil || strings.ContainsRune(k, 0) {
			return nil, errors.New("invalid query key encoding")
		}
		v, err := url.QueryUnescape(pair[eq+1:])
		if err != nil || strings.ContainsRune(v, 0) {
			return nil, errors.New("invalid query value encoding")
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate query parameter %q rejected", k)
		}
		out[k] = v
	}
	return out, nil
}

func cleanStringList(items []string, limit int) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func cidrsToStrings(cidrs []routing.IPv4Cidr) []string {
	out := make([]string, len(cidrs))
	for i, c := range cidrs {
		out[i] = c.String()
	}
	return out
}

func splitTrimNonEmpty(s string, sep rune) []string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == sep })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
