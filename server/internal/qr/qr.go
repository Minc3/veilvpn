package qr

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Minc3/veilvpn/server/internal/crypto"
	qrcode "github.com/skip2/go-qrcode"
)

const (
	DefaultPort           = 443
	DefaultUpgradePath    = "/api/v1/sync"
	DefaultTokenHeader    = "X-Veil-Token"
	DefaultResponseHeader = "X-Veil-Session"
	DefaultMaxPadding     = 48
)

// ClientProfileParams holds all parameters encoded into a veiltls://v1/ provisioning QR code.
type ClientProfileParams struct {
	Name           string
	Host           string
	Port           int
	SNI            string
	ServerPub      crypto.Key
	ClientPriv     crypto.Key
	PSK            crypto.Key // zero means omitted
	SPKIPin        string
	UpgradePath    string
	TokenHeader    string
	ResponseHeader string
	MaxPadding     int
}

// SanitizeDisplayName validates and normalizes a peer/profile name (1..64 printable UTF-8 runes,
// rejecting C0/C1/DEL control chars, BiDi overrides, and invalid UTF-8).
func SanitizeDisplayName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("profile/peer name cannot be empty")
	}
	if !utf8.ValidString(trimmed) {
		return "", errors.New("profile/peer name must be valid UTF-8")
	}
	var b strings.Builder
	count := 0
	for _, r := range trimmed {
		if unicode.IsControl(r) || r == '\u200e' || r == '\u200f' ||
			(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			return "", errors.New("profile/peer name cannot contain control or BiDi override characters")
		}
		count++
		if count > 64 {
			return "", errors.New("profile/peer name exceeds 64 characters")
		}
		b.WriteRune(r)
	}
	return b.String(), nil
}

// BuildURI encodes a VeilTLS client configuration into a compact veiltls://v1/ URI
// omitting default values to keep the QR code version small and easy to scan.
// Takes a pointer to avoid duplicating private key / PSK bytes on the stack.
func BuildURI(p *ClientProfileParams) (string, error) {
	if p == nil {
		return "", errors.New("params cannot be nil")
	}
	host := strings.TrimSpace(p.Host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			host = addr.String()
		} else {
			return "", fmt.Errorf("invalid bracketed IPv6 host %q", host)
		}
	}
	if host == "" || !isPrintableASCII(host) || strings.ContainsAny(host, "/@?#[]") {
		return "", errors.New("valid printable ASCII server host is required")
	}
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return "", fmt.Errorf("host %q must be a hostname, IPv4, or IPv6 address (pass port separately via -port)", host)
		}
	}

	port := p.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %d", port)
	}
	if p.ServerPub.IsZero() {
		return "", errors.New("server public key is required")
	}
	if p.ClientPriv.IsZero() {
		return "", errors.New("client private key is required")
	}
	if p.MaxPadding < 0 || p.MaxPadding > crypto.MaxPaddingLen {
		return "", fmt.Errorf("max_padding must be 0..%d", crypto.MaxPaddingLen)
	}

	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	q := url.Values{}
	q.Set("pub", p.ServerPub.String())
	q.Set("priv", p.ClientPriv.String())
	if !p.PSK.IsZero() {
		q.Set("psk", p.PSK.String())
	}
	if sni := strings.TrimSpace(p.SNI); sni != "" && sni != host {
		if !isPrintableASCII(sni) || strings.ContainsAny(sni, "/@?#[]") {
			return "", fmt.Errorf("invalid SNI hostname %q", sni)
		}
		q.Set("sni", sni)
	}
	if pin := strings.TrimSpace(p.SPKIPin); pin != "" {
		canonicalPin, ok := CanonicalSPKIPin(pin)
		if !ok {
			return "", fmt.Errorf("invalid SPKI pin %q (expected sha256/<32-byte-base64>)", pin)
		}
		q.Set("pin", canonicalPin)
	}
	if path := strings.TrimSpace(p.UpgradePath); path != "" && path != DefaultUpgradePath {
		if !strings.HasPrefix(path, "/") || !isPrintableASCII(path) || strings.ContainsAny(path, "?#") {
			return "", fmt.Errorf("invalid upgrade path %q", path)
		}
		q.Set("path", path)
	}
	if th := strings.TrimSpace(p.TokenHeader); th != "" && th != DefaultTokenHeader {
		if !isValidHeaderName(th) {
			return "", fmt.Errorf("invalid token header name %q", th)
		}
		q.Set("th", th)
	}
	if rh := strings.TrimSpace(p.ResponseHeader); rh != "" && rh != DefaultResponseHeader {
		if !isValidHeaderName(rh) {
			return "", fmt.Errorf("invalid response header name %q", rh)
		}
		q.Set("rh", rh)
	}
	if p.MaxPadding != DefaultMaxPadding {
		q.Set("pad", strconv.Itoa(p.MaxPadding))
	}
	if strings.TrimSpace(p.Name) != "" {
		cleanName, err := SanitizeDisplayName(p.Name)
		if err != nil {
			return "", err
		}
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

// RenderTerminal renders content as a compact, high-contrast Unicode half-block QR code
// suitable for scanning directly from SSH / Docker / Linux / macOS terminals.
// By default plainUTF8=false prints dark modules on a bright white quiet-zone background
// using ANSI foreground/background escape sequences so it scans reliably on BOTH dark and light terminals.
func RenderTerminal(content string, plainUTF8 bool) (string, error) {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("encode qr code: %w", err)
	}
	q.DisableBorder = false
	bitmap := q.Bitmap()
	if len(bitmap) == 0 {
		return "", errors.New("empty qr bitmap")
	}

	var b strings.Builder
	rows := len(bitmap)
	cols := len(bitmap[0])

	const (
		ansiBlackOnWhite = "\x1b[30;47m"
		ansiReset        = "\x1b[0m"
	)

	for r := 0; r < rows; r += 2 {
		if !plainUTF8 {
			b.WriteString(ansiBlackOnWhite)
		}
		for c := 0; c < cols; c++ {
			top := bitmap[r][c]
			bottom := false
			if r+1 < rows {
				bottom = bitmap[r+1][c]
			}
			if plainUTF8 {
				top = !top
				bottom = !bottom
			}
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top && !bottom:
				b.WriteRune('▀')
			case !top && bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		if !plainUTF8 {
			b.WriteString(ansiReset)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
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

// CanonicalSPKIPin validates strict "sha256/<32-byte-base64>" syntax with no internal whitespace.
func CanonicalSPKIPin(pin string) (string, bool) {
	if !strings.HasPrefix(pin, "sha256/") {
		return "", false
	}
	b64 := pin[len("sha256/"):]
	if !isPrintableASCII(b64) {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return "sha256/" + base64.StdEncoding.EncodeToString(raw), true
}
