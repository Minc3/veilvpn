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

// BuildURI encodes a VeilTLS client configuration into a compact veiltls://v1/ URI
// omitting default values to keep the QR code version small and easy to scan.
func BuildURI(p ClientProfileParams) (string, error) {
	host := strings.TrimSpace(p.Host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			host = addr.String()
		} else {
			return "", fmt.Errorf("invalid bracketed IPv6 host %q", host)
		}
	}
	if host == "" || hasControlOrSpace(host) || strings.ContainsAny(host, "/@?#[]") {
		return "", errors.New("valid server host is required")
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
		if hasControlOrSpace(sni) || strings.ContainsAny(sni, "/@?#") {
			return "", fmt.Errorf("invalid SNI hostname %q", sni)
		}
		q.Set("sni", sni)
	}
	if pin := strings.TrimSpace(p.SPKIPin); pin != "" {
		if !isValidSPKIPin(pin) {
			return "", fmt.Errorf("invalid SPKI pin %q (expected sha256/<32-byte-base64>)", pin)
		}
		q.Set("pin", pin)
	}
	if path := strings.TrimSpace(p.UpgradePath); path != "" && path != DefaultUpgradePath {
		if !strings.HasPrefix(path, "/") || hasControlOrSpace(path) {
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
	if name := strings.TrimSpace(p.Name); name != "" {
		if len(name) > 64 {
			name = name[:64]
		}
		q.Set("name", name)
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

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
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

func isValidSPKIPin(pin string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(pin, "sha256/"))
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	return err == nil && len(raw) == 32
}
