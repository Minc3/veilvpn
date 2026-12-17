package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/configio"
	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
)

const (
	wsGUID              = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	connectTimeout      = 12 * time.Second
	handshakeTimeout    = 12 * time.Second
	steadyReadTimeout   = 95 * time.Second
	keepaliveInterval   = 25 * time.Second
	desktopUserAgent    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
)

type EstablishedVeilTLS struct {
	Conn           *tls.Conn
	Frames         *crypto.FrameConn
	AssignedConfig crypto.TunnelConfig
}

func (e *EstablishedVeilTLS) Close() {
	if e == nil {
		return
	}
	// Close the underlying TLS socket FIRST so any goroutine blocked in ReadFrame/WriteFrame
	// unblocks immediately and releases recvMu/sendMu before Frames.Close() wipes keys/buffers!
	if e.Conn != nil {
		_ = e.Conn.Close()
	}
	if e.Frames != nil {
		e.Frames.Close()
	}
}

// DialControlFunc optionally configures a raw socket before connect (e.g. IP_UNICAST_IF on Windows).
type DialControlFunc func(network, address string, c syscall.RawConn) error

// DialVeilTLS establishes a TLS 1.3-only VeilTLS v1 tunnel connection with optional SPKI pinning.
func DialVeilTLS(ctx context.Context, cfg model.VeilTlsConfig, control DialControlFunc, localAddr net.Addr) (*EstablishedVeilTLS, error) {
	host := strings.TrimSpace(cfg.ServerHost)
	if host == "" {
		return nil, errors.New("VeilTLS serverHost is empty")
	}
	port := cfg.ServerPort
	if port < 1 || port > 65535 {
		port = 443
	}
	sniHost := strings.TrimSpace(cfg.SniHost)
	if sniHost == "" {
		sniHost = host
	}
	upgradePath := strings.TrimSpace(cfg.UpgradePath)
	if upgradePath == "" {
		upgradePath = "/api/v1/sync"
	}
	tokenHeader := strings.TrimSpace(cfg.TokenHeader)
	if tokenHeader == "" {
		tokenHeader = "X-Veil-Token"
	}
	responseHeader := strings.TrimSpace(cfg.ResponseHeader)
	if responseHeader == "" {
		responseHeader = "X-Veil-Session"
	}
	if !configio.IsValidHeaderName(tokenHeader) || !configio.IsValidHeaderName(responseHeader) {
		return nil, errors.New("invalid VeilTLS header name")
	}
	if !configio.IsValidSpkiPin(cfg.SpkiPin) {
		return nil, errors.New("invalid VeilTLS SPKI pin")
	}

	clientPriv, err := crypto.ParseKey(cfg.ClientPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid clientPrivateKey: %w", err)
	}
	defer clientPriv.Zero()

	serverPub, err := crypto.ParseKey(cfg.ServerPublicKey)
	if err != nil || serverPub.IsZero() {
		return nil, errors.New("invalid serverPublicKey")
	}

	var psk crypto.Key
	if strings.TrimSpace(cfg.PresharedKey) != "" {
		psk, err = crypto.ParseKey(cfg.PresharedKey)
		if err != nil || psk.IsZero() {
			psk.Zero()
			return nil, errors.New("invalid presharedKey")
		}
		defer psk.Zero()
	}

	tlsCfg, err := buildTLSConfig(sniHost, strings.TrimSpace(cfg.SpkiPin))
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
		LocalAddr: localAddr,
		Control:   control,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	network := "tcp"
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ip.To4() != nil {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
	}
	rawConn, err := dialer.DialContext(dialCtx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = tlsConn.Close()
	})
	if err := tlsConn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, err
	}
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("TLS 1.3 handshake failed: %w", err)
	}

	cs := tlsConn.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		stopCancel()
		_ = tlsConn.Close()
		return nil, errors.New("server did not negotiate TLS 1.3")
	}
	if len(cs.PeerCertificates) == 0 {
		stopCancel()
		_ = tlsConn.Close()
		return nil, errors.New("server presented no X.509 certificate")
	}
	certHash := sha256.Sum256(cs.PeerCertificates[0].Raw)

	clientToken, hsState, err := crypto.BuildClientToken(clientPriv, serverPub, psk, certHash, time.Now().UTC())
	if err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("build client token: %w", err)
	}
	defer hsState.Zero()

	var wsKeyBytes [16]byte
	if _, err := rand.Read(wsKeyBytes[:]); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(wsKeyBytes[:])
	expectedAccept := computeWsAccept(wsKey)

	hostHeader := sniHost
	if strings.Contains(hostHeader, ":") && !strings.HasPrefix(hostHeader, "[") {
		hostHeader = "[" + hostHeader + "]"
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", upgradePath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", hostHeader)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "%s: %s\r\n", tokenHeader, clientToken)
	fmt.Fprintf(&reqBuf, "User-Agent: %s\r\n", desktopUserAgent)
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(tlsConn, reqBuf.String()); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("send upgrade request: %w", err)
	}

	br := bufio.NewReaderSize(tlsConn, 16384)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("VeilTLS handshake rejected (HTTP %d — check keys, clock, and path)", resp.StatusCode)
	}

	gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))
	if subtle.ConstantTimeCompare([]byte(gotAccept), []byte(expectedAccept)) != 1 {
		stopCancel()
		_ = tlsConn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept header")
	}

	respToken := strings.TrimSpace(resp.Header.Get(responseHeader))
	if respToken == "" {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("missing VeilTLS response header %s", responseHeader)
	}

	sessionKeys, assignedCfg, err := hsState.CompleteClientHandshake(respToken)
	if err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("complete VeilTLS handshake: %w", err)
	}
	defer sessionKeys.Zero()

	if !stopCancel() && ctx.Err() != nil {
		_ = tlsConn.Close()
		return nil, ctx.Err()
	}

	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	fc, err := crypto.NewFrameConn(br, tlsConn, sessionKeys.C2SKey, sessionKeys.S2CKey, cfg.MaxPadding)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	return &EstablishedVeilTLS{
		Conn:           tlsConn,
		Frames:         fc,
		AssignedConfig: assignedCfg,
	}, nil
}

func buildTLSConfig(sniHost, spkiPin string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	}
	if net.ParseIP(sniHost) == nil {
		cfg.ServerName = sniHost
	}
	if spkiPin == "" {
		// Standard CA + hostname/IP SAN verification
		cfg.ServerName = sniHost
		return cfg, nil
	}

	expectedHash, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(spkiPin, "sha256/"))
	if err != nil || len(expectedHash) != 32 {
		return nil, errors.New("invalid SPKI pin encoding")
	}

	// Pinning mode validates certificate validity window and exact leaf SPKI SHA-256 digest
	// (enabling secure self-signed server certs without disabling verification).
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("empty server certificate chain")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse server leaf cert: %w", err)
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return errors.New("server certificate is expired or not yet valid")
		}
		actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(actual[:], expectedHash) != 1 {
			return fmt.Errorf("TLS SPKI pin mismatch (got sha256/%s)", base64.StdEncoding.EncodeToString(actual[:]))
		}
		return nil
	}
	return cfg, nil
}

func computeWsAccept(wsKey string) string {
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// ResolveHostIPs resolves a hostname or IP literal into unique IPv4/IPv6 strings.
func ResolveHostIPs(ctx context.Context, host string) (v4 []string, v6 []string, err error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []string{ip4.String()}, nil, nil
		}
		return nil, []string{ip.String()}, nil
	}
	resCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resCtx, trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	seen4 := map[string]struct{}{}
	seen6 := map[string]struct{}{}
	for _, a := range addrs {
		if ip4 := a.IP.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen4[s]; !ok {
				seen4[s] = struct{}{}
				v4 = append(v4, s)
			}
		} else {
			s := a.IP.String()
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				v6 = append(v6, s)
			}
		}
	}
	if len(v4) == 0 && len(v6) == 0 {
		return nil, nil, fmt.Errorf("no IP addresses found for %s", host)
	}
	return v4, v6, nil
}
