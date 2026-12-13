package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Minc3/veilvpn/server/internal/config"
	"github.com/Minc3/veilvpn/server/internal/crypto"
)

type memTun struct {
	toServer   chan []byte
	fromServer chan []byte
	closed     chan struct{}
}

func newMemTun() *memTun {
	return &memTun{
		toServer:   make(chan []byte, 32),
		fromServer: make(chan []byte, 32),
		closed:     make(chan struct{}),
	}
}

func (m *memTun) Name() string { return "memtun0" }
func (m *memTun) MTU() int     { return 1360 }
func (m *memTun) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-m.toServer:
		n := copy(buf, pkt)
		return n, nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTun) WritePacket(pkt []byte) (int, error) {
	cp := append([]byte(nil), pkt...)
	select {
	case m.fromServer <- cp:
		return len(pkt), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTun) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return nil
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func buildTestIPv4Packet(src, dst string, payload []byte) []byte {
	totalLen := 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	s4 := netip.MustParseAddr(src).As4()
	d4 := netip.MustParseAddr(dst).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	copy(pkt[20:], payload)
	return pkt
}

func TestEndToEndDecoyAndTunnelAndAntiSpoofing(t *testing.T) {
	serverPriv, serverPub, _ := crypto.GenerateKeyPair()
	clientPriv, clientPub, _ := crypto.GenerateKeyPair()
	psk, _ := crypto.GeneratePresharedKey()

	yamlCfg := fmt.Sprintf(`
listen_addr: "127.0.0.1:0"
tls:
  cert_file: "/unused.pem"
  key_file: "/unused.key"
protocol:
  server_private_key: %q
  upgrade_path: "/api/v1/sync"
  token_header: "X-Veil-Token"
  response_header: "X-Veil-Session"
  max_clock_skew: 60s
  max_padding: 16
  keepalive_interval: 10s
  idle_timeout: 30s
tunnel:
  interface_name: "memtun0"
  server_cidr: "10.88.0.1/24"
  mtu: 1360
  dns: "1.1.1.1"
  enable_nat: false
  allow_peer_to_peer: false
peers:
  - name: "pixel"
    public_key: %q
    preshared_key: %q
    assigned_ip: "10.88.0.2"
`, serverPriv.String(), clientPub.String(), psk.String())

	parsed, err := config.Parse([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	cert := generateSelfSignedCert(t)
	mtun := newMemTun()
	srv, err := New(parsed, mtun, cert, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()

	addr := ln.Addr().String()

	// 1. Active probe test: normal HTTPS request & bogus upgrade token must get decoy response (never 401/403)
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := httpClient.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("decoy GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Edge Status") {
		t.Fatalf("unexpected decoy response: status=%d body=%q", resp.StatusCode, string(body))
	}

	req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/api/v1/sync", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("X-Veil-Token", "invalid-probe-token")
	probeResp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("probe request failed: %v", err)
	}
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusNotFound {
		t.Fatalf("active probe should receive decoy 404, got %d", probeResp.StatusCode)
	}

	// 2. Authenticated VeilTLS tunnel handshake over TLS 1.3
	tlsConn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls dial failed: %v", err)
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 {
		t.Fatalf("expected TLS 1.3 with peer certificate")
	}
	certHash := sha256.Sum256(state.PeerCertificates[0].Raw)

	token, clientState, err := crypto.BuildClientToken(clientPriv, serverPub, psk, certHash, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer clientState.Zero()

	rawReq := fmt.Sprintf(
		"GET /api/v1/sync HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Veil-Token: %s\r\n\r\n",
		token,
	)
	if _, err := tlsConn.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(tlsConn)
	httpResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read upgrade response failed: %v", err)
	}
	if httpResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", httpResp.StatusCode)
	}

	respToken := httpResp.Header.Get("X-Veil-Session")
	clientKeys, tunnelCfg, err := clientState.CompleteClientHandshake(respToken)
	if err != nil {
		t.Fatalf("CompleteClientHandshake failed: %v", err)
	}
	if tunnelCfg.ClientIP != netip.MustParseAddr("10.88.0.2") || tunnelCfg.MTU != 1360 {
		t.Fatalf("unexpected tunnelCfg: %+v", tunnelCfg)
	}

	stream := &bufferedConn{Conn: tlsConn, r: br}
	clientFrames, err := crypto.NewFrameConn(stream, clientKeys.C2SKey, clientKeys.S2CKey, 16)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Anti-spoofing check: spoofed source IP (10.88.0.99) MUST be dropped
	spoofed := buildTestIPv4Packet("10.88.0.99", "1.1.1.1", []byte("spoof"))
	if err := clientFrames.WriteFrame(crypto.FrameData, spoofed); err != nil {
		t.Fatal(err)
	}
	// Blocked egress destination (127.0.0.1 / 169.254.169.254) MUST be dropped
	metadataPkt := buildTestIPv4Packet("10.88.0.2", "169.254.169.254", []byte("ssrf"))
	if err := clientFrames.WriteFrame(crypto.FrameData, metadataPkt); err != nil {
		t.Fatal(err)
	}

	// 4. Legitimate packet (10.88.0.2 -> 1.1.1.1) MUST reach server TUN
	validPkt := buildTestIPv4Packet("10.88.0.2", "1.1.1.1", []byte("legit-dns-query"))
	if err := clientFrames.WriteFrame(crypto.FrameData, validPkt); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-mtun.fromServer:
		if !bytes.Equal(got, validPkt) {
			t.Fatalf("server TUN received unexpected packet (spoofed/blocked leaked?): got %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for valid packet on server TUN")
	}

	// 5. Return packet from server TUN (1.1.1.1 -> 10.88.0.2) MUST arrive encrypted at client
	replyPkt := buildTestIPv4Packet("1.1.1.1", "10.88.0.2", []byte("dns-reply"))
	mtun.toServer <- replyPkt

	ft, gotReply, err := clientFrames.ReadFrame()
	if err != nil {
		t.Fatalf("client ReadFrame failed: %v", err)
	}
	if ft != crypto.FrameData || !bytes.Equal(gotReply, replyPkt) {
		t.Fatalf("unexpected reply frame: type=%d len=%d", ft, len(gotReply))
	}

	// 6. Graceful shutdown
	_ = clientFrames.WriteFrame(crypto.FrameClose, nil)
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("server exit error: %v", err)
	}
}
