package tunnel

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func TestPortSplitConfigRoutingPolicy(t *testing.T) {
	rules, err := routing.ParsePortRules([]string{"tcp/22", "udp/53", "tcp/3389"})
	if err != nil {
		t.Fatal(err)
	}
	lanExc, _ := routing.ParseListStrict([]string{"192.168.0.0/16"})
	corpInc, _ := routing.ParseListStrict([]string{"10.50.0.0/16"})
	serverIP, _ := routing.ParseIPv4("203.0.113.10")
	vpnDNS, _ := routing.ParseIPv4("1.1.1.1")

	makePkt := func(dst string, proto uint8, dstPort uint16) []byte {
		ipU32, ok := routing.ParseIPv4(dst)
		if !ok {
			t.Fatalf("bad ip %s", dst)
		}
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], 40)
		pkt[9] = proto
		binary.BigEndian.PutUint32(pkt[16:20], ipU32)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		return pkt
	}

	// Mode 1: ONLY_SELECTED_PORTS
	cfgOnly := PortSplitConfig{
		Mode:          model.PortRoutingOnlySelected,
		PortRules:     rules,
		ExcludedCIDRs: lanExc,
		ServerIPs:     []uint32{serverIP},
		VpnDnsIPs:     []uint32{vpnDNS},
	}

	if !cfgOnly.ShouldRouteOverVPN(makePkt("198.51.100.5", 6, 22)) {
		t.Fatal("outbound SSH TCP/22 MUST route over VPN")
	}
	if cfgOnly.ShouldRouteOverVPN(makePkt("198.51.100.5", 6, 443)) {
		t.Fatal("outbound HTTPS TCP/443 MUST bypass VPN in ONLY_SELECTED_PORTS mode")
	}
	if cfgOnly.ShouldRouteOverVPN(makePkt("192.168.1.20", 6, 22)) {
		t.Fatal("excluded LAN SSH MUST bypass VPN")
	}
	if cfgOnly.ShouldRouteOverVPN(makePkt("203.0.113.10", 6, 22)) {
		t.Fatal("VPN server IP MUST never route back into VPN")
	}
	if !cfgOnly.ShouldRouteOverVPN(makePkt("1.1.1.1", 17, 53)) {
		t.Fatal("VPN DNS IP MUST route over VPN")
	}

	// Mode 2: INCLUDE_WITH_CIDRS
	cfgCombined := cfgOnly
	cfgCombined.Mode = model.PortRoutingIncludeWithCidrs
	cfgCombined.IncludedCIDRs = corpInc

	if !cfgCombined.ShouldRouteOverVPN(makePkt("10.50.1.5", 6, 443)) {
		t.Fatal("included CIDR traffic MUST route over VPN in INCLUDE_WITH_CIDRS mode")
	}
	if !cfgCombined.ShouldRouteOverVPN(makePkt("198.51.100.5", 6, 22)) {
		t.Fatal("matching port TCP/22 to non-included public IP MUST route over VPN")
	}
	if cfgCombined.ShouldRouteOverVPN(makePkt("198.51.100.5", 6, 443)) {
		t.Fatal("non-matching port & non-included IP MUST bypass VPN")
	}
}

func TestDialVeilTLSEndToEndWithSpkiPin(t *testing.T) {
	// Generate self-signed leaf TLS cert
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	spkiPin := "sha256/" + base64.StdEncoding.EncodeToString(spkiSum[:])
	certHash := sha256.Sum256(der)

	serverPriv, serverPub, _ := crypto.GenerateKeyPair()
	clientPriv, clientPub, _ := crypto.GenerateKeyPair()
	psk, _ := crypto.GeneratePresharedKey()

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  ecKey,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{tlsCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			serverErrCh <- err
			return
		}
		tokenB64 := req.Header.Get("X-Veil-Token")
		rawTok, err := base64.RawURLEncoding.DecodeString(tokenB64)
		if err != nil || len(rawTok) != crypto.ClientTokenRawSize {
			serverErrCh <- fmt.Errorf("bad client token len=%d err=%v", len(rawTok), err)
			return
		}

		// Minimal server-side VeilTLS v1 handshake response
		var ephemClientPub crypto.Key
		copy(ephemClientPub[:], rawTok[1:33])
		ct := rawTok[33 : 33+crypto.InitCiphertextSize]

		ssES, _ := crypto.X25519(serverPriv, ephemClientPub)
		saltEnc := append(append([]byte{}, serverPub[:]...), certHash[:]...)
		infoEnc := append([]byte("veiltls-v1-init-enc"), ephemClientPub[:]...)
		encKey := make([]byte, 32)
		_, _ = hkdf.New(sha256.New, ssES[:], saltEnc, infoEnc).Read(encKey)
		aeadEnc, _ := chacha20poly1305.New(encKey)
		aadInit := append(append(append([]byte("veiltls-v1-init"), ephemClientPub[:]...), serverPub[:]...), certHash[:]...)
		var zeroNonce [12]byte
		pt, err := aeadEnc.Open(nil, zeroNonce[:], ct, aadInit)
		if err != nil {
			serverErrCh <- fmt.Errorf("decrypt init pt: %w", err)
			return
		}
		var nonce [16]byte
		copy(nonce[:], pt[40:56])

		esPriv, esPub, _ := crypto.GenerateKeyPair()
		ssEE, _ := crypto.X25519(esPriv, ephemClientPub)
		ssSS, _ := crypto.X25519(serverPriv, clientPub)
		ikm := make([]byte, 0, 128)
		ikm = append(ikm, ssEE[:]...)
		ikm = append(ikm, ssES[:]...)
		ikm = append(ikm, ssSS[:]...)
		ikm = append(ikm, psk[:]...)
		saltSess := make([]byte, 0, 16+64+32)
		saltSess = append(saltSess, nonce[:]...)
		saltSess = append(saltSess, ephemClientPub[:]...)
		saltSess = append(saltSess, esPub[:]...)
		saltSess = append(saltSess, certHash[:]...)
		km := make([]byte, 96)
		_, _ = hkdf.New(sha256.New, ikm, saltSess, []byte("veiltls-v1-session")).Read(km)

		var c2s, s2c crypto.Key
		copy(c2s[:], km[0:32])
		copy(s2c[:], km[32:64])
		confirmKey := km[64:96]

		var cfgPT [11]byte
		copy(cfgPT[0:4], []byte{10, 88, 0, 9})
		cfgPT[4] = 24
		binary.BigEndian.PutUint16(cfgPT[5:7], 1360)
		copy(cfgPT[7:11], []byte{1, 1, 1, 1})
		respAEAD, _ := chacha20poly1305.New(confirmKey)
		aadResp := append(append(append(append([]byte("veiltls-v1-resp"), ephemClientPub[:]...), esPub[:]...), clientPub[:]...), certHash[:]...)
		cfgCT := respAEAD.Seal(nil, zeroNonce[:], cfgPT[:], aadResp)
		respTok := base64.RawURLEncoding.EncodeToString(append(esPub[:], cfgCT...))

		wsAccept := computeWsAccept(req.Header.Get("Sec-WebSocket-Key"))
		resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nX-Veil-Session: %s\r\n\r\n", wsAccept, respTok)
		_, _ = conn.Write([]byte(resp))

		sFrames, err := crypto.NewFrameConn(br, conn, s2c, c2s, 16)
		if err != nil {
			serverErrCh <- err
			return
		}
		ft, payload, err := sFrames.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		if ft != crypto.FramePing || string(payload) != "hello-veil" {
			serverErrCh <- fmt.Errorf("unexpected frame %d %q", ft, payload)
			return
		}
		_ = sFrames.WriteFrame(crypto.FramePong, payload)
		serverErrCh <- nil
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	est, err := DialVeilTLS(context.Background(), model.VeilTlsConfig{
		ServerHost:       host,
		ServerPort:       port,
		ServerPublicKey:  serverPub.String(),
		ClientPrivateKey: clientPriv.String(),
		PresharedKey:     psk.String(),
		SpkiPin:          spkiPin,
		MaxPadding:       32,
	}, nil)
	if err != nil {
		t.Fatalf("DialVeilTLS failed: %v", err)
	}
	defer est.Close()

	if est.AssignedConfig.ClientIP.String() != "10.88.0.9" || est.AssignedConfig.MTU != 1360 {
		t.Fatalf("unexpected assigned config: %+v", est.AssignedConfig)
	}
	if err := est.Frames.WriteFrame(crypto.FramePing, []byte("hello-veil")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	ft, payload, err := est.Frames.ReadFrame()
	if err != nil || ft != crypto.FramePong || string(payload) != "hello-veil" {
		t.Fatalf("ReadFrame pong failed: ft=%d payload=%q err=%v", ft, payload, err)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
