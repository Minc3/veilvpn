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
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.zx2c4.com/wireguard/tun"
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

	// Mode 3: Same server IP SSH (TCP/22) while VeilTLS runs on TCP/443
	cfgSameIPVeil := cfgCombined
	cfgSameIPVeil.ServerProto = 6
	cfgSameIPVeil.ServerPort = 443
	if cfgSameIPVeil.ShouldRouteOverVPN(makePkt("203.0.113.10", 6, 443)) {
		t.Fatal("VeilTLS outer transport (serverIP:443 TCP) MUST bypass VPN")
	}
	if !cfgSameIPVeil.ShouldRouteOverVPN(makePkt("203.0.113.10", 6, 22)) {
		t.Fatal("SSH (serverIP:22 TCP) to the same IP as HTTPS/443 VeilTLS server MUST route over VPN")
	}
	if cfgSameIPVeil.ShouldRouteOverVPN(makePkt("203.0.113.10", 6, 80)) {
		t.Fatal("non-routed port (serverIP:80 TCP) MUST bypass VPN")
	}
	if cfgSameIPVeil.ShouldRouteOverVPN(makePkt("203.0.113.10", 1, 0)) {
		t.Fatal("non-port protocol (ICMP) to serverIP MUST bypass VPN")
	}

	// Mode 4: Same server IP SSH (TCP/22) while WireGuard runs on UDP/51820
	cfgSameIPWG := cfgCombined
	cfgSameIPWG.ServerProto = 17
	cfgSameIPWG.ServerPort = 51820
	if cfgSameIPWG.ShouldRouteOverVPN(makePkt("203.0.113.10", 17, 51820)) {
		t.Fatal("WireGuard outer transport (serverIP:51820 UDP) MUST bypass VPN")
	}
	if !cfgSameIPWG.ShouldRouteOverVPN(makePkt("203.0.113.10", 6, 22)) {
		t.Fatal("SSH (serverIP:22 TCP) to the same IP as WireGuard UDP/51820 server MUST route over VPN")
	}
}

func TestIsBypassableUnicastIPv4(t *testing.T) {
	makePkt := func(dst string, proto uint8) []byte {
		ipU32, _ := routing.ParseIPv4(dst)
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], 40)
		pkt[9] = proto
		binary.BigEndian.PutUint32(pkt[16:20], ipU32)
		return pkt
	}
	for _, tc := range []struct {
		dst   string
		proto uint8
		want  bool
	}{
		{"1.1.1.1", 6, true},
		{"8.8.8.8", 17, true},
		{"192.168.1.50", 6, true},
		{"224.0.0.251", 17, false},    // mDNS multicast
		{"239.255.255.250", 17, false}, // SSDP multicast
		{"255.255.255.255", 17, false}, // broadcast
		{"127.0.0.1", 6, false},        // loopback
		{"169.254.1.1", 17, false},     // link-local
		{"0.0.0.0", 17, false},         // unspecified
		{"1.1.1.1", 1, false},          // ICMP
		{"1.1.1.1", 2, false},          // IGMP
	} {
		if got := isBypassableUnicastIPv4(makePkt(tc.dst, tc.proto)); got != tc.want {
			t.Fatalf("isBypassableUnicastIPv4(%s, proto=%d) = %v, want %v", tc.dst, tc.proto, got, tc.want)
		}
	}
}

type fakeTunDevice struct {
	readCh chan []byte
	events chan tun.Event
	once   sync.Once
	closed chan struct{}
}

func newFakeTunDevice(buf int) *fakeTunDevice {
	return &fakeTunDevice{
		readCh: make(chan []byte, buf),
		events: make(chan tun.Event, 1),
		closed: make(chan struct{}),
	}
}

func (f *fakeTunDevice) File() *os.File          { return nil }
func (f *fakeTunDevice) MTU() (int, error)       { return 1360, nil }
func (f *fakeTunDevice) Name() (string, error)   { return "fake0", nil }
func (f *fakeTunDevice) Events() <-chan tun.Event { return f.events }
func (f *fakeTunDevice) BatchSize() int          { return 1 }
func (f *fakeTunDevice) Write(bufs [][]byte, _ int) (int, error) {
	return len(bufs), nil
}
func (f *fakeTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	case pkt := <-f.readCh:
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}
func (f *fakeTunDevice) Close() error {
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func TestPortSplitTunFloodDoesNotStarveVPNTraffic(t *testing.T) {
	rules, err := routing.ParsePortRules([]string{"tcp/22"})
	if err != nil {
		t.Fatal(err)
	}
	inc10, _ := routing.ParseListStrict([]string{"10.0.0.0/8"})
	serverIP, _ := routing.ParseIPv4("203.0.113.10")

	fake := newFakeTunDevice(4096)
	split, err := NewPortSplitTun(fake, PortSplitConfig{
		Mode:          model.PortRoutingIncludeWithCidrs,
		PortRules:     rules,
		IncludedCIDRs: inc10,
		ServerIPs:     []uint32{serverIP},
		ServerProto:   6,
		ServerPort:    443,
		MTU:           1360,
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewPortSplitTun: %v", err)
	}

	makePkt := func(src, dst string, proto uint8, srcPort, dstPort uint16) []byte {
		sU32, _ := routing.ParseIPv4(src)
		dU32, _ := routing.ParseIPv4(dst)
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], 40)
		pkt[8] = 64
		pkt[9] = proto
		binary.BigEndian.PutUint32(pkt[12:16], sU32)
		binary.BigEndian.PutUint32(pkt[16:20], dU32)
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		return pkt
	}

	// Interleave 2,000 bypass packets (mDNS, SSDP, broadcast, non-VPN HTTPS/QUIC) with 30 VPN packets
	// (10.50.0.10:80, 198.51.100.5:22, and 203.0.113.10:22 — SSH to the HTTPS/443 server IP!)
	const wantVPN = 30
	go func() {
		for i := 0; i < 10; i++ {
			for j := 0; j < 200; j++ {
				switch j % 4 {
				case 0:
					fake.readCh <- makePkt("10.88.0.2", "224.0.0.251", 17, uint16(5000+j), 5353)
				case 1:
					fake.readCh <- makePkt("10.88.0.2", "239.255.255.250", 17, uint16(6000+j), 1900)
				case 2:
					fake.readCh <- makePkt("10.88.0.2", "255.255.255.255", 17, uint16(7000+j), 137)
				default:
					fake.readCh <- makePkt("10.88.0.2", "198.51.100.99", 6, uint16(10000+j), 443)
				}
			}
			fake.readCh <- makePkt("10.88.0.2", "10.50.0.10", 6, uint16(20000+i), 80)
			fake.readCh <- makePkt("10.88.0.2", "198.51.100.5", 6, uint16(21000+i), 22)
			fake.readCh <- makePkt("10.88.0.2", "203.0.113.10", 6, uint16(22000+i), 22)
		}
	}()

	bufs := [][]byte{make([]byte, tunPacketOffset+1500)}
	sizes := make([]int, 1)
	gotCh := make(chan int, 1)
	go func() {
		got := 0
		for got < wantVPN {
			n, err := split.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				break
			}
			got += n
		}
		gotCh <- got
	}()

	select {
	case got := <-gotCh:
		if got != wantVPN {
			t.Fatalf("received %d VPN packets, want %d", got, wantVPN)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PortSplitTun.Read timed out / starved under bypass packet flood")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- split.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("PortSplitTun.Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PortSplitTun.Close hung")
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
	}, nil, nil)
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
