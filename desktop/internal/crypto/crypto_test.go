package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestDesktopCrossPlatformVector(t *testing.T) {
	var serverPriv, clientPriv, psk, ecPriv, esPriv Key
	for i := 0; i < 32; i++ {
		serverPriv[i] = byte(0x10 + i)
		clientPriv[i] = byte(0x40 + i)
		psk[i] = byte(0x70 + i)
		ecPriv[i] = byte(0x90 + i)
		esPriv[i] = byte(0xb0 + i)
	}
	serverPub, err := PublicKeyFromPrivate(serverPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, err := PublicKeyFromPrivate(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := PublicKeyFromPrivate(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	esPub, err := PublicKeyFromPrivate(esPriv)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [NonceSize]byte
	for i := 0; i < NonceSize; i++ {
		nonce[i] = byte(0xd0 + i)
	}
	certHash := sha256.Sum256([]byte("veiltls-cross-platform-test-cert"))
	const unixSec int64 = 1770000123

	reqToken, cState, err := buildClientTokenDeterministic(
		clientPriv, serverPub, psk, certHash, ecPriv, ecPub, nonce, unixSec,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cState.Zero()

	// Simulate server response side
	ssEE, err := X25519(esPriv, ecPub)
	if err != nil {
		t.Fatal(err)
	}
	ssES, err := X25519(serverPriv, ecPub)
	if err != nil {
		t.Fatal(err)
	}
	ssSS, err := X25519(serverPriv, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	sC2S, sS2C, confirmKey, err := deriveSessionMaterial(ssEE, ssES, ssSS, psk, nonce, ecPub, esPub, certHash)
	if err != nil {
		t.Fatal(err)
	}
	var cfgPT [RespPlaintextSize]byte
	copy(cfgPT[0:4], []byte{10, 88, 0, 42})
	cfgPT[4] = 24
	binary.BigEndian.PutUint16(cfgPT[5:7], 1360)
	copy(cfgPT[7:11], []byte{1, 1, 1, 1})

	respAEAD, err := chacha20poly1305.New(confirmKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	cfgCT := respAEAD.Seal(nil, zeroNonce[:], cfgPT[:], buildRespAAD(ecPub, esPub, clientPub, certHash))
	respRaw := append(esPub[:], cfgCT...)
	respToken := base64.RawURLEncoding.EncodeToString(respRaw)

	keys, cfg, err := cState.CompleteClientHandshake(respToken)
	if err != nil {
		t.Fatalf("CompleteClientHandshake failed: %v", err)
	}
	if keys.C2SKey != sC2S || keys.S2CKey != sS2C {
		t.Fatal("session keys mismatch")
	}
	if cfg.ClientIP != netip.MustParseAddr("10.88.0.42") || cfg.PrefixLen != 24 || cfg.MTU != 1360 || cfg.DNS != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}

	var wire bytes.Buffer
	fc, err := NewFrameConn(&wire, &wire, keys.C2SKey, keys.C2SKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fc.WriteFrame(FrameData, []byte("VEIL-TEST-PACKET")); err != nil {
		t.Fatal(err)
	}
	ft, payload, err := fc.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameData || string(payload) != "VEIL-TEST-PACKET" {
		t.Fatalf("frame round-trip mismatch: %d %q", ft, payload)
	}
	if reqToken == "" || hex.EncodeToString(keys.C2SKey[:]) == "" {
		t.Fatal("empty token or key")
	}
}
