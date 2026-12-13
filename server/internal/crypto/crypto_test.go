package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestHandshakeRoundTripAndReplayProtection(t *testing.T) {
	serverPriv, serverPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}

	certHash := sha256.Sum256([]byte("mock-server-leaf-cert-der"))
	now := time.Unix(1770000000, 0).UTC()
	rc := NewReplayCache(130*time.Second, 1024)

	expectedCfg := TunnelConfig{
		ClientIP:  netip.MustParseAddr("10.88.0.2"),
		PrefixLen: 24,
		MTU:       1380,
		DNS:       netip.MustParseAddr("1.1.1.1"),
	}
	lookup := func(pub Key) (Key, TunnelConfig, bool) {
		if pub == clientPub {
			return psk, expectedCfg, true
		}
		return Key{}, TunnelConfig{}, false
	}

	token, clientState, err := BuildClientToken(clientPriv, serverPub, psk, certHash, now)
	if err != nil {
		t.Fatalf("BuildClientToken failed: %v", err)
	}
	defer clientState.Zero()

	gotClientPub, respToken, serverKeys, gotCfg, err := VerifyClientAndRespond(
		token, serverPriv, serverPub, certHash, now.Add(5*time.Second), 60*time.Second, rc, lookup,
	)
	if err != nil {
		t.Fatalf("VerifyClientAndRespond failed: %v", err)
	}
	if gotClientPub != clientPub {
		t.Fatalf("client pub mismatch")
	}
	if gotCfg != expectedCfg {
		t.Fatalf("config mismatch: got %+v want %+v", gotCfg, expectedCfg)
	}

	clientKeys, clientCfg, err := clientState.CompleteClientHandshake(respToken)
	if err != nil {
		t.Fatalf("CompleteClientHandshake failed: %v", err)
	}
	if clientKeys != serverKeys {
		t.Fatalf("derived session keys do not match")
	}
	if clientCfg != expectedCfg {
		t.Fatalf("client decrypted config mismatch: got %+v want %+v", clientCfg, expectedCfg)
	}

	// Replay attempt must fail
	_, _, _, _, err = VerifyClientAndRespond(
		token, serverPriv, serverPub, certHash, now.Add(6*time.Second), 60*time.Second, rc, lookup,
	)
	if !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Wrong certHash (channel binding MITM) must fail
	wrongCertHash := sha256.Sum256([]byte("attacker-cert"))
	_, _, _, _, err = VerifyClientAndRespond(
		token, serverPriv, serverPub, wrongCertHash, now, 60*time.Second, NewReplayCache(time.Minute, 100), lookup,
	)
	if err == nil {
		t.Fatalf("expected failure for mismatched certHash")
	}

	// Stale timestamp must fail
	_, _, _, _, err = VerifyClientAndRespond(
		token, serverPriv, serverPub, certHash, now.Add(120*time.Second), 60*time.Second, NewReplayCache(time.Minute, 100), lookup,
	)
	if !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew, got %v", err)
	}

	// Extreme far-future timestamp (>292 years, time.Duration MinInt64 overflow vector) must also fail
	epPriv, epPub, _ := GenerateKeyPair()
	var extremeNonce [NonceSize]byte
	extremeToken, extremeState, err := buildClientTokenDeterministic(
		clientPriv, serverPub, psk, certHash, epPriv, epPub, extremeNonce, 1<<60,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer extremeState.Zero()
	_, _, _, _, err = VerifyClientAndRespond(
		extremeToken, serverPriv, serverPub, certHash, now, 60*time.Second, NewReplayCache(time.Minute, 100), lookup,
	)
	if !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for extreme future timestamp, got %v", err)
	}

	// Wrong PSK must fail
	wrongPSK, _ := GeneratePresharedKey()
	badToken, badState, err := BuildClientToken(clientPriv, serverPub, wrongPSK, certHash, now)
	if err != nil {
		t.Fatal(err)
	}
	defer badState.Zero()
	_, _, _, _, err = VerifyClientAndRespond(
		badToken, serverPriv, serverPub, certHash, now, 60*time.Second, rc, lookup,
	)
	if !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for wrong PSK, got %v", err)
	}
}

func TestFrameConnBidirectionalAndTamperRejection(t *testing.T) {
	k1, _ := GeneratePresharedKey()
	k2, _ := GeneratePresharedKey()

	var c2sBuf, s2cBuf bytes.Buffer
	clientStream := struct {
		*bytes.Buffer
		w *bytes.Buffer
	}{&s2cBuf, &c2sBuf}
	_ = clientStream

	clientRW := &duplexBuf{r: &s2cBuf, w: &c2sBuf}
	serverRW := &duplexBuf{r: &c2sBuf, w: &s2cBuf}

	clientConn, err := NewFrameConn(clientRW, k1, k2, 32)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := NewFrameConn(serverRW, k2, k1, 32)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("hello encrypted ip packet payload")
	if err := clientConn.WriteFrame(FrameData, payload); err != nil {
		t.Fatal(err)
	}
	ft, got, err := serverConn.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameData || !bytes.Equal(got, payload) {
		t.Fatalf("frame mismatch: type=%d payload=%q", ft, got)
	}

	// Tamper a single bit in transit -> must fail AEAD authentication
	if err := serverConn.WriteFrame(FramePing, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	raw := s2cBuf.Bytes()
	raw[len(raw)-1] ^= 0x01
	_, _, err = clientConn.ReadFrame()
	if !errors.Is(err, ErrFrameCorrupt) {
		t.Fatalf("expected ErrFrameCorrupt on tampered ciphertext, got %v", err)
	}
}

type duplexBuf struct {
	r *bytes.Buffer
	w *bytes.Buffer
}

func (d *duplexBuf) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d *duplexBuf) Write(p []byte) (int, error) { return d.w.Write(p) }

// TestCrossPlatformVector prints and asserts deterministic handshake + frame outputs
// that are also tested identically in Android's VeilTlsCryptoTest.kt.
func TestCrossPlatformVector(t *testing.T) {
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

	cfg := TunnelConfig{
		ClientIP:  netip.MustParseAddr("10.88.0.42"),
		PrefixLen: 24,
		MTU:       1360,
		DNS:       netip.MustParseAddr("1.1.1.1"),
	}
	lookup := func(pub Key) (Key, TunnelConfig, bool) {
		if pub == clientPub {
			return psk, cfg, true
		}
		return Key{}, TunnelConfig{}, false
	}

	gotPub, respToken, sKeys, _, err := verifyClientAndRespondDeterministic(
		reqToken, serverPriv, serverPub, certHash, time.Unix(unixSec, 0), 60*time.Second, nil, lookup, esPriv, esPub,
	)
	if err != nil {
		t.Fatalf("verify deterministic failed: %v", err)
	}
	if gotPub != clientPub {
		t.Fatal("pub mismatch")
	}
	cKeys, cCfg, err := cState.CompleteClientHandshake(respToken)
	if err != nil {
		t.Fatal(err)
	}
	if cKeys != sKeys || cCfg != cfg {
		t.Fatal("deterministic handshake mismatch")
	}

	// Deterministic zero-pad frame
	var wire bytes.Buffer
	fc, err := NewFrameConn(&wire, cKeys.C2SKey, cKeys.S2CKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fc.WriteFrame(FrameData, []byte("VEIL-TEST-PACKET")); err != nil {
		t.Fatal(err)
	}

	t.Logf("VECTOR_SERVER_PUB=%s", serverPub.String())
	t.Logf("VECTOR_CLIENT_PUB=%s", clientPub.String())
	t.Logf("VECTOR_REQ_TOKEN=%s", reqToken)
	t.Logf("VECTOR_RESP_TOKEN=%s", respToken)
	t.Logf("VECTOR_C2S_KEY=%s", hex.EncodeToString(cKeys.C2SKey[:]))
	t.Logf("VECTOR_S2C_KEY=%s", hex.EncodeToString(cKeys.S2CKey[:]))
	t.Logf("VECTOR_FRAME_HEX=%s", hex.EncodeToString(wire.Bytes()))
}

func TestReplayCachePerPeerFailClosed(t *testing.T) {
	rc := NewReplayCache(60*time.Second, 512)
	_, peerA, _ := GenerateKeyPair()
	_, peerB, _ := GenerateKeyPair()
	now := time.Unix(1770000000, 0)

	var nonceA [NonceSize]byte
	nonceA[0] = 0xAA
	if !rc.CheckAndAdd(peerA, nonceA, now) {
		t.Fatal("expected first Peer A nonce to be accepted")
	}

	// Peer B saturates its per-peer quota (256 entries)
	for i := 0; i < defaultMaxPerPeer; i++ {
		var n [NonceSize]byte
		n[0] = byte(i)
		n[1] = byte(i >> 8)
		if !rc.CheckAndAdd(peerB, n, now) {
			t.Fatalf("expected Peer B entry %d to succeed", i)
		}
	}
	// Peer B's 257th unexpired nonce MUST fail closed (not evict Peer A or its own unexpired entries)
	var extra [NonceSize]byte
	extra[15] = 0xFF
	if rc.CheckAndAdd(peerB, extra, now) {
		t.Fatal("expected Peer B to fail closed once per-peer bucket is full")
	}
	// Peer A's original nonce MUST still be rejected as a replay
	if rc.CheckAndAdd(peerA, nonceA, now.Add(5*time.Second)) {
		t.Fatal("Peer A's unexpired nonce must NOT have been evicted by Peer B")
	}

	// Regression test: when peerA already has an empty bucket in r.peers AND total >= maxGlobal
	// triggers evictAllExpiredLocked (which deletes empty buckets from r.peers), adding a fresh nonce
	// for peerA must re-attach peerA's bucket so immediate replay is still rejected!
	rcSmall := NewReplayCache(10*time.Second, 2)
	var n1, n2, n3, n4 [NonceSize]byte
	n1[0], n2[0], n3[0], n4[0] = 1, 2, 3, 4
	if !rcSmall.CheckAndAdd(peerA, n1, now) {
		t.Fatal("expected initial peerA entry to succeed")
	}
	// Advance past n1's TTL; peerA's n1 expires when peerA checks again (or let peerB fill maxGlobal=2 first)
	t1 := now.Add(5 * time.Second)
	if !rcSmall.CheckAndAdd(peerB, n2, t1) {
		t.Fatal("expected peerB n2 to succeed")
	}
	// At t=11s, n1 is expired and n2 is still valid (expires at 15s).
	// peerB adds n3 -> triggers evictAllExpiredLocked (reclaiming n1 and deleting peerA), total becomes 2 (n2, n3).
	t2 := now.Add(11 * time.Second)
	if !rcSmall.CheckAndAdd(peerB, n3, t2) {
		t.Fatal("expected peerB n3 to succeed")
	}
	// Now make peerA exist with an empty bucket while total == maxGlobal (2):
	// First expire n2 (t=16s), add peerA n1 (total=2: n3, n1), then at t=27s both n3 and n1 are expired.
	t3 := now.Add(16 * time.Second)
	if !rcSmall.CheckAndAdd(peerA, n1, t3) {
		t.Fatal("expected peerA n1 at t3 to succeed")
	}
	t4 := now.Add(22 * time.Second) // n3 expired (expires at 21s), n1 expires at 26s
	if !rcSmall.CheckAndAdd(peerB, n4, t4) {
		t.Fatal("expected peerB n4 at t4 to succeed")
	}
	// Now total == 2 (peerA: n1 exp 26s, peerB: n4 exp 32s). At t=27s peerA calls CheckAndAdd with n1:
	// n1 is expired -> peerA bucket empties, total becomes 1. Add another peerB entry? No, test with maxGlobal=1!
	rcOne := NewReplayCache(10*time.Second, 1)
	if !rcOne.CheckAndAdd(peerA, n1, now) {
		t.Fatal("expected rcOne peerA n1")
	}
	// At t=11s, n1 expires in evictExpiredBucketLocked (total=0), then peerA adds n2 (total=1).
	// Even better: peerA has 0 entries left AND peerB has 1 entry (total=1 == maxGlobal) when peerA calls CheckAndAdd:
	if !rcOne.CheckAndAdd(peerB, n2, now.Add(11*time.Second)) {
		t.Fatal("expected rcOne peerB n2")
	}
	// At t=22s, peerA calls CheckAndAdd(n3) while peerB's n2 is expired -> total==1==maxGlobal triggers evictAllExpiredLocked.
	later := now.Add(22 * time.Second)
	if !rcOne.CheckAndAdd(peerA, n3, later) {
		t.Fatal("expected fresh nonce after global eviction to succeed")
	}
	if rcOne.CheckAndAdd(peerA, n3, later.Add(1*time.Second)) {
		t.Fatal("regression: replay of just-added nonce after global eviction MUST be rejected")
	}
	if rcOne.Size() != 1 {
		t.Fatalf("expected replay cache size 1, got %d", rcOne.Size())
	}
}
