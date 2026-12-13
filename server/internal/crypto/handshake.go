package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	ProtocolVersion    = byte(0x01)
	NonceSize          = 16
	InitPlaintextSize  = KeySize + 8 + NonceSize                   // 56
	InitCiphertextSize = InitPlaintextSize + chacha20poly1305.Overhead // 72
	AuthMACSize        = 32
	ClientTokenRawSize = 1 + KeySize + InitCiphertextSize + AuthMACSize // 137

	RespPlaintextSize  = 4 + 1 + 2 + 4                                 // 11
	RespCiphertextSize = RespPlaintextSize + chacha20poly1305.Overhead // 27
	ServerTokenRawSize = KeySize + RespCiphertextSize                  // 59

	infoInitEnc    = "veiltls-v1-init-enc"
	aadInitPrefix  = "veiltls-v1-init"
	infoClientAuth = "veiltls-v1-client-auth"
	infoSession    = "veiltls-v1-session"
	aadRespPrefix  = "veiltls-v1-resp"
)

var (
	ErrHandshakeFailed = errors.New("handshake verification failed")
	ErrClockSkew       = errors.New("handshake timestamp outside allowed skew")
	ErrReplayDetected  = errors.New("handshake replay detected")
	ErrUnknownPeer     = errors.New("unknown client public key")
	ErrPeerRateLimited = errors.New("peer handshake rate limit exceeded")
)

// PeerAllowCheck optionally gates an authenticated peer BEFORE replay-cache mutation and ephemeral keygen.
type PeerAllowCheck func(clientPub Key) bool

// TunnelConfig carries the server-assigned tunnel parameters sent encrypted in the 101 response.
type TunnelConfig struct {
	ClientIP  netip.Addr // IPv4
	PrefixLen uint8
	MTU       uint16
	DNS       netip.Addr // IPv4
}

// SessionKeys holds the bidirectional AEAD session keys derived from the VeilTLS v1 handshake.
type SessionKeys struct {
	C2SKey Key // Client -> Server ChaCha20-Poly1305 key
	S2CKey Key // Server -> Client ChaCha20-Poly1305 key
}

// Zero wipes session keys from memory.
func (s *SessionKeys) Zero() {
	s.C2SKey.Zero()
	s.S2CKey.Zero()
}

// PeerLookup resolves an authorized client public key to its optional PSK and assigned tunnel config.
type PeerLookup func(clientPub Key) (psk Key, cfg TunnelConfig, ok bool)

// ClientHandshakeState stores ephemeral client state between sending the HTTP request and verifying HTTP 101.
type ClientHandshakeState struct {
	clientPriv  Key
	clientPub   Key
	serverPub   Key
	psk         Key
	ephemPriv   Key
	ephemPub    Key
	nonce       [NonceSize]byte
	certHash    [32]byte
	ssES        Key
	ssSS        Key
}

// Zero clears all sensitive ephemeral state.
func (c *ClientHandshakeState) Zero() {
	c.clientPriv.Zero()
	c.psk.Zero()
	c.ephemPriv.Zero()
	c.ssES.Zero()
	c.ssSS.Zero()
}

// BuildClientToken constructs a VeilTLS v1 client authentication token for the HTTP Upgrade header.
func BuildClientToken(
	clientPriv Key,
	serverPub Key,
	psk Key,
	certHash [32]byte,
	now time.Time,
) (token string, state *ClientHandshakeState, err error) {
	ephemPriv, ephemPub, err := GenerateKeyPair()
	if err != nil {
		return "", nil, err
	}
	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		ephemPriv.Zero()
		return "", nil, fmt.Errorf("generate nonce: %w", err)
	}
	return buildClientTokenDeterministic(clientPriv, serverPub, psk, certHash, ephemPriv, ephemPub, nonce, now.Unix())
}

// buildClientTokenDeterministic is used internally and by cross-platform test vector verification.
func buildClientTokenDeterministic(
	clientPriv Key,
	serverPub Key,
	psk Key,
	certHash [32]byte,
	ephemPriv Key,
	ephemPub Key,
	nonce [NonceSize]byte,
	unixSec int64,
) (string, *ClientHandshakeState, error) {
	clientPub, err := PublicKeyFromPrivate(clientPriv)
	if err != nil {
		return "", nil, err
	}
	ssES, err := X25519(ephemPriv, serverPub)
	if err != nil {
		return "", nil, err
	}
	ssSS, err := X25519(clientPriv, serverPub)
	if err != nil {
		ssES.Zero()
		return "", nil, err
	}

	encKey, err := deriveInitEncKey(ssES, serverPub, certHash, ephemPub)
	if err != nil {
		ssES.Zero()
		ssSS.Zero()
		return "", nil, err
	}
	defer ZeroBytes(encKey)

	var pt [InitPlaintextSize]byte
	copy(pt[0:32], clientPub[:])
	binary.BigEndian.PutUint64(pt[32:40], uint64(unixSec))
	copy(pt[40:56], nonce[:])

	aead, err := chacha20poly1305.New(encKey)
	if err != nil {
		ssES.Zero()
		ssSS.Zero()
		return "", nil, err
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	aad := buildInitAAD(ephemPub, serverPub, certHash)
	ct := aead.Seal(nil, zeroNonce[:], pt[:], aad)

	authMAC, err := computeClientAuthMAC(ssES, ssSS, psk, nonce, serverPub, certHash, ephemPub, clientPub, unixSec)
	if err != nil {
		ssES.Zero()
		ssSS.Zero()
		return "", nil, err
	}

	raw := make([]byte, ClientTokenRawSize)
	raw[0] = ProtocolVersion
	copy(raw[1:33], ephemPub[:])
	copy(raw[33:33+InitCiphertextSize], ct)
	copy(raw[33+InitCiphertextSize:], authMAC)

	state := &ClientHandshakeState{
		clientPriv: clientPriv,
		clientPub:  clientPub,
		serverPub:  serverPub,
		psk:        psk,
		ephemPriv:  ephemPriv,
		ephemPub:   ephemPub,
		nonce:      nonce,
		certHash:   certHash,
		ssES:       ssES,
		ssSS:       ssSS,
	}
	return base64.RawURLEncoding.EncodeToString(raw), state, nil
}

// VerifyClientAndRespond verifies an incoming VeilTLS v1 request token, enforces clock skew & replay protection,
// generates the server's ephemeral response token, and derives forward-secret session keys.
// Ephemeral key generation is deferred until AFTER client MAC, optional peer rate-limit, and replay checks succeed.
func VerifyClientAndRespond(
	tokenB64 string,
	serverPriv Key,
	serverPub Key,
	certHash [32]byte,
	now time.Time,
	maxClockSkew time.Duration,
	replayCache *ReplayCache,
	lookup PeerLookup,
	peerAllow ...PeerAllowCheck,
) (clientPub Key, respToken string, keys SessionKeys, cfg TunnelConfig, err error) {
	var check PeerAllowCheck
	if len(peerAllow) > 0 {
		check = peerAllow[0]
	}
	return verifyClientAndRespondWithKeygen(
		tokenB64, serverPriv, serverPub, certHash, now, maxClockSkew, replayCache, lookup, check, GenerateKeyPair,
	)
}

func verifyClientAndRespondDeterministic(
	tokenB64 string,
	serverPriv Key,
	serverPub Key,
	certHash [32]byte,
	now time.Time,
	maxClockSkew time.Duration,
	replayCache *ReplayCache,
	lookup PeerLookup,
	ephemServerPriv Key,
	ephemServerPub Key,
) (clientPub Key, respToken string, keys SessionKeys, cfg TunnelConfig, err error) {
	return verifyClientAndRespondWithKeygen(
		tokenB64, serverPriv, serverPub, certHash, now, maxClockSkew, replayCache, lookup, nil,
		func() (Key, Key, error) { return ephemServerPriv, ephemServerPub, nil },
	)
}

func verifyClientAndRespondWithKeygen(
	tokenB64 string,
	serverPriv Key,
	serverPub Key,
	certHash [32]byte,
	now time.Time,
	maxClockSkew time.Duration,
	replayCache *ReplayCache,
	lookup PeerLookup,
	peerAllow PeerAllowCheck,
	genEphem func() (Key, Key, error),
) (clientPub Key, respToken string, keys SessionKeys, cfg TunnelConfig, err error) {
	if len(tokenB64) == 0 || len(tokenB64) > 256 {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	raw, err := base64.RawURLEncoding.DecodeString(tokenB64)
	if err != nil || len(raw) != ClientTokenRawSize {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	if raw[0] != ProtocolVersion {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}

	var ephemClientPub Key
	copy(ephemClientPub[:], raw[1:33])
	ct := raw[33 : 33+InitCiphertextSize]
	gotMAC := raw[33+InitCiphertextSize:]

	ssES, err := X25519(serverPriv, ephemClientPub)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer ssES.Zero()

	encKey, err := deriveInitEncKey(ssES, serverPub, certHash, ephemClientPub)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer ZeroBytes(encKey)

	aead, err := chacha20poly1305.New(encKey)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	aad := buildInitAAD(ephemClientPub, serverPub, certHash)
	pt, err := aead.Open(nil, zeroNonce[:], ct, aad)
	if err != nil || len(pt) != InitPlaintextSize {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer ZeroBytes(pt)

	copy(clientPub[:], pt[0:32])
	ts := int64(binary.BigEndian.Uint64(pt[32:40]))
	var nonce [NonceSize]byte
	copy(nonce[:], pt[40:56])

	// Check clock skew in integer seconds to avoid time.Duration int64 overflow (e.g. -math.MinInt64 == math.MinInt64).
	maxSkewSec := int64(maxClockSkew / time.Second)
	nowSec := now.Unix()
	skewOK := ts >= nowSec-maxSkewSec && ts <= nowSec+maxSkewSec

	// Lookup authorized peer. On unknown peer or skew failure, perform dummy X25519 + MAC work
	// so known vs unknown peer public keys are indistinguishable by response latency (anti-enumeration).
	psk, assignedCfg, ok := lookup(clientPub)
	defer psk.Zero()
	if !ok || !skewOK {
		if dummySS, derr := X25519(serverPriv, serverPub); derr == nil {
			_, _ = computeClientAuthMAC(ssES, dummySS, Key{}, nonce, serverPub, certHash, ephemClientPub, clientPub, ts)
			dummySS.Zero()
		}
		if !skewOK {
			return clientPub, "", keys, cfg, ErrClockSkew
		}
		return clientPub, "", keys, cfg, ErrUnknownPeer
	}

	// Verify static-static + PSK client authentication MAC BEFORE mutating replay cache
	// (prevents unauthenticated callers who somehow knew clientPub from polluting replay cache).
	ssSS, err := X25519(serverPriv, clientPub)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer ssSS.Zero()

	expectedMAC, err := computeClientAuthMAC(ssES, ssSS, psk, nonce, serverPub, certHash, ephemClientPub, clientPub, ts)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	if !hmac.Equal(gotMAC, expectedMAC) {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}

	// Enforce per-peer handshake rate limit BEFORE mutating replay cache or generating ephemeral keys.
	if peerAllow != nil && !peerAllow(clientPub) {
		return clientPub, "", keys, cfg, ErrPeerRateLimited
	}

	// Atomically check & record (clientPub, nonce) in replay cache
	if replayCache != nil && !replayCache.CheckAndAdd(clientPub, nonce, now) {
		return clientPub, "", keys, cfg, ErrReplayDetected
	}

	// Generate fresh server ephemeral key ONLY after full client authentication & replay check
	ephemServerPriv, ephemServerPub, err := genEphem()
	if err != nil {
		return clientPub, "", keys, cfg, err
	}
	defer ephemServerPriv.Zero()

	// Derive forward-secret session keys using fresh server ephemeral key
	ssEE, err := X25519(ephemServerPriv, ephemClientPub)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer ssEE.Zero()

	c2sKey, s2cKey, confirmKey, err := deriveSessionMaterial(ssEE, ssES, ssSS, psk, nonce, ephemClientPub, ephemServerPub, certHash)
	if err != nil {
		return clientPub, "", keys, cfg, ErrHandshakeFailed
	}
	defer confirmKey.Zero()

	// Encrypt assigned tunnel config using confirmKey (authenticates server + config)
	if !assignedCfg.ClientIP.Is4() || !assignedCfg.DNS.Is4() {
		c2sKey.Zero()
		s2cKey.Zero()
		return clientPub, "", keys, cfg, errors.New("tunnel config must use IPv4 addresses")
	}
	var cfgPT [RespPlaintextSize]byte
	ip4 := assignedCfg.ClientIP.As4()
	dns4 := assignedCfg.DNS.As4()
	copy(cfgPT[0:4], ip4[:])
	cfgPT[4] = assignedCfg.PrefixLen
	binary.BigEndian.PutUint16(cfgPT[5:7], assignedCfg.MTU)
	copy(cfgPT[7:11], dns4[:])

	respAEAD, err := chacha20poly1305.New(confirmKey[:])
	if err != nil {
		c2sKey.Zero()
		s2cKey.Zero()
		return clientPub, "", keys, cfg, err
	}
	cfgAAD := buildRespAAD(ephemClientPub, ephemServerPub, clientPub, certHash)
	cfgCT := respAEAD.Seal(nil, zeroNonce[:], cfgPT[:], cfgAAD)

	respRaw := make([]byte, ServerTokenRawSize)
	copy(respRaw[0:32], ephemServerPub[:])
	copy(respRaw[32:], cfgCT)

	keys = SessionKeys{C2SKey: c2sKey, S2CKey: s2cKey}
	return clientPub, base64.RawURLEncoding.EncodeToString(respRaw), keys, assignedCfg, nil
}

// CompleteClientHandshake verifies the server's HTTP 101 response token and derives session keys & tunnel config.
func (c *ClientHandshakeState) CompleteClientHandshake(respTokenB64 string) (SessionKeys, TunnelConfig, error) {
	var keys SessionKeys
	var cfg TunnelConfig

	raw, err := base64.RawURLEncoding.DecodeString(respTokenB64)
	if err != nil || len(raw) != ServerTokenRawSize {
		return keys, cfg, ErrHandshakeFailed
	}
	var ephemServerPub Key
	copy(ephemServerPub[:], raw[0:32])
	cfgCT := raw[32:]

	ssEE, err := X25519(c.ephemPriv, ephemServerPub)
	if err != nil {
		return keys, cfg, ErrHandshakeFailed
	}
	defer ssEE.Zero()

	c2sKey, s2cKey, confirmKey, err := deriveSessionMaterial(
		ssEE, c.ssES, c.ssSS, c.psk, c.nonce, c.ephemPub, ephemServerPub, c.certHash,
	)
	if err != nil {
		return keys, cfg, ErrHandshakeFailed
	}
	defer confirmKey.Zero()

	respAEAD, err := chacha20poly1305.New(confirmKey[:])
	if err != nil {
		c2sKey.Zero()
		s2cKey.Zero()
		return keys, cfg, err
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	cfgAAD := buildRespAAD(c.ephemPub, ephemServerPub, c.clientPub, c.certHash)
	cfgPT, err := respAEAD.Open(nil, zeroNonce[:], cfgCT, cfgAAD)
	if err != nil || len(cfgPT) != RespPlaintextSize {
		c2sKey.Zero()
		s2cKey.Zero()
		return keys, cfg, ErrHandshakeFailed
	}

	var ip4, dns4 [4]byte
	copy(ip4[:], cfgPT[0:4])
	prefixLen := cfgPT[4]
	mtu := binary.BigEndian.Uint16(cfgPT[5:7])
	copy(dns4[:], cfgPT[7:11])

	cfg = TunnelConfig{
		ClientIP:  netip.AddrFrom4(ip4),
		PrefixLen: prefixLen,
		MTU:       mtu,
		DNS:       netip.AddrFrom4(dns4),
	}
	keys = SessionKeys{C2SKey: c2sKey, S2CKey: s2cKey}
	return keys, cfg, nil
}

func deriveInitEncKey(ssES Key, serverPub Key, certHash [32]byte, ephemClientPub Key) ([]byte, error) {
	salt := make([]byte, 0, KeySize+32)
	salt = append(salt, serverPub[:]...)
	salt = append(salt, certHash[:]...)

	info := make([]byte, 0, len(infoInitEnc)+KeySize)
	info = append(info, []byte(infoInitEnc)...)
	info = append(info, ephemClientPub[:]...)

	r := hkdf.New(sha256.New, ssES[:], salt, info)
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func buildInitAAD(ephemClientPub Key, serverPub Key, certHash [32]byte) []byte {
	aad := make([]byte, 0, len(aadInitPrefix)+KeySize+KeySize+32)
	aad = append(aad, []byte(aadInitPrefix)...)
	aad = append(aad, ephemClientPub[:]...)
	aad = append(aad, serverPub[:]...)
	aad = append(aad, certHash[:]...)
	return aad
}

func computeClientAuthMAC(
	ssES, ssSS, psk Key,
	nonce [NonceSize]byte,
	serverPub Key,
	certHash [32]byte,
	ephemClientPub Key,
	clientPub Key,
	unixSec int64,
) ([]byte, error) {
	ikm := make([]byte, 0, KeySize*3)
	ikm = append(ikm, ssES[:]...)
	ikm = append(ikm, ssSS[:]...)
	ikm = append(ikm, psk[:]...)
	defer ZeroBytes(ikm)

	salt := make([]byte, 0, NonceSize+KeySize+32)
	salt = append(salt, nonce[:]...)
	salt = append(salt, serverPub[:]...)
	salt = append(salt, certHash[:]...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(infoClientAuth))
	authKey := make([]byte, 32)
	if _, err := io.ReadFull(r, authKey); err != nil {
		return nil, err
	}
	defer ZeroBytes(authKey)

	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte{ProtocolVersion})
	mac.Write(ephemClientPub[:])
	mac.Write(clientPub[:])
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(unixSec))
	mac.Write(tsBuf[:])
	mac.Write(nonce[:])
	mac.Write(certHash[:])
	return mac.Sum(nil), nil
}

func deriveSessionMaterial(
	ssEE, ssES, ssSS, psk Key,
	nonce [NonceSize]byte,
	ephemClientPub, ephemServerPub Key,
	certHash [32]byte,
) (c2s Key, s2c Key, confirm Key, err error) {
	ikm := make([]byte, 0, KeySize*4)
	ikm = append(ikm, ssEE[:]...)
	ikm = append(ikm, ssES[:]...)
	ikm = append(ikm, ssSS[:]...)
	ikm = append(ikm, psk[:]...)
	defer ZeroBytes(ikm)

	salt := make([]byte, 0, NonceSize+KeySize*2+32)
	salt = append(salt, nonce[:]...)
	salt = append(salt, ephemClientPub[:]...)
	salt = append(salt, ephemServerPub[:]...)
	salt = append(salt, certHash[:]...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(infoSession))
	buf := make([]byte, 96)
	defer ZeroBytes(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return c2s, s2c, confirm, err
	}
	copy(c2s[:], buf[0:32])
	copy(s2c[:], buf[32:64])
	copy(confirm[:], buf[64:96])
	return c2s, s2c, confirm, nil
}

func buildRespAAD(ephemClientPub, ephemServerPub, clientPub Key, certHash [32]byte) []byte {
	aad := make([]byte, 0, len(aadRespPrefix)+KeySize*3+32)
	aad = append(aad, []byte(aadRespPrefix)...)
	aad = append(aad, ephemClientPub[:]...)
	aad = append(aad, ephemServerPub[:]...)
	aad = append(aad, clientPub[:]...)
	aad = append(aad, certHash[:]...)
	return aad
}
