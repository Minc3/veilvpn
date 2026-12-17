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

var ErrHandshakeFailed = errors.New("veiltls handshake verification failed")

type TunnelConfig struct {
	ClientIP  netip.Addr
	PrefixLen uint8
	MTU       uint16
	DNS       netip.Addr
}

type SessionKeys struct {
	C2SKey Key
	S2CKey Key
}

func (s *SessionKeys) Zero() {
	s.C2SKey.Zero()
	s.S2CKey.Zero()
}

type ClientHandshakeState struct {
	clientPriv Key
	clientPub  Key
	serverPub  Key
	psk        Key
	ephemPriv  Key
	ephemPub   Key
	nonce      [NonceSize]byte
	certHash   [32]byte
	ssES       Key
	ssSS       Key
}

func (c *ClientHandshakeState) Zero() {
	c.clientPriv.Zero()
	c.psk.Zero()
	c.ephemPriv.Zero()
	c.ssES.Zero()
	c.ssSS.Zero()
}

func BuildClientToken(
	clientPriv Key,
	serverPub Key,
	psk Key,
	certHash [32]byte,
	now time.Time,
) (string, *ClientHandshakeState, error) {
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
	aad := make([]byte, 0, len(aadInitPrefix)+KeySize*2+32)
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
