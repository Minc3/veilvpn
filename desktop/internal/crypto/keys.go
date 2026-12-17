package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const KeySize = 32

var (
	ErrInvalidKeyLength = errors.New("invalid key length: expected 32 bytes")
	ErrWeakKey          = errors.New("weak or all-zero key rejected")
	ErrInvalidBase64    = errors.New("invalid base64 key encoding")
)

// Key represents a 32-byte X25519 public key, private key, or preshared key.
type Key [KeySize]byte

func (k Key) IsZero() bool {
	var zero Key
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k *Key) Zero() {
	ZeroBytes(k[:])
}

func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func ParseKey(s string) (Key, error) {
	var k Key
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return k, ErrInvalidKeyLength
	}
	// Reject embedded CR/LF/whitespace/control characters (Go's base64.DecodeString silently ignores \r and \n!)
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7F {
			return k, ErrInvalidBase64
		}
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return k, fmt.Errorf("%w: %v", ErrInvalidBase64, err)
		}
	}
	if len(raw) != KeySize {
		ZeroBytes(raw)
		return k, ErrInvalidKeyLength
	}
	copy(k[:], raw)
	ZeroBytes(raw)
	return k, nil
}

func GenerateKeyPair() (priv Key, pub Key, err error) {
	ecdhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return priv, pub, fmt.Errorf("generate x25519 keypair: %w", err)
	}
	privBytes := ecdhPriv.Bytes()
	copy(priv[:], privBytes)
	ZeroBytes(privBytes)
	copy(pub[:], ecdhPriv.PublicKey().Bytes())
	return priv, pub, nil
}

func GeneratePresharedKey() (Key, error) {
	var psk Key
	if _, err := rand.Read(psk[:]); err != nil {
		return psk, fmt.Errorf("generate psk: %w", err)
	}
	if psk.IsZero() {
		return psk, ErrWeakKey
	}
	return psk, nil
}

func PublicKeyFromPrivate(priv Key) (Key, error) {
	var pub Key
	if priv.IsZero() {
		return pub, ErrWeakKey
	}
	ecdhPriv, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return pub, fmt.Errorf("invalid x25519 private key: %w", err)
	}
	copy(pub[:], ecdhPriv.PublicKey().Bytes())
	return pub, nil
}

func X25519(priv Key, peerPub Key) (Key, error) {
	var shared Key
	if priv.IsZero() || peerPub.IsZero() {
		return shared, ErrWeakKey
	}
	ecdhPriv, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return shared, fmt.Errorf("x25519 private key: %w", err)
	}
	ecdhPub, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return shared, fmt.Errorf("x25519 public key: %w", err)
	}
	secret, err := ecdhPriv.ECDH(ecdhPub)
	if err != nil {
		return shared, fmt.Errorf("%w: %v", ErrWeakKey, err)
	}
	if len(secret) != KeySize {
		ZeroBytes(secret)
		return shared, ErrInvalidKeyLength
	}
	copy(shared[:], secret)
	ZeroBytes(secret)
	if shared.IsZero() {
		return shared, ErrWeakKey
	}
	return shared, nil
}
