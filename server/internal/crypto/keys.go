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

// IsZero returns true in constant time if all 32 bytes are zero.
func (k Key) IsZero() bool {
	var zero Key
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

// String returns the standard Base64 encoding of the key.
func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// Fingerprint returns a short non-sensitive prefix for safe logging.
func (k Key) Fingerprint() string {
	s := k.String()
	if len(s) >= 8 {
		return s[:8] + "..."
	}
	return s
}

// Zero clears key material in place.
func (k *Key) Zero() {
	ZeroBytes(k[:])
}

// ZeroBytes overwrites a byte slice with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ParseKey decodes a Base64-encoded 32-byte key (standard or raw).
func ParseKey(s string) (Key, error) {
	var k Key
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return k, ErrInvalidKeyLength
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

// GenerateKeyPair creates a fresh X25519 private/public keypair.
func GenerateKeyPair() (priv Key, pub Key, err error) {
	curve := ecdh.X25519()
	ecdhPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return priv, pub, fmt.Errorf("generate x25519 keypair: %w", err)
	}
	privBytes := ecdhPriv.Bytes()
	copy(priv[:], privBytes)
	ZeroBytes(privBytes)
	copy(pub[:], ecdhPriv.PublicKey().Bytes())
	return priv, pub, nil
}

// GeneratePresharedKey creates a fresh 32-byte random preshared key.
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

// PublicKeyFromPrivate derives the X25519 public key corresponding to priv.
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

// X25519 computes a Diffie-Hellman shared secret and rejects weak/all-zero outputs.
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
