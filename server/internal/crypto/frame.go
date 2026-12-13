package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	FrameData  byte = 0x01
	FramePing  byte = 0x02
	FramePong  byte = 0x03
	FrameClose byte = 0x04

	MinCiphertextLen = 2 + chacha20poly1305.Overhead // frame_type(1) + pad_len(1) + tag(16) = 18
	MaxCiphertextLen = 16384
	MaxPaddingLen    = 64
	MaxPayloadLen    = MaxCiphertextLen - MinCiphertextLen - MaxPaddingLen
	MaxFrameCounter  = uint64(1) << 62
)

var (
	ErrFrameTooLarge    = errors.New("frame exceeds maximum allowed size")
	ErrFrameTooSmall    = errors.New("frame below minimum allowed size")
	ErrFrameCorrupt     = errors.New("frame authentication or structure failed")
	ErrCounterExhausted = errors.New("AEAD nonce counter exhausted; rekey required")
	ErrConnBroken       = errors.New("frame connection poisoned or closed")
)

// FrameConn wraps a bidirectional stream with VeilTLS v1 ChaCha20-Poly1305 AEAD framing.
// Uses reusable send/recv buffers, enforces strict max ciphertext bounds, and permanently
// poisons itself on any AEAD authentication or write error.
type FrameConn struct {
	rw            io.ReadWriter
	maxRecvCipher int

	sendMu      sync.Mutex
	sendAEAD    cipher.AEAD
	sendCounter uint64
	sendPadMax  int
	sendBroken  bool
	sendPTBuf   []byte
	sendWireBuf []byte
	padRandBuf  [256]byte
	padRandIdx  int

	recvMu      sync.Mutex
	recvAEAD    cipher.AEAD
	recvCounter uint64
	recvBroken  bool
	recvCTBuf   []byte
	recvPTBuf   []byte
}

// NewFrameConn constructs an authenticated encrypted FrameConn.
// sendKey is used for outgoing frames; recvKey is used for incoming frames.
func NewFrameConn(rw io.ReadWriter, sendKey, recvKey Key, maxPad int) (*FrameConn, error) {
	return NewFrameConnWithLimit(rw, sendKey, recvKey, maxPad, MaxCiphertextLen)
}

// NewFrameConnWithLimit constructs a FrameConn with a tightened max incoming ciphertext limit
// (e.g., MTU + padding + AEAD overhead) to prevent 16KB allocation/CPU flooding.
func NewFrameConnWithLimit(rw io.ReadWriter, sendKey, recvKey Key, maxPad int, maxRecvCipher int) (*FrameConn, error) {
	if maxPad < 0 {
		maxPad = 0
	}
	if maxPad > MaxPaddingLen {
		maxPad = MaxPaddingLen
	}
	if maxRecvCipher < MinCiphertextLen || maxRecvCipher > MaxCiphertextLen {
		maxRecvCipher = MaxCiphertextLen
	}
	sendAEAD, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, fmt.Errorf("init send AEAD: %w", err)
	}
	recvAEAD, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, fmt.Errorf("init recv AEAD: %w", err)
	}
	fc := &FrameConn{
		rw:            rw,
		maxRecvCipher: maxRecvCipher,
		sendAEAD:      sendAEAD,
		sendPadMax:    maxPad,
		sendPTBuf:     make([]byte, 0, 2048),
		sendWireBuf:   make([]byte, 0, 2048),
		padRandIdx:    256, // force initial refill
		recvAEAD:      recvAEAD,
		recvCTBuf:     make([]byte, maxRecvCipher),
		recvPTBuf:     make([]byte, 0, maxRecvCipher),
	}
	return fc, nil
}

// Close permanently poisons the FrameConn, wipes reusable plaintext/PRNG backing buffers,
// and releases cipher state references.
func (f *FrameConn) Close() {
	f.sendMu.Lock()
	f.sendBroken = true
	f.sendAEAD = nil
	ZeroBytes(f.sendPTBuf[:cap(f.sendPTBuf)])
	ZeroBytes(f.padRandBuf[:])
	f.sendMu.Unlock()

	f.recvMu.Lock()
	f.recvBroken = true
	f.recvAEAD = nil
	ZeroBytes(f.recvPTBuf[:cap(f.recvPTBuf)])
	f.recvMu.Unlock()
}

func (f *FrameConn) nextPadLenLocked() int {
	if f.sendPadMax <= 0 {
		return 0
	}
	if f.padRandIdx >= len(f.padRandBuf) {
		if _, err := rand.Read(f.padRandBuf[:]); err != nil {
			return 0
		}
		f.padRandIdx = 0
	}
	b := f.padRandBuf[f.padRandIdx]
	f.padRandIdx++
	return int(b) % (f.sendPadMax + 1)
}

// WriteFrame encrypts and writes a single VeilTLS frame with random traffic-analysis padding.
func (f *FrameConn) WriteFrame(frameType byte, payload []byte) error {
	f.sendMu.Lock()
	defer f.sendMu.Unlock()

	if f.sendBroken || f.sendAEAD == nil {
		return ErrConnBroken
	}
	if f.sendCounter >= MaxFrameCounter {
		f.sendBroken = true
		return ErrCounterExhausted
	}
	if len(payload) > MaxPayloadLen {
		return ErrFrameTooLarge
	}

	padLen := f.nextPadLenLocked()
	ptLen := 2 + len(payload) + padLen
	ctLen := ptLen + chacha20poly1305.Overhead
	if ctLen > MaxCiphertextLen {
		return ErrFrameTooLarge
	}

	if cap(f.sendPTBuf) < ptLen {
		f.sendPTBuf = make([]byte, ptLen)
	}
	pt := f.sendPTBuf[:ptLen]
	pt[0] = frameType
	pt[1] = byte(padLen)
	copy(pt[2:2+len(payload)], payload)
	// Zero padding inside ChaCha20-Poly1305 is cryptographically indistinguishable from random bytes
	// while avoiding per-packet getrandom syscalls.
	if padLen > 0 {
		clear(pt[2+len(payload):])
	}

	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], f.sendCounter)

	var aad [10]byte
	binary.BigEndian.PutUint64(aad[0:8], f.sendCounter)
	binary.BigEndian.PutUint16(aad[8:10], uint16(ctLen))

	if cap(f.sendWireBuf) < 2+ctLen {
		f.sendWireBuf = make([]byte, 2, 2+ctLen)
	}
	wire := f.sendWireBuf[:2]
	binary.BigEndian.PutUint16(wire[0:2], uint16(ctLen))
	wire = f.sendAEAD.Seal(wire, nonce[:], pt, aad[:])

	f.sendCounter++
	if _, err := f.rw.Write(wire); err != nil {
		f.sendBroken = true
		return err
	}
	return nil
}

// ReadFrame reads, authenticates, and decrypts the next VeilTLS frame.
func (f *FrameConn) ReadFrame() (frameType byte, payload []byte, err error) {
	f.recvMu.Lock()
	defer f.recvMu.Unlock()

	if f.recvBroken || f.recvAEAD == nil {
		return 0, nil, ErrConnBroken
	}
	if f.recvCounter >= MaxFrameCounter {
		f.recvBroken = true
		return 0, nil, ErrCounterExhausted
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(f.rw, lenBuf[:]); err != nil {
		f.recvBroken = true
		return 0, nil, err
	}
	ctLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if ctLen < MinCiphertextLen {
		f.recvBroken = true
		return 0, nil, ErrFrameTooSmall
	}
	if ctLen > f.maxRecvCipher {
		f.recvBroken = true
		return 0, nil, ErrFrameTooLarge
	}

	ct := f.recvCTBuf[:ctLen]
	if _, err := io.ReadFull(f.rw, ct); err != nil {
		f.recvBroken = true
		return 0, nil, err
	}

	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], f.recvCounter)

	var aad [10]byte
	binary.BigEndian.PutUint64(aad[0:8], f.recvCounter)
	binary.BigEndian.PutUint16(aad[8:10], uint16(ctLen))

	pt, err := f.recvAEAD.Open(f.recvPTBuf[:0], nonce[:], ct, aad[:])
	if err != nil {
		f.recvBroken = true
		return 0, nil, ErrFrameCorrupt
	}
	f.recvCounter++

	if len(pt) < 2 {
		f.recvBroken = true
		return 0, nil, ErrFrameCorrupt
	}
	frameType = pt[0]
	padLen := int(pt[1])
	if padLen > MaxPaddingLen || 2+padLen > len(pt) {
		f.recvBroken = true
		return 0, nil, ErrFrameCorrupt
	}

	payloadLen := len(pt) - 2 - padLen
	payload = make([]byte, payloadLen)
	copy(payload, pt[2:2+payloadLen])
	return frameType, payload, nil
}
