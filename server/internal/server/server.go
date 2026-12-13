package server

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Minc3/veilvpn/server/internal/config"
	"github.com/Minc3/veilvpn/server/internal/crypto"
	"github.com/Minc3/veilvpn/server/internal/decoy"
	"github.com/Minc3/veilvpn/server/internal/netfilter"
	"github.com/Minc3/veilvpn/server/internal/ratelimit"
	"github.com/Minc3/veilvpn/server/internal/tun"
)

const (
	wsGUID                = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sessionSendQueueSize  = 256
	maxConsecutiveBadPkt  = 64
	maxKeepAliveReqsPerConn = 32
	// RawURLEncoding length of 137-byte ClientTokenRawSize = ceil(137 * 4 / 3) = 183
	expectedTokenB64Len   = 183
)

type connTrackerKey struct{}

// Server is the hardened VeilTLS HTTPS/443 VPN server.
type Server struct {
	cfg        *config.ParsedConfig
	logger     *slog.Logger
	tunDev     tun.Device
	filter     *netfilter.Filter
	decoy      *decoy.Handler
	replay     *crypto.ReplayCache
	connLimit  *ratelimit.IPLimiter
	authLimit  *ratelimit.IPLimiter
	peerLimit  *peerHandshakeLimiter
	tracker    *ratelimit.ConnTracker
	certHash   [32]byte
	tlsConfig  *tls.Config
	httpServer *http.Server

	mu            sync.RWMutex
	sessionsByIP  map[netip.Addr]*peerSession
	sessionsByPub map[crypto.Key]*peerSession

	closed atomic.Bool
	wg     sync.WaitGroup
}

type peerSession struct {
	peer       *config.ParsedPeer
	conn       net.Conn
	frames     *crypto.FrameConn
	sendCh     chan []byte
	pongCh     chan []byte
	closeOnce  sync.Once
	done       chan struct{}
	lastActive atomic.Int64
	rxBytes    atomic.Uint64
	txBytes    atomic.Uint64
}

func (s *peerSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close()
		s.frames.Close()
	})
}

// New constructs a VeilTLS server ready to bind and serve.
func New(cfg *config.ParsedConfig, tunDev tun.Device, tlsCert tls.Certificate, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(tlsCert.Certificate) == 0 {
		return nil, errors.New("tls certificate chain is empty")
	}
	certHash := sha256.Sum256(tlsCert.Certificate[0])

	decoyHandler, err := decoy.New(
		cfg.Raw.Decoy.SiteTitle,
		cfg.Raw.Decoy.StaticDir,
		cfg.Raw.Decoy.UpstreamURL,
		cfg.Raw.Decoy.ServerHeader,
		cfg.Raw.Protocol.TokenHeader,
	)
	if err != nil {
		return nil, fmt.Errorf("init decoy handler: %w", err)
	}

	filter := netfilter.New(
		cfg.ServerPrefix,
		cfg.ServerPrefix.Addr(),
		cfg.Raw.Tunnel.AllowPeerToPeer,
		cfg.BlockedCIDRs,
		cfg.Raw.Tunnel.MTU,
	)

	replayTTL := 2*cfg.Raw.Protocol.MaxClockSkew + 15*time.Second
	replayCache := crypto.NewReplayCache(replayTTL, cfg.Raw.Security.ReplayCacheMaxEntries)

	// Hardened TLS 1.3-only configuration with modern AEAD cipher suites & PQ hybrid key exchange.
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true, // Stronger forward secrecy across reconnects
	}

	s := &Server{
		cfg:           cfg,
		logger:        logger,
		tunDev:        tunDev,
		filter:        filter,
		decoy:         decoyHandler,
		replay:        replayCache,
		connLimit:     ratelimit.NewIPLimiter(cfg.Raw.Security.ConnRatePerIPPerMin, cfg.Raw.Security.ConnBurstPerIP, 16384),
		authLimit:     ratelimit.NewIPLimiter(cfg.Raw.Security.AuthFailRatePerIPPerMin, cfg.Raw.Security.AuthFailBurstPerIP, 16384),
		peerLimit:     newPeerHandshakeLimiter(20.0/60.0, 5),
		tracker:       ratelimit.NewConnTracker(cfg.Raw.Security.MaxActiveConnections, cfg.Raw.Security.MaxConnsPerIP),
		certHash:      certHash,
		tlsConfig:     tlsCfg,
		sessionsByIP:  make(map[netip.Addr]*peerSession),
		sessionsByPub: make(map[crypto.Key]*peerSession),
	}

	s.httpServer = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: cfg.Raw.Security.ReadHeaderTimeout,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    cfg.Raw.Security.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		// Disable HTTP/2 so Hijack works cleanly on HTTP/1.1 TLS 1.3 connections.
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				if tr, ok := tc.NetConn().(*trackedConn); ok {
					return context.WithValue(ctx, connTrackerKey{}, tr)
				}
			}
			return ctx
		},
	}

	return s, nil
}

// CertHash returns the SHA-256 digest of the server's leaf TLS certificate.
func (s *Server) CertHash() [32]byte {
	return s.certHash
}

// Serve accepts TLS 1.3 connections on ln and routes packets with the TUN device until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	guardedLn := &hardenedListener{
		Listener:         ln,
		tlsConfig:        s.tlsConfig,
		connLimit:        s.connLimit,
		tracker:          s.tracker,
		handshakeTimeout: s.cfg.Raw.Security.HandshakeTimeout,
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.tunReadLoop(ctx)
	}()

	errCh := make(chan error, 1)
	go func() {
		err := s.httpServer.Serve(guardedLn)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		s.Shutdown()
		return <-errCh
	case err := <-errCh:
		s.Shutdown()
		return err
	}
}

// Shutdown gracefully stops accepting new connections, closes active sessions, and zeros key material.
func (s *Server) Shutdown() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
		_ = s.httpServer.Close()
	}

	s.mu.Lock()
	for _, sess := range s.sessionsByPub {
		sess.close()
	}
	s.sessionsByIP = make(map[netip.Addr]*peerSession)
	s.sessionsByPub = make(map[crypto.Key]*peerSession)
	s.mu.Unlock()

	if s.tunDev != nil {
		_ = s.tunDev.Close()
	}
	if s.decoy != nil {
		_ = s.decoy.Close()
	}
	s.wg.Wait()

	// Wipe long-lived server private key and peer preshared keys from memory.
	s.cfg.ServerPriv.Zero()
	for _, p := range s.cfg.PeersByPub {
		p.PSK.Zero()
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// Cap requests per persistent HTTP/1.1 keep-alive connection so attackers cannot
	// bypass Accept()-level rate limiting with unlimited requests over a single TLS socket.
	if tr, ok := r.Context().Value(connTrackerKey{}).(*trackedConn); ok && tr != nil {
		if tr.reqCount.Add(1) >= maxKeepAliveReqsPerConn {
			w.Header().Set("Connection", "close")
		}
	}

	// Uniformly set Connection: close on ANY request carrying Upgrade / Connection: upgrade
	// BEFORE checking r.URL.Path so censors cannot probe/fingerprint the covert upgrade_path.
	// Valid VeilTLS handshakes call Hijack() and bypass ResponseWriter headers completely.
	hasUpgrade := r.Header.Get("Upgrade") != "" || headerContainsToken(r.Header.Get("Connection"), "upgrade")
	if hasUpgrade {
		w.Header().Set("Connection", "close")
	}

	// Fast decoy path for anything not matching our covert upgrade signature.
	if r.Method != http.MethodGet ||
		r.URL.Path != s.cfg.Raw.Protocol.UpgradePath ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!headerContainsToken(r.Header.Get("Connection"), "upgrade") {
		s.decoy.ServeHTTP(w, r)
		return
	}

	token := strings.TrimSpace(r.Header.Get(s.cfg.Raw.Protocol.TokenHeader))
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if len(token) != expectedTokenB64Len || wsKey == "" || len(wsKey) > 64 {
		s.decoy.ServeHTTP(w, r)
		return
	}

	remoteIP := parseRemoteIP(r.RemoteAddr)
	now := time.Now()

	// Enforce auth-failure rate limit BEFORE running X25519/HKDF/AEAD crypto to stop probe DoS.
	if !s.authLimit.Peek(remoteIP, now) {
		s.decoy.ServeHTTP(w, r)
		return
	}

	peerLookup := func(pub crypto.Key) (crypto.Key, crypto.TunnelConfig, bool) {
		p, ok := s.cfg.PeersByPub[pub]
		if !ok {
			return crypto.Key{}, crypto.TunnelConfig{}, false
		}
		return p.PSK, crypto.TunnelConfig{
			ClientIP:  p.AssignedIP,
			PrefixLen: uint8(s.cfg.ServerPrefix.Bits()),
			MTU:       uint16(s.cfg.Raw.Tunnel.MTU),
			DNS:       s.cfg.DNSAddr,
		}, true
	}

	clientPub, respToken, keys, _, err := crypto.VerifyClientAndRespond(
		token,
		s.cfg.ServerPriv,
		s.cfg.ServerPub,
		s.certHash,
		now,
		s.cfg.Raw.Protocol.MaxClockSkew,
		s.replay,
		peerLookup,
		func(pub crypto.Key) bool {
			return s.peerLimit.Allow(pub, now)
		},
	)
	if err != nil {
		if !s.authLimit.Allow(remoteIP, now) {
			s.logger.Debug("auth probe throttled", "remote_ip", remoteIP.String())
		}
		w.Header().Set("Connection", "close")
		s.decoy.ServeHTTP(w, r)
		return
	}
	defer keys.Zero()

	peer := s.cfg.PeersByPub[clientPub]
	if peer == nil {
		s.decoy.ServeHTTP(w, r)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		s.logger.Error("http response writer does not support hijack")
		s.decoy.ServeHTTP(w, r)
		return
	}

	rawConn, brw, err := hijacker.Hijack()
	if err != nil {
		s.logger.Warn("hijack failed", "peer", peer.Name, "err", err)
		return
	}

	// Release the pre-auth ConnTracker slot now that the peer is authenticated;
	// authenticated VPN sessions are strictly bounded to len(cfg.PeersByPub).
	if tr, ok := r.Context().Value(connTrackerKey{}).(*trackedConn); ok && tr != nil {
		tr.ReleaseSlot()
	}

	// Write standard HTTP 101 Switching Protocols response with encrypted VeilTLS response token.
	wsAccept := computeWebSocketAccept(wsKey)
	respHeader := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n"+
			"%s: %s\r\n"+
			"\r\n",
		wsAccept,
		s.cfg.Raw.Protocol.ResponseHeader,
		respToken,
	)

	_ = rawConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := brw.WriteString(respHeader); err != nil {
		_ = rawConn.Close()
		return
	}
	if err := brw.Flush(); err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	// Wrap rawConn with brw.Reader in case any pipelined encrypted bytes were already buffered.
	stream := &bufferedConn{Conn: rawConn, r: brw.Reader}

	// Tighten incoming ciphertext cap to MTU + max padding + framing overhead.
	maxRecvCipher := s.cfg.Raw.Tunnel.MTU + crypto.MaxPaddingLen + crypto.MinCiphertextLen
	frameConn, err := crypto.NewFrameConnWithLimit(stream, keys.S2CKey, keys.C2SKey, s.cfg.MaxPadding, maxRecvCipher)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	sess := &peerSession{
		peer:   peer,
		conn:   rawConn,
		frames: frameConn,
		sendCh: make(chan []byte, sessionSendQueueSize),
		pongCh: make(chan []byte, 4),
		done:   make(chan struct{}),
	}
	sess.lastActive.Store(time.Now().UnixNano())

	if !s.registerAndTrackSession(sess) {
		frameConn.Close()
		_ = rawConn.Close()
		return
	}
	s.logger.Info("peer connected",
		"peer", peer.Name,
		"pubkey", peer.PublicKey.Fingerprint(),
		"tunnel_ip", peer.AssignedIP.String(),
		"remote_ip", remoteIP.String(),
	)

	go func() {
		defer s.wg.Done()
		s.runSession(sess)
	}()
}

// registerAndTrackSession atomically checks closed state, registers the session, and increments s.wg
// under s.mu so Shutdown() cannot race with s.wg.Wait().
func (s *Server) registerAndTrackSession(sess *peerSession) bool {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return false
	}
	old := s.sessionsByPub[sess.peer.PublicKey]
	s.sessionsByPub[sess.peer.PublicKey] = sess
	s.sessionsByIP[sess.peer.AssignedIP] = sess
	s.wg.Add(1)
	s.mu.Unlock()

	if old != nil && old != sess {
		old.close()
	}
	return true
}

func (s *Server) unregisterSession(sess *peerSession) {
	s.mu.Lock()
	if cur, ok := s.sessionsByPub[sess.peer.PublicKey]; ok && cur == sess {
		delete(s.sessionsByPub, sess.peer.PublicKey)
	}
	if cur, ok := s.sessionsByIP[sess.peer.AssignedIP]; ok && cur == sess {
		delete(s.sessionsByIP, sess.peer.AssignedIP)
	}
	s.mu.Unlock()
}

func (s *Server) runSession(sess *peerSession) {
	defer func() {
		sess.close()
		s.unregisterSession(sess)
		s.logger.Info("peer disconnected",
			"peer", sess.peer.Name,
			"tunnel_ip", sess.peer.AssignedIP.String(),
			"rx_bytes", sess.rxBytes.Load(),
			"tx_bytes", sess.txBytes.Load(),
		)
	}()

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		s.sessionWriteLoop(sess)
	}()

	idleTimeout := s.cfg.Raw.Protocol.IdleTimeout
	consecutiveBad := 0

	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(idleTimeout))
		frameType, payload, err := sess.frames.ReadFrame()
		if err != nil {
			break
		}
		sess.lastActive.Store(time.Now().UnixNano())

		switch frameType {
		case crypto.FrameData:
			sess.rxBytes.Add(uint64(len(payload)))
			verdict := s.filter.CheckClientToServer(payload, sess.peer.AssignedIP)
			if verdict != netfilter.Allow {
				if verdict == netfilter.DropMalformed || verdict == netfilter.DropSpoofedSource {
					consecutiveBad++
					if consecutiveBad >= maxConsecutiveBadPkt {
						s.logger.Warn("disconnecting peer for sustained malformed/spoofed packets", "peer", sess.peer.Name)
						sess.close()
						writerWG.Wait()
						return
					}
				}
				continue
			}
			consecutiveBad = 0
			// Check if peer-to-peer routing is allowed and destination is another connected peer.
			if s.cfg.Raw.Tunnel.AllowPeerToPeer {
				if _, dst, ok := netfilter.ParseIPv4Header(payload); ok && s.cfg.ServerPrefix.Contains(dst) {
					s.dispatchToPeer(dst, payload)
					continue
				}
			}
			if _, err := s.tunDev.WritePacket(payload); err != nil {
				s.logger.Debug("tun write error", "peer", sess.peer.Name, "err", err)
			}

		case crypto.FramePing:
			// Reply via sessionWriteLoop so a single goroutine owns all writes and write deadlines.
			if len(payload) > 64 {
				payload = payload[:64]
			}
			select {
			case sess.pongCh <- payload:
			default:
			}

		case crypto.FramePong:
			// Activity timestamp already updated above.

		case crypto.FrameClose:
			sess.close()
			writerWG.Wait()
			return

		default:
			// Unknown frame type violates protocol: terminate session.
			sess.close()
			writerWG.Wait()
			return
		}
	}

	sess.close()
	writerWG.Wait()
}

func (s *Server) sessionWriteLoop(sess *peerSession) {
	ticker := time.NewTicker(s.cfg.Raw.Protocol.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-sess.done:
			return
		case pongPayload := <-sess.pongCh:
			_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := sess.frames.WriteFrame(crypto.FramePong, pongPayload); err != nil {
				sess.close()
				return
			}
		case pkt := <-sess.sendCh:
			_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := sess.frames.WriteFrame(crypto.FrameData, pkt); err != nil {
				sess.close()
				return
			}
			sess.txBytes.Add(uint64(len(pkt)))
		case <-ticker.C:
			last := time.Unix(0, sess.lastActive.Load())
			if time.Since(last) > s.cfg.Raw.Protocol.IdleTimeout {
				sess.close()
				return
			}
			_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := sess.frames.WriteFrame(crypto.FramePing, nil); err != nil {
				sess.close()
				return
			}
		}
	}
}

func (s *Server) tunReadLoop(ctx context.Context) {
	buf := make([]byte, s.cfg.Raw.Tunnel.MTU+64)
	for {
		n, err := s.tunDev.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil || s.closed.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n < 20 {
			continue
		}
		// Validate destination and check active peer session BEFORE allocating/copying packet bytes.
		dst, ok := s.filter.ExtractDestinationForClient(buf[:n])
		if !ok {
			continue
		}
		s.mu.RLock()
		sess := s.sessionsByIP[dst]
		s.mu.RUnlock()
		if sess == nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case sess.sendCh <- pkt:
		default:
		}
	}
}

func (s *Server) dispatchToPeer(dst netip.Addr, pkt []byte) {
	s.mu.RLock()
	sess := s.sessionsByIP[dst]
	s.mu.RUnlock()
	if sess == nil {
		return
	}
	select {
	case sess.sendCh <- pkt:
	default:
	}
}

// peerHandshakeLimiter caps handshake rate per authorized peer public key.
type peerHandshakeLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	peers      map[crypto.Key]*peerBucket
}

type peerBucket struct {
	tokens  float64
	lastRef time.Time
}

func newPeerHandshakeLimiter(ratePerSec float64, burst int) *peerHandshakeLimiter {
	return &peerHandshakeLimiter{
		ratePerSec: ratePerSec,
		burst:      float64(burst),
		peers:      make(map[crypto.Key]*peerBucket, 16),
	}
}

func (p *peerHandshakeLimiter) Allow(pub crypto.Key, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.peers[pub]
	if !ok {
		p.peers[pub] = &peerBucket{tokens: p.burst - 1, lastRef: now}
		return true
	}
	if elapsed := now.Sub(b.lastRef).Seconds(); elapsed > 0 {
		b.tokens += elapsed * p.ratePerSec
		if b.tokens > p.burst {
			b.tokens = p.burst
		}
		b.lastRef = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// hardenedListener enforces per-IP (/64 IPv6) rate limiting, pre-auth active connection caps,
// and TLS 1.3 handshake timeouts.
type hardenedListener struct {
	net.Listener
	tlsConfig        *tls.Config
	connLimit        *ratelimit.IPLimiter
	tracker          *ratelimit.ConnTracker
	handshakeTimeout time.Duration
}

func (l *hardenedListener) Accept() (net.Conn, error) {
	for {
		rawConn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		remoteIP := parseRemoteIP(rawConn.RemoteAddr().String())
		if !l.connLimit.Allow(remoteIP, time.Now()) || !l.tracker.Acquire(remoteIP) {
			_ = rawConn.Close()
			continue
		}

		// Enable TCP keepalive to reap half-open connections.
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
			_ = tc.SetNoDelay(true)
		}

		tracked := &trackedConn{
			Conn:     rawConn,
			remoteIP: remoteIP,
			tracker:  l.tracker,
		}
		tlsConn := tls.Server(tracked, l.tlsConfig)
		// Apply strict TLS handshake deadline; ReadTimeout/WriteTimeout manage steady-state HTTP decoy.
		_ = tlsConn.SetDeadline(time.Now().Add(l.handshakeTimeout))
		return tlsConn, nil
	}
}

type trackedConn struct {
	net.Conn
	remoteIP    netip.Addr
	tracker     *ratelimit.ConnTracker
	releaseOnce sync.Once
	reqCount    atomic.Int32
}

func (t *trackedConn) ReleaseSlot() {
	t.releaseOnce.Do(func() {
		t.tracker.Release(t.remoteIP)
	})
}

func (t *trackedConn) Close() error {
	t.ReleaseSlot()
	return t.Conn.Close()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func computeWebSocketAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
