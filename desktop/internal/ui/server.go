package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/configio"
	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/store"
	"github.com/Minc3/veilvpn/desktop/internal/tunnel"
)

//go:embed web/*
var webAssets embed.FS

const (
	sessionCookieName = "veilvpn_session"
	maxAPIRequestSize = 512 * 1024
	bootTokenTTL      = 60 * time.Second
)

type Server struct {
	store           *store.ProfileStore
	mgr             *tunnel.Manager
	listener        net.Listener
	httpSrv         *http.Server
	hostAddr        string
	bootMu          sync.Mutex
	bootToken       string
	bootTokenUsed   bool
	bootTokenExpiry time.Time
	sessionToken    string
	shutdownOnce    sync.Once
	shutdownCh      chan struct{}
}

func NewServer(st *store.ProfileStore, mgr *tunnel.Manager, bindAddr string) (*Server, error) {
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(bindAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid bind address %q: %w", bindAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("VeilVPN desktop UI MUST bind strictly to loopback (127.0.0.1)")
	}

	ln, err := net.Listen("tcp4", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", bindAddr, err)
	}

	bootTok, err := randomHexToken(32)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	sessTok, err := randomHexToken(32)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	s := &Server{
		store:           st,
		mgr:             mgr,
		listener:        ln,
		hostAddr:        ln.Addr().String(),
		bootToken:       bootTok,
		bootTokenExpiry: time.Now().Add(bootTokenTTL),
		sessionToken:    sessTok,
		shutdownCh:      make(chan struct{}),
	}

	subFS, err := fs.Sub(webAssets, "web")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(subFS))

	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("/api/state", s.requireAuth(s.handleGetState))
	mux.HandleFunc("/api/events", s.requireAuth(s.handleEvents))
	mux.HandleFunc("/api/profiles", s.requireAuth(s.handleProfiles))
	mux.HandleFunc("/api/profiles/", s.requireAuth(s.handleProfileByID))
	mux.HandleFunc("/api/connect", s.requireAuth(s.handleConnect))
	mux.HandleFunc("/api/disconnect", s.requireAuth(s.handleDisconnect))
	mux.HandleFunc("/api/full-route", s.requireAuth(s.handleFullRoute))
	mux.HandleFunc("/api/keygen", s.requireAuth(s.handleKeygen))
	mux.HandleFunc("/api/import", s.requireAuth(s.handleImport))
	mux.HandleFunc("/api/export", s.requireAuth(s.handleExport))
	mux.Handle("/", s.guardStatic(fileSrv))

	s.httpSrv = &http.Server{
		Handler:           s.securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s, nil
}

func (s *Server) AuthURL() string {
	return fmt.Sprintf("http://%s/auth?token=%s", s.hostAddr, s.bootToken)
}

func (s *Server) BaseURL() string {
	return fmt.Sprintf("http://%s/", s.hostAddr)
}

func (s *Server) Serve() error {
	err := s.httpSrv.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() { close(s.shutdownCh) })
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strict Host header validation defeats DNS rebinding attacks
		if r.Host != s.hostAddr {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) guardStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Require session cookie for static HTML/JS so unauthenticated local tabs cannot load UI state
		if r.URL.Path != "/icon.svg" && !s.isAuthenticated(r) {
			http.Error(w, "Unauthorized — open VeilVPN using the launch URL.", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	// If already holding a valid session cookie, redirect cleanly even after one-time bootToken is consumed
	if s.isAuthenticated(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	tok := r.URL.Query().Get("token")
	s.bootMu.Lock()
	expired := time.Now().After(s.bootTokenExpiry)
	used := s.bootTokenUsed
	match := !used && !expired && subtle.ConstantTimeCompare([]byte(tok), []byte(s.bootToken)) == 1
	if match {
		s.bootTokenUsed = true
	}
	s.bootMu.Unlock()

	if !match {
		http.Error(w, "Invalid or expired launch token", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.sessionToken)) == 1
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			expectedOrigin := "http://" + s.hostAddr
			if orig := r.Header.Get("Origin"); orig != "" && orig != expectedOrigin {
				writeJSONError(w, http.StatusForbidden, "forbidden origin")
				return
			}
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeJSONError(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	wifi := tunnel.DetectCurrentWifiInfo()
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel":   s.mgr.State(),
		"profiles": s.store.List(),
		"wifi": map[string]any{
			"connected":  wifi.Connected,
			"ssid":       wifi.SSID,
			"localIpv4s": wifi.LocalIPv4s,
		},
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Cache-Control", "no-store")

	ch, unsub := s.mgr.Subscribe()
	defer unsub()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCh:
			return
		case st := <-ch:
			data, err := json.Marshal(st)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.List())
	case http.MethodPost:
		var profile model.VpnProfile
		if err := decodeJSONBody(r, &profile); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		saved, err := s.store.Upsert(profile)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.mgr.OnProfileUpdated(saved)
		writeJSON(w, http.StatusOK, saved)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleProfileByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/profiles/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONError(w, http.StatusBadRequest, "missing profile ID")
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "default" && r.Method == http.MethodPost {
		if err := s.store.SetDefault(id); err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		if err := s.store.Delete(id); err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		s.mgr.OnProfileDeleted(id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ProfileID string `json:"profileId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ProfileID == "" {
		if def, ok := s.store.DefaultProfile(); ok {
			req.ProfileID = def.ID
		} else {
			writeJSONError(w, http.StatusBadRequest, "no VPN profiles configured")
			return
		}
	}
	if err := s.mgr.Connect(req.ProfileID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.State())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.mgr.Disconnect()
	writeJSON(w, http.StatusOK, s.mgr.State())
}

func (s *Server) handleFullRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.mgr.SetFullRouteOverride(req.Enabled); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.State())
}

func (s *Server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer priv.Zero()
	psk, err := crypto.GeneratePresharedKey()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer psk.Zero()

	writeJSON(w, http.StatusOK, map[string]string{
		"privateKey":   priv.String(),
		"publicKey":    pub.String(),
		"presharedKey": psk.String(),
	})
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := configio.ParseAnyConfig(req.Name, req.Content)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.UpsertAll(parsed)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported": len(saved),
		"profiles": saved,
	})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := r.URL.Query().Get("id")
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "bundle"
	}
	inline := r.URL.Query().Get("inline") == "1"

	var content []byte
	var filename string
	var contentType string

	if id == "" || id == "all" {
		all := s.store.List()
		if len(all) == 0 {
			writeJSONError(w, http.StatusBadRequest, "no profiles to export")
			return
		}
		b, err := configio.ExportBundleJSON(all)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		content = b
		filename = "veilvpn-all-profiles.veilvpn.json"
		contentType = "application/json; charset=utf-8"
	} else {
		p, ok := s.store.Get(id)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "profile not found")
			return
		}
		slug := configio.SanitizeFileSlug(p.Name)
		if slug == "" {
			slug = "veilvpn-profile"
		}
		switch format {
		case "bundle":
			b, err := configio.ExportBundleJSON([]model.VpnProfile{p})
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			content = b
			filename = slug + ".veilvpn.json"
			contentType = "application/json; charset=utf-8"
		case "conf":
			str, err := configio.ExportWireGuardConf(p)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			content = []byte(str)
			filename = slug + ".conf"
			contentType = "text/plain; charset=utf-8"
		case "uri":
			str, err := configio.ExportVeilTlsURI(p)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			content = []byte(str)
			filename = slug + ".veiltls.txt"
			contentType = "text/plain; charset=utf-8"
		default:
			writeJSONError(w, http.StatusBadRequest, "unsupported export format")
			return
		}
	}

	w.Header().Set("Content-Type", contentType)
	if !inline {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func decodeJSONBody(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIRequestSize))
	if err != nil {
		return errors.New("failed to read request body")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func randomHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
