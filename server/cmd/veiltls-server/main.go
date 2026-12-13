package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Minc3/veilvpn/server/internal/config"
	"github.com/Minc3/veilvpn/server/internal/crypto"
	"github.com/Minc3/veilvpn/server/internal/privdrop"
	"github.com/Minc3/veilvpn/server/internal/qr"
	"github.com/Minc3/veilvpn/server/internal/server"
	"github.com/Minc3/veilvpn/server/internal/tun"
	"gopkg.in/yaml.v3"
)

var version = "1.3.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "keygen":
		runKeygen()
	case "gen-psk":
		runGenPSK()
	case "fingerprint":
		runFingerprint(os.Args[2:])
	case "qr":
		runPeerQR(os.Args[2:])
	case "healthcheck":
		runHealthcheck(os.Args[2:])
	case "version":
		fmt.Printf("veiltls-server %s\n", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `veiltls-server - Hardened HTTPS/443 Key-Authenticated VPN Server (VeilTLS v1)

Usage:
  veiltls-server serve -config /etc/veiltls/config.yaml
  veiltls-server qr -config /etc/veiltls/config.yaml -host vpn.example.com -name phone [-with-psk] [-pin]
  veiltls-server keygen
  veiltls-server gen-psk
  veiltls-server fingerprint -cert /etc/veiltls/certs/fullchain.pem
  veiltls-server healthcheck -addr 127.0.0.1:443
  veiltls-server version
`)
}

func runKeygen() {
	_ = privdrop.HardenMemory()
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer priv.Zero()
	fmt.Printf("Private Key: %s\nPublic Key:  %s\n", priv.String(), pub.String())
}

func runGenPSK() {
	_ = privdrop.HardenMemory()
	psk, err := crypto.GeneratePresharedKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer psk.Zero()
	fmt.Printf("Preshared Key: %s\n", psk.String())
}

func loadLeafCert(certPath string) (*x509.Certificate, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read cert %q: %w", certPath, err)
	}
	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse cert %q: %w", certPath, err)
		}
		return cert, nil
	}
	return nil, fmt.Errorf("no CERTIFICATE PEM block found in %q", certPath)
}

func runFingerprint(args []string) {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	certPath := fs.String("cert", "", "Path to PEM certificate file")
	_ = fs.Parse(args)
	if *certPath == "" {
		fmt.Fprintln(os.Stderr, "error: -cert is required")
		os.Exit(2)
	}
	cert, err := loadLeafCert(*certPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	certHash := sha256.Sum256(cert.Raw)
	fmt.Printf("SPKI Pin (SHA-256 Base64, use in Android app): sha256/%s\n", base64.StdEncoding.EncodeToString(spkiHash[:]))
	fmt.Printf("Leaf Cert SHA-256 (Hex):                       %x\n", certHash[:])
}

func computeSPKIPin(certPath string) (string, error) {
	cert, err := loadLeafCert(certPath)
	if err != nil {
		return "", err
	}
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(spkiHash[:]), nil
}

func runPeerQR(args []string) {
	if err := runPeerQRInternal(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runPeerQRInternal(args []string) error {
	// Disable core dumps / ptrace before loading config secrets or generating client keys.
	_ = privdrop.HardenMemory()

	fs := flag.NewFlagSet("qr", flag.ContinueOnError)
	configPath := fs.String("config", "", "Optional path to server config.yaml (auto-reads server key, path, headers, cert, and next peer IP)")
	host := fs.String("host", "", "Public server hostname or IP for the client to connect to (required)")
	port := fs.Int("port", 443, "Public HTTPS TCP port")
	sni := fs.String("sni", "", "Optional TLS SNI hostname (defaults to -host)")
	name := fs.String("name", "android-client", "Peer / profile name")
	assignedIP := fs.String("ip", "", "Assigned tunnel IPv4 for YAML snippet (auto-picked if -config is provided)")
	withPSK := fs.Bool("with-psk", false, "Generate a fresh 32-byte preshared key for post-quantum defense-in-depth")
	includePin := fs.Bool("pin", false, "Embed TLS SPKI pin from config tls.cert_file (or -cert) into QR code")
	certPath := fs.String("cert", "", "Optional PEM certificate path for -pin when -config is omitted")
	serverPubStr := fs.String("server-pub", "", "Server X25519 public key (required when -config is omitted)")
	clientPrivStr := fs.String("client-priv", "", "Existing client X25519 private key (if empty, generates a new keypair)")
	pskStr := fs.String("psk", "", "Existing Base64 preshared key (optional)")
	upgradePath := fs.String("path", qr.DefaultUpgradePath, "Covert HTTPS upgrade path (overridden by -config)")
	tokenHeader := fs.String("token-header", qr.DefaultTokenHeader, "Token header name (overridden by -config)")
	responseHeader := fs.String("response-header", qr.DefaultResponseHeader, "Response header name (overridden by -config)")
	maxPadding := fs.Int("max-padding", qr.DefaultMaxPadding, "Max frame padding bytes 0..64 (overridden by -config)")
	plainUTF8 := fs.Bool("plain", false, "Render QR with plain UTF-8 blocks (no ANSI color escapes)")
	showURI := fs.Bool("show-uri", false, "Also print the raw veiltls:// URI (contains client private key)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *host == "" {
		return fmt.Errorf("-host is required (e.g. -host vpn.example.com)")
	}
	cleanName, err := qr.SanitizeDisplayName(*name)
	if err != nil {
		return fmt.Errorf("invalid -name: %w", err)
	}

	if *clientPrivStr != "" || *pskStr != "" {
		fmt.Fprintln(os.Stderr, "warning: passing secret keys via CLI flags exposes them to process listings and shell history; omit -client-priv/-psk to auto-generate securely")
	}

	params := qr.ClientProfileParams{
		Name:           cleanName,
		Host:           *host,
		Port:           *port,
		SNI:            *sni,
		UpgradePath:    *upgradePath,
		TokenHeader:    *tokenHeader,
		ResponseHeader: *responseHeader,
		MaxPadding:     *maxPadding,
	}

	effectiveCertPath := *certPath
	suggestedIP := strings.TrimSpace(*assignedIP)
	var loadedCfg *config.ParsedConfig

	if *configPath != "" {
		if info, err := os.Stat(*configPath); err == nil && info.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "warning: config file %q has permissive mode %04o; recommend chmod 600\n", *configPath, info.Mode().Perm())
		}
		cfg, err := config.LoadWithOptions(*configPath, config.LoadOptions{AllowEmptyPeers: true})
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
		// Immediately wipe long-lived secrets from cfg after extracting non-secret parameters
		cfg.ServerPriv.Zero()
		for _, p := range cfg.PeersByPub {
			p.PSK.Zero()
		}
		loadedCfg = cfg

		params.ServerPub = cfg.ServerPub
		params.UpgradePath = cfg.Raw.Protocol.UpgradePath
		params.TokenHeader = cfg.Raw.Protocol.TokenHeader
		params.ResponseHeader = cfg.Raw.Protocol.ResponseHeader
		params.MaxPadding = cfg.MaxPadding
		if effectiveCertPath == "" {
			effectiveCertPath = cfg.Raw.TLS.CertFile
		}
		if suggestedIP == "" {
			suggestedIP = pickNextUnusedPeerIP(cfg)
			if suggestedIP == "" {
				return fmt.Errorf("no unused host IPs remain in tunnel subnet %s", cfg.ServerPrefix.String())
			}
		} else {
			if err := validateAssignedPeerIP(suggestedIP, cfg); err != nil {
				return err
			}
		}
	} else {
		if *serverPubStr == "" {
			return fmt.Errorf("either -config or -server-pub is required")
		}
		sp, err := crypto.ParseKey(*serverPubStr)
		if err != nil {
			return fmt.Errorf("invalid -server-pub: %w", err)
		}
		if sp.IsZero() {
			return fmt.Errorf("invalid -server-pub: all-zero key rejected")
		}
		params.ServerPub = sp
		if suggestedIP != "" {
			if err := validateAssignedPeerIP(suggestedIP, nil); err != nil {
				return err
			}
		} else {
			suggestedIP = "10.88.0.2"
		}
	}

	if *includePin {
		if effectiveCertPath == "" {
			return fmt.Errorf("-pin requires -config (with tls.cert_file) or -cert")
		}
		pin, err := computeSPKIPin(effectiveCertPath)
		if err != nil {
			return fmt.Errorf("compute SPKI pin: %w", err)
		}
		params.SPKIPin = pin
	}

	var clientPub crypto.Key
	if *clientPrivStr != "" {
		priv, err := crypto.ParseKey(*clientPrivStr)
		if err != nil {
			return fmt.Errorf("invalid -client-priv: %w", err)
		}
		pub, err := crypto.PublicKeyFromPrivate(priv)
		if err != nil {
			priv.Zero()
			return fmt.Errorf("derive client public key: %w", err)
		}
		params.ClientPriv = priv
		priv.Zero()
		clientPub = pub
	} else {
		priv, pub, err := crypto.GenerateKeyPair()
		if err != nil {
			return fmt.Errorf("generate client keypair: %w", err)
		}
		params.ClientPriv = priv
		priv.Zero()
		clientPub = pub
	}
	defer params.ClientPriv.Zero()

	if clientPub == params.ServerPub {
		return fmt.Errorf("client public key cannot equal server public key")
	}
	if loadedCfg != nil {
		if _, dup := loadedCfg.PeersByPub[clientPub]; dup {
			return fmt.Errorf("client public key is already configured in %s", *configPath)
		}
	}

	if *pskStr != "" {
		psk, err := crypto.ParseKey(*pskStr)
		if err != nil {
			return fmt.Errorf("invalid -psk: %w", err)
		}
		if psk.IsZero() {
			return fmt.Errorf("invalid -psk: all-zero preshared key rejected")
		}
		params.PSK = psk
		psk.Zero()
	} else if *withPSK {
		psk, err := crypto.GeneratePresharedKey()
		if err != nil {
			return fmt.Errorf("generate PSK: %w", err)
		}
		params.PSK = psk
		psk.Zero()
	}
	defer params.PSK.Zero()

	uri, err := qr.BuildURI(&params)
	if err != nil {
		return fmt.Errorf("build provisioning URI: %w", err)
	}

	qrArt, err := qr.RenderTerminal(uri, *plainUTF8)
	if err != nil {
		return fmt.Errorf("render QR code: %w", err)
	}

	peerSnippet := []config.PeerConfig{{
		Name:         params.Name,
		PublicKey:    clientPub.String(),
		PresharedKey: func() string { if !params.PSK.IsZero() { return params.PSK.String() }; return "" }(),
		AssignedIP:   suggestedIP,
	}}
	yamlBytes, err := yaml.Marshal(peerSnippet)
	if err != nil {
		return fmt.Errorf("marshal peer yaml: %w", err)
	}
	defer crypto.ZeroBytes(yamlBytes)

	fmt.Println("=== VeilTLS Peer Provisioning ===")
	fmt.Println("1) Add this peer under `peers:` in server config.yaml (and restart server):")
	fmt.Println()
	for _, line := range strings.Split(strings.TrimRight(string(yamlBytes), "\n"), "\n") {
		fmt.Printf("  %s\n", line)
	}
	fmt.Println()
	fmt.Println("2) Scan this QR code in the VeilVPN Android app (+ -> Scan QR Code):")
	fmt.Println()
	fmt.Print(qrArt)
	fmt.Println()
	if *showURI {
		fmt.Printf("URI (SENSITIVE - contains client private key):\n%s\n", uri)
	}
	fmt.Println("Tip: Clear your terminal scrollback (`clear && history -c`) after scanning.")
	return nil
}

func validateAssignedPeerIP(ipStr string, cfg *config.ParsedConfig) error {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("invalid -ip %q: must be a valid IPv4 address", ipStr)
	}
	if cfg == nil {
		return nil
	}
	netPrefix := cfg.ServerPrefix.Masked()
	if !netPrefix.Contains(ip) || ip == cfg.ServerPrefix.Addr() || ip == netPrefix.Addr() {
		return fmt.Errorf("-ip %s must be a host address within %s (and not server IP %s)", ip, cfg.ServerPrefix, cfg.ServerPrefix.Addr())
	}
	b := ip.As4()
	val := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	hostMask := (uint32(1) << (32 - netPrefix.Bits())) - 1
	if (val & hostMask) == hostMask {
		return fmt.Errorf("-ip %s cannot be subnet broadcast address", ip)
	}
	if _, dup := cfg.PeersByIP[ip]; dup {
		return fmt.Errorf("-ip %s is already assigned to an existing peer in config.yaml", ip)
	}
	return nil
}

func pickNextUnusedPeerIP(cfg *config.ParsedConfig) string {
	netAddr := cfg.ServerPrefix.Masked().Addr()
	b := netAddr.As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	hostCount := uint32(1) << (32 - cfg.ServerPrefix.Bits())
	for offset := uint32(1); offset+1 < hostCount; offset++ {
		v := base + offset
		candidate := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if candidate == cfg.ServerPrefix.Addr() {
			continue
		}
		if _, used := cfg.PeersByIP[candidate]; !used {
			return candidate.String()
		}
	}
	return ""
}

func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:443", "Local loopback TLS 1.3 address to probe")
	_ = fs.Parse(args)

	host, portStr, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck invalid -addr %q: %v\n", *addr, err)
		os.Exit(2)
	}
	if host != "localhost" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() {
			fmt.Fprintf(os.Stderr, "healthcheck refuses non-loopback host %q\n", host)
			os.Exit(2)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintf(os.Stderr, "healthcheck invalid port %q\n", portStr)
		os.Exit(2)
	}

	target := (&url.URL{
		Scheme: "https",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/",
	}).String()

	client := &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, // Strictly loopback-only liveness probe
			},
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		os.Exit(1)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		fmt.Fprintf(os.Stderr, "healthcheck unhealthy status: %d\n", resp.StatusCode)
		os.Exit(1)
	}
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "/etc/veiltls/config.yaml", "Path to YAML configuration file")
	logJSON := fs.Bool("json", true, "Emit structured JSON logs")
	_ = fs.Parse(args)

	var handler slog.Handler
	if *logJSON {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	} else {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	logger := slog.New(handler)

	// Immediately disable core dumps / ptrace before loading private keys.
	if err := privdrop.HardenMemory(); err != nil {
		logger.Warn("could not disable dumpable flag", "err", err)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	// Warn if config or TLS private key file has overly permissive permissions.
	warnPermissiveFile(logger, *configPath)
	warnPermissiveFile(logger, cfg.Raw.TLS.KeyFile)

	tlsCert, err := tls.LoadX509KeyPair(cfg.Raw.TLS.CertFile, cfg.Raw.TLS.KeyFile)
	if err != nil {
		logger.Error("failed to load TLS certificate/key", "err", err)
		os.Exit(1)
	}

	// Open and configure Linux TUN interface BEFORE dropping privileges.
	tunDev, err := tun.OpenLinux(tun.Options{
		Name:         cfg.Raw.Tunnel.InterfaceName,
		ServerCIDR:   cfg.ServerPrefix,
		MTU:          cfg.Raw.Tunnel.MTU,
		EnableNAT:    cfg.Raw.Tunnel.EnableNAT,
		EgressIface:  cfg.Raw.Tunnel.EgressIface,
		BlockedCIDRs: cfg.BlockedCIDRs,
	})
	if err != nil {
		logger.Error("failed to initialize TUN interface", "err", err)
		os.Exit(1)
	}

	// Bind TCP listener (:443) BEFORE dropping privileges.
	ln, err := net.Listen("tcp", cfg.Raw.ListenAddr)
	if err != nil {
		_ = tunDev.Close()
		logger.Error("failed to bind listener", "addr", cfg.Raw.ListenAddr, "err", err)
		os.Exit(1)
	}

	// Permanently drop root privileges & all Linux capabilities before accepting any untrusted network traffic.
	if cfg.Raw.PrivDrop.Enabled {
		if err := privdrop.Drop(cfg.Raw.PrivDrop.UID, cfg.Raw.PrivDrop.GID); err != nil {
			_ = ln.Close()
			_ = tunDev.Close()
			logger.Error("privilege drop failed; refusing to run privileged", "err", err)
			os.Exit(1)
		}
		logger.Info("privileges permanently dropped", "uid", os.Getuid(), "gid", os.Getgid())
	} else if os.Geteuid() == 0 {
		logger.Warn("priv_drop.enabled is false while running as root; enable priv_drop in production!")
	}

	srv, err := server.New(cfg, tunDev, tlsCert, logger)
	if err != nil {
		_ = ln.Close()
		_ = tunDev.Close()
		logger.Error("failed to initialize server", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("veiltls-server started",
		"version", version,
		"listen_addr", ln.Addr().String(),
		"server_pubkey", cfg.ServerPub.String(),
		"tun_interface", tunDev.Name(),
		"tunnel_cidr", cfg.ServerPrefix.String(),
		"peers_configured", len(cfg.PeersByPub),
	)

	if err := srv.Serve(ctx, ln); err != nil {
		logger.Error("server terminated with error", "err", err)
		os.Exit(1)
	}
	logger.Info("veiltls-server shut down cleanly")
}

func warnPermissiveFile(logger *slog.Logger, path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o077 != 0 {
		logger.Warn("sensitive file has group/other permissions; recommend chmod 600", "path", path, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	}
}
