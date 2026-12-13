package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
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
	"syscall"
	"time"

	"github.com/Minc3/veilvpn/server/internal/config"
	"github.com/Minc3/veilvpn/server/internal/crypto"
	"github.com/Minc3/veilvpn/server/internal/privdrop"
	"github.com/Minc3/veilvpn/server/internal/server"
	"github.com/Minc3/veilvpn/server/internal/tun"
)

var version = "1.0.0"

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
  veiltls-server keygen
  veiltls-server gen-psk
  veiltls-server fingerprint -cert /etc/veiltls/certs/fullchain.pem
  veiltls-server healthcheck -addr 127.0.0.1:443
  veiltls-server version
`)
}

func runKeygen() {
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Private Key: %s\nPublic Key:  %s\n", priv.String(), pub.String())
}

func runGenPSK() {
	psk, err := crypto.GeneratePresharedKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Preshared Key: %s\n", psk.String())
}

func runFingerprint(args []string) {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	certPath := fs.String("cert", "", "Path to PEM certificate file")
	_ = fs.Parse(args)
	if *certPath == "" {
		fmt.Fprintln(os.Stderr, "error: -cert is required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*certPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading cert: %v\n", err)
		os.Exit(1)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		fmt.Fprintln(os.Stderr, "error: no PEM block found")
		os.Exit(1)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing certificate: %v\n", err)
		os.Exit(1)
	}
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	certHash := sha256.Sum256(cert.Raw)
	fmt.Printf("SPKI Pin (SHA-256 Base64, use in Android app): sha256/%s\n", base64.StdEncoding.EncodeToString(spkiHash[:]))
	fmt.Printf("Leaf Cert SHA-256 (Hex):                       %x\n", certHash[:])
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
