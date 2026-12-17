package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/configio"
	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/store"
	"github.com/Minc3/veilvpn/desktop/internal/tunnel"
	"github.com/Minc3/veilvpn/desktop/internal/ui"
)

func main() {
	// Security hardening (Polkit): when invoked via pkexec, restrict strictly to GUI mode
	// with zero user-supplied flags (blocks --config-dir, export --out, etc. as root).
	if os.Getenv("PKEXEC_UID") != "" {
		if len(os.Args) > 2 || (len(os.Args) == 2 && os.Args[1] != "gui") {
			fmt.Fprintln(os.Stderr, "veilvpn error: pkexec invocation only permits 'veilvpn gui' with no flags")
			os.Exit(1)
		}
		if err := runGUI(nil); err != nil {
			fmt.Fprintf(os.Stderr, "veilvpn error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) < 2 {
		if err := runGUI(nil); err != nil {
			fmt.Fprintf(os.Stderr, "veilvpn error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var err error
	switch os.Args[1] {
	case "gui":
		err = runGUI(os.Args[2:])
	case "up", "connect":
		err = runUp(os.Args[2:])
	case "list":
		err = runList(os.Args[2:])
	case "import":
		err = runImport(os.Args[2:])
	case "export":
		err = runExport(os.Args[2:])
	case "keygen":
		err = runKeygen()
	case "version", "--version", "-v":
		fmt.Printf("VeilVPN Desktop v%s (%s/%s)\n", tunnel.AppVersion, runtime.GOOS, runtime.GOARCH)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		// If user passed flags directly (e.g. --no-open), treat as GUI mode
		if strings.HasPrefix(os.Args[1], "-") {
			err = runGUI(os.Args[1:])
		} else {
			printUsage()
			os.Exit(2)
		}
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "veilvpn error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`VeilVPN Desktop v%s (%s/%s)
WireGuard + HTTPS/443 (VeilTLS) VPN with Port-Based Routing & Portable Config Export/Import

Usage:
  veilvpn [gui] [--addr 127.0.0.1:0] [--no-open]   Launch Desktop GUI window (default)
  veilvpn up [--profile <name|id>] [--full-route]  Connect a VPN profile in CLI mode
  veilvpn list                                     List saved VPN profiles
  veilvpn import <file>                            Import .veilvpn.json, .conf, or .veiltls file
  veilvpn export <name|id|all> [--format bundle|conf|uri] [--out <file>]
  veilvpn keygen                                   Generate X25519 keypair + PSK
  veilvpn version                                  Print version
`, tunnel.AppVersion, runtime.GOOS, runtime.GOARCH)
}

func runGUI(args []string) error {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:0", "Loopback bind address for local desktop UI")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the desktop app window")
	configDir := fs.String("config-dir", "", "Override config storage directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*configDir)
	if err != nil {
		return fmt.Errorf("open profile store: %w", err)
	}
	mgr := tunnel.NewManager(st)
	defer mgr.Close()

	srv, err := ui.NewServer(st, mgr, *addr)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve()
	}()

	fmt.Printf("VeilVPN Desktop v%s running locally.\n", tunnel.AppVersion)
	if *noOpen {
		fmt.Printf("Open in browser: %s\n", srv.AuthURL())
	} else {
		if err := ui.LaunchDesktopWindow(srv.AuthURL()); err != nil {
			fmt.Fprintf(os.Stderr, "Could not auto-launch window (%v).\nOpen manually: %s\n", err, srv.AuthURL())
		}
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case <-sigCh:
		fmt.Println("\nShutting down VeilVPN and restoring routes/DNS...")
		// Restore OS routes, firewall rules, and DNS FIRST so SIGKILL cannot leave network broken!
		mgr.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		return nil
	}
}

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	profileQuery := fs.String("profile", "", "Profile name or ID (defaults to default profile)")
	fullRoute := fs.Bool("full-route", false, "Temporarily route all traffic (0.0.0.0/0) over VPN")
	configDir := fs.String("config-dir", "", "Override config storage directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*configDir)
	if err != nil {
		return err
	}
	var target model.VpnProfile
	var ok bool
	if *profileQuery != "" {
		target, ok = st.FindByNameOrID(*profileQuery)
	} else {
		target, ok = st.DefaultProfile()
	}
	if !ok {
		return errors.New("no matching VPN profile found (import one with `veilvpn import <file>`)")
	}

	mgr := tunnel.NewManager(st)
	defer mgr.Close()

	ch, unsub := mgr.Subscribe()
	defer unsub()

	fmt.Printf("Connecting %q (%s)...\n", target.Name, target.Type)
	if err := mgr.ConnectWithOptions(target.ID, *fullRoute); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	seenActive := false
	for {
		select {
		case <-sigCh:
			fmt.Println("\nDisconnecting and restoring network configuration...")
			mgr.Close()
			return nil
		case st := <-ch:
			switch st.Status {
			case model.StatusConnected:
				seenActive = true
				fmt.Printf("CONNECTED  IP=%s  Route=%s  DNS=%s  RX=%dB TX=%dB\r",
					st.AssignedIp, st.ActiveRouteSummary, st.ActiveDnsSummary, st.Stats.RxBytes, st.Stats.TxBytes)
			case model.StatusPausedWifi:
				seenActive = true
				fmt.Printf("\nPAUSED on trusted Wi-Fi (%s) — waiting to resume...\n", st.PausedSsid)
			case model.StatusConnecting:
				seenActive = true
				if st.RetryMessage != "" {
					fmt.Printf("\n%s\n", st.RetryMessage)
				}
			case model.StatusDisconnected:
				if seenActive {
					fmt.Println("\nDisconnected.")
					return nil
				}
			case model.StatusError:
				fmt.Printf("\nERROR: %s\n", st.ErrorMessage)
				return errors.New(st.ErrorMessage)
			}
		}
	}
}

func runList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	configDir := fs.String("config-dir", "", "Override config storage directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*configDir)
	if err != nil {
		return err
	}
	list := st.List()
	if len(list) == 0 {
		fmt.Println("No saved VPN profiles.")
		return nil
	}
	for _, p := range list {
		star := " "
		if p.IsDefault {
			star = "*"
		}
		portInfo := ""
		if p.Routing.PortRoutingMode != model.PortRoutingDisabled && len(p.Routing.RoutedPorts) > 0 {
			portInfo = fmt.Sprintf("  [%s: %s]", p.Routing.PortRoutingMode, strings.Join(p.Routing.RoutedPorts, ","))
		}
		fmt.Printf("%s %-24s %-10s id=%s%s\n", star, p.Name, p.Type, p.ID, portInfo)
	}
	return nil
}

func runImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	configDir := fs.String("config-dir", "", "Override config storage directory")
	nameOverride := fs.String("name", "", "Optional profile name override (for WireGuard .conf)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: veilvpn import <file>")
	}
	path := fs.Arg(0)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, configio.MaxBundleBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > configio.MaxBundleBytes {
		return errors.New("config file exceeds 256 KB limit")
	}

	suggestedName := *nameOverride
	if suggestedName == "" {
		base := filepath.Base(path)
		suggestedName = strings.TrimSuffix(base, filepath.Ext(base))
	}
	parsed, err := configio.ParseAnyConfig(suggestedName, string(raw))
	if err != nil {
		return err
	}
	st, err := store.Open(*configDir)
	if err != nil {
		return err
	}
	saved, err := st.UpsertAll(parsed)
	if err != nil {
		return err
	}
	fmt.Printf("Imported %d profile(s):\n", len(saved))
	for _, p := range saved {
		fmt.Printf("  - %s (%s)\n", p.Name, p.Type)
	}
	return nil
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	configDir := fs.String("config-dir", "", "Override config storage directory")
	format := fs.String("format", "bundle", "Export format: bundle | conf | uri")
	outPath := fs.String("out", "", "Output file path (prints to stdout if omitted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: veilvpn export <name|id|all> [--format bundle|conf|uri] [--out <file>]")
	}
	target := fs.Arg(0)
	st, err := store.Open(*configDir)
	if err != nil {
		return err
	}

	var data []byte
	if target == "all" {
		data, err = configio.ExportBundleJSON(st.List())
	} else {
		p, ok := st.FindByNameOrID(target)
		if !ok {
			return fmt.Errorf("profile %q not found", target)
		}
		switch strings.ToLower(*format) {
		case "bundle":
			data, err = configio.ExportBundleJSON([]model.VpnProfile{p})
		case "conf":
			var s string
			s, err = configio.ExportWireGuardConf(p)
			data = []byte(s)
		case "uri":
			var s string
			s, err = configio.ExportVeilTlsURI(p)
			data = []byte(s)
		default:
			return fmt.Errorf("unsupported format %q (expected bundle, conf, or uri)", *format)
		}
	}
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, data, 0o600); err != nil {
			return err
		}
		fmt.Printf("Exported to %s (mode 0600 — contains private keys, delete after copying)\n", *outPath)
		return nil
	}
	_, err = os.Stdout.Write(data)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		fmt.Println()
	}
	return err
}

func runKeygen() error {
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		return err
	}
	defer priv.Zero()
	psk, err := crypto.GeneratePresharedKey()
	if err != nil {
		return err
	}
	defer psk.Zero()

	fmt.Printf("PrivateKey:   %s\n", priv.String())
	fmt.Printf("PublicKey:    %s\n", pub.String())
	fmt.Printf("PresharedKey: %s\n", psk.String())
	return nil
}
