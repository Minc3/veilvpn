package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/store"
	"github.com/Minc3/veilvpn/desktop/internal/tunnel"
)

func TestDesktopUISecurityImportAndExport(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := tunnel.NewManager(st)
	defer mgr.Close()

	srv, err := NewServer(st, mgr, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	// 1. Unauthenticated request MUST be rejected
	resp, err := http.Get(srv.BaseURL() + "api/state")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// 2. DNS-rebinding Host header MUST be rejected
	reqRebind, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"api/state", nil)
	reqRebind.Host = "evil.example.com"
	resp, err = http.DefaultClient.Do(reqRebind)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Host, got %d", resp.StatusCode)
	}

	// 3. Authenticate using one-time AuthURL -> sets HttpOnly SameSite=Strict cookie
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err = client.Get(srv.AuthURL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after auth redirect, got %d", resp.StatusCode)
	}

	// 3b. Reusing the one-time bootToken from another unauthenticated client MUST be rejected (403)
	respReplay, err := http.Get(srv.AuthURL())
	if err != nil {
		t.Fatal(err)
	}
	_ = respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on replayed bootToken, got %d", respReplay.StatusCode)
	}

	// 4. Cross-origin POST MUST be blocked (CSRF defense)
	reqCsrf, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"api/keygen", bytes.NewReader([]byte("{}")))
	reqCsrf.Header.Set("Origin", "https://attacker.example")
	resp, err = client.Do(reqCsrf)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", resp.StatusCode)
	}

	// 5. Save a profile with SSH port-based routing enabled
	priv, _, _ := crypto.GenerateKeyPair()
	_, pub, _ := crypto.GenerateKeyPair()
	profile := model.VpnProfile{
		Name: "SSH Over VPN",
		Type: model.VpnTypeVeilTLS,
		VeilTls: &model.VeilTlsConfig{
			ServerHost:       "vpn.example.com",
			ServerPort:       443,
			ServerPublicKey:  pub.String(),
			ClientPrivateKey: priv.String(),
		},
		Routing: func() model.RoutingConfig {
			r := model.DefaultRoutingConfig()
			r.PortRoutingMode = model.PortRoutingOnlySelected
			r.RoutedPorts = []string{"tcp/22"}
			return r
		}(),
	}
	bodyBytes, _ := json.Marshal(profile)
	resp, err = client.Post(srv.BaseURL()+"api/profiles", "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatal(err)
	}
	savedRaw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save profile failed (%d): %s", resp.StatusCode, string(savedRaw))
	}
	var saved model.VpnProfile
	_ = json.Unmarshal(savedRaw, &saved)

	// 6. Export/Download bundle AND VeilTLS URI
	resp, err = client.Get(srv.BaseURL() + "api/export?id=" + saved.ID + "&format=bundle")
	if err != nil {
		t.Fatal(err)
	}
	bundleBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), "ssh-over-vpn.veilvpn.json") {
		t.Fatalf("unexpected export bundle response: status=%d cd=%q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	if !strings.Contains(string(bundleBody), "ONLY_SELECTED_PORTS") || !strings.Contains(string(bundleBody), "tcp/22") {
		t.Fatalf("exported bundle missing port routing config: %s", string(bundleBody))
	}

	resp, err = client.Get(srv.BaseURL() + "api/export?id=" + saved.ID + "&format=uri")
	if err != nil {
		t.Fatal(err)
	}
	uriBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(uriBody), "veiltls://v1/vpn.example.com:443?") {
		t.Fatalf("unexpected export URI: status=%d body=%q", resp.StatusCode, string(uriBody))
	}
}
