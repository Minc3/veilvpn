package qr

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Minc3/veilvpn/server/internal/crypto"
)

func TestBuildURIAndTerminalRender(t *testing.T) {
	_, sPub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cPriv, _, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}

	uri, err := BuildURI(&ClientProfileParams{
		Name:           "pixel-9",
		Host:           "vpn.example.com",
		Port:           443,
		ServerPub:      sPub,
		ClientPriv:     cPriv,
		PSK:            psk,
		SPKIPin:        "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		UpgradePath:    DefaultUpgradePath,
		TokenHeader:    DefaultTokenHeader,
		ResponseHeader: DefaultResponseHeader,
		MaxPadding:     DefaultMaxPadding,
	})
	if err != nil {
		t.Fatalf("BuildURI failed: %v", err)
	}

	if !strings.HasPrefix(uri, "veiltls://v1/vpn.example.com:443?") {
		t.Fatalf("unexpected URI prefix: %s", uri)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("url.Parse failed: %v", err)
	}
	q := u.Query()
	if q.Get("pub") != sPub.String() || q.Get("priv") != cPriv.String() || q.Get("psk") != psk.String() {
		t.Fatalf("key query params mismatch")
	}
	// Default values should be omitted to keep QR compact
	if q.Has("path") || q.Has("th") || q.Has("rh") || q.Has("pad") {
		t.Fatalf("expected default params to be omitted, got %s", uri)
	}

	rendered, err := RenderTerminal(uri, false)
	if err != nil {
		t.Fatalf("RenderTerminal failed: %v", err)
	}
	if len(rendered) < 100 || !strings.Contains(rendered, "\x1b[30;47m") {
		t.Fatalf("unexpected terminal QR output")
	}

	plain, err := RenderTerminal(uri, true)
	if err != nil {
		t.Fatalf("RenderTerminal plain failed: %v", err)
	}
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("expected no ANSI escapes in plain UTF-8 mode")
	}
}
