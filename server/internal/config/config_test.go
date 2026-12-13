package config

import (
	"fmt"
	"testing"

	"github.com/Minc3/veilvpn/server/internal/crypto"
)

func TestConfigValidation(t *testing.T) {
	sPriv, _, _ := crypto.GenerateKeyPair()
	_, cPub, _ := crypto.GenerateKeyPair()

	validYAML := fmt.Sprintf(`
tls:
  cert_file: "/etc/veiltls/certs/fullchain.pem"
  key_file: "/etc/veiltls/certs/privkey.pem"
protocol:
  server_private_key: %q
peers:
  - name: "phone"
    public_key: %q
    assigned_ip: "10.88.0.2"
`, sPriv.String(), cPub.String())

	parsed, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid config to parse, got %v", err)
	}
	if parsed.Raw.ListenAddr != ":443" {
		t.Fatalf("expected default listen addr :443, got %q", parsed.Raw.ListenAddr)
	}
	if len(parsed.BlockedCIDRs) == 0 {
		t.Fatalf("expected default blocked egress CIDRs")
	}

	// Reject peer assigned server IP
	badIP := fmt.Sprintf(`
tls:
  cert_file: "/a"
  key_file: "/b"
protocol:
  server_private_key: %q
peers:
  - name: "phone"
    public_key: %q
    assigned_ip: "10.88.0.1"
`, sPriv.String(), cPub.String())
	if _, err := Parse([]byte(badIP)); err == nil {
		t.Fatal("expected error when peer assigned server IP")
	}

	// Reject unknown YAML fields (prevents silent security typos)
	typoYAML := validYAML + "\nunknown_security_flag: true\n"
	if _, err := Parse([]byte(typoYAML)); err == nil {
		t.Fatal("expected error on unknown yaml field")
	}

	// Explicit max_padding: 0 must be preserved (not overwritten to default 48)
	zeroPadYAML := fmt.Sprintf(`
tls:
  cert_file: "/etc/veiltls/certs/fullchain.pem"
  key_file: "/etc/veiltls/certs/privkey.pem"
protocol:
  server_private_key: %q
  max_padding: 0
peers:
  - name: "phone"
    public_key: %q
    assigned_ip: "10.88.0.2"
`, sPriv.String(), cPub.String())
	zeroParsed, err := Parse([]byte(zeroPadYAML))
	if err != nil {
		t.Fatalf("zero max_padding config failed: %v", err)
	}
	if zeroParsed.MaxPadding != 0 {
		t.Fatalf("expected MaxPadding == 0, got %d", zeroParsed.MaxPadding)
	}

	// AllowEmptyPeers works for provisioning bootstrap, rejected for serving
	noPeersYAML := fmt.Sprintf(`
tls:
  cert_file: "/etc/veiltls/certs/fullchain.pem"
  key_file: "/etc/veiltls/certs/privkey.pem"
protocol:
  server_private_key: %q
`, sPriv.String())
	if _, err := Parse([]byte(noPeersYAML)); err == nil {
		t.Fatal("expected Parse() to reject empty peers for serving")
	}
	if _, err := ParseWithOptions([]byte(noPeersYAML), LoadOptions{AllowEmptyPeers: true}); err != nil {
		t.Fatalf("expected ParseWithOptions(AllowEmptyPeers) to succeed, got %v", err)
	}
}
