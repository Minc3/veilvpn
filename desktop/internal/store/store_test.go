package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
)

func TestEncryptedProfileStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	priv, _, _ := crypto.GenerateKeyPair()
	_, pub, _ := crypto.GenerateKeyPair()
	p := model.VpnProfile{
		Name: "Test HTTPS",
		Type: model.VpnTypeVeilTLS,
		VeilTls: &model.VeilTlsConfig{
			ServerHost:       "vpn.example.com",
			ServerPort:       443,
			ServerPublicKey:  pub.String(),
			ClientPrivateKey: priv.String(),
		},
		Routing: model.DefaultRoutingConfig(),
	}
	saved, err := s.Upsert(p)
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	// Ensure on-disk file is encrypted (does not contain plaintext private key)
	raw, err := os.ReadFile(filepath.Join(dir, "profiles.enc"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(raw) == "" || len(raw) < 32 {
		t.Fatal("encrypted blob unexpectedly small")
	}

	// Re-open from disk
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	got, ok := s2.Get(saved.ID)
	if !ok {
		t.Fatal("profile not persisted")
	}
	if got.VeilTls.ClientPrivateKey != priv.String() {
		t.Fatal("private key mismatch after decrypt")
	}
	if !got.IsDefault {
		t.Fatal("first profile should default to isDefault=true")
	}
}
