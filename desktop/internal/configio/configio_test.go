package configio

import (
	"testing"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
)

func TestBundleWireGuardAndVeilTlsRoundTrip(t *testing.T) {
	wgPriv, _, _ := crypto.GenerateKeyPair()
	_, wgPub, _ := crypto.GenerateKeyPair()
	vtPriv, _, _ := crypto.GenerateKeyPair()
	_, vtPub, _ := crypto.GenerateKeyPair()
	psk, _ := crypto.GeneratePresharedKey()

	fallback := model.VpnProfile{
		ID:   "orig-fb",
		Name: "Stealth HTTPS",
		Type: model.VpnTypeVeilTLS,
		VeilTls: &model.VeilTlsConfig{
			ServerHost:       "vpn.example.com",
			ServerPort:       443,
			UpgradePath:      "/api/v1/sync",
			TokenHeader:      "X-Veil-Token",
			ResponseHeader:   "X-Veil-Session",
			ServerPublicKey:  vtPub.String(),
			ClientPrivateKey: vtPriv.String(),
			PresharedKey:     psk.String(),
			MaxPadding:       32,
		},
		Routing: func() model.RoutingConfig {
			r := model.DefaultRoutingConfig()
			r.PortRoutingMode = model.PortRoutingOnlySelected
			r.RoutedPorts = []string{"tcp/22", "3389"}
			return r
		}(),
	}

	fbID := fallback.ID
	primary := model.VpnProfile{
		ID:        "orig-primary",
		Name:      "Home WireGuard",
		Type:      model.VpnTypeWireGuard,
		IsDefault: true,
		WireGuard: &model.WireGuardConfig{
			PrivateKey:          wgPriv.String(),
			Addresses:           "10.6.0.2/24",
			DNS:                 "1.1.1.1",
			MTU:                 1380,
			PeerPublicKey:       wgPub.String(),
			PresharedKey:        psk.String(),
			Endpoint:            "wg.example.com:51820",
			PersistentKeepalive: 25,
		},
		Routing: func() model.RoutingConfig {
			r := model.DefaultRoutingConfig()
			r.ExcludedCidrs = []string{"192.168.0.0/16"}
			r.AutoDisableSsids = []string{"HomeWiFi"}
			r.AutoSwitchProfileId = &fbID
			r.AutoSwitchSsids = []string{"CorpWiFi"}
			return r
		}(),
	}

	// Bundle round-trip
	bundleBytes, err := ExportBundleJSON([]model.VpnProfile{primary, fallback})
	if err != nil {
		t.Fatalf("ExportBundleJSON: %v", err)
	}
	imported, err := ParseAnyConfig("ignored", string(bundleBytes))
	if err != nil {
		t.Fatalf("ParseAnyConfig bundle: %v", err)
	}
	if len(imported) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(imported))
	}
	if imported[0].Routing.AutoSwitchProfileId == nil || *imported[0].Routing.AutoSwitchProfileId != imported[1].ID {
		t.Fatalf("autoSwitchProfileId not remapped cleanly: got %v want %s", imported[0].Routing.AutoSwitchProfileId, imported[1].ID)
	}
	if imported[1].Routing.PortRoutingMode != model.PortRoutingOnlySelected {
		t.Fatalf("portRoutingMode lost on round-trip: %s", imported[1].Routing.PortRoutingMode)
	}

	// WireGuard .conf round-trip
	confStr, err := ExportWireGuardConf(primary)
	if err != nil {
		t.Fatalf("ExportWireGuardConf: %v", err)
	}
	wgImported, err := ParseAnyConfig("WG Copy", confStr)
	if err != nil || len(wgImported) != 1 || wgImported[0].WireGuard.Endpoint != "wg.example.com:51820" {
		t.Fatalf("ParseAnyConfig WG conf failed: %v", err)
	}

	// VeilTLS URI round-trip
	uriStr, err := ExportVeilTlsURI(fallback)
	if err != nil {
		t.Fatalf("ExportVeilTlsURI: %v", err)
	}
	vtImported, err := ParseAnyConfig("ignored", uriStr)
	if err != nil || len(vtImported) != 1 || vtImported[0].VeilTls.ServerHost != "vpn.example.com" {
		t.Fatalf("ParseAnyConfig VeilTLS URI failed: %v", err)
	}
}

func TestRejectsWireGuardIniInjectionAndDuplicateBundleIDs(t *testing.T) {
	wgPriv, _, _ := crypto.GenerateKeyPair()
	_, wgPub, _ := crypto.GenerateKeyPair()

	injectedDns := model.VpnProfile{
		Name: "Malicious DNS",
		Type: model.VpnTypeWireGuard,
		WireGuard: &model.WireGuardConfig{
			PrivateKey:    wgPriv.String(),
			Addresses:     "10.0.0.2/32",
			DNS:           "1.1.1.1\nPostUp = id",
			PeerPublicKey: wgPub.String(),
			Endpoint:      "vpn.example.com:51820",
		},
		Routing: model.DefaultRoutingConfig(),
	}
	if _, err := ValidateAndNormalizeProfile(injectedDns); err == nil {
		t.Fatal("expected WireGuard DNS INI injection to be rejected")
	}

	injectedEp := injectedDns
	injectedEp.WireGuard = &model.WireGuardConfig{
		PrivateKey:    wgPriv.String(),
		Addresses:     "10.0.0.2/32",
		DNS:           "1.1.1.1",
		PeerPublicKey: wgPub.String(),
		Endpoint:      "vpn.example.com\nPostUp = id:51820",
	}
	if _, err := ValidateAndNormalizeProfile(injectedEp); err == nil {
		t.Fatal("expected WireGuard Endpoint newline injection to be rejected")
	}

	dupBundle := `{"format":"veilvpn-bundle-v1","version":1,"exportedAt":"2026-01-01T00:00:00Z","profiles":[` +
		`{"id":"same","name":"A","type":"WIREGUARD","wireGuard":{"privateKey":"` + wgPriv.String() + `","addresses":"10.0.0.2/32","dns":"1.1.1.1","mtu":1420,"peerPublicKey":"` + wgPub.String() + `","endpoint":"a.example.com:51820"},"routing":{"includedCidrs":["0.0.0.0/0"]}},` +
		`{"id":"same","name":"B","type":"WIREGUARD","wireGuard":{"privateKey":"` + wgPriv.String() + `","addresses":"10.0.0.3/32","dns":"1.1.1.1","mtu":1420,"peerPublicKey":"` + wgPub.String() + `","endpoint":"b.example.com:51820"},"routing":{"includedCidrs":["0.0.0.0/0"]}}` +
		`]}`
	if _, err := ParseBundleJSON([]byte(dupBundle)); err == nil {
		t.Fatal("expected duplicate profile IDs in bundle to be rejected")
	}
}
