package routing

import (
	"encoding/binary"
	"testing"

	"github.com/Minc3/veilvpn/desktop/internal/model"
)

func TestCidrSubtractionAndCoalesce(t *testing.T) {
	inc, err := ParseListStrict([]string{"0.0.0.0/0"})
	if err != nil {
		t.Fatal(err)
	}
	exc, err := ParseListStrict(LocalLanCIDRs)
	if err != nil {
		t.Fatal(err)
	}
	routes := ComputeEffectiveRoutes(inc, exc, nil)
	if len(routes) == 0 {
		t.Fatal("expected non-empty routes")
	}
	lanIP, _ := ParseIPv4("192.168.1.42")
	pubIP, _ := ParseIPv4("1.1.1.1")
	for _, r := range routes {
		if r.ContainsIP(lanIP) {
			t.Fatalf("LAN IP should be excluded, matched %s", r)
		}
	}
	foundPub := false
	for _, r := range routes {
		if r.ContainsIP(pubIP) {
			foundPub = true
			break
		}
	}
	if !foundPub {
		t.Fatal("public IP 1.1.1.1 should be routed")
	}
}

func TestPortRuleParsingAndPacketInspection(t *testing.T) {
	rules, err := ParsePortRules([]string{"22, tcp/443", "udp/53", "tcp/8000-8080", "TCP/22"})
	if err != nil {
		t.Fatalf("ParsePortRules failed: %v", err)
	}
	if len(rules) != 5 {
		t.Fatalf("expected 5 distinct rules, got %d: %+v", len(rules), rules)
	}
	if !MatchesAnyPortRule(rules, 6, 22) {
		t.Fatal("TCP/22 should match")
	}
	if !MatchesAnyPortRule(rules, 17, 22) {
		t.Fatal("UDP/22 should match bare '22'")
	}
	if !MatchesAnyPortRule(rules, 6, 8042) {
		t.Fatal("TCP/8042 should match tcp/8000-8080")
	}
	if MatchesAnyPortRule(rules, 17, 8042) {
		t.Fatal("UDP/8042 should NOT match tcp/8000-8080")
	}
	if MatchesAnyPortRule(rules, 6, 53) {
		t.Fatal("TCP/53 should NOT match udp/53")
	}

	// Build minimal IPv4 TCP packet to 8.8.8.8:22
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 6 // TCP
	copy(pkt[16:20], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(pkt[22:24], 22)

	dstIP, proto, dstPort, hasPort, ok := InspectIPv4Packet(pkt)
	if !ok || !hasPort || proto != 6 || dstPort != 22 || dstIP != 0x08080808 {
		t.Fatalf("unexpected inspect result: ip=%x proto=%d port=%d has=%v ok=%v", dstIP, proto, dstPort, hasPort, ok)
	}

	// Invalid rules must be rejected
	for _, bad := range []string{"0", "65536", "tcp/8080-8000", "icmp/22", "abc"} {
		if _, err := ParsePortRules([]string{bad}); err == nil {
			t.Fatalf("expected error for invalid rule %q", bad)
		}
	}
}

func TestFullRouteOverrideDetection(t *testing.T) {
	full := model.DefaultRoutingConfig()
	if !IsAlreadyFullRoute(full) {
		t.Fatal("default routing should be full route")
	}
	portOnly := model.DefaultRoutingConfig()
	portOnly.PortRoutingMode = model.PortRoutingOnlySelected
	portOnly.RoutedPorts = []string{"tcp/22"}
	if IsAlreadyFullRoute(portOnly) {
		t.Fatal("port-only mode must NOT be treated as full route")
	}
	overridden := ApplyFullRouteOverride(portOnly, true)
	if overridden.PortRoutingMode != model.PortRoutingDisabled || !IsAlreadyFullRoute(overridden) {
		t.Fatal("full route override should temporarily disable port restriction and route 0.0.0.0/0")
	}
}
