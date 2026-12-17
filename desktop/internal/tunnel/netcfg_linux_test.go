//go:build linux

package tunnel

import (
	"strings"
	"testing"

	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
)

func TestBuildNftPortRulesScript(t *testing.T) {
	lanSub, _ := routing.ParseIPv4Cidr("10.1.1.0/24")
	dockerSub, _ := routing.ParseIPv4Cidr("172.17.0.0/16")
	phys := physicalNet{
		GatewayIP:       "10.1.1.1",
		IfaceName:       "eno1",
		LocalIPs:        []string{"10.1.1.3"},
		LocalSubnets:    []routing.IPv4Cidr{lanSub},
		AllLocalSubnets: []routing.IPv4Cidr{lanSub, dockerSub},
	}

	plan, err := buildNetPlan(
		"veilvpn0",
		"10.88.0.2",
		24,
		1360,
		[]string{"10.88.0.1"},
		[]string{"203.0.113.10"},
		nil,
		6,   // VeilTLS TCP
		443, // HTTPS port
		true,
		model.RoutingConfig{
			IncludedCidrs:   []string{"10.0.0.0/8"},
			PortRoutingMode: model.PortRoutingIncludeWithCidrs,
			RoutedPorts:     []string{"tcp/22"},
			DnsRoutingMode:  model.DnsRoutingVpnServer,
		},
		phys,
	)
	if err != nil {
		t.Fatalf("buildNetPlan: %v", err)
	}

	script := buildNftPortRulesScript(plan)

	mustContain := []string{
		"meta mark 0x5646 return",
		"ip daddr 203.0.113.10 tcp dport 443 return",
		"ip daddr 10.1.1.0/24 return",
		"ip daddr 172.17.0.0/16 return",
		"tcp dport 22 meta mark set 0x5645",
		`oifname "veilvpn0" tcp flags & (syn | rst) == syn tcp option maxseg size > 1320 tcp option maxseg size set 1320`,
		`iifname "veilvpn0" tcp flags & (syn | rst) == syn tcp option maxseg size > 1320 tcp option maxseg size set 1320`,
		"type nat hook postrouting priority 90; policy accept;",
		`oifname "veilvpn0" ip saddr != 10.88.0.2 snat to 10.88.0.2`,
	}
	for _, want := range mustContain {
		if !strings.Contains(script, want) {
			t.Fatalf("nft script missing expected rule %q\nfull script:\n%s", want, script)
		}
	}
	if strings.Contains(script, "ip daddr 203.0.113.10 return") {
		t.Fatalf("nft script must NOT blanket-exempt all ports on VPN server IP (blocks SSH to server IP!)\n%s", script)
	}

	// Verify ONLY_SELECTED_PORTS ignores leftover LAN entries in IncludedCidrs so local LAN SSH stays exempt
	planOnlyPorts, err := buildNetPlan(
		"veilvpn0",
		"10.88.0.2",
		24,
		1360,
		[]string{"10.88.0.1"},
		[]string{"203.0.113.10"},
		nil,
		6,
		443,
		true,
		model.RoutingConfig{
			IncludedCidrs:   []string{"10.1.1.0/24"},
			PortRoutingMode: model.PortRoutingOnlySelected,
			RoutedPorts:     []string{"tcp/22"},
			DnsRoutingMode:  model.DnsRoutingVpnServer,
		},
		phys,
	)
	if err != nil {
		t.Fatalf("buildNetPlan ONLY_SELECTED_PORTS: %v", err)
	}
	scriptOnly := buildNftPortRulesScript(planOnlyPorts)
	if !strings.Contains(scriptOnly, "ip daddr 10.1.1.0/24 return") {
		t.Fatalf("ONLY_SELECTED_PORTS must preserve local LAN exemption even when IncludedCidrs has stale LAN CIDR\n%s", scriptOnly)
	}

	v6Script := buildNftV6PortRulesScript(plan)
	for _, want := range []string{
		"ip6 daddr fe80::/10 return",
		"ip6 daddr ff02::/16 return",
		"meta mark 0x5646 return",
		"tcp dport 22 reject with icmpv6 type admin-prohibited",
	} {
		if !strings.Contains(v6Script, want) {
			t.Fatalf("nft IPv6 script missing %q\n%s", want, v6Script)
		}
	}
}

func TestComputeLocalSubnetExemptions(t *testing.T) {
	lanSub, _ := routing.ParseIPv4Cidr("10.1.1.0/24")
	dockerSub, _ := routing.ParseIPv4Cidr("172.17.0.0/16")
	incSuper, _ := routing.ParseListStrict([]string{"10.0.0.0/8"})
	incExact, _ := routing.ParseListStrict([]string{"10.1.1.0/24"})
	incHost, _ := routing.ParseListStrict([]string{"10.0.0.0/8", "10.1.1.50/32"})

	gotSuper := computeLocalSubnetExemptions([]routing.IPv4Cidr{lanSub, dockerSub}, incSuper)
	if len(gotSuper) != 2 || gotSuper[0].String() != "10.1.1.0/24" || gotSuper[1].String() != "172.17.0.0/16" {
		t.Fatalf("broad 10.0.0.0/8 should keep both local LAN & docker0 exempt, got %v", gotSuper)
	}

	gotExact := computeLocalSubnetExemptions([]routing.IPv4Cidr{lanSub}, incExact)
	if len(gotExact) != 0 {
		t.Fatalf("exact 10.1.1.0/24 included should not remain exempt, got %v", gotExact)
	}

	gotHost := computeLocalSubnetExemptions([]routing.IPv4Cidr{lanSub}, incHost)
	routerIP, _ := routing.ParseIPv4("10.1.1.1")
	targetHostIP, _ := routing.ParseIPv4("10.1.1.50")
	routerExempt := false
	hostExempt := false
	for _, c := range gotHost {
		if c.ContainsIP(routerIP) {
			routerExempt = true
		}
		if c.ContainsIP(targetHostIP) {
			hostExempt = true
		}
	}
	if !routerExempt {
		t.Fatalf("10.1.1.1 router should stay exempt when only 10.1.1.50/32 is included; got %v", gotHost)
	}
	if hostExempt {
		t.Fatalf("explicitly included 10.1.1.50/32 must NOT stay exempt; got %v", gotHost)
	}
}
