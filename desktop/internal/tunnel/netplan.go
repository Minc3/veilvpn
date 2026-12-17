package tunnel

import (
	"fmt"
	"runtime"
	"strings"
	"sync"

	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
)

// osNetMu serializes OS-level route, DNS, and firewall mutations/teardowns across tunnel transitions.
var osNetMu sync.Mutex

type netPlan struct {
	TunName               string
	LocalIP               string
	PrefixLen             int
	MTU                   int
	ServerV4s             []string
	ServerV6s             []string
	ServerProto           uint8  // 6=TCP (VeilTLS), 17=UDP (WireGuard)
	ServerPort            uint16 // VPN server outer transport port (e.g. 443 or 51820)
	OuterSocketBound      bool   // true when outer VPN socket is pinned to physical NIC (IP_UNICAST_IF / fwmark)
	DNSServers            []string
	DNSOverVPN            bool
	DNSSummary            string
	RouteSummary          string
	RawIncludedCIDRs      []routing.IPv4Cidr
	EffectiveCIDRs        []routing.IPv4Cidr
	ExcludedCIDRs         []routing.IPv4Cidr
	IsFullTunnel          bool
	PortRoutingMode       model.PortRoutingMode
	PortRules             []routing.PortRule
	PortRoutingActive     bool
	UseUserspacePortSplit bool
	SplitConfig           PortSplitConfig
	Phys                  physicalNet
}

func buildNetPlan(
	tunName string,
	localIP string,
	prefixLen int,
	mtu int,
	serverDefaultDNS []string,
	serverV4s []string,
	serverV6s []string,
	serverProto uint8,
	serverPort uint16,
	outerSocketBound bool,
	r model.RoutingConfig,
	phys physicalNet,
) (netPlan, error) {
	incCidrs, err := routing.ParseListStrict(r.IncludedCidrs)
	if err != nil {
		return netPlan{}, fmt.Errorf("parse includedCidrs: %w", err)
	}
	excCidrs, err := routing.ParseListStrict(r.ExcludedCidrs)
	if err != nil {
		return netPlan{}, fmt.Errorf("parse excludedCidrs: %w", err)
	}
	portRules, err := routing.ParsePortRules(r.RoutedPorts)
	if err != nil {
		return netPlan{}, fmt.Errorf("parse routedPorts: %w", err)
	}

	portActive := r.PortRoutingMode != model.PortRoutingDisabled && len(portRules) > 0

	// Resolve effective DNS servers
	var dnsServers []string
	dnsOverVPN := true
	var dnsSummary string
	switch r.DnsRoutingMode {
	case model.DnsRoutingBypassVpn:
		dnsOverVPN = false
		dnsSummary = "Bypass VPN (System DNS)"
	case model.DnsRoutingVpnCustom:
		for _, ip := range r.CustomDnsServers {
			if _, ok := routing.ParseIPv4(ip); ok {
				dnsServers = append(dnsServers, ip)
			}
		}
		if len(dnsServers) == 0 {
			dnsServers = []string{"1.1.1.1", "9.9.9.9"}
		}
		dnsSummary = "Custom VPN DNS (" + strings.Join(dnsServers, ", ") + ")"
	default: // VPN_SERVER
		for _, ip := range serverDefaultDNS {
			if _, ok := routing.ParseIPv4(ip); ok && ip != "0.0.0.0" {
				dnsServers = append(dnsServers, ip)
			}
		}
		if len(dnsServers) == 0 {
			dnsServers = []string{"1.1.1.1"}
		}
		dnsSummary = "VPN DNS (" + strings.Join(dnsServers, ", ") + ")"
	}

	// Exclude VPN server IPv4 addresses from effective routes so tunnel transport never loops
	allExcluded := make([]routing.IPv4Cidr, 0, len(excCidrs)+len(serverV4s))
	allExcluded = append(allExcluded, excCidrs...)
	serverU32Set := make(map[uint32]struct{}, len(serverV4s))
	var serverU32 []uint32
	for _, sip := range serverV4s {
		if h, ok := routing.HostCIDR(sip); ok {
			allExcluded = append(allExcluded, h)
			if _, dup := serverU32Set[h.Network]; !dup {
				serverU32Set[h.Network] = struct{}{}
				serverU32 = append(serverU32, h.Network)
			}
		}
	}

	// Build forced DNS host routes when DNS is over VPN — never overwrite a VPN server IP route!
	var forcedDNSHosts []routing.IPv4Cidr
	var vpnDnsU32 []uint32
	if dnsOverVPN {
		for _, ip := range dnsServers {
			if h, ok := routing.HostCIDR(ip); ok {
				if _, isServer := serverU32Set[h.Network]; isServer {
					continue
				}
				forcedDNSHosts = append(forcedDNSHosts, h)
				vpnDnsU32 = append(vpnDnsU32, h.Network)
			}
		}
	}

	var effectiveCIDRs []routing.IPv4Cidr
	var isFullTunnel bool
	var routeSummary string

	if portActive {
		portLabels := make([]string, len(portRules))
		for i, pr := range portRules {
			portLabels[i] = pr.String()
		}
		if r.PortRoutingMode == model.PortRoutingOnlySelected {
			// Only matching destination ports (plus VPN DNS if enabled) go through VPN
			effectiveCIDRs = forcedDNSHosts
			isFullTunnel = false
			routeSummary = "Ports Only: " + strings.Join(portLabels, ", ")
		} else {
			// INCLUDE_WITH_CIDRS: Included CIDRs + matching destination ports
			effectiveCIDRs = routing.ComputeEffectiveRoutes(incCidrs, allExcluded, forcedDNSHosts)
			isFullTunnel = false
			routeSummary = fmt.Sprintf("Split CIDRs + Ports (%s)", strings.Join(portLabels, ", "))
		}
	} else {
		// Check whether user wanted full tunnel (before subtracting server host IP)
		userEff := routing.ComputeEffectiveRoutes(incCidrs, excCidrs, nil)
		isFullTunnel = len(userEff) == 1 && userEff[0].PrefixLen == 0
		if isFullTunnel {
			// We will pin serverV4s explicitly to physical gateway and route 0.0.0.0/1 + 128.0.0.0/1
			effectiveCIDRs = []routing.IPv4Cidr{
				{Network: 0x00000000, PrefixLen: 1},
				{Network: 0x80000000, PrefixLen: 1},
			}
			routeSummary = "Full Tunnel (0.0.0.0/0)"
		} else {
			effectiveCIDRs = routing.ComputeEffectiveRoutes(incCidrs, allExcluded, forcedDNSHosts)
			routeSummary = fmt.Sprintf("Split IP (%d routes)", len(effectiveCIDRs))
		}
	}

	// On Windows, port-based routing uses our pure-Go PortSplitTun (Wintun + gVisor bypass netstack).
	// On Linux, port-based routing uses native kernel nftables/iptables fwmark + policy routing table.
	useUserspacePortSplit := portActive && runtime.GOOS == "windows"

	var splitCfg PortSplitConfig
	if useUserspacePortSplit {
		splitCfg = PortSplitConfig{
			Mode:          r.PortRoutingMode,
			PortRules:     portRules,
			IncludedCIDRs: effectiveCIDRs,
			ExcludedCIDRs: excCidrs,
			ServerIPs:     serverU32,
			ServerProto:   serverProto,
			ServerPort:    serverPort,
			VpnDnsIPs:     vpnDnsU32,
			MTU:           mtu,
		}
	}

	// In ONLY_SELECTED_PORTS mode, IncludedCidrs are inactive and must not alter local subnet exemptions.
	var activeRawIncluded []routing.IPv4Cidr
	if r.PortRoutingMode != model.PortRoutingOnlySelected {
		activeRawIncluded = incCidrs
	}

	return netPlan{
		TunName:               tunName,
		LocalIP:               localIP,
		PrefixLen:             prefixLen,
		MTU:                   mtu,
		ServerV4s:             serverV4s,
		ServerV6s:             serverV6s,
		ServerProto:           serverProto,
		ServerPort:            serverPort,
		OuterSocketBound:      outerSocketBound,
		DNSServers:            dnsServers,
		DNSOverVPN:            dnsOverVPN,
		DNSSummary:            dnsSummary,
		RouteSummary:          routeSummary,
		RawIncludedCIDRs:      activeRawIncluded,
		EffectiveCIDRs:        effectiveCIDRs,
		ExcludedCIDRs:         excCidrs,
		IsFullTunnel:          isFullTunnel,
		PortRoutingMode:       r.PortRoutingMode,
		PortRules:             portRules,
		PortRoutingActive:     portActive,
		UseUserspacePortSplit: useUserspacePortSplit,
		SplitConfig:           splitCfg,
		Phys:                  phys,
	}, nil
}
