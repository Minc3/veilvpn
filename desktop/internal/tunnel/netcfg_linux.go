//go:build linux

package tunnel

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	linuxPortRouteTable   = "51822"
	linuxPortFwMark       = "0x5645"
	linuxBypassRouteTable = "51823"
	linuxBypassFwMark     = "0x5646"
	linuxBypassFwMarkNum  = 0x5646
	linuxNftTable         = "veilvpn_ports"
	linuxNftV6Table       = "veilvpn_ports_v6"
	linuxIptChain         = "VEILVPN_PORTS"
	linuxIptV6Chain       = "VEILVPN_PORTS_V6"
	linuxIptNatChain      = "VEILVPN_NAT"
	linuxIptMssChain      = "VEILVPN_MSS"
	linuxIptMssInChain    = "VEILVPN_MSS_IN"
)

type physicalNet struct {
	GatewayIP       string
	IfaceName       string
	LocalIPs        []string
	LocalSubnets    []routing.IPv4Cidr
	AllLocalSubnets []routing.IPv4Cidr
}

func (p physicalNet) isOnLinkIPv4(ipStr string) bool {
	ipU32, ok := routing.ParseIPv4(ipStr)
	if !ok {
		return false
	}
	for _, sub := range p.LocalSubnets {
		if sub.ContainsIP(ipU32) {
			return true
		}
	}
	return false
}

func (p physicalNet) dialControl() DialControlFunc {
	iface := p.IfaceName
	return func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			// Mark the VPN client's own outer transport socket with linuxBypassFwMarkNum so
			// policy routing & nftables/iptables NEVER mark or loop outer VPN traffic — even when
			// port-based routing routes other ports (e.g. SSH TCP/22) to the same server IP!
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, linuxBypassFwMarkNum)
			if iface != "" {
				_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}
		})
	}
}

func (p physicalNet) localTCPAddr() net.Addr { return nil }
func (p physicalNet) localUDPAddr() net.Addr { return nil }
func (p physicalNet) isSocketBound() bool    { return p.IfaceName != "" }

func linuxWireGuardFwMark() uint32 { return linuxBypassFwMarkNum }

func bindWireGuardToPhysical(_ conn.Bind, _ physicalNet, _ bool) bool {
	// WireGuard on Linux sets SO_MARK via UAPI fwmark=linuxBypassFwMarkNum.
	return true
}

// IsPrivileged returns true when running as root OR with effective CAP_NET_ADMIN.
func IsPrivileged() bool {
	if os.Geteuid() == 0 {
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if val, ok := strings.CutPrefix(line, "CapEff:"); ok {
			hexVal := strings.TrimSpace(val)
			caps, err := strconv.ParseUint(hexVal, 16, 64)
			if err == nil && (caps&(1<<12)) != 0 { // CAP_NET_ADMIN == 12
				return true
			}
		}
	}
	return false
}

func createPlatformTUN(preferredName string, mtu int) (tun.Device, string, error) {
	if !IsPrivileged() {
		return nil, "", errors.New("root or CAP_NET_ADMIN privilege is required on Linux (run via Ubuntu Applications menu or 'sudo veilvpn')")
	}
	dev, err := tun.CreateTUN(preferredName, mtu)
	if err != nil {
		return nil, "", fmt.Errorf("create /dev/net/tun (%s): %w", preferredName, err)
	}
	realName, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, "", err
	}
	return dev, realName, nil
}

func detectPhysicalNet() (physicalNet, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return physicalNet{}, fmt.Errorf("ip route show default: %w", err)
	}
	var phys physicalNet
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var gw, dev string
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && gw == "" {
				gw = fields[i+1]
			}
			if fields[i] == "dev" && dev == "" {
				dev = fields[i+1]
			}
		}
		if dev == "" || strings.HasPrefix(strings.ToLower(dev), "veil") {
			continue
		}
		phys.GatewayIP = gw
		phys.IfaceName = dev
		break
	}
	if phys.IfaceName == "" {
		return physicalNet{}, errors.New("no active IPv4 default network interface found")
	}
	phys.LocalIPs, phys.LocalSubnets = readInterfaceIPv4s(phys.IfaceName)
	phys.AllLocalSubnets = readAllLocalIPv4Subnets()
	if len(phys.AllLocalSubnets) == 0 {
		phys.AllLocalSubnets = phys.LocalSubnets
	}
	return phys, nil
}

type pinnedLinuxRoute struct {
	cidr   string
	onLink bool
}

type osNetConfig struct {
	closeOnce          sync.Once
	tunName            string
	phys               physicalNet
	addedBypassTable   bool
	addedServerRoutes  []pinnedLinuxRoute
	addedVpnRoutes     []string
	addedIPv6Sinkhole  bool
	addedPolicyRouting bool
	nftApplied         bool
	nftV6Applied       bool
	iptablesDirty      bool
	usedResolvectl     bool
	resolvConfBackup   []byte
	resolvConfSymlink  string
	resolvConfModified bool
}

func applyOSNetworkConfig(plan netPlan, _ tun.Device) (*osNetConfig, error) {
	osNetMu.Lock()
	defer osNetMu.Unlock()

	nc := &osNetConfig{
		tunName: plan.TunName,
		phys:    plan.Phys,
	}

	cleanupOnErr := func(err error) (*osNetConfig, error) {
		nc.closeLocked()
		return nil, err
	}

	// 1. Configure TUN IP address, MTU, and bring link up
	if err := runCmd("ip", "link", "set", "dev", plan.TunName, "mtu", strconv.Itoa(plan.MTU), "up"); err != nil {
		return cleanupOnErr(fmt.Errorf("bring up TUN %s: %w", plan.TunName, err))
	}
	addrCIDR := fmt.Sprintf("%s/%d", plan.LocalIP, plan.PrefixLen)
	if err := runCmd("ip", "-4", "addr", "replace", addrCIDR, "dev", plan.TunName); err != nil {
		return cleanupOnErr(fmt.Errorf("assign TUN IP %s: %w", addrCIDR, err))
	}

	// 2. Install dedicated bypass policy routing table (fwmark 0x5646 -> table 51823, pref 90)
	//    so VeilVPN's own outer VeilTLS/WireGuard transport ALWAYS exits via the physical NIC.
	nc.addedBypassTable = true
	_ = runCmd("ip", "-4", "route", "flush", "table", linuxBypassRouteTable)
	defBypassArgs := []string{"-4", "route", "replace", "default"}
	if plan.Phys.GatewayIP != "" {
		defBypassArgs = append(defBypassArgs, "via", plan.Phys.GatewayIP)
	}
	defBypassArgs = append(defBypassArgs, "dev", plan.Phys.IfaceName, "table", linuxBypassRouteTable)
	if err := runCmd("ip", defBypassArgs...); err != nil {
		return cleanupOnErr(fmt.Errorf("add bypass default route: %w", err))
	}
	for _, sip := range plan.ServerV4s {
		onLink := plan.Phys.isOnLinkIPv4(sip)
		bArgs := []string{"-4", "route", "replace", sip + "/32"}
		if !onLink && plan.Phys.GatewayIP != "" {
			bArgs = append(bArgs, "via", plan.Phys.GatewayIP)
		}
		bArgs = append(bArgs, "dev", plan.Phys.IfaceName, "table", linuxBypassRouteTable)
		_ = runCmd("ip", bArgs...)
	}
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxBypassFwMark+"/0xffffffff", "lookup", linuxBypassRouteTable)
	if err := runCmd("ip", "-4", "rule", "add", "fwmark", linuxBypassFwMark+"/0xffffffff", "lookup", linuxBypassRouteTable, "pref", "90"); err != nil {
		return cleanupOnErr(fmt.Errorf("add bypass ip rule: %w", err))
	}

	// 3. Pin VPN server IPv4 addresses in main via physical interface so strict rp_filter=1 on
	//    the physical NIC always accepts incoming VeilTLS/WireGuard replies.
	//    (In port-routing mode, ip rule pref 100 fwmark 0x5645 runs BEFORE main pref 32766, so
	//    SSH tcp/22 to the VPN server IP STILL routes cleanly over the VPN!)
	for _, sip := range plan.ServerV4s {
		onLink := plan.Phys.isOnLinkIPv4(sip)
		args := []string{"-4", "route", "replace", sip + "/32"}
		if !onLink && plan.Phys.GatewayIP != "" {
			args = append(args, "via", plan.Phys.GatewayIP)
		}
		args = append(args, "dev", plan.Phys.IfaceName)
		if err := runCmd("ip", args...); err != nil {
			return cleanupOnErr(fmt.Errorf("pin server route %s: %w", sip, err))
		}
		nc.addedServerRoutes = append(nc.addedServerRoutes, pinnedLinuxRoute{cidr: sip + "/32", onLink: onLink})
	}

	// 4. Install effective VPN routes with explicit `src <plan.LocalIP>` so Linux always picks
	//    the TUN's assigned IPv4 source address (preventing source-IP mismatch drops).
	for _, c := range plan.EffectiveCIDRs {
		cidr := c.String()
		if err := runCmd("ip", "-4", "route", "replace", cidr, "dev", plan.TunName, "src", plan.LocalIP); err != nil {
			return cleanupOnErr(fmt.Errorf("add VPN route %s: %w", cidr, err))
		}
		nc.addedVpnRoutes = append(nc.addedVpnRoutes, cidr)
	}

	// 5. Full-tunnel IPv6 leak sinkhole (when server is IPv4-only and full tunnel is active)
	if plan.IsFullTunnel && len(plan.ServerV6s) == 0 {
		_ = runCmd("ip", "-6", "route", "replace", "blackhole", "::/1")
		_ = runCmd("ip", "-6", "route", "replace", "blackhole", "8000::/1")
		nc.addedIPv6Sinkhole = true
	}

	// 6. Kernel policy-based Port Routing (fwmark + routing table + bidirectional TCP MSS clamp + SNAT)
	if plan.PortRoutingActive {
		if err := nc.installLinuxPortRouting(plan); err != nil {
			return cleanupOnErr(fmt.Errorf("configure Linux port-based routing: %w", err))
		}
	} else {
		// Defensively purge any stale port-routing rules left behind by an unclean crash
		// so non-port-routing connections can never be hijacked or SNATed to an old TUN IP.
		cleanupStaleLinuxPortRouting()
	}

	// 7. Configure DNS (systemd-resolved resolvectl on Ubuntu, fallback to /etc/resolv.conf)
	if plan.DNSOverVPN && len(plan.DNSServers) > 0 {
		if err := nc.applyLinuxDNS(plan); err != nil {
			return cleanupOnErr(fmt.Errorf("configure DNS: %w", err))
		}
	}

	return nc, nil
}

func (nc *osNetConfig) installLinuxPortRouting(plan netPlan) error {
	// Loose rp_filter ONLY on the TUN interface (never weaken conf/all/rp_filter globally!).
	// On Linux effective rp_filter is max(all, dev), so setting dev=2 is sufficient.
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+plan.TunName+"/rp_filter", []byte("2\n"), 0o644)

	nc.addedPolicyRouting = true
	if err := runCmd("ip", "-4", "route", "replace", "default", "dev", plan.TunName, "src", plan.LocalIP, "table", linuxPortRouteTable); err != nil {
		return fmt.Errorf("add policy route table: %w", err)
	}
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable)
	if err := runCmd("ip", "-4", "rule", "add", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable, "pref", "100"); err != nil {
		return fmt.Errorf("add ip rule: %w", err)
	}

	// Prefer nftables (standard on Ubuntu 20.04+), fallback to iptables
	var nftErr error
	if _, err := exec.LookPath("nft"); err == nil {
		if err := nc.applyNftPortRules(plan); err == nil {
			return nil
		} else {
			nftErr = err
			log.Printf("[veilvpn] nftables port-routing setup failed (%v); falling back to iptables", err)
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		if err := nc.applyIptablesPortRules(plan); err != nil {
			if nftErr != nil {
				return fmt.Errorf("nft failed (%v) and iptables failed (%w)", nftErr, err)
			}
			return err
		}
		return nil
	}
	if nftErr != nil {
		return nftErr
	}
	return errors.New("neither nft nor iptables found; install nftables or iptables for port-based routing on Linux")
}

func cleanupStaleLinuxPortRouting() {
	_ = runCmd("nft", "delete", "table", "ip", linuxNftTable)
	_ = runCmd("nft", "delete", "table", "ip6", linuxNftV6Table)
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable)
	_ = runCmd("ip", "-4", "route", "flush", "table", linuxPortRouteTable)
	_ = runCmd("iptables", "-t", "mangle", "-D", "OUTPUT", "-j", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-D", "POSTROUTING", "-j", linuxIptMssChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptMssChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptMssChain)
	_ = runCmd("iptables", "-t", "mangle", "-D", "INPUT", "-j", linuxIptMssInChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptMssInChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptMssInChain)
	_ = runCmd("iptables", "-t", "nat", "-D", "POSTROUTING", "-j", linuxIptNatChain)
	_ = runCmd("iptables", "-t", "nat", "-F", linuxIptNatChain)
	_ = runCmd("iptables", "-t", "nat", "-X", linuxIptNatChain)
	_ = runCmd("ip6tables", "-t", "filter", "-D", "OUTPUT", "-j", linuxIptV6Chain)
	_ = runCmd("ip6tables", "-t", "filter", "-F", linuxIptV6Chain)
	_ = runCmd("ip6tables", "-t", "filter", "-X", linuxIptV6Chain)
}

// computeLocalSubnetExemptions returns the exact set of directly-connected local LAN / bridge
// CIDRs that should remain local during port-based routing, subtracting ONLY any IncludedCIDRs
// that are same-or-more-specific than each local subnet (so including 10.0.0.0/8 keeps 10.1.1.0/24
// local, and including a single host 10.1.1.50/32 only routes that host without hijacking the rest of the LAN).
func computeLocalSubnetExemptions(localSubnets, rawIncluded []routing.IPv4Cidr) []routing.IPv4Cidr {
	var out []routing.IPv4Cidr
	for _, localSub := range routing.Coalesce(localSubnets) {
		if localSub.PrefixLen <= 0 || localSub.PrefixLen > 32 {
			continue
		}
		var moreSpecific []routing.IPv4Cidr
		for _, inc := range rawIncluded {
			if inc.PrefixLen >= localSub.PrefixLen && localSub.Contains(inc) {
				moreSpecific = append(moreSpecific, inc)
			}
		}
		rem := routing.ComputeEffectiveRoutes([]routing.IPv4Cidr{localSub}, moreSpecific, nil)
		out = append(out, rem...)
	}
	return routing.Coalesce(out)
}

func computeClampedMSS(mtu int) int {
	mss := mtu - 40
	if mss < 536 {
		mss = 536
	}
	if mss > 1460 {
		mss = 1460
	}
	return mss
}

func buildNftPortRulesScript(plan netPlan) string {
	mss := computeClampedMSS(plan.MTU)
	var script strings.Builder
	fmt.Fprintf(&script, "table ip %s {\n", linuxNftTable)
	script.WriteString("  chain output {\n")
	script.WriteString("    type route hook output priority -150; policy accept;\n")
	script.WriteString("    oifname \"lo\" return\n")
	script.WriteString("    ip daddr 127.0.0.0/8 return\n")
	fmt.Fprintf(&script, "    meta mark %s return\n", linuxBypassFwMark)
	// Exempt ONLY the VPN client's outer transport port on the server IP, NOT all ports,
	// so SSH (tcp/22) to the VPN server's IP routes cleanly through the VPN!
	for _, sip := range plan.ServerV4s {
		switch {
		case plan.ServerProto == 6 && plan.ServerPort > 0:
			fmt.Fprintf(&script, "    ip daddr %s tcp dport %d return\n", sip, plan.ServerPort)
		case plan.ServerProto == 17 && plan.ServerPort > 0:
			fmt.Fprintf(&script, "    ip daddr %s udp dport %d return\n", sip, plan.ServerPort)
		default:
			fmt.Fprintf(&script, "    ip daddr %s return\n", sip)
		}
	}
	// Preserve directly connected local LAN / secondary NIC / Docker bridge subnets
	// (subtracting only same-or-more-specific IncludedCIDRs).
	localSubs := plan.Phys.AllLocalSubnets
	if len(localSubs) == 0 {
		localSubs = plan.Phys.LocalSubnets
	}
	for _, sub := range computeLocalSubnetExemptions(localSubs, plan.RawIncludedCIDRs) {
		fmt.Fprintf(&script, "    ip daddr %s return\n", sub.String())
	}
	for _, exc := range plan.ExcludedCIDRs {
		fmt.Fprintf(&script, "    ip daddr %s return\n", exc.String())
	}
	for _, pr := range plan.PortRules {
		portExpr := strconv.Itoa(int(pr.StartPort))
		if pr.EndPort != pr.StartPort {
			portExpr = fmt.Sprintf("%d-%d", pr.StartPort, pr.EndPort)
		}
		if pr.Proto == routing.ProtoTCP || pr.Proto == routing.ProtoBoth {
			fmt.Fprintf(&script, "    tcp dport %s meta mark set %s\n", portExpr, linuxPortFwMark)
		}
		if pr.Proto == routing.ProtoUDP || pr.Proto == routing.ProtoBoth {
			fmt.Fprintf(&script, "    udp dport %s meta mark set %s\n", portExpr, linuxPortFwMark)
		}
	}
	script.WriteString("  }\n")
	// Clamp TCP SYN MSS in BOTH directions on the TUN interface:
	// - postrouting_mss (oifname): clamps outbound SYN so remote->client segments fit tunnel MTU.
	// - input_mss (iifname): clamps inbound SYN-ACK so local Linux TCP (whose sk_dst_cache still
	//   points to the 1500-MTU physical NIC before fwmark rerouting) caps tp->mss_cache to tunnel MTU,
	//   preventing >MTU OpenSSH post-quantum KEXINIT / scp / git push packets from dropping or fragmenting!
	script.WriteString("  chain postrouting_mss {\n")
	script.WriteString("    type filter hook postrouting priority -150; policy accept;\n")
	fmt.Fprintf(&script, "    oifname %q tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", plan.TunName, mss, mss)
	script.WriteString("  }\n")
	script.WriteString("  chain input_mss {\n")
	script.WriteString("    type filter hook input priority -150; policy accept;\n")
	fmt.Fprintf(&script, "    iifname %q tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", plan.TunName, mss, mss)
	script.WriteString("  }\n")
	// Run SNAT at priority 90 (strictly BEFORE Docker/UFW iptables-nft srcnat at priority 100)
	// and rewrite ANY packet leaving the TUN whose source IP != assigned TUN IP.
	script.WriteString("  chain postrouting {\n")
	script.WriteString("    type nat hook postrouting priority 90; policy accept;\n")
	fmt.Fprintf(&script, "    oifname %q ip saddr != %s snat to %s\n", plan.TunName, plan.LocalIP, plan.LocalIP)
	script.WriteString("  }\n")
	script.WriteString("}\n")
	return script.String()
}

func buildNftV6PortRulesScript(plan netPlan) string {
	var v6 strings.Builder
	fmt.Fprintf(&v6, "table ip6 %s {\n", linuxNftV6Table)
	v6.WriteString("  chain output {\n")
	v6.WriteString("    type filter hook output priority filter; policy accept;\n")
	v6.WriteString("    oifname \"lo\" return\n")
	v6.WriteString("    ip6 daddr ::1 return\n")
	v6.WriteString("    ip6 daddr fe80::/10 return\n")
	v6.WriteString("    ip6 daddr ff02::/16 return\n")
	fmt.Fprintf(&v6, "    meta mark %s return\n", linuxBypassFwMark)
	for _, pr := range plan.PortRules {
		portExpr := strconv.Itoa(int(pr.StartPort))
		if pr.EndPort != pr.StartPort {
			portExpr = fmt.Sprintf("%d-%d", pr.StartPort, pr.EndPort)
		}
		if pr.Proto == routing.ProtoTCP || pr.Proto == routing.ProtoBoth {
			fmt.Fprintf(&v6, "    tcp dport %s reject with icmpv6 type admin-prohibited\n", portExpr)
		}
		if pr.Proto == routing.ProtoUDP || pr.Proto == routing.ProtoBoth {
			fmt.Fprintf(&v6, "    udp dport %s reject with icmpv6 type admin-prohibited\n", portExpr)
		}
	}
	v6.WriteString("  }\n}\n")
	return v6.String()
}

func (nc *osNetConfig) applyNftPortRules(plan netPlan) error {
	_ = runCmd("nft", "delete", "table", "ip", linuxNftTable)
	_ = runCmd("nft", "delete", "table", "ip6", linuxNftV6Table)
	// Purge any leftover iptables fallback chains from an earlier crashed session so they cannot coexist with nft.
	if runCmd("iptables", "-t", "mangle", "-S", linuxIptChain) == nil || runCmd("iptables", "-t", "nat", "-S", linuxIptNatChain) == nil {
		nc.cleanupIptablesPortRules()
	}

	script := buildNftPortRulesScript(plan)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	nc.nftApplied = true

	// Prevent silent IPv6 bypass for routed ports on dual-stack hosts: rejecting outbound IPv6 on those
	// ports makes SSH/browsers immediately fall back via Happy Eyeballs to IPv4 over the VPN!
	if len(plan.ServerV6s) == 0 {
		cmd6 := exec.Command("nft", "-f", "-")
		cmd6.Stdin = strings.NewReader(buildNftV6PortRulesScript(plan))
		if out6, err := cmd6.CombinedOutput(); err == nil {
			nc.nftV6Applied = true
		} else {
			log.Printf("[veilvpn] nftables IPv6 port-guard apply failed: %v (%s)", err, strings.TrimSpace(string(out6)))
		}
	}
	return nil
}

func (nc *osNetConfig) applyIptablesPortRules(plan netPlan) error {
	nc.cleanupIptablesPortRules()
	nc.iptablesDirty = true
	mssVal := computeClampedMSS(plan.MTU)
	mss := strconv.Itoa(mssVal)
	mssMatch := fmt.Sprintf("%d:65535", mssVal+1)

	if err := runCmd("iptables", "-t", "mangle", "-N", linuxIptChain); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-o", "lo", "-j", "RETURN"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", "127.0.0.0/8", "-j", "RETURN"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-m", "mark", "--mark", linuxBypassFwMark, "-j", "RETURN"); err != nil {
		return err
	}
	for _, sip := range plan.ServerV4s {
		var sErr error
		switch {
		case plan.ServerProto == 6 && plan.ServerPort > 0:
			sErr = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", sip+"/32", "-p", "tcp", "--dport", strconv.Itoa(int(plan.ServerPort)), "-j", "RETURN")
		case plan.ServerProto == 17 && plan.ServerPort > 0:
			sErr = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", sip+"/32", "-p", "udp", "--dport", strconv.Itoa(int(plan.ServerPort)), "-j", "RETURN")
		default:
			sErr = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", sip+"/32", "-j", "RETURN")
		}
		if sErr != nil {
			return fmt.Errorf("exempt VPN server transport in iptables: %w", sErr)
		}
	}
	localSubs := plan.Phys.AllLocalSubnets
	if len(localSubs) == 0 {
		localSubs = plan.Phys.LocalSubnets
	}
	for _, sub := range computeLocalSubnetExemptions(localSubs, plan.RawIncludedCIDRs) {
		_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", sub.String(), "-j", "RETURN")
	}
	for _, exc := range plan.ExcludedCIDRs {
		_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", exc.String(), "-j", "RETURN")
	}
	for _, pr := range plan.PortRules {
		portArg := strconv.Itoa(int(pr.StartPort))
		if pr.EndPort != pr.StartPort {
			portArg = fmt.Sprintf("%d:%d", pr.StartPort, pr.EndPort)
		}
		if pr.Proto == routing.ProtoTCP || pr.Proto == routing.ProtoBoth {
			if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-p", "tcp", "--dport", portArg, "-j", "MARK", "--set-mark", linuxPortFwMark); err != nil {
				return err
			}
		}
		if pr.Proto == routing.ProtoUDP || pr.Proto == routing.ProtoBoth {
			if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-p", "udp", "--dport", portArg, "-j", "MARK", "--set-mark", linuxPortFwMark); err != nil {
				return err
			}
		}
	}
	if err := runCmd("iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", linuxIptChain); err != nil {
		return err
	}

	// Clamp TCP SYN MSS on TUN egress AND inbound SYN-ACK on TUN ingress (only lowering, never raising!)
	if err := runCmd("iptables", "-t", "mangle", "-N", linuxIptMssChain); err == nil {
		_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptMssChain, "-o", plan.TunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", mssMatch, "-j", "TCPMSS", "--set-mss", mss)
		_ = runCmd("iptables", "-t", "mangle", "-I", "POSTROUTING", "1", "-j", linuxIptMssChain)
	}
	if err := runCmd("iptables", "-t", "mangle", "-N", linuxIptMssInChain); err == nil {
		_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptMssInChain, "-i", plan.TunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", mssMatch, "-j", "TCPMSS", "--set-mss", mss)
		_ = runCmd("iptables", "-t", "mangle", "-I", "INPUT", "1", "-j", linuxIptMssInChain)
	}

	// Insert dedicated SNAT chain at position 1 of POSTROUTING (strictly before Docker rules)
	if err := runCmd("iptables", "-t", "nat", "-N", linuxIptNatChain); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", linuxIptNatChain, "-o", plan.TunName, "!", "-s", plan.LocalIP, "-j", "SNAT", "--to-source", plan.LocalIP); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", linuxIptNatChain); err != nil {
		return err
	}

	// Mirror IPv6 port-bypass rejection when ip6tables is available on dual-stack hosts
	if len(plan.ServerV6s) == 0 {
		if _, err := exec.LookPath("ip6tables"); err == nil {
			if runCmd("ip6tables", "-t", "filter", "-N", linuxIptV6Chain) == nil {
				_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-o", "lo", "-j", "RETURN")
				_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-d", "::1/128", "-j", "RETURN")
				_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-d", "fe80::/10", "-j", "RETURN")
				_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-d", "ff02::/16", "-j", "RETURN")
				_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-m", "mark", "--mark", linuxBypassFwMark, "-j", "RETURN")
				for _, pr := range plan.PortRules {
					portArg := strconv.Itoa(int(pr.StartPort))
					if pr.EndPort != pr.StartPort {
						portArg = fmt.Sprintf("%d:%d", pr.StartPort, pr.EndPort)
					}
					if pr.Proto == routing.ProtoTCP || pr.Proto == routing.ProtoBoth {
						_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-p", "tcp", "--dport", portArg, "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited")
					}
					if pr.Proto == routing.ProtoUDP || pr.Proto == routing.ProtoBoth {
						_ = runCmd("ip6tables", "-t", "filter", "-A", linuxIptV6Chain, "-p", "udp", "--dport", portArg, "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited")
					}
				}
				_ = runCmd("ip6tables", "-t", "filter", "-I", "OUTPUT", "1", "-j", linuxIptV6Chain)
			}
		}
	}
	return nil
}

func (nc *osNetConfig) cleanupIptablesPortRules() {
	_ = runCmd("iptables", "-t", "mangle", "-D", "OUTPUT", "-j", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptChain)

	_ = runCmd("iptables", "-t", "mangle", "-D", "POSTROUTING", "-j", linuxIptMssChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptMssChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptMssChain)

	_ = runCmd("iptables", "-t", "mangle", "-D", "INPUT", "-j", linuxIptMssInChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptMssInChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptMssInChain)

	_ = runCmd("iptables", "-t", "nat", "-D", "POSTROUTING", "-j", linuxIptNatChain)
	_ = runCmd("iptables", "-t", "nat", "-F", linuxIptNatChain)
	_ = runCmd("iptables", "-t", "nat", "-X", linuxIptNatChain)

	_ = runCmd("ip6tables", "-t", "filter", "-D", "OUTPUT", "-j", linuxIptV6Chain)
	_ = runCmd("ip6tables", "-t", "filter", "-F", linuxIptV6Chain)
	_ = runCmd("ip6tables", "-t", "filter", "-X", linuxIptV6Chain)
}

func (nc *osNetConfig) applyLinuxDNS(plan netPlan) error {
	if _, err := exec.LookPath("resolvectl"); err == nil {
		args := append([]string{"dns", plan.TunName}, plan.DNSServers...)
		if err := runCmd("resolvectl", args...); err == nil {
			// Always route all DNS queries over the TUN whenever DNSOverVPN is enabled
			// (including split-tunnel & port-based routing modes so DNS never leaks!).
			if err2 := runCmd("resolvectl", "domain", plan.TunName, "~."); err2 == nil {
				if err3 := runCmd("resolvectl", "default-route", plan.TunName, "yes"); err3 == nil {
					nc.usedResolvectl = true
					return nil
				}
			}
			_ = runCmd("resolvectl", "revert", plan.TunName)
		}
	}

	// Fallback: preserve symlink target or file contents before replacing /etc/resolv.conf atomically
	if target, err := os.Readlink("/etc/resolv.conf"); err == nil {
		nc.resolvConfSymlink = target
	} else if orig, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		nc.resolvConfBackup = orig
	}

	var b strings.Builder
	b.WriteString("# Managed by VeilVPN (restored automatically on disconnect)\n")
	for _, dns := range plan.DNSServers {
		fmt.Fprintf(&b, "nameserver %s\n", dns)
	}
	tmpPath := "/etc/resolv.conf.veilvpn.tmp"
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, "/etc/resolv.conf"); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	nc.resolvConfModified = true
	return nil
}

func (nc *osNetConfig) Close() {
	if nc == nil {
		return
	}
	osNetMu.Lock()
	defer osNetMu.Unlock()
	nc.closeLocked()
}

func (nc *osNetConfig) closeLocked() {
	nc.closeOnce.Do(func() {
		if nc.nftApplied {
			_ = runCmd("nft", "delete", "table", "ip", linuxNftTable)
		}
		if nc.nftV6Applied {
			_ = runCmd("nft", "delete", "table", "ip6", linuxNftV6Table)
		}
		if nc.iptablesDirty {
			nc.cleanupIptablesPortRules()
		}
		if nc.addedPolicyRouting {
			_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable)
			_ = runCmd("ip", "-4", "route", "flush", "table", linuxPortRouteTable)
		}
		if nc.addedBypassTable {
			_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxBypassFwMark+"/0xffffffff", "lookup", linuxBypassRouteTable)
			_ = runCmd("ip", "-4", "route", "flush", "table", linuxBypassRouteTable)
		}

		if nc.usedResolvectl {
			_ = runCmd("resolvectl", "revert", nc.tunName)
		}
		if nc.resolvConfModified {
			if nc.resolvConfSymlink != "" {
				_ = os.Remove("/etc/resolv.conf")
				_ = os.Symlink(nc.resolvConfSymlink, "/etc/resolv.conf")
			} else if len(nc.resolvConfBackup) > 0 {
				tmpPath := "/etc/resolv.conf.veilvpn.restore"
				if os.WriteFile(tmpPath, nc.resolvConfBackup, 0o644) == nil {
					_ = os.Rename(tmpPath, "/etc/resolv.conf")
				}
			}
		}

		if nc.addedIPv6Sinkhole {
			_ = runCmd("ip", "-6", "route", "del", "blackhole", "::/1")
			_ = runCmd("ip", "-6", "route", "del", "blackhole", "8000::/1")
		}

		for _, cidr := range nc.addedVpnRoutes {
			_ = runCmd("ip", "-4", "route", "del", cidr, "dev", nc.tunName)
		}
		for _, pr := range nc.addedServerRoutes {
			args := []string{"-4", "route", "del", pr.cidr}
			if !pr.onLink && nc.phys.GatewayIP != "" {
				args = append(args, "via", nc.phys.GatewayIP)
			}
			if nc.phys.IfaceName != "" {
				args = append(args, "dev", nc.phys.IfaceName)
			}
			_ = runCmd("ip", args...)
		}
		_ = runCmd("ip", "link", "set", "dev", nc.tunName, "down")
	})
}

// DetectCurrentWifiInfo inspects current active Wi-Fi SSID (via nmcli/iwgetid) and local IPv4 addresses.
func DetectCurrentWifiInfo() WifiSnapshot {
	snap := WifiSnapshot{LocalIPv4s: listAllLocalIPv4s()}
	if out, err := exec.Command("nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if rest, ok := strings.CutPrefix(line, "yes:"); ok {
				ssid := strings.TrimSpace(rest)
				if ssid != "" {
					snap.Connected = true
					snap.SSID = ssid
					return snap
				}
			}
		}
	}
	if out, err := exec.Command("iwgetid", "-r").Output(); err == nil {
		ssid := strings.TrimSpace(string(out))
		if ssid != "" {
			snap.Connected = true
			snap.SSID = ssid
			return snap
		}
	}
	if len(snap.LocalIPv4s) > 0 {
		snap.Connected = true
	}
	return snap
}

func readInterfaceIPv4s(name string) ([]string, []routing.IPv4Cidr) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil
	}
	var ips []string
	var subnets []routing.IPv4Cidr
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				ips = append(ips, ip4.String())
				ones, bits := ipn.Mask.Size()
				if bits == 32 && ones > 0 && ones <= 32 {
					if ipU32, ok := routing.ParseIPv4(ip4.String()); ok {
						c := routing.IPv4Cidr{Network: ipU32, PrefixLen: ones}
						c.Network = c.NormalizedNetwork()
						subnets = append(subnets, c)
					}
				}
			}
		}
	}
	return ips, subnets
}

func readAllLocalIPv4Subnets() []routing.IPv4Cidr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var subnets []routing.IPv4Cidr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(strings.ToLower(iface.Name), "veil") {
			continue
		}
		_, subs := readInterfaceIPv4s(iface.Name)
		subnets = append(subnets, subs...)
	}
	return routing.Coalesce(subnets)
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
