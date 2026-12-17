//go:build linux

package tunnel

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	linuxPortRouteTable = "51822"
	linuxPortFwMark     = "0x5645"
	linuxNftTable       = "veilvpn_ports"
	linuxNftV6Table     = "veilvpn_ports_v6"
	linuxIptChain       = "VEILVPN_PORTS"
)

type physicalNet struct {
	GatewayIP     string
	IfaceName     string
	LocalIPs      []string
	LocalSubnets  []routing.IPv4Cidr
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
	if p.IfaceName == "" {
		return nil
	}
	iface := p.IfaceName
	return func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			// Best-effort SO_BINDTODEVICE so tunnel traffic always exits via the physical interface.
			_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		})
	}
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
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && phys.GatewayIP == "" {
				phys.GatewayIP = fields[i+1]
			}
			if fields[i] == "dev" && phys.IfaceName == "" {
				phys.IfaceName = fields[i+1]
			}
		}
		if phys.IfaceName != "" {
			break
		}
	}
	if phys.IfaceName == "" {
		return physicalNet{}, errors.New("no active IPv4 default network interface found")
	}
	phys.LocalIPs, phys.LocalSubnets = readInterfaceIPv4s(phys.IfaceName)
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

	// 2. Pin VPN server IPv4 addresses via the physical interface (omit 'via' for on-link LAN servers)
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

	// 3. Install effective VPN routes
	for _, c := range plan.EffectiveCIDRs {
		cidr := c.String()
		if err := runCmd("ip", "-4", "route", "replace", cidr, "dev", plan.TunName); err != nil {
			return cleanupOnErr(fmt.Errorf("add VPN route %s: %w", cidr, err))
		}
		nc.addedVpnRoutes = append(nc.addedVpnRoutes, cidr)
	}

	// 4. Full-tunnel IPv6 leak sinkhole (when server is IPv4-only and full tunnel is active)
	if plan.IsFullTunnel && len(plan.ServerV6s) == 0 {
		_ = runCmd("ip", "-6", "route", "replace", "blackhole", "::/1")
		_ = runCmd("ip", "-6", "route", "replace", "blackhole", "8000::/1")
		nc.addedIPv6Sinkhole = true
	}

	// 5. Kernel policy-based Port Routing (fwmark + routing table + SNAT to TUN IP)
	if plan.PortRoutingActive {
		if err := nc.installLinuxPortRouting(plan); err != nil {
			return cleanupOnErr(fmt.Errorf("configure Linux port-based routing: %w", err))
		}
	}

	// 6. Configure DNS (systemd-resolved resolvectl on Ubuntu, fallback to /etc/resolv.conf)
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
	if err := runCmd("ip", "-4", "route", "replace", "default", "dev", plan.TunName, "table", linuxPortRouteTable); err != nil {
		return fmt.Errorf("add policy route table: %w", err)
	}
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable)
	if err := runCmd("ip", "-4", "rule", "add", "fwmark", linuxPortFwMark+"/0xffffffff", "lookup", linuxPortRouteTable, "pref", "100"); err != nil {
		return fmt.Errorf("add ip rule: %w", err)
	}

	// Prefer nftables (standard on Ubuntu 20.04+), fallback to iptables
	if _, err := exec.LookPath("nft"); err == nil {
		if err := nc.applyNftPortRules(plan); err == nil {
			return nil
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return nc.applyIptablesPortRules(plan)
	}
	return errors.New("neither nft nor iptables found; install nftables or iptables for port-based routing on Linux")
}

func (nc *osNetConfig) applyNftPortRules(plan netPlan) error {
	_ = runCmd("nft", "delete", "table", "ip", linuxNftTable)
	_ = runCmd("nft", "delete", "table", "ip6", linuxNftV6Table)

	// Use `table ip` (IPv4) for universal compatibility across Ubuntu 20.04 (kernel 5.4) through 26.04+
	var script strings.Builder
	fmt.Fprintf(&script, "table ip %s {\n", linuxNftTable)
	script.WriteString("  chain output {\n")
	script.WriteString("    type route hook output priority mangle; policy accept;\n")
	script.WriteString("    oifname \"lo\" return\n")
	script.WriteString("    ip daddr 127.0.0.0/8 return\n")
	for _, sip := range plan.ServerV4s {
		fmt.Fprintf(&script, "    ip daddr %s return\n", sip)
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
	script.WriteString("  chain postrouting {\n")
	script.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&script, "    oifname %q meta mark %s snat to %s\n", plan.TunName, linuxPortFwMark, plan.LocalIP)
	script.WriteString("  }\n")
	script.WriteString("}\n")

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	nc.nftApplied = true

	// Prevent silent IPv6 bypass for routed ports on dual-stack hosts: rejecting outbound IPv6 on those
	// ports makes SSH/browsers immediately fall back via Happy Eyeballs to IPv4 over the VPN!
	if len(plan.ServerV6s) == 0 {
		var v6 strings.Builder
		fmt.Fprintf(&v6, "table ip6 %s {\n", linuxNftV6Table)
		v6.WriteString("  chain output {\n")
		v6.WriteString("    type filter hook output priority filter; policy accept;\n")
		v6.WriteString("    oifname \"lo\" return\n")
		v6.WriteString("    ip6 daddr ::1 return\n")
		for _, pr := range plan.PortRules {
			portExpr := strconv.Itoa(int(pr.StartPort))
			if pr.EndPort != pr.StartPort {
				portExpr = fmt.Sprintf("%d-%d", pr.StartPort, pr.EndPort)
			}
			if pr.Proto == routing.ProtoTCP || pr.Proto == routing.ProtoBoth {
				fmt.Fprintf(&v6, "    tcp dport %s reject with icmpv6 type adm-prohibited\n", portExpr)
			}
			if pr.Proto == routing.ProtoUDP || pr.Proto == routing.ProtoBoth {
				fmt.Fprintf(&v6, "    udp dport %s reject with icmpv6 type adm-prohibited\n", portExpr)
			}
		}
		v6.WriteString("  }\n}\n")
		cmd6 := exec.Command("nft", "-f", "-")
		cmd6.Stdin = strings.NewReader(v6.String())
		if err := cmd6.Run(); err == nil {
			nc.nftV6Applied = true
		}
	}
	return nil
}

func (nc *osNetConfig) applyIptablesPortRules(plan netPlan) error {
	nc.cleanupIptablesPortRules()
	nc.iptablesDirty = true

	if err := runCmd("iptables", "-t", "mangle", "-N", linuxIptChain); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-o", "lo", "-j", "RETURN"); err != nil {
		return err
	}
	_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", "127.0.0.0/8", "-j", "RETURN")
	for _, sip := range plan.ServerV4s {
		_ = runCmd("iptables", "-t", "mangle", "-A", linuxIptChain, "-d", sip+"/32", "-j", "RETURN")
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
	if err := runCmd("iptables", "-t", "mangle", "-A", "OUTPUT", "-j", linuxIptChain); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", plan.TunName, "-m", "mark", "--mark", linuxPortFwMark, "-j", "SNAT", "--to-source", plan.LocalIP); err != nil {
		return err
	}
	return nil
}

func (nc *osNetConfig) cleanupIptablesPortRules() {
	_ = runCmd("iptables", "-t", "mangle", "-D", "OUTPUT", "-j", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", linuxIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-X", linuxIptChain)
	out, err := exec.Command("iptables", "-t", "nat", "-S", "POSTROUTING").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "-o "+nc.tunName+" ") && strings.Contains(line, "--mark "+linuxPortFwMark) {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == "-A" {
					args := append([]string{"-t", "nat", "-D"}, fields[1:]...)
					_ = runCmd("iptables", args...)
				}
			}
		}
	}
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

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
