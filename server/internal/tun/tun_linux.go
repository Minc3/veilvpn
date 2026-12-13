//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunDevicePath = "/dev/net/tun"
	ifNameMaxLen  = 15
	trustedPath   = "/usr/sbin:/sbin:/usr/bin:/bin"
)

var validIfName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)

type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

// LinuxDevice wraps a /dev/net/tun file descriptor.
type LinuxDevice struct {
	file *os.File
	name string
	mtu  int
}

// OpenLinux opens and configures a Linux TUN device, assigns its IPv4 CIDR & MTU,
// hardens interface sysctls, brings the link UP, and optionally configures strict
// default-deny nftables/iptables firewall + NAT/masquerade rules.
func OpenLinux(opts Options) (*LinuxDevice, error) {
	if !validIfName.MatchString(opts.Name) {
		return nil, fmt.Errorf("invalid tun interface name %q", opts.Name)
	}
	if opts.MTU < 576 || opts.MTU > 1500 {
		return nil, fmt.Errorf("invalid mtu %d", opts.MTU)
	}
	if opts.EgressIface != "" && !validIfName.MatchString(opts.EgressIface) {
		return nil, fmt.Errorf("invalid egress interface name %q", opts.EgressIface)
	}

	fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
	}

	var req ifreqFlags
	copy(req.Name[:ifNameMaxLen], opts.Name)
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF(%s): %w", opts.Name, errno)
	}

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set nonblock on tun fd: %w", err)
	}

	actualName := strings.TrimRight(string(req.Name[:]), "\x00")
	file := os.NewFile(uintptr(fd), tunDevicePath)
	dev := &LinuxDevice{
		file: file,
		name: actualName,
		mtu:  opts.MTU,
	}

	if err := configureInterface(actualName, opts); err != nil {
		_ = dev.Close()
		return nil, err
	}

	return dev, nil
}

func (d *LinuxDevice) Name() string { return d.name }
func (d *LinuxDevice) MTU() int     { return d.mtu }

func (d *LinuxDevice) ReadPacket(buf []byte) (int, error) {
	return d.file.Read(buf)
}

func (d *LinuxDevice) WritePacket(pkt []byte) (int, error) {
	return d.file.Write(pkt)
}

func (d *LinuxDevice) Close() error {
	if d.file == nil {
		return nil
	}
	return d.file.Close()
}

func configureInterface(ifName string, opts Options) error {
	cidr := opts.ServerCIDR.String()
	mtuStr := strconv.Itoa(opts.MTU)

	if err := runTrustedCmd("ip", "addr", "replace", cidr, "dev", ifName); err != nil {
		return fmt.Errorf("configure tun address: %w", err)
	}
	if err := runTrustedCmd("ip", "link", "set", "dev", ifName, "mtu", mtuStr, "up"); err != nil {
		return fmt.Errorf("bring up tun interface: %w", err)
	}

	// Best-effort harden per-interface sysctls on the TUN device
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/route_localnet", ifName), "0")
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/accept_source_route", ifName), "0")
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", ifName), "1")
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/accept_redirects", ifName), "0")
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/send_redirects", ifName), "0")
	writeSysctl(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", ifName), "1")

	if !opts.EnableNAT {
		return nil
	}

	// Best-effort enable IPv4 forwarding if container sysctl wasn't pre-set.
	writeSysctl("/proc/sys/net/ipv4/ip_forward", "1")

	egress := opts.EgressIface
	if egress == "" {
		detected, err := detectDefaultEgressInterface()
		if err != nil {
			return fmt.Errorf("detect egress interface for NAT: %w", err)
		}
		egress = detected
	}
	if !validIfName.MatchString(egress) {
		return fmt.Errorf("detected invalid egress interface name %q", egress)
	}

	subnet := opts.ServerCIDR.Masked().String()
	// Prefer nftables if installed; fall back to iptables, preserving root-cause errors.
	var nftErr error
	if _, err := resolveTrustedBinary("nft"); err == nil {
		if nftErr = setupNFTables(ifName, egress, subnet, opts.BlockedCIDRs); nftErr == nil {
			return nil
		}
	}
	if _, err := resolveTrustedBinary("iptables"); err == nil {
		iptErr := setupIPTables(ifName, egress, subnet, opts.BlockedCIDRs)
		if iptErr == nil {
			return nil
		}
		if nftErr != nil {
			return fmt.Errorf("firewall setup failed (nft: %v; iptables: %w)", nftErr, iptErr)
		}
		return iptErr
	}
	if nftErr != nil {
		return fmt.Errorf("nftables setup failed (and iptables unavailable): %w", nftErr)
	}
	return errors.New("enable_nat is true, but neither nft nor iptables is available")
}

func detectDefaultEgressInterface() (string, error) {
	bin, err := resolveTrustedBinary("ip")
	if err != nil {
		return "", err
	}
	cmd := exec.Command(bin, "-4", "route", "show", "default")
	cmd.Env = []string{"PATH=" + trustedPath}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route show default: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			return fields[i+1], nil
		}
	}
	return "", errors.New("no default IPv4 route found")
}

func setupNFTables(tunIf, egressIf, subnet string, blocked []netip.Prefix) error {
	bin, err := resolveTrustedBinary("nft")
	if err != nil {
		return err
	}
	// Idempotently replace a dedicated table owned by veilvpn.
	_ = runTrustedCmd("nft", "delete", "table", "ip", "veilvpn")

	var blockedRules strings.Builder
	for _, p := range blocked {
		if p.Addr().Is4() {
			blockedRules.WriteString(fmt.Sprintf("\t\tiifname \"%s\" ip daddr %s drop\n", tunIf, p.Masked().String()))
		}
	}

	// Hardened kernel firewall:
	// - INPUT: unconditionally drop ALL traffic arriving from the TUN device targeting any host/container IP.
	// - FORWARD: drop invalid conntrack, enforce source subnet anti-spoofing, drop blocked egress CIDRs,
	//   allow ONLY tun->egress and established/related egress->tun, then drop everything else touching tunIf.
	script := fmt.Sprintf(`table ip veilvpn {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "%s" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %s oifname "%s" masquerade
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "%s" ct state invalid drop
		iifname "%s" ip saddr != %s drop
%s		iifname "%s" oifname "%s" accept
		iifname "%s" oifname "%s" ct state established,related accept
		iifname "%s" drop
		oifname "%s" drop
	}
}
`, tunIf, subnet, egressIf, tunIf, tunIf, subnet, blockedRules.String(), tunIf, egressIf, egressIf, tunIf, tunIf, tunIf)

	cmd := exec.Command(bin, "-f", "-")
	cmd.Env = []string{"PATH=" + trustedPath}
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply rules: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func setupIPTables(tunIf, egressIf, subnet string, blocked []netip.Prefix) error {
	// Dedicated INPUT chain dropping all packets arriving from the TUN device
	_ = runTrustedCmd("iptables", "-N", "VEILVPN_IN")
	_ = runTrustedCmd("iptables", "-F", "VEILVPN_IN")
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_IN", "-i", tunIf, "-j", "DROP"); err != nil {
		return fmt.Errorf("iptables VEILVPN_IN drop: %w", err)
	}
	if err := runTrustedCmd("iptables", "-C", "INPUT", "-i", tunIf, "-j", "VEILVPN_IN"); err != nil {
		if err := runTrustedCmd("iptables", "-I", "INPUT", "1", "-i", tunIf, "-j", "VEILVPN_IN"); err != nil {
			return fmt.Errorf("iptables jump INPUT->VEILVPN_IN: %w", err)
		}
	}

	// Dedicated FORWARD chain with strict default-deny for tunIf
	_ = runTrustedCmd("iptables", "-N", "VEILVPN_FWD")
	_ = runTrustedCmd("iptables", "-F", "VEILVPN_FWD")
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", tunIf, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"); err != nil {
		return err
	}
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", tunIf, "!", "-s", subnet, "-j", "DROP"); err != nil {
		return err
	}
	for _, p := range blocked {
		if p.Addr().Is4() {
			if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", tunIf, "-d", p.Masked().String(), "-j", "DROP"); err != nil {
				return err
			}
		}
	}
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", tunIf, "-o", egressIf, "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", egressIf, "-o", tunIf, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-i", tunIf, "-j", "DROP"); err != nil {
		return err
	}
	if err := runTrustedCmd("iptables", "-A", "VEILVPN_FWD", "-o", tunIf, "-j", "DROP"); err != nil {
		return err
	}

	if err := runTrustedCmd("iptables", "-C", "FORWARD", "-i", tunIf, "-j", "VEILVPN_FWD"); err != nil {
		if err := runTrustedCmd("iptables", "-I", "FORWARD", "1", "-i", tunIf, "-j", "VEILVPN_FWD"); err != nil {
			return err
		}
	}
	if err := runTrustedCmd("iptables", "-C", "FORWARD", "-o", tunIf, "-j", "VEILVPN_FWD"); err != nil {
		if err := runTrustedCmd("iptables", "-I", "FORWARD", "1", "-o", tunIf, "-j", "VEILVPN_FWD"); err != nil {
			return err
		}
	}

	if err := runTrustedCmd("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-o", egressIf, "-j", "MASQUERADE"); err != nil {
		if err := runTrustedCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", egressIf, "-j", "MASQUERADE"); err != nil {
			return fmt.Errorf("iptables nat masquerade: %w", err)
		}
	}
	return nil
}

func resolveTrustedBinary(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("binary %q not found in trusted system directories", name)
}

func runTrustedCmd(name string, args ...string) error {
	bin, err := resolveTrustedBinary(name)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{"PATH=" + trustedPath}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", bin, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeSysctl(path, value string) {
	_ = os.WriteFile(path, []byte(value+"\n"), 0644)
}
