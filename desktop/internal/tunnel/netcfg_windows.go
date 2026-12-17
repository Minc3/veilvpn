//go:build windows

package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	ipUnicastIF   = 31 // Winsock2 IP_UNICAST_IF (AF_INET, big-endian)
	ipv6UnicastIF = 31 // Winsock2 IPV6_UNICAST_IF (AF_INET6, host-endian)
)

var (
	modIphlpapi      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIphlpapi.NewProc("GetBestRoute")

	modWlanapi             = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle     = modWlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = modWlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces = modWlanapi.NewProc("WlanEnumInterfaces")
	procWlanQueryInterface = modWlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory     = modWlanapi.NewProc("WlanFreeMemory")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type physicalNet struct {
	GatewayIP netip.Addr
	IfIndex   uint32
	LUID      winipcfg.LUID
	IfaceName string
	Subnets   []netip.Prefix
}

func (p physicalNet) isOnLinkIPv4(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	for _, pfx := range p.Subnets {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// isOnLinkPrefix returns true ONLY if a connected physical subnet fully encompasses pfx
// (so a supernet like 192.168.0.0/16 is NOT misrouted on-link when the host is on 192.168.0.0/24).
func (p physicalNet) isOnLinkPrefix(pfx netip.Prefix) bool {
	if !pfx.Addr().Is4() {
		return false
	}
	for _, sub := range p.Subnets {
		if sub.Bits() <= pfx.Bits() && sub.Contains(pfx.Addr()) {
			return true
		}
	}
	return false
}

func (p physicalNet) equalsConnectedSubnet(pfx netip.Prefix) bool {
	norm := pfx.Masked()
	for _, sub := range p.Subnets {
		if sub.Masked() == norm {
			return true
		}
	}
	return false
}

func (p physicalNet) dialControl() DialControlFunc {
	if p.IfIndex == 0 {
		return nil
	}
	ifIdx := p.IfIndex
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			switch network {
			case "tcp4", "udp4":
				// Winsock IP_UNICAST_IF expects interface index in network byte order (big-endian)
				var buf [4]byte
				binary.BigEndian.PutUint32(buf[:], ifIdx)
				val := int(*(*uint32)(unsafe.Pointer(&buf[0])))
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, val)
			case "tcp6", "udp6":
				// Winsock IPV6_UNICAST_IF expects interface index in host byte order
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIF, int(ifIdx))
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func IsPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func createPlatformTUN(preferredName string, mtu int) (tun.Device, string, error) {
	if !IsPrivileged() {
		return nil, "", errors.New("Administrator privileges are required on Windows (double-click Start-VeilVPN-Admin.bat or right-click VeilVPN.exe -> Run as administrator)")
	}
	if exe, err := os.Executable(); err == nil {
		wintunBeside := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if _, statErr := os.Stat(wintunBeside); statErr != nil {
			sys32 := filepath.Join(os.Getenv("SystemRoot"), "System32", "wintun.dll")
			if _, sysErr := os.Stat(sys32); sysErr != nil {
				return nil, "", errors.New("wintun.dll not found next to VeilVPN.exe — keep wintun.dll in the same folder as VeilVPN.exe")
			}
		}
	}
	tunLabel := "VeilVPN"
	if strings.Contains(strings.ToLower(preferredName), "wg") {
		tunLabel = "VeilVPN-WG"
	}
	dev, err := tun.CreateTUN(tunLabel, mtu)
	if err != nil {
		return nil, "", fmt.Errorf("create Wintun adapter %q: %w", tunLabel, err)
	}
	realName, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, "", err
	}
	return dev, realName, nil
}

func detectPhysicalNet() (physicalNet, error) {
	var row mibIPForwardRow
	dst := uint32(0x01010101)
	r1, _, _ := procGetBestRoute.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&row)))
	if r1 != 0 || row.ForwardIfIndex == 0 {
		return physicalNet{}, errors.New("no active IPv4 default gateway found on Windows")
	}
	var gwBytes [4]byte
	binary.LittleEndian.PutUint32(gwBytes[:], row.ForwardNextHop)
	gwAddr := netip.AddrFrom4(gwBytes)

	luid, err := winipcfg.LUIDFromIndex(row.ForwardIfIndex)
	if err != nil {
		return physicalNet{}, fmt.Errorf("resolve physical interface LUID (idx=%d): %w", row.ForwardIfIndex, err)
	}

	var ifName string
	var subnets []netip.Prefix
	if iface, err := net.InterfaceByIndex(int(row.ForwardIfIndex)); err == nil {
		ifName = iface.Name
		if addrs, aErr := iface.Addrs(); aErr == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ip4 := ipn.IP.To4(); ip4 != nil {
						ones, bits := ipn.Mask.Size()
						if bits == 32 {
							var b [4]byte
							copy(b[:], ip4)
							subnets = append(subnets, netip.PrefixFrom(netip.AddrFrom4(b), ones).Masked())
						}
					}
				}
			}
		}
	}

	return physicalNet{
		GatewayIP: gwAddr,
		IfIndex:   row.ForwardIfIndex,
		LUID:      luid,
		IfaceName: ifName,
		Subnets:   subnets,
	}, nil
}

type pinnedWinRoute struct {
	luid    winipcfg.LUID
	dest    netip.Prefix
	nextHop netip.Addr
}

type osNetConfig struct {
	closeOnce    sync.Once
	tunLUID      winipcfg.LUID
	pinnedRoutes []pinnedWinRoute
	dnsApplied   bool
}

func applyOSNetworkConfig(plan netPlan, rawTun tun.Device) (*osNetConfig, error) {
	osNetMu.Lock()
	defer osNetMu.Unlock()

	nativeTun, ok := rawTun.(*tun.NativeTun)
	if !ok {
		return nil, errors.New("expected Wintun NativeTun device on Windows")
	}
	tunLUID := winipcfg.LUID(nativeTun.LUID())

	nc := &osNetConfig{
		tunLUID: tunLUID,
	}
	cleanupOnErr := func(err error) (*osNetConfig, error) {
		nc.closeLocked()
		return nil, err
	}

	localAddr, err := netip.ParseAddr(plan.LocalIP)
	if err != nil || !localAddr.Is4() {
		return cleanupOnErr(fmt.Errorf("invalid local IPv4 %q", plan.LocalIP))
	}

	// 1. Pin VPN server IPv4 addresses to the physical NIC so tunnel transport never loops
	zeroV4 := netip.MustParseAddr("0.0.0.0")
	serverPinnedSet := make(map[netip.Prefix]struct{}, len(plan.ServerV4s))
	for _, sip := range plan.ServerV4s {
		sAddr, err := netip.ParseAddr(sip)
		if err != nil || !sAddr.Is4() {
			continue
		}
		pfx := netip.PrefixFrom(sAddr, 32)
		if _, dup := serverPinnedSet[pfx]; dup {
			continue
		}
		serverPinnedSet[pfx] = struct{}{}
		nextHop := plan.Phys.GatewayIP
		if plan.Phys.isOnLinkIPv4(sAddr) {
			nextHop = zeroV4
		}
		// Only manage the route if it does not already exist on the physical interface
		if _, existsErr := plan.Phys.LUID.Route(pfx, nextHop); existsErr == nil {
			continue
		}
		if err := plan.Phys.LUID.AddRoute(pfx, nextHop, 1); err != nil {
			return cleanupOnErr(fmt.Errorf("pin server route %s: %w", sip, err))
		}
		nc.pinnedRoutes = append(nc.pinnedRoutes, pinnedWinRoute{
			luid:    plan.Phys.LUID,
			dest:    pfx,
			nextHop: nextHop,
		})
	}

	// 2. Build deduplicated Wintun IPv4 & IPv6 routes and apply BEFORE SetIPAddresses
	//    (prevents SetRoutes' internal FlushRoutes from deleting the TUN's connected subnet route!).
	v4RouteMap := make(map[netip.Prefix]*winipcfg.RouteData)
	addV4Route := func(pfx netip.Prefix, metric uint32) {
		norm := pfx.Masked()
		if existing, dup := v4RouteMap[norm]; dup {
			if metric < existing.Metric {
				existing.Metric = metric
			}
			return
		}
		v4RouteMap[norm] = &winipcfg.RouteData{
			Destination: norm,
			NextHop:     zeroV4,
			Metric:      metric,
		}
	}

	if plan.UseUserspacePortSplit {
		addV4Route(netip.MustParsePrefix("0.0.0.0/1"), 5)
		addV4Route(netip.MustParsePrefix("128.0.0.0/1"), 5)

		// Keep explicit excluded CIDRs (e.g. local LAN) native on the physical NIC,
		// NEVER overwriting or deleting pre-existing OS default/connected LAN/server routes!
		for _, exc := range plan.ExcludedCIDRs {
			pfx, err := netip.ParsePrefix(exc.String())
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			if pfx.Bits() == 0 {
				continue
			}
			if _, isServer := serverPinnedSet[pfx]; isServer {
				continue
			}
			if plan.Phys.equalsConnectedSubnet(pfx) {
				continue
			}
			nh := plan.Phys.GatewayIP
			if plan.Phys.isOnLinkPrefix(pfx) {
				nh = zeroV4
			}
			if _, existsErr := plan.Phys.LUID.Route(pfx, nh); existsErr == nil {
				continue
			}
			if err := plan.Phys.LUID.AddRoute(pfx, nh, 2); err == nil {
				nc.pinnedRoutes = append(nc.pinnedRoutes, pinnedWinRoute{
					luid:    plan.Phys.LUID,
					dest:    pfx,
					nextHop: nh,
				})
			}
		}

		// Use SplitConfig.VpnDnsIPs (already filtered to exclude ServerV4s!) for /32 Wintun DNS routes
		for _, dnsU32 := range plan.SplitConfig.VpnDnsIPs {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], dnsU32)
			addV4Route(netip.PrefixFrom(netip.AddrFrom4(b), 32), 1)
		}
	} else {
		for _, c := range plan.EffectiveCIDRs {
			if pfx, err := netip.ParsePrefix(c.String()); err == nil {
				addV4Route(pfx, 5)
			}
		}
	}

	v4Routes := make([]*winipcfg.RouteData, 0, len(v4RouteMap))
	for _, r := range v4RouteMap {
		v4Routes = append(v4Routes, r)
	}
	if err := tunLUID.SetRoutesForFamily(windows.AF_INET, v4Routes); err != nil {
		return cleanupOnErr(fmt.Errorf("apply Wintun IPv4 routes: %w", err))
	}

	// Full-tunnel IPv6 leak sinkhole on Wintun (prevents dual-stack IPv6 leaks on Windows!)
	wantIPv6Sinkhole := plan.IsFullTunnel && len(plan.ServerV6s) == 0
	if wantIPv6Sinkhole {
		zeroV6 := netip.MustParseAddr("::")
		v6Routes := []*winipcfg.RouteData{
			{Destination: netip.MustParsePrefix("::/1"), NextHop: zeroV6, Metric: 5},
			{Destination: netip.MustParsePrefix("8000::/1"), NextHop: zeroV6, Metric: 5},
		}
		if err := tunLUID.SetRoutesForFamily(windows.AF_INET6, v6Routes); err != nil {
			return cleanupOnErr(fmt.Errorf("apply Wintun IPv6 sinkhole routes: %w", err))
		}
	}

	// 3. Assign IP addresses natively via WinIPCfg (supports /32 AND /24 cleanly!) AFTER SetRoutesForFamily
	ipList := []netip.Prefix{netip.PrefixFrom(localAddr, plan.PrefixLen)}
	if wantIPv6Sinkhole {
		ipList = append(ipList, netip.MustParsePrefix("fd88::2/128"))
	}
	if err := tunLUID.SetIPAddresses(ipList); err != nil {
		return cleanupOnErr(fmt.Errorf("set Wintun IP addresses: %w", err))
	}

	// Configure MTU & low metric (metric 5) on Wintun so VPN DNS & routes win over physical NICs
	if ipif, err := tunLUID.IPInterface(windows.AF_INET); err == nil {
		ipif.NLMTU = uint32(plan.MTU)
		ipif.UseAutomaticMetric = false
		ipif.Metric = 5
		_ = ipif.Set()
	}
	if wantIPv6Sinkhole {
		if ipif6, err := tunLUID.IPInterface(windows.AF_INET6); err == nil {
			ipif6.NLMTU = uint32(plan.MTU)
			ipif6.UseAutomaticMetric = false
			ipif6.Metric = 5
			_ = ipif6.Set()
		}
	}

	// 4. Configure Wintun IPv4 DNS natively via WinIPCfg (low interface metric prioritizes VPN DNS)
	if plan.DNSOverVPN && len(plan.DNSServers) > 0 {
		seenDNS := make(map[netip.Addr]struct{}, len(plan.DNSServers))
		var dnsAddrs []netip.Addr
		for _, s := range plan.DNSServers {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				if _, dup := seenDNS[a]; !dup {
					seenDNS[a] = struct{}{}
					dnsAddrs = append(dnsAddrs, a)
				}
			}
		}
		if len(dnsAddrs) > 0 {
			if err := tunLUID.SetDNS(windows.AF_INET, dnsAddrs, nil); err != nil {
				return cleanupOnErr(fmt.Errorf("configure Wintun DNS: %w", err))
			}
			nc.dnsApplied = true
		}
	}

	return nc, nil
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
		if nc.dnsApplied {
			_ = nc.tunLUID.FlushDNS(windows.AF_INET)
		}
		_ = nc.tunLUID.FlushRoutes(windows.AF_INET)
		_ = nc.tunLUID.FlushRoutes(windows.AF_INET6)
		_ = nc.tunLUID.FlushIPAddresses(windows.AF_INET)
		_ = nc.tunLUID.FlushIPAddresses(windows.AF_INET6)

		for i := len(nc.pinnedRoutes) - 1; i >= 0; i-- {
			r := nc.pinnedRoutes[i]
			_ = r.luid.DeleteRoute(r.dest, r.nextHop)
		}
	})
}

// DetectCurrentWifiInfo queries active Windows Wi-Fi SSID via Win32 WLAN API (locale-independent)
// with netsh fallback, plus active local IPv4 addresses.
func DetectCurrentWifiInfo() WifiSnapshot {
	snap := WifiSnapshot{LocalIPv4s: listAllLocalIPv4s()}
	if ssid, ok := queryWindowsWlanSSID(); ok {
		snap.Connected = true
		snap.SSID = ssid
		return snap
	}
	cmd := exec.Command("netsh", "wlan", "show", "interfaces")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.Output(); err == nil {
		stateConnected := false
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				stateConnected = false
				continue
			}
			if strings.HasPrefix(trimmed, "State") {
				stateConnected = false
				if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
					if strings.EqualFold(strings.TrimSpace(trimmed[idx+1:]), "connected") {
						stateConnected = true
					}
				}
			} else if strings.HasPrefix(trimmed, "SSID") && !strings.HasPrefix(trimmed, "BSSID") {
				if idx := strings.IndexByte(trimmed, ':'); idx > 0 && stateConnected {
					ssid := strings.TrimSpace(trimmed[idx+1:])
					if ssid != "" {
						snap.Connected = true
						snap.SSID = ssid
						return snap
					}
				}
			}
		}
	}
	if len(snap.LocalIPv4s) > 0 {
		snap.Connected = true
	}
	return snap
}

// Win32 WLAN API structs (minimal subset for WlanQueryInterface current connection SSID)
type wlanInterfaceInfo struct {
	InterfaceGuid        windows.GUID
	InterfaceDescription [256]uint16
	State                uint32 // 1 = wlan_interface_state_connected
}

type wlanInterfaceInfoList struct {
	NumberOfItems uint32
	Index         uint32
	InterfaceInfo [1]wlanInterfaceInfo
}

type dot11SSID struct {
	SSIDLength uint32
	SSID       [32]byte
}

type wlanAssociationAttributes struct {
	Dot11Ssid dot11SSID
}

type wlanConnectionAttributes struct {
	State           uint32
	ConnectionMode  uint32
	ProfileName     [256]uint16
	AssocAttributes wlanAssociationAttributes
}

func queryWindowsWlanSSID() (string, bool) {
	if err := modWlanapi.Load(); err != nil {
		return "", false
	}
	var negotiated uint32
	var handle windows.Handle
	r1, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if r1 != 0 || handle == 0 {
		return "", false
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)

	var listPtr *wlanInterfaceInfoList
	r1, _, _ = procWlanEnumInterfaces.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&listPtr)))
	if r1 != 0 || listPtr == nil {
		return "", false
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(listPtr)))

	count := int(listPtr.NumberOfItems)
	if count <= 0 || count > 64 {
		return "", false
	}
	infos := unsafe.Slice(&listPtr.InterfaceInfo[0], count)
	const wlanIntfOpcodeCurrentConnection = 7
	minAttrSize := uint32(unsafe.Sizeof(wlanConnectionAttributes{}))
	for i := range infos {
		if infos[i].State != 1 {
			continue
		}
		var dataSize uint32
		var attrPtr *wlanConnectionAttributes
		var valueType uint32
		r1, _, _ := procWlanQueryInterface.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&infos[i].InterfaceGuid)),
			wlanIntfOpcodeCurrentConnection,
			0,
			uintptr(unsafe.Pointer(&dataSize)),
			uintptr(unsafe.Pointer(&attrPtr)),
			uintptr(unsafe.Pointer(&valueType)),
		)
		if r1 != 0 || attrPtr == nil {
			continue
		}
		var ssid string
		if dataSize >= minAttrSize {
			ssidLen := attrPtr.AssocAttributes.Dot11Ssid.SSIDLength
			if ssidLen > 0 && ssidLen <= 32 {
				ssid = string(attrPtr.AssocAttributes.Dot11Ssid.SSID[:ssidLen])
			}
		}
		procWlanFreeMemory.Call(uintptr(unsafe.Pointer(attrPtr)))
		if ssid != "" {
			return ssid, true
		}
	}
	return "", false
}
