package netfilter

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// Verdict indicates whether an IPv4 packet is allowed or dropped.
type Verdict uint8

const (
	Allow Verdict = iota
	DropMalformed
	DropSpoofedSource
	DropPeerIsolation
	DropBlockedDestination
)

// Filter enforces strict Layer-3 security policies on packets entering or leaving the tunnel.
type Filter struct {
	tunnelSubnet    netip.Prefix
	tunnelBroadcast netip.Addr
	serverIP        netip.Addr
	localHostIPs    map[netip.Addr]struct{}
	allowPeerToPeer bool
	blockedEgress   []netip.Prefix
	mtu             int
}

// New constructs an IPv4 packet security filter and auto-discovers all local host/container IPv4s
// so authenticated VPN peers cannot pivot to host/VPS services on public or secondary interfaces.
func New(tunnelSubnet netip.Prefix, serverIP netip.Addr, allowPeerToPeer bool, blockedEgress []netip.Prefix, mtu int) *Filter {
	masked := tunnelSubnet.Masked()
	copied := make([]netip.Prefix, len(blockedEgress))
	copy(copied, blockedEgress)

	localIPs := discoverLocalIPv4s()
	if serverIP.IsValid() && serverIP.Is4() {
		localIPs[serverIP] = struct{}{}
	}

	return &Filter{
		tunnelSubnet:    masked,
		tunnelBroadcast: computeBroadcast(masked),
		serverIP:        serverIP,
		localHostIPs:    localIPs,
		allowPeerToPeer: allowPeerToPeer,
		blockedEgress:   copied,
		mtu:             mtu,
	}
}

// ParseIPv4Header validates strict IPv4 header integrity (no IP options / IHL must be 20 bytes)
// and returns source and destination IPv4 addresses.
func ParseIPv4Header(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, netip.Addr{}, false
	}
	// Strictly require IPv4 with IHL == 5 (20 bytes): blocks all IP options (LSRR, SSRR, RR).
	if pkt[0] != 0x45 {
		return netip.Addr{}, netip.Addr{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < 20 || totalLen != len(pkt) {
		return netip.Addr{}, netip.Addr{}, false
	}
	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])
	return netip.AddrFrom4(src4), netip.AddrFrom4(dst4), true
}

// CheckClientToServer inspects an IPv4 packet arriving from an authenticated peer.
func (f *Filter) CheckClientToServer(pkt []byte, expectedPeerIP netip.Addr) Verdict {
	if f.mtu > 0 && len(pkt) > f.mtu {
		return DropMalformed
	}
	src, dst, ok := ParseIPv4Header(pkt)
	if !ok {
		return DropMalformed
	}
	// Reject fragmented packets (Evil bit, MF=1, or non-zero fragment offset); DF (0x4000) is permitted.
	fragFlagsAndOffset := binary.BigEndian.Uint16(pkt[6:8])
	if fragFlagsAndOffset&0xBFFF != 0 {
		return DropMalformed
	}
	// Reject TTL <= 1 to prevent probing immediate host/container/VPC gateway hops via ICMP Time Exceeded.
	if pkt[8] <= 1 {
		return DropMalformed
	}
	// Cryptokey routing / anti-spoofing: source IP MUST match authenticated peer's assigned IP.
	if src != expectedPeerIP {
		return DropSpoofedSource
	}
	// Block broadcast, subnet network/broadcast, and unspecified destinations.
	if !dst.IsValid() || dst.IsUnspecified() ||
		dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		dst == f.tunnelSubnet.Addr() ||
		dst == f.tunnelBroadcast {
		return DropBlockedDestination
	}
	// Block packets targeting the VPN gateway or ANY local IPv4 bound to host/container interfaces.
	if _, isLocal := f.localHostIPs[dst]; isLocal {
		return DropBlockedDestination
	}
	// Peer-to-peer isolation inside tunnel subnet.
	if f.tunnelSubnet.Contains(dst) {
		if !f.allowPeerToPeer || dst == expectedPeerIP {
			return DropPeerIsolation
		}
		return Allow
	}
	// Enforce egress destination denylist (loopback, link-local, RFC1918, cloud metadata, multicast, bogons).
	for _, blocked := range f.blockedEgress {
		if blocked.Contains(dst) {
			return DropBlockedDestination
		}
	}
	return Allow
}

// ExtractDestinationForClient validates a packet read from the server TUN interface
// and returns the destination peer IP if it belongs to the tunnel subnet.
func (f *Filter) ExtractDestinationForClient(pkt []byte) (dst netip.Addr, ok bool) {
	if f.mtu > 0 && len(pkt) > f.mtu {
		return netip.Addr{}, false
	}
	_, dst, valid := ParseIPv4Header(pkt)
	if !valid {
		return netip.Addr{}, false
	}
	if !f.tunnelSubnet.Contains(dst) ||
		dst == f.serverIP ||
		dst == f.tunnelSubnet.Addr() ||
		dst == f.tunnelBroadcast {
		return netip.Addr{}, false
	}
	return dst, true
}

func computeBroadcast(prefix netip.Prefix) netip.Addr {
	if !prefix.Addr().Is4() {
		return netip.Addr{}
	}
	b := prefix.Addr().As4()
	val := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	hostBits := 32 - prefix.Bits()
	if hostBits <= 0 {
		return prefix.Addr()
	}
	hostMask := (uint32(1) << hostBits) - 1
	bc := val | hostMask
	return netip.AddrFrom4([4]byte{byte(bc >> 24), byte(bc >> 16), byte(bc >> 8), byte(bc)})
}

func discoverLocalIPv4s() map[netip.Addr]struct{} {
	res := make(map[netip.Addr]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return res
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipNet.IP.To4()); ok {
			res[addr] = struct{}{}
		}
	}
	return res
}
