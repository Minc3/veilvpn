package netfilter

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func mkIPv4(src, dst string, bodyLen int) []byte {
	total := 20 + bodyLen
	p := make([]byte, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	p[8] = 64 // valid TTL
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	return p
}

func TestFilterPolicies(t *testing.T) {
	blocked := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
	f := New(netip.MustParsePrefix("10.88.0.1/24"), netip.MustParseAddr("10.88.0.1"), false, blocked, 1360)
	peerIP := netip.MustParseAddr("10.88.0.2")

	// Valid public egress
	if v := f.CheckClientToServer(mkIPv4("10.88.0.2", "1.1.1.1", 32), peerIP); v != Allow {
		t.Fatalf("expected Allow for public egress, got %v", v)
	}
	// Valid packet with DF bit set (0x4000) is allowed
	dfPkt := mkIPv4("10.88.0.2", "1.1.1.1", 32)
	binary.BigEndian.PutUint16(dfPkt[6:8], 0x4000)
	if v := f.CheckClientToServer(dfPkt, peerIP); v != Allow {
		t.Fatalf("expected Allow for DF packet, got %v", v)
	}
	// Fragmented packet (MF=1 or non-zero offset) must be dropped
	fragPkt := mkIPv4("10.88.0.2", "1.1.1.1", 32)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x2000)
	if v := f.CheckClientToServer(fragPkt, peerIP); v != DropMalformed {
		t.Fatalf("expected DropMalformed for fragmented packet, got %v", v)
	}
	// IPv4 options (IHL > 5, e.g. LSRR/SSRR) must be dropped
	optPkt := mkIPv4("10.88.0.2", "1.1.1.1", 32)
	optPkt[0] = 0x46
	if v := f.CheckClientToServer(optPkt, peerIP); v != DropMalformed {
		t.Fatalf("expected DropMalformed for IPv4 options packet, got %v", v)
	}
	// TTL <= 1 must be dropped
	ttlPkt := mkIPv4("10.88.0.2", "1.1.1.1", 32)
	ttlPkt[8] = 1
	if v := f.CheckClientToServer(ttlPkt, peerIP); v != DropMalformed {
		t.Fatalf("expected DropMalformed for TTL=1 packet, got %v", v)
	}
	// Tunnel subnet broadcast must be dropped even if allowPeerToPeer is true
	fP2P := New(netip.MustParsePrefix("10.88.0.1/24"), netip.MustParseAddr("10.88.0.1"), true, blocked, 1360)
	if v := fP2P.CheckClientToServer(mkIPv4("10.88.0.2", "10.88.0.255", 32), peerIP); v != DropBlockedDestination {
		t.Fatalf("expected DropBlockedDestination for subnet broadcast, got %v", v)
	}
	// Spoofed source
	if v := f.CheckClientToServer(mkIPv4("10.88.0.3", "1.1.1.1", 32), peerIP); v != DropSpoofedSource {
		t.Fatalf("expected DropSpoofedSource, got %v", v)
	}
	// Peer-to-peer isolation
	if v := f.CheckClientToServer(mkIPv4("10.88.0.2", "10.88.0.3", 32), peerIP); v != DropPeerIsolation {
		t.Fatalf("expected DropPeerIsolation, got %v", v)
	}
	// Gateway probe
	if v := f.CheckClientToServer(mkIPv4("10.88.0.2", "10.88.0.1", 32), peerIP); v != DropBlockedDestination {
		t.Fatalf("expected DropBlockedDestination for gateway, got %v", v)
	}
	// Cloud metadata SSRF
	if v := f.CheckClientToServer(mkIPv4("10.88.0.2", "169.254.169.254", 32), peerIP); v != DropBlockedDestination {
		t.Fatalf("expected DropBlockedDestination for metadata IP, got %v", v)
	}
	// Oversized packet > MTU
	if v := f.CheckClientToServer(mkIPv4("10.88.0.2", "1.1.1.1", 1400), peerIP); v != DropMalformed {
		t.Fatalf("expected DropMalformed for oversized packet, got %v", v)
	}
	// Truncated packet
	bad := mkIPv4("10.88.0.2", "1.1.1.1", 32)
	if v := f.CheckClientToServer(bad[:15], peerIP); v != DropMalformed {
		t.Fatalf("expected DropMalformed for truncated packet, got %v", v)
	}
}
