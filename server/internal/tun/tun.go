package tun

import (
	"io"
	"net/netip"
)

// Device abstracts a Layer-3 TUN device so the server can run on Linux /dev/net/tun
// and be tested hermetically with an in-memory implementation.
type Device interface {
	Name() string
	MTU() int
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	io.Closer
}

// Options configures the Linux TUN interface and optional NAT/firewall egress rules.
type Options struct {
	Name         string
	ServerCIDR   netip.Prefix
	MTU          int
	EnableNAT    bool
	EgressIface  string
	BlockedCIDRs []netip.Prefix
}
