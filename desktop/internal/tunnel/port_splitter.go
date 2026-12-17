package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	splitNICID          = tcpip.NICID(1)
	maxBypassTCPConns   = 512
	maxBypassUDPConns   = 256
	bypassDialTimeout   = 10 * time.Second
	bypassUDPIdleTime   = 45 * time.Second
	fragCacheTTL        = 15 * time.Second
	fragCacheMaxEntries = 256
)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type fragKey struct {
	srcIP uint32
	dstIP uint32
	ipID  uint16
	proto uint8
}

type fragEntry struct {
	useVPN    bool
	expiresAt time.Time
}

// PortSplitConfig defines the packet-level port/CIDR split policy for PortSplitTun.
type PortSplitConfig struct {
	Mode          model.PortRoutingMode
	PortRules     []routing.PortRule
	IncludedCIDRs []routing.IPv4Cidr
	ExcludedCIDRs []routing.IPv4Cidr
	ServerIPs     []uint32
	VpnDnsIPs     []uint32
	MTU           int
}

// ShouldRouteOverVPN evaluates whether a raw outbound IPv4 packet should enter the VPN tunnel
// (true) or bypass directly out the physical network interface (false).
func (c *PortSplitConfig) ShouldRouteOverVPN(pkt []byte) bool {
	dstIP, proto, dstPort, hasPort, ok := routing.InspectIPv4Packet(pkt)
	if !ok {
		return false
	}
	// 1. Never route VPN server control/data packets back into the tunnel.
	for _, sip := range c.ServerIPs {
		if dstIP == sip {
			return false
		}
	}
	// 2. Always route configured VPN DNS server IPs through the VPN (even if inside RFC1918
	//    when "Bypass Local LAN" is enabled, e.g. 10.66.0.1!).
	for _, dnsIP := range c.VpnDnsIPs {
		if dstIP == dnsIP {
			return true
		}
	}
	// 3. Honor explicit excluded CIDRs (e.g. local LAN).
	for _, exc := range c.ExcludedCIDRs {
		if exc.ContainsIP(dstIP) {
			return false
		}
	}
	// 4. Route packets matching configured destination port rules (e.g. TCP/22 SSH) over the VPN!
	if hasPort && routing.MatchesAnyPortRule(c.PortRules, proto, dstPort) {
		return true
	}
	// 5. In INCLUDE_WITH_CIDRS mode, also route packets matching effective Included CIDRs over VPN.
	if c.Mode == model.PortRoutingIncludeWithCidrs {
		for _, inc := range c.IncludedCIDRs {
			if inc.ContainsIP(dstIP) {
				return true
			}
		}
	}
	return false
}

// PortSplitTun wraps a real OS tun.Device (e.g. Wintun on Windows) so outbound packets matching
// configured destination ports (e.g. TCP/22 SSH) or included CIDRs go through the VPN tunnel,
// while non-matching TCP/UDP packets are transparently forwarded out the physical network interface
// using an embedded gVisor userspace netstack bound via DialControlFunc (IP_UNICAST_IF on Windows).
type PortSplitTun struct {
	inner       tun.Device
	cfg         PortSplitConfig
	dialControl DialControlFunc

	ep           *channel.Endpoint
	stk          *stack.Stack
	notifyHandle *channel.NotificationHandle

	writeMu   sync.Mutex
	closeMu   sync.Mutex
	fragCache map[fragKey]fragEntry
	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	wg        sync.WaitGroup

	activeTCP atomic.Int32
	activeUDP atomic.Int32
}

func NewPortSplitTun(inner tun.Device, cfg PortSplitConfig, control DialControlFunc) (*PortSplitTun, error) {
	if cfg.MTU < 576 || cfg.MTU > 1500 {
		cfg.MTU = 1380
	}
	ep := channel.New(1024, uint32(cfg.MTU), "")
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		return nil, fmt.Errorf("enable TCP SACK: %v", err)
	}
	if err := stk.CreateNIC(splitNICID, ep); err != nil {
		return nil, fmt.Errorf("create bypass NIC: %v", err)
	}
	if err := stk.SetPromiscuousMode(splitNICID, true); err != nil {
		stk.Close()
		return nil, fmt.Errorf("enable promiscuous mode: %v", err)
	}
	if err := stk.SetSpoofing(splitNICID, true); err != nil {
		stk.Close()
		return nil, fmt.Errorf("enable spoofing mode: %v", err)
	}
	stk.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: splitNICID})

	ctx, cancel := context.WithCancel(context.Background())
	p := &PortSplitTun{
		inner:       inner,
		cfg:         cfg,
		dialControl: control,
		ep:          ep,
		stk:         stk,
		fragCache:   make(map[fragKey]fragEntry),
		ctx:         ctx,
		cancel:      cancel,
	}

	tcpFwd := tcp.NewForwarder(stk, 0, maxBypassTCPConns, p.handleBypassTCP)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(stk, p.handleBypassUDP)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	p.notifyHandle = ep.AddNotify(p)
	return p, nil
}

// WriteNotify is called by gVisor's channel.Endpoint whenever the bypass netstack emits a reply IPv4 packet.
func (p *PortSplitTun) WriteNotify() {
	for {
		pkt := p.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 && !p.closed.Load() {
			buf := make([]byte, tunPacketOffset+len(raw))
			copy(buf[tunPacketOffset:], raw)
			p.writeMu.Lock()
			_, _ = p.inner.Write([][]byte{buf}, tunPacketOffset)
			p.writeMu.Unlock()
		}
		view.Release()
		pkt.DecRef()
	}
}

func (p *PortSplitTun) handleBypassTCP(r *tcp.ForwarderRequest) {
	p.closeMu.Lock()
	if p.closed.Load() || p.activeTCP.Load() >= maxBypassTCPConns {
		p.closeMu.Unlock()
		r.Complete(true)
		return
	}
	p.activeTCP.Add(1)
	p.wg.Add(1)
	p.closeMu.Unlock()

	id := r.ID()
	dstIP := net.IP(id.LocalAddress.AsSlice()).String()
	dstAddr := net.JoinHostPort(dstIP, fmt.Sprintf("%d", id.LocalPort))

	go func() {
		defer p.wg.Done()
		defer p.activeTCP.Add(-1)

		// Dial remote BEFORE sending SYN-ACK so refused/unreachable ports receive a clean TCP RST.
		dialCtx, cancel := context.WithTimeout(p.ctx, bypassDialTimeout)
		dialer := &net.Dialer{
			Timeout:   bypassDialTimeout,
			KeepAlive: 30 * time.Second,
			Control:   p.dialControl,
		}
		remoteConn, dialErr := dialer.DialContext(dialCtx, "tcp4", dstAddr)
		cancel()
		if dialErr != nil {
			r.Complete(true)
			return
		}
		defer remoteConn.Close()

		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)

		localConn := gonet.NewTCPConn(&wq, ep)
		defer localConn.Close()

		stopClose := context.AfterFunc(p.ctx, func() {
			_ = localConn.Close()
			_ = remoteConn.Close()
		})
		defer stopClose()

		var copyWg sync.WaitGroup
		copyWg.Add(2)
		go func() {
			defer copyWg.Done()
			_, _ = io.Copy(remoteConn, localConn)
			if tc, ok := remoteConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer copyWg.Done()
			_, _ = io.Copy(localConn, remoteConn)
			_ = localConn.CloseWrite()
		}()
		copyWg.Wait()
	}()
}

func (p *PortSplitTun) handleBypassUDP(r *udp.ForwarderRequest) {
	p.closeMu.Lock()
	if p.closed.Load() || p.activeUDP.Load() >= maxBypassUDPConns {
		p.closeMu.Unlock()
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		p.closeMu.Unlock()
		return
	}
	p.activeUDP.Add(1)
	p.wg.Add(1)
	p.closeMu.Unlock()

	id := r.ID()
	dstIP := net.IP(id.LocalAddress.AsSlice()).String()
	dstAddr := net.JoinHostPort(dstIP, fmt.Sprintf("%d", id.LocalPort))

	go func() {
		defer p.wg.Done()
		defer p.activeUDP.Add(-1)

		localConn := gonet.NewUDPConn(&wq, ep)
		defer localConn.Close()

		dialCtx, cancel := context.WithTimeout(p.ctx, bypassDialTimeout)
		dialer := &net.Dialer{
			Timeout: bypassDialTimeout,
			Control: p.dialControl,
		}
		remoteConn, dialErr := dialer.DialContext(dialCtx, "udp4", dstAddr)
		cancel()
		if dialErr != nil {
			return
		}
		defer remoteConn.Close()

		// Immediately abort both UDP sockets when PortSplitTun.Close() cancels p.ctx (no 45s hang!)
		stopClose := context.AfterFunc(p.ctx, func() {
			_ = localConn.Close()
			_ = remoteConn.Close()
		})
		defer stopClose()

		stop := make(chan struct{})
		go func() {
			defer close(stop)
			bufPtr := udpBufPool.Get().(*[]byte)
			defer udpBufPool.Put(bufPtr)
			buf := *bufPtr
			for {
				_ = remoteConn.SetReadDeadline(time.Now().Add(bypassUDPIdleTime))
				n, err := remoteConn.Read(buf)
				if err != nil {
					return
				}
				if _, err := localConn.Write(buf[:n]); err != nil {
					return
				}
			}
		}()

		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = localConn.SetReadDeadline(time.Now().Add(bypassUDPIdleTime))
			n, err := localConn.Read(buf)
			if err != nil {
				break
			}
			if _, err := remoteConn.Write(buf[:n]); err != nil {
				break
			}
		}
		_ = remoteConn.Close()
		<-stop
	}()
}

func (p *PortSplitTun) injectBypassPacket(pkt []byte) {
	if p.closed.Load() || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	buf := buffer.MakeWithData(append([]byte(nil), pkt...))
	pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
	p.ep.InjectInbound(ipv4.ProtocolNumber, pktBuf)
	pktBuf.DecRef()
}

func (p *PortSplitTun) decidePacketRoute(pkt []byte) bool {
	srcIP, dstIP, ipID, proto, fragOff, moreFrags, ok := routing.InspectIPv4FragmentInfo(pkt)
	if !ok {
		return false
	}
	if fragOff > 0 {
		// Non-initial IPv4 fragment: follow the first fragment's routing decision
		k := fragKey{srcIP: srcIP, dstIP: dstIP, ipID: ipID, proto: proto}
		if ent, exists := p.fragCache[k]; exists && time.Now().Before(ent.expiresAt) {
			if !moreFrags {
				delete(p.fragCache, k)
			}
			return ent.useVPN
		}
		return p.cfg.ShouldRouteOverVPN(pkt)
	}

	useVPN := p.cfg.ShouldRouteOverVPN(pkt)
	if moreFrags {
		now := time.Now()
		if len(p.fragCache) >= fragCacheMaxEntries {
			for k, v := range p.fragCache {
				if now.After(v.expiresAt) {
					delete(p.fragCache, k)
				}
			}
		}
		if len(p.fragCache) < fragCacheMaxEntries {
			p.fragCache[fragKey{srcIP: srcIP, dstIP: dstIP, ipID: ipID, proto: proto}] = fragEntry{
				useVPN:    useVPN,
				expiresAt: now.Add(fragCacheTTL),
			}
		}
	}
	return useVPN
}

// Read returns ONLY outbound packets that match the VPN routing policy (ports/CIDRs/VPN DNS);
// non-matching IPv4 packets are transparently forwarded to the physical bypass netstack.
func (p *PortSplitTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := p.inner.Read(bufs, sizes, offset)
		if err != nil {
			return 0, err
		}
		vpnCount := 0
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz < 20 {
				continue
			}
			pkt := bufs[i][offset : offset+sz]
			if pkt[0]>>4 != 4 {
				continue
			}
			if p.decidePacketRoute(pkt) {
				if vpnCount != i {
					copy(bufs[vpnCount][offset:offset+sz], pkt)
					sizes[vpnCount] = sz
				}
				vpnCount++
			} else {
				p.injectBypassPacket(pkt)
			}
		}
		if vpnCount > 0 {
			return vpnCount, nil
		}
	}
}

func (p *PortSplitTun) Write(bufs [][]byte, offset int) (int, error) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.inner.Write(bufs, offset)
}

func (p *PortSplitTun) File() *os.File          { return p.inner.File() }
func (p *PortSplitTun) MTU() (int, error)       { return p.inner.MTU() }
func (p *PortSplitTun) Name() (string, error)   { return p.inner.Name() }
func (p *PortSplitTun) Events() <-chan tun.Event { return p.inner.Events() }
func (p *PortSplitTun) BatchSize() int          { return p.inner.BatchSize() }

func (p *PortSplitTun) Close() error {
	p.closeMu.Lock()
	if !p.closed.CompareAndSwap(false, true) {
		p.closeMu.Unlock()
		return nil
	}
	p.closeMu.Unlock()

	p.cancel()
	if p.notifyHandle != nil {
		p.ep.RemoveNotify(p.notifyHandle)
	}
	p.stk.Close()
	err := p.inner.Close()
	p.wg.Wait()
	return err
}

var _ tun.Device = (*PortSplitTun)(nil)
var _ channel.Notification = (*PortSplitTun)(nil)
