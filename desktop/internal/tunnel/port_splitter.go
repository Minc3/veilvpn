package tunnel

import (
	"context"
	"fmt"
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
	splitNICID             = tcpip.NICID(1)
	maxBypassTCPConns      = 2048
	maxBypassUDPConns      = 1024
	bypassQueueDepth       = 2048
	bypassDialTimeout      = 10 * time.Second
	bypassTCPIdleTime      = 5 * time.Minute
	bypassTCPHalfCloseTime = 30 * time.Second
	bypassUDPIdleTime      = 35 * time.Second
	fragCacheTTL           = 15 * time.Second
	fragCacheMaxEntries    = 256
)

var (
	tcpCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
	udpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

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
	ServerProto   uint8  // 6=TCP (VeilTLS), 17=UDP (WireGuard); 0 exempts all ports on ServerIPs
	ServerPort    uint16 // Outer VPN server transport port (e.g. 443 or 51820)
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
	// 1. Never route the VPN's own outer transport packets back into the tunnel.
	//    When ServerProto and ServerPort are set (e.g. TCP/443 for VeilTLS or UDP/51820 for WireGuard),
	//    ONLY that transport tuple is exempted — allowing other ports on the same server IP
	//    (such as SSH TCP/22) to match PortRules and traverse the VPN tunnel!
	for _, sip := range c.ServerIPs {
		if dstIP == sip {
			if c.ServerProto == 0 || c.ServerPort == 0 || !hasPort || (proto == c.ServerProto && dstPort == c.ServerPort) {
				return false
			}
			break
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

// isBypassableUnicastIPv4 returns true only for unicast TCP/UDP IPv4 packets that should enter
// the userspace bypass stack. Multicast (mDNS/SSDP), broadcast (NetBIOS/DHCP), loopback,
// link-local, and non-TCP/UDP packets are dropped before gVisor so they cannot exhaust UDP slots.
func isBypassableUnicastIPv4(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	proto := pkt[9]
	if proto != 6 && proto != 17 {
		return false
	}
	b0 := pkt[16]
	b1 := pkt[17]
	if b0 == 0 || b0 == 127 || b0 >= 224 || (b0 == 169 && b1 == 254) {
		return false
	}
	return true
}

// PortSplitTun wraps a real OS tun.Device (e.g. Wintun on Windows) so outbound packets matching
// configured destination ports (e.g. TCP/22 SSH) or included CIDRs go through the VPN tunnel,
// while non-matching unicast TCP/UDP packets are transparently forwarded out the physical network
// interface using an embedded gVisor userspace netstack bound via DialControlFunc + LocalAddr.
//
// Bypass inbound injection and outbound reply writing run on dedicated goroutines completely
// decoupled from Read(), so heavy non-VPN traffic can NEVER block or starve VPN packets.
type PortSplitTun struct {
	inner       tun.Device
	cfg         PortSplitConfig
	dialControl DialControlFunc
	localTCP    net.Addr
	localUDP    net.Addr

	ep          *channel.Endpoint
	stk         *stack.Stack
	bypassCh    chan []byte
	inboundDone chan struct{}

	writeMu   sync.Mutex
	closeMu   sync.Mutex
	fragCache map[fragKey]fragEntry
	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	wg        sync.WaitGroup

	activeTCP     atomic.Int32
	activeUDP     atomic.Int32
	droppedBypass atomic.Int64
}

func NewPortSplitTun(
	inner tun.Device,
	cfg PortSplitConfig,
	control DialControlFunc,
	localTCP net.Addr,
	localUDP net.Addr,
) (*PortSplitTun, error) {
	if cfg.MTU < 576 || cfg.MTU > 1500 {
		cfg.MTU = 1380
	}
	ep := channel.New(bypassQueueDepth, uint32(cfg.MTU), "")
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		stk.Close()
		return nil, fmt.Errorf("enable TCP SACK: %v", err)
	}
	if err := stk.CreateNIC(splitNICID, ep); err != nil {
		stk.Close()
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
		localTCP:    localTCP,
		localUDP:    localUDP,
		ep:          ep,
		stk:         stk,
		bypassCh:    make(chan []byte, bypassQueueDepth),
		inboundDone: make(chan struct{}),
		fragCache:   make(map[fragKey]fragEntry),
		ctx:         ctx,
		cancel:      cancel,
	}

	tcpFwd := tcp.NewForwarder(stk, 0, maxBypassTCPConns, p.handleBypassTCP)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(stk, p.handleBypassUDP)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		// Pre-check before udpFwd.HandlePacket clones pkt so saturated/closed state never leaks PacketBuffers.
		if p.closed.Load() || p.activeUDP.Load() >= maxBypassUDPConns {
			return true
		}
		return udpFwd.HandlePacket(id, pkt)
	})

	p.wg.Add(2)
	go p.bypassInboundLoop()
	go p.bypassOutboundLoop()
	return p, nil
}

// bypassInboundLoop feeds queued non-VPN IPv4 packets into gVisor off the TUN Read() hot path.
func (p *PortSplitTun) bypassInboundLoop() {
	defer p.wg.Done()
	defer close(p.inboundDone)
	for {
		select {
		case <-p.ctx.Done():
			return
		case raw := <-p.bypassCh:
			if p.closed.Load() {
				return
			}
			buf := buffer.MakeWithData(raw)
			pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
			p.ep.InjectInbound(ipv4.ProtocolNumber, pktBuf)
			pktBuf.DecRef()
		}
	}
}

// bypassOutboundLoop drains reply IPv4 packets generated by gVisor and writes them back to the OS TUN.
func (p *PortSplitTun) bypassOutboundLoop() {
	defer p.wg.Done()
	writeBuf := make([]byte, tunPacketOffset+p.cfg.MTU+256)
	bufs := [][]byte{writeBuf}

	for {
		pkt := p.ep.ReadContext(p.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 && !p.closed.Load() {
			if tunPacketOffset+len(raw) > len(writeBuf) {
				writeBuf = make([]byte, tunPacketOffset+len(raw))
			}
			copy(writeBuf[tunPacketOffset:], raw)
			bufs[0] = writeBuf[:tunPacketOffset+len(raw)]
			p.writeMu.Lock()
			_, _ = p.inner.Write(bufs, tunPacketOffset)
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
			LocalAddr: p.localTCP,
			Control:   p.dialControl,
		}
		remoteConn, dialErr := dialer.DialContext(dialCtx, "tcp4", dstAddr)
		cancel()
		if dialErr != nil {
			r.Complete(true)
			return
		}
		defer remoteConn.Close()

		if p.closed.Load() || p.ctx.Err() != nil {
			r.Complete(true)
			return
		}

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
			copyWithIdleTimeout(remoteConn, localConn, bypassTCPIdleTime)
			if tc, ok := remoteConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			// Bound half-closed zombie flows so they cannot hold bypass TCP slots indefinitely.
			_ = remoteConn.SetReadDeadline(time.Now().Add(bypassTCPHalfCloseTime))
		}()
		go func() {
			defer copyWg.Done()
			copyWithIdleTimeout(localConn, remoteConn, bypassTCPIdleTime)
			_ = localConn.CloseWrite()
			_ = localConn.SetReadDeadline(time.Now().Add(bypassTCPHalfCloseTime))
		}()
		copyWg.Wait()
	}()
}

func copyWithIdleTimeout(dst, src net.Conn, idle time.Duration) {
	bufPtr := tcpCopyBufPool.Get().(*[]byte)
	defer tcpCopyBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, rErr := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
		}
		if rErr != nil {
			return
		}
	}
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
			Timeout:   bypassDialTimeout,
			LocalAddr: p.localUDP,
			Control:   p.dialControl,
		}
		remoteConn, dialErr := dialer.DialContext(dialCtx, "udp4", dstAddr)
		cancel()
		if dialErr != nil {
			return
		}
		defer remoteConn.Close()

		// Immediately abort both UDP sockets when PortSplitTun.Close() cancels p.ctx.
		stopClose := context.AfterFunc(p.ctx, func() {
			_ = localConn.Close()
			_ = remoteConn.Close()
		})
		defer stopClose()

		// Track bidirectional activity so active UDP flows with >35s asymmetric periods
		// (e.g. 25s WireGuard keepalives or periodic beacons) never lose their reply reader.
		var lastActive atomic.Int64
		lastActive.Store(time.Now().UnixNano())

		stop := make(chan struct{})
		go func() {
			defer close(stop)
			defer func() { _ = localConn.Close() }()
			bufPtr := udpBufPool.Get().(*[]byte)
			defer udpBufPool.Put(bufPtr)
			buf := *bufPtr
			for {
				_ = remoteConn.SetReadDeadline(time.Now().Add(bypassUDPIdleTime))
				n, err := remoteConn.Read(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() && p.ctx.Err() == nil &&
						time.Since(time.Unix(0, lastActive.Load())) < bypassUDPIdleTime {
						continue
					}
					return
				}
				lastActive.Store(time.Now().UnixNano())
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
				if ne, ok := err.(net.Error); ok && ne.Timeout() && p.ctx.Err() == nil &&
					time.Since(time.Unix(0, lastActive.Load())) < bypassUDPIdleTime {
					continue
				}
				break
			}
			lastActive.Store(time.Now().UnixNano())
			if _, err := remoteConn.Write(buf[:n]); err != nil {
				break
			}
		}
		_ = remoteConn.Close()
		_ = localConn.Close()
		<-stop
	}()
}

func (p *PortSplitTun) enqueueBypassPacket(pkt []byte) {
	if p.closed.Load() || !isBypassableUnicastIPv4(pkt) {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case p.bypassCh <- cp:
	default:
		p.droppedBypass.Add(1)
	}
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
// non-matching unicast IPv4 packets are queued asynchronously to the physical bypass netstack.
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
				p.enqueueBypassPacket(pkt)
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
	// Detach NIC and wait for bypassInboundLoop to exit BEFORE p.stk.Close() so no in-flight
	// InjectInbound can race with gVisor's Fragmentation.Release().
	_ = p.stk.RemoveNIC(splitNICID)
	p.ep.Close()
	<-p.inboundDone
	p.stk.Close()
	err := p.inner.Close()

	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		p.wg.Wait()
	}()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-waitDone:
			return err
		case <-ticker.C:
			// Abort any TCP endpoint that raced into RegisterTransportEndpoint right before Close().
			for _, ep := range p.stk.RegisteredEndpoints() {
				ep.Abort()
			}
		}
	}
}

var _ tun.Device = (*PortSplitTun)(nil)
