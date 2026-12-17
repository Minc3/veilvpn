package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	tunPacketOffset    = 16
	steadyWriteTimeout = 20 * time.Second
)

// ActiveTunnel represents a running WireGuard or VeilTLS tunnel instance.
type ActiveTunnel interface {
	Stats() model.TrafficStats
	AssignedIP() string
	DNSSummary() string
	RouteSummary() string
	Wait() error
	Close()
}

type veilTlsRunner struct {
	ctx    context.Context
	cancel context.CancelFunc
	est    *EstablishedVeilTLS
	tunDev tun.Device
	netCfg *osNetConfig

	rxBytes            atomic.Int64
	txBytes            atomic.Int64
	droppedSrcMismatch atomic.Int64

	assignedIP   string
	dnsSummary   string
	routeSummary string

	doneOnce   sync.Once
	closeOnce  sync.Once
	deadlineMu sync.Mutex
	closing    bool
	doneCh     chan error
	wg         sync.WaitGroup
}

func (r *veilTlsRunner) setSteadyWriteDeadline() {
	r.deadlineMu.Lock()
	if !r.closing && r.est != nil && r.est.Conn != nil {
		_ = r.est.Conn.SetWriteDeadline(time.Now().Add(steadyWriteTimeout))
	}
	r.deadlineMu.Unlock()
}

func validateAssignedClientIP(addr netip.Addr) error {
	if !addr.IsValid() || !addr.Is4() {
		return errors.New("server assigned invalid IPv4 tunnel address")
	}
	b := addr.As4()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		(b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) {
		return fmt.Errorf("server assigned unsafe tunnel IP %s", addr.String())
	}
	return nil
}

func startVeilTlsTunnel(
	parentCtx context.Context,
	profile model.VpnProfile,
	effectiveRouting model.RoutingConfig,
) (ActiveTunnel, error) {
	if profile.VeilTls == nil {
		return nil, errors.New("VeilTLS configuration missing")
	}
	cfg := *profile.VeilTls

	phys, err := detectPhysicalNet()
	if err != nil {
		return nil, fmt.Errorf("detect physical network: %w", err)
	}

	serverV4s, serverV6s, err := ResolveHostIPs(parentCtx, cfg.ServerHost)
	if err != nil {
		return nil, err
	}

	// Dial VeilTLS bound to the physical interface so it can never loop through the TUN.
	// Prefer dialing IPv4 directly when available so dual-stack hosts stay on IPv4 transport
	// with full IPv6 leak sinkholing active!
	dialCfg := cfg
	var localDialAddr net.Addr
	if len(serverV4s) > 0 {
		if strings.TrimSpace(dialCfg.SniHost) == "" {
			dialCfg.SniHost = strings.TrimSpace(cfg.ServerHost)
		}
		serverV4s = []string{serverV4s[0]}
		dialCfg.ServerHost = serverV4s[0]
		localDialAddr = phys.localTCPAddr()
	}
	est, err := DialVeilTLS(parentCtx, dialCfg, phys.dialControl(), localDialAddr)
	if err != nil {
		return nil, err
	}

	serverPort := uint16(cfg.ServerPort)
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		serverPort = 443
	}

	// Pin ONLY the single cryptographically authenticated peer IP actually used by the TLS socket
	// (prevents unauthenticated extra DNS A records from creating bypass routes or skipping VPN DNS,
	// and keeps full-tunnel IPv6 leak sinkholing active on dual-stack domains!).
	if tcpAddr, ok := est.Conn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
		if tcpAddr.Port > 0 && tcpAddr.Port <= 65535 {
			serverPort = uint16(tcpAddr.Port)
		}
		if ip4 := tcpAddr.IP.To4(); ip4 != nil {
			serverV4s = []string{ip4.String()}
			serverV6s = nil
		} else {
			serverV4s = nil
			serverV6s = []string{tcpAddr.IP.String()}
		}
	}

	assigned := est.AssignedConfig
	if err := validateAssignedClientIP(assigned.ClientIP); err != nil {
		est.Close()
		return nil, err
	}
	mtu := int(assigned.MTU)
	if mtu < 576 || mtu > 1500 {
		mtu = 1360
	}
	prefixLen := int(assigned.PrefixLen)
	if prefixLen <= 0 || prefixLen > 32 {
		prefixLen = 24
	}

	rawTun, tunName, err := createPlatformTUN("veilvpn0", mtu)
	if err != nil {
		est.Close()
		return nil, fmt.Errorf("create TUN device: %w", err)
	}

	plan, err := buildNetPlan(
		tunName,
		assigned.ClientIP.String(),
		prefixLen,
		mtu,
		[]string{assigned.DNS.String()},
		serverV4s,
		serverV6s,
		6, // TCP (VeilTLS)
		serverPort,
		phys.isSocketBound(),
		effectiveRouting,
		phys,
	)
	if err != nil {
		_ = rawTun.Close()
		est.Close()
		return nil, err
	}

	var activeTun tun.Device = rawTun
	if plan.UseUserspacePortSplit {
		splitTun, err := NewPortSplitTun(rawTun, plan.SplitConfig, phys.dialControl(), phys.localTCPAddr(), phys.localUDPAddr())
		if err != nil {
			_ = rawTun.Close()
			est.Close()
			return nil, fmt.Errorf("init port-based split router: %w", err)
		}
		activeTun = splitTun
	}

	if parentCtx.Err() != nil {
		_ = activeTun.Close()
		est.Close()
		return nil, parentCtx.Err()
	}

	netCfg, err := applyOSNetworkConfig(plan, rawTun)
	if err != nil {
		_ = activeTun.Close()
		est.Close()
		return nil, fmt.Errorf("configure OS network: %w", err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	r := &veilTlsRunner{
		ctx:          ctx,
		cancel:       cancel,
		est:          est,
		tunDev:       activeTun,
		netCfg:       netCfg,
		assignedIP:   fmt.Sprintf("%s/%d", assigned.ClientIP.String(), prefixLen),
		dnsSummary:   plan.DNSSummary,
		routeSummary: plan.RouteSummary,
		doneCh:       make(chan error, 1),
	}

	r.wg.Add(3)
	go r.tunToNetLoop(mtu, assigned.ClientIP)
	go r.netToTunLoop()
	go r.keepaliveLoop()
	go func() {
		r.wg.Wait()
		r.finish(nil)
	}()

	return r, nil
}

func (r *veilTlsRunner) tunToNetLoop(mtu int, assignedIP netip.Addr) {
	defer r.wg.Done()
	batch := r.tunDev.BatchSize()
	if batch < 1 {
		batch = 1
	}
	if batch > 16 {
		batch = 16
	}
	bufSize := tunPacketOffset + mtu + 256
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, bufSize)
	}
	var assignedBytes [4]byte
	if assignedIP.Is4() {
		assignedBytes = assignedIP.As4()
	}

	for {
		n, err := r.tunDev.Read(bufs, sizes, tunPacketOffset)
		if err != nil {
			r.finish(err)
			return
		}
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz < 20 {
				continue
			}
			pkt := bufs[i][tunPacketOffset : tunPacketOffset+sz]
			if pkt[0]>>4 != 4 {
				continue
			}
			if pkt[12] != assignedBytes[0] || pkt[13] != assignedBytes[1] || pkt[14] != assignedBytes[2] || pkt[15] != assignedBytes[3] {
				drops := r.droppedSrcMismatch.Add(1)
				if drops == 1 || drops%1000 == 0 {
					log.Printf("[veilvpn] dropped %d TUN packet(s) with unexpected source IP %d.%d.%d.%d (expected %s)",
						drops, pkt[12], pkt[13], pkt[14], pkt[15], assignedIP.String())
				}
				continue
			}
			r.setSteadyWriteDeadline()
			if err := r.est.Frames.WriteFrame(crypto.FrameData, pkt); err != nil {
				r.finish(err)
				return
			}
			r.txBytes.Add(int64(len(pkt)))
		}
	}
}

func (r *veilTlsRunner) netToTunLoop() {
	defer r.wg.Done()
	writeBuf := make([]byte, tunPacketOffset+crypto.MaxPayloadLen)
	bufs := [][]byte{writeBuf}

	for {
		_ = r.est.Conn.SetReadDeadline(time.Now().Add(steadyReadTimeout))
		ft, payload, err := r.est.Frames.ReadFrame()
		if err != nil {
			r.finish(err)
			return
		}
		switch ft {
		case crypto.FrameData:
			if len(payload) < 20 || payload[0]>>4 != 4 {
				continue
			}
			if tunPacketOffset+len(payload) > len(writeBuf) {
				continue
			}
			copy(writeBuf[tunPacketOffset:], payload)
			bufs[0] = writeBuf[:tunPacketOffset+len(payload)]
			if _, err := r.tunDev.Write(bufs, tunPacketOffset); err != nil {
				r.finish(err)
				return
			}
			r.rxBytes.Add(int64(len(payload)))
		case crypto.FramePing:
			r.setSteadyWriteDeadline()
			_ = r.est.Frames.WriteFrame(crypto.FramePong, payload)
		case crypto.FramePong:
		case crypto.FrameClose:
			r.finish(errors.New("server closed VeilTLS session"))
			return
		}
	}
}

func (r *veilTlsRunner) keepaliveLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()
	var ts [8]byte
	for {
		select {
		case <-r.ctx.Done():
			return
		case now := <-ticker.C:
			binary.BigEndian.PutUint64(ts[:], uint64(now.UnixMilli()))
			r.setSteadyWriteDeadline()
			if err := r.est.Frames.WriteFrame(crypto.FramePing, ts[:]); err != nil {
				r.finish(err)
				return
			}
		}
	}
}

func (r *veilTlsRunner) finish(err error) {
	r.doneOnce.Do(func() {
		r.cancel()
		r.est.Close()
		_ = r.tunDev.Close()
		r.doneCh <- err
		close(r.doneCh)
	})
}

func (r *veilTlsRunner) Stats() model.TrafficStats {
	return model.TrafficStats{
		RxBytes: r.rxBytes.Load(),
		TxBytes: r.txBytes.Load(),
	}
}

func (r *veilTlsRunner) AssignedIP() string   { return r.assignedIP }
func (r *veilTlsRunner) DNSSummary() string   { return r.dnsSummary }
func (r *veilTlsRunner) RouteSummary() string { return r.routeSummary }

func (r *veilTlsRunner) Wait() error {
	err, ok := <-r.doneCh
	if !ok {
		return nil
	}
	return err
}

func (r *veilTlsRunner) Close() {
	r.closeOnce.Do(func() {
		r.deadlineMu.Lock()
		r.closing = true
		// Short deadline ensures a stalled socket unblocks immediately instead of hanging for OS TCP timeout!
		if r.est != nil && r.est.Conn != nil {
			_ = r.est.Conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		}
		r.deadlineMu.Unlock()
		if r.est != nil && r.est.Frames != nil {
			_ = r.est.Frames.WriteFrame(crypto.FrameClose, nil)
		}
		r.finish(nil)
		r.wg.Wait()
		if r.netCfg != nil {
			r.netCfg.Close()
		}
	})
}
