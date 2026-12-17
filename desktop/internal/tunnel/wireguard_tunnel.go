package tunnel

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/Minc3/veilvpn/desktop/internal/crypto"
	"github.com/Minc3/veilvpn/desktop/internal/model"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type wireGuardRunner struct {
	dev          *device.Device
	tunDev       tun.Device
	netCfg       *osNetConfig
	assignedIP   string
	dnsSummary   string
	routeSummary string

	closeOnce sync.Once
	doneCh    chan error
}

func startWireGuardTunnel(
	parentCtx context.Context,
	profile model.VpnProfile,
	effectiveRouting model.RoutingConfig,
) (ActiveTunnel, error) {
	if profile.WireGuard == nil {
		return nil, errors.New("WireGuard configuration missing")
	}
	wg := *profile.WireGuard

	phys, err := detectPhysicalNet()
	if err != nil {
		return nil, fmt.Errorf("detect physical network: %w", err)
	}

	epHost, epPort, err := net.SplitHostPort(strings.TrimSpace(wg.Endpoint))
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard endpoint %q: %w", wg.Endpoint, err)
	}
	epPortNum, err := strconv.Atoi(epPort)
	if err != nil || epPortNum < 1 || epPortNum > 65535 {
		return nil, fmt.Errorf("invalid WireGuard endpoint port %q", epPort)
	}
	serverV4s, serverV6s, err := ResolveHostIPs(parentCtx, epHost)
	if err != nil {
		return nil, err
	}
	resolvedEndpoint := ""
	if len(serverV4s) > 0 {
		resolvedEndpoint = net.JoinHostPort(serverV4s[0], epPort)
		// WireGuard connects strictly over IPv4 here, so clear unused AAAA records
		// to keep full-tunnel IPv6 leak sinkholing active on dual-stack server domains!
		serverV4s = []string{serverV4s[0]}
		serverV6s = nil
	} else if len(serverV6s) > 0 {
		resolvedEndpoint = net.JoinHostPort(serverV6s[0], epPort)
		serverV6s = []string{serverV6s[0]}
	} else {
		return nil, errors.New("could not resolve WireGuard endpoint IP")
	}

	localIP, prefixLen, err := extractFirstIPv4Address(wg.Addresses)
	if err != nil {
		return nil, err
	}
	mtu := wg.MTU
	if mtu < 576 || mtu > 1500 {
		mtu = 1420
	}

	var profileDNS []string
	for _, part := range strings.Split(wg.DNS, ",") {
		if t := strings.TrimSpace(part); t != "" {
			profileDNS = append(profileDNS, t)
		}
	}

	rawTun, tunName, err := createPlatformTUN("veilwg0", mtu)
	if err != nil {
		return nil, fmt.Errorf("create WireGuard TUN device: %w", err)
	}

	plan, err := buildNetPlan(
		tunName,
		localIP,
		prefixLen,
		mtu,
		profileDNS,
		serverV4s,
		serverV6s,
		17, // UDP (WireGuard)
		uint16(epPortNum),
		false, // updated right after wgDev.Up() + bindWireGuardToPhysical()
		effectiveRouting,
		phys,
	)
	if err != nil {
		_ = rawTun.Close()
		return nil, err
	}

	var activeTun tun.Device = rawTun
	if plan.UseUserspacePortSplit {
		splitTun, err := NewPortSplitTun(rawTun, plan.SplitConfig, phys.dialControl(), phys.localTCPAddr(), phys.localUDPAddr())
		if err != nil {
			_ = rawTun.Close()
			return nil, fmt.Errorf("init port-based split router: %w", err)
		}
		activeTun = splitTun
	}

	logger := device.NewLogger(device.LogLevelError, "[veilvpn-wg] ")
	wgBind := conn.NewDefaultBind()
	wgDev := device.NewDevice(activeTun, wgBind, logger)

	uapi, err := buildWireGuardUAPI(wg, resolvedEndpoint, plan)
	if err != nil {
		wgDev.Close()
		return nil, err
	}
	if err := wgDev.IpcSet(uapi); err != nil {
		wgDev.Close()
		return nil, fmt.Errorf("apply WireGuard config: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return nil, fmt.Errorf("bring WireGuard device up: %w", err)
	}
	plan.OuterSocketBound = bindWireGuardToPhysical(wgBind, phys, len(serverV4s) == 0 && len(serverV6s) > 0)

	if parentCtx.Err() != nil {
		wgDev.Close()
		return nil, parentCtx.Err()
	}

	netCfg, err := applyOSNetworkConfig(plan, rawTun)
	if err != nil {
		wgDev.Close()
		return nil, fmt.Errorf("configure WireGuard OS network: %w", err)
	}

	r := &wireGuardRunner{
		dev:          wgDev,
		tunDev:       activeTun,
		netCfg:       netCfg,
		assignedIP:   fmt.Sprintf("%s/%d", localIP, prefixLen),
		dnsSummary:   plan.DNSSummary,
		routeSummary: plan.RouteSummary,
		doneCh:       make(chan error, 1),
	}

	go func() {
		select {
		case <-parentCtx.Done():
			r.Close()
		case <-wgDev.Wait():
			r.closeOnce.Do(func() {
				if r.netCfg != nil {
					r.netCfg.Close()
				}
				r.doneCh <- nil
				close(r.doneCh)
			})
		}
	}()

	return r, nil
}

func buildWireGuardUAPI(wg model.WireGuardConfig, resolvedEndpoint string, plan netPlan) (string, error) {
	priv, err := crypto.ParseKey(wg.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("parse WireGuard private key: %w", err)
	}
	defer priv.Zero()
	pub, err := crypto.ParseKey(wg.PeerPublicKey)
	if err != nil {
		return "", fmt.Errorf("parse WireGuard peer public key: %w", err)
	}
	var pskHex string
	if strings.TrimSpace(wg.PresharedKey) != "" {
		psk, err := crypto.ParseKey(wg.PresharedKey)
		if err != nil {
			return "", fmt.Errorf("parse WireGuard PSK: %w", err)
		}
		pskHex = hex.EncodeToString(psk[:])
		psk.Zero()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(priv[:]))
	if mark := linuxWireGuardFwMark(); mark != 0 {
		fmt.Fprintf(&b, "fwmark=%d\n", mark)
	}
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(pub[:]))
	if pskHex != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", resolvedEndpoint)
	if wg.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", wg.PersistentKeepalive)
	}

	// When port-based routing is active, WireGuard's cryptokey AllowedIPs must permit 0.0.0.0/0
	// because OS policy routing / PortSplitTun decides which packets enter the TUN by destination port.
	if plan.PortRoutingActive || plan.IsFullTunnel {
		b.WriteString("allowed_ip=0.0.0.0/0\n")
	} else {
		for _, c := range plan.EffectiveCIDRs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", c.String())
		}
	}
	return b.String(), nil
}

func extractFirstIPv4Address(raw string) (string, int, error) {
	for _, tok := range strings.Split(raw, ",") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(t); err == nil && pfx.Addr().Is4() {
			return pfx.Addr().String(), pfx.Bits(), nil
		}
		if addr, err := netip.ParseAddr(t); err == nil && addr.Is4() {
			return addr.String(), 32, nil
		}
	}
	return "", 0, errors.New("no valid IPv4 address in WireGuard Interface.Address")
}

func (r *wireGuardRunner) Stats() model.TrafficStats {
	raw, err := r.dev.IpcGet()
	if err != nil {
		return model.TrafficStats{}
	}
	var rx, tx int64
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				rx += n
			}
		} else if v, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				tx += n
			}
		}
	}
	return model.TrafficStats{RxBytes: rx, TxBytes: tx}
}

func (r *wireGuardRunner) AssignedIP() string   { return r.assignedIP }
func (r *wireGuardRunner) DNSSummary() string   { return r.dnsSummary }
func (r *wireGuardRunner) RouteSummary() string { return r.routeSummary }

func (r *wireGuardRunner) Wait() error {
	err, ok := <-r.doneCh
	if !ok {
		return nil
	}
	return err
}

func (r *wireGuardRunner) Close() {
	r.closeOnce.Do(func() {
		if r.netCfg != nil {
			r.netCfg.Close()
		}
		r.dev.Close()
		r.doneCh <- nil
		close(r.doneCh)
	})
}
