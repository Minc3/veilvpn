package tunnel

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Minc3/veilvpn/desktop/internal/model"
	"github.com/Minc3/veilvpn/desktop/internal/routing"
	"github.com/Minc3/veilvpn/desktop/internal/store"
)

const AppVersion = "1.6.0"

// WifiSnapshot represents the current local Wi-Fi SSID and IPv4 addresses.
type WifiSnapshot struct {
	Connected  bool
	SSID       string
	LocalIPv4s []string
}

func listAllLocalIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if strings.HasPrefix(lower, "veil") || strings.HasPrefix(lower, "tun") || strings.HasPrefix(lower, "wg") || strings.HasPrefix(lower, "docker") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					out = append(out, ip4.String())
				}
			}
		}
	}
	return out
}

func matchTrustedNetwork(snap WifiSnapshot, ssids, subnets []string) string {
	if !snap.Connected {
		return ""
	}
	if snap.SSID != "" {
		for _, s := range ssids {
			if strings.EqualFold(strings.TrimSpace(s), snap.SSID) {
				return snap.SSID
			}
		}
	}
	if len(subnets) > 0 && len(snap.LocalIPv4s) > 0 {
		parsed, err := routing.ParseListStrict(subnets)
		if err == nil {
			for _, ipStr := range snap.LocalIPv4s {
				if ipU32, ok := routing.ParseIPv4(ipStr); ok {
					for _, c := range parsed {
						if c.ContainsIP(ipU32) {
							return c.String()
						}
					}
				}
			}
		}
	}
	return ""
}

// Manager orchestrates WireGuard & VeilTLS tunnels, live traffic stats, Full Route override,
// VeilTLS transient auto-retry (5s / 60s), and Trusted Wi-Fi auto-pause & conditional auto-switch.
type Manager struct {
	store *store.ProfileStore

	opMu    sync.Mutex
	stateMu sync.RWMutex
	state   model.TunnelState

	ownerSeq          uint64
	active            ActiveTunnel
	activeCancel      context.CancelFunc
	activeDone        chan struct{}
	primaryProfile    *model.VpnProfile
	runningProfile    *model.VpnProfile
	fullRouteOverride bool
	manualPauseBypass bool

	subMu       sync.Mutex
	subscribers map[chan model.TunnelState]struct{}

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewManager(st *store.ProfileStore) *Manager {
	m := &Manager{
		store:       st,
		subscribers: make(map[chan model.TunnelState]struct{}),
		stopCh:      make(chan struct{}),
		state: model.TunnelState{
			Status:     model.StatusDisconnected,
			Privileged: IsPrivileged(),
			Platform:   runtime.GOOS,
			AppVersion: AppVersion,
		},
	}
	go m.statsAndWifiLoop()
	return m
}

func (m *Manager) State() model.TunnelState {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.state
}

func (m *Manager) Subscribe() (<-chan model.TunnelState, func()) {
	ch := make(chan model.TunnelState, 8)
	ch <- m.State()
	m.subMu.Lock()
	m.subscribers[ch] = struct{}{}
	m.subMu.Unlock()

	unsub := func() {
		m.subMu.Lock()
		delete(m.subscribers, ch)
		m.subMu.Unlock()
	}
	return ch, unsub
}

func (m *Manager) setState(st model.TunnelState) {
	st.Privileged = IsPrivileged()
	st.Platform = runtime.GOOS
	st.AppVersion = AppVersion

	m.stateMu.Lock()
	m.state = st
	m.stateMu.Unlock()

	m.broadcast(st)
}

func (m *Manager) broadcast(st model.TunnelState) {
	m.subMu.Lock()
	for ch := range m.subscribers {
		select {
		case ch <- st:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- st:
			default:
			}
		}
	}
	m.subMu.Unlock()
}

func (m *Manager) Connect(profileID string) error {
	return m.ConnectWithOptions(profileID, false)
}

func (m *Manager) ConnectWithOptions(profileID string, initialFullRoute bool) error {
	p, ok := m.store.Get(profileID)
	if !ok {
		return fmt.Errorf("profile %q not found", profileID)
	}

	// Read Wi-Fi state outside opMu so slow subprocesses never stall API locks
	snap := DetectCurrentWifiInfo()

	m.opMu.Lock()
	defer m.opMu.Unlock()

	pauseMatch := matchTrustedNetwork(snap, p.Routing.AutoDisableSsids, p.Routing.AutoDisableSubnets)

	chosen := p
	var switchReason string
	if p.Routing.AutoSwitchProfileId != nil && *p.Routing.AutoSwitchProfileId != p.ID {
		if fb, exists := m.store.Get(*p.Routing.AutoSwitchProfileId); exists {
			if swMatch := matchTrustedNetwork(snap, p.Routing.AutoSwitchSsids, p.Routing.AutoSwitchSubnets); swMatch != "" {
				chosen = fb
				switchReason = swMatch
			}
		}
	}

	prevDone := m.stopActiveLocked()
	m.ownerSeq++
	seq := m.ownerSeq
	pCopy := p
	cCopy := chosen
	m.primaryProfile = &pCopy
	m.runningProfile = &cCopy
	m.fullRouteOverride = initialFullRoute && !routing.IsAlreadyFullRoute(chosen.Routing)
	m.manualPauseBypass = (pauseMatch != "")
	m.activeDone = prevDone

	return m.startTunnelLocked(seq, chosen, p, switchReason, m.fullRouteOverride)
}

func (m *Manager) Disconnect() {
	m.opMu.Lock()
	m.ownerSeq++
	done := m.stopActiveLocked()
	m.primaryProfile = nil
	m.runningProfile = nil
	m.fullRouteOverride = false
	m.manualPauseBypass = false
	m.setState(model.TunnelState{Status: model.StatusDisconnected})
	m.opMu.Unlock()

	if done != nil {
		<-done
	}
}

func (m *Manager) SetFullRouteOverride(enabled bool) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	if m.runningProfile == nil || m.primaryProfile == nil {
		return fmt.Errorf("no active tunnel")
	}
	if routing.IsAlreadyFullRoute(m.runningProfile.Routing) {
		return nil
	}
	if m.fullRouteOverride == enabled {
		return nil
	}

	runP, ok := m.store.Get(m.runningProfile.ID)
	if !ok {
		return fmt.Errorf("active profile no longer exists")
	}
	primP := *m.primaryProfile
	if refreshed, exists := m.store.Get(primP.ID); exists {
		primP = refreshed
	}

	curReason := m.State().AutoSwitchedReason
	prevDone := m.stopActiveLocked()
	m.ownerSeq++
	seq := m.ownerSeq
	m.fullRouteOverride = enabled
	m.runningProfile = &runP
	m.primaryProfile = &primP
	m.activeDone = prevDone

	return m.startTunnelLocked(seq, runP, primP, curReason, enabled)
}

func (m *Manager) OnProfileUpdated(updated model.VpnProfile) {
	m.opMu.Lock()
	needEval := false
	if m.primaryProfile != nil && m.primaryProfile.ID == updated.ID {
		cp := updated
		m.primaryProfile = &cp
		needEval = true
	}
	if m.runningProfile != nil && m.runningProfile.ID == updated.ID {
		cp := updated
		m.runningProfile = &cp
	}
	m.opMu.Unlock()

	if needEval {
		go m.evaluateWifiRules()
	}
}

func (m *Manager) OnProfileDeleted(id string) {
	m.opMu.Lock()
	var done chan struct{}
	if (m.primaryProfile != nil && m.primaryProfile.ID == id) ||
		(m.runningProfile != nil && m.runningProfile.ID == id) {
		m.ownerSeq++
		done = m.stopActiveLocked()
		m.primaryProfile = nil
		m.runningProfile = nil
		m.fullRouteOverride = false
		m.manualPauseBypass = false
		m.setState(model.TunnelState{Status: model.StatusDisconnected})
	}
	m.opMu.Unlock()

	if done != nil {
		<-done
	}
}

func (m *Manager) Close() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.Disconnect()
}

func (m *Manager) stopActiveLocked() chan struct{} {
	if m.activeCancel != nil {
		m.activeCancel()
		m.activeCancel = nil
	}
	if m.active != nil {
		m.active.Close()
		m.active = nil
	}
	done := m.activeDone
	m.activeDone = nil
	return done
}

func (m *Manager) startTunnelLocked(
	seq uint64,
	target model.VpnProfile,
	primary model.VpnProfile,
	switchReason string,
	fullOverride bool,
) error {
	prevDone := m.activeDone
	canToggle := !routing.IsAlreadyFullRoute(target.Routing)
	effOverride := fullOverride && canToggle
	effectiveRouting := routing.ApplyFullRouteOverride(target.Routing, effOverride)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.activeCancel = cancel
	m.activeDone = done

	m.setState(model.TunnelState{
		Status:             model.StatusConnecting,
		ActiveProfileId:    target.ID,
		ActiveProfileName:  target.Name,
		ActiveVpnType:      target.Type,
		PrimaryProfileId:   primary.ID,
		PrimaryProfileName: primary.Name,
		AutoSwitchedReason: switchReason,
		FullRouteOverride:  effOverride,
		CanToggleFullRoute: canToggle,
	})

	go m.runTunnelLifecycle(ctx, done, prevDone, seq, target, primary, effectiveRouting, switchReason, effOverride, canToggle)
	return nil
}

func (m *Manager) runTunnelLifecycle(
	ctx context.Context,
	done chan struct{},
	prevDone chan struct{},
	seq uint64,
	target model.VpnProfile,
	primary model.VpnProfile,
	effectiveRouting model.RoutingConfig,
	switchReason string,
	effOverride bool,
	canToggle bool,
) {
	defer close(done)
	if prevDone != nil {
		<-prevDone
	}
	if ctx.Err() != nil {
		return
	}
	retryDelays := []time.Duration{5 * time.Second, 60 * time.Second}
	attempt := 0

	for {
		var tun ActiveTunnel
		var err error

		switch target.Type {
		case model.VpnTypeWireGuard:
			tun, err = startWireGuardTunnel(ctx, target, effectiveRouting)
		case model.VpnTypeVeilTLS:
			tun, err = startVeilTlsTunnel(ctx, target, effectiveRouting)
		default:
			err = fmt.Errorf("unsupported VPN type %q", target.Type)
		}

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if target.Type == model.VpnTypeVeilTLS && isTransientVeilError(err) && attempt < len(retryDelays) {
				delay := retryDelays[attempt]
				attempt++
				m.opMu.Lock()
				if m.ownerSeq != seq {
					m.opMu.Unlock()
					return
				}
				m.setState(model.TunnelState{
					Status:             model.StatusConnecting,
					ActiveProfileId:    target.ID,
					ActiveProfileName:  target.Name,
					ActiveVpnType:      target.Type,
					PrimaryProfileId:   primary.ID,
					PrimaryProfileName: primary.Name,
					AutoSwitchedReason: switchReason,
					FullRouteOverride:  effOverride,
					CanToggleFullRoute: canToggle,
					RetryMessage:       fmt.Sprintf("Connection interrupted; retrying in %ds (attempt %d/%d)…", int(delay.Seconds()), attempt, len(retryDelays)),
				})
				m.opMu.Unlock()

				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
					continue
				}
			}

			m.opMu.Lock()
			if m.ownerSeq == seq {
				m.setState(model.TunnelState{
					Status:             model.StatusError,
					ActiveProfileId:    target.ID,
					ActiveProfileName:  target.Name,
					ActiveVpnType:      target.Type,
					PrimaryProfileId:   primary.ID,
					PrimaryProfileName: primary.Name,
					AutoSwitchedReason: switchReason,
					FullRouteOverride:  effOverride,
					CanToggleFullRoute: canToggle,
					ErrorMessage:       err.Error(),
				})
			}
			m.opMu.Unlock()
			return
		}

		connectedAt := time.Now()
		m.opMu.Lock()
		if m.ownerSeq != seq {
			m.opMu.Unlock()
			tun.Close()
			return
		}
		m.active = tun
		m.setState(model.TunnelState{
			Status:             model.StatusConnected,
			ActiveProfileId:    target.ID,
			ActiveProfileName:  target.Name,
			ActiveVpnType:      target.Type,
			PrimaryProfileId:   primary.ID,
			PrimaryProfileName: primary.Name,
			AutoSwitchedReason: switchReason,
			FullRouteOverride:  effOverride,
			CanToggleFullRoute: canToggle,
			AssignedIp:         tun.AssignedIP(),
			ActiveDnsSummary:   tun.DNSSummary(),
			ActiveRouteSummary: tun.RouteSummary(),
			ConnectedSinceMs:   connectedAt.UnixMilli(),
		})
		m.opMu.Unlock()

		runErr := tun.Wait()

		// Hold opMu across tun.Close() before clearing m.active so a newly started replacement tunnel
		// can NEVER interleave with this old tunnel's OS route/DNS/nftables teardown!
		m.opMu.Lock()
		stillOwner := (m.ownerSeq == seq)
		if stillOwner && ctx.Err() == nil {
			tun.Close()
			if m.active == tun {
				m.active = nil
			}
		}
		m.opMu.Unlock()

		if !stillOwner || ctx.Err() != nil {
			return
		}

		// Only reset retry backoff if the tunnel remained stable for >= 30 seconds
		if time.Since(connectedAt) >= 30*time.Second {
			attempt = 0
		}

		if target.Type == model.VpnTypeVeilTLS && runErr != nil && isTransientVeilError(runErr) && attempt < len(retryDelays) {
			delay := retryDelays[attempt]
			attempt++
			m.opMu.Lock()
			if m.ownerSeq == seq {
				m.setState(model.TunnelState{
					Status:             model.StatusConnecting,
					ActiveProfileId:    target.ID,
					ActiveProfileName:  target.Name,
					ActiveVpnType:      target.Type,
					PrimaryProfileId:   primary.ID,
					PrimaryProfileName: primary.Name,
					AutoSwitchedReason: switchReason,
					FullRouteOverride:  effOverride,
					CanToggleFullRoute: canToggle,
					RetryMessage:       fmt.Sprintf("Tunnel interrupted; reconnecting in %ds…", int(delay.Seconds())),
				})
			}
			m.opMu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
				continue
			}
		}

		m.opMu.Lock()
		if m.ownerSeq == seq {
			msg := ""
			st := model.StatusDisconnected
			if runErr != nil {
				msg = runErr.Error()
				st = model.StatusError
			}
			m.setState(model.TunnelState{
				Status:             st,
				ActiveProfileId:    target.ID,
				ActiveProfileName:  target.Name,
				ActiveVpnType:      target.Type,
				PrimaryProfileId:   primary.ID,
				PrimaryProfileName: primary.Name,
				ErrorMessage:       msg,
			})
		}
		m.opMu.Unlock()
		return
	}
}

func isTransientVeilError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, fatal := range []string{"privilege", "administrator", "wintun.dll", "spki pin", "handshake rejected", "invalid key", "unsupported"} {
		if strings.Contains(msg, fatal) {
			return false
		}
	}
	return true
}

func (m *Manager) statsAndWifiLoop() {
	statsTicker := time.NewTicker(1 * time.Second)
	wifiTicker := time.NewTicker(5 * time.Second)
	defer statsTicker.Stop()
	defer wifiTicker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-statsTicker.C:
			m.opMu.Lock()
			act := m.active
			seq := m.ownerSeq
			m.opMu.Unlock()
			if act != nil {
				stats := act.Stats()
				// Verify ownership atomically before updating state so we NEVER resurrect a stopped tunnel
				m.opMu.Lock()
				if m.ownerSeq == seq && m.active == act {
					m.stateMu.Lock()
					if m.state.Status == model.StatusConnected {
						m.state.Stats = stats
						snap := m.state
						m.stateMu.Unlock()
						m.broadcast(snap)
					} else {
						m.stateMu.Unlock()
					}
				}
				m.opMu.Unlock()
			}
		case <-wifiTicker.C:
			m.evaluateWifiRules()
		}
	}
}

func (m *Manager) evaluateWifiRules() {
	// Quick lock to see if we have an active primary profile to evaluate
	m.opMu.Lock()
	var primID string
	if m.primaryProfile != nil {
		primID = m.primaryProfile.ID
	}
	curStatus := m.State().Status
	m.opMu.Unlock()

	if primID == "" {
		return
	}
	prim, ok := m.store.Get(primID)
	if !ok {
		return
	}
	hasPause := len(prim.Routing.AutoDisableSsids) > 0 || len(prim.Routing.AutoDisableSubnets) > 0
	hasSwitch := prim.Routing.AutoSwitchProfileId != nil &&
		*prim.Routing.AutoSwitchProfileId != prim.ID &&
		(len(prim.Routing.AutoSwitchSsids) > 0 || len(prim.Routing.AutoSwitchSubnets) > 0)

	// Allow resuming if user cleared rules while paused or while on fallback
	if !hasPause && !hasSwitch && curStatus != model.StatusPausedWifi {
		m.opMu.Lock()
		onFallback := m.runningProfile != nil && m.primaryProfile != nil && m.runningProfile.ID != m.primaryProfile.ID
		m.opMu.Unlock()
		if !onFallback {
			return
		}
	}

	// Detect Wi-Fi outside opMu so external commands never block API operations
	snap := DetectCurrentWifiInfo()

	m.opMu.Lock()
	defer m.opMu.Unlock()

	if m.primaryProfile == nil || m.primaryProfile.ID != primID {
		return
	}
	prim, ok = m.store.Get(primID)
	if !ok {
		return
	}
	// Recompute hasSwitch from freshly loaded profile under opMu (avoids stale-pointer panic if deleted)
	hasSwitch = prim.Routing.AutoSwitchProfileId != nil &&
		*prim.Routing.AutoSwitchProfileId != prim.ID &&
		(len(prim.Routing.AutoSwitchSsids) > 0 || len(prim.Routing.AutoSwitchSubnets) > 0)
	cur := m.State()

	// Priority 1: Auto-Pause on Trusted Wi-Fi
	pauseMatch := matchTrustedNetwork(snap, prim.Routing.AutoDisableSsids, prim.Routing.AutoDisableSubnets)
	if pauseMatch == "" && m.manualPauseBypass {
		m.manualPauseBypass = false
	}
	if pauseMatch != "" && !m.manualPauseBypass {
		if cur.Status == model.StatusConnected || cur.Status == model.StatusConnecting {
			prevDone := m.stopActiveLocked()
			m.activeDone = prevDone
			m.ownerSeq++
			m.runningProfile = nil
			m.setState(model.TunnelState{
				Status:             model.StatusPausedWifi,
				ActiveProfileId:    prim.ID,
				ActiveProfileName:  prim.Name,
				PrimaryProfileId:   prim.ID,
				PrimaryProfileName: prim.Name,
				FullRouteOverride:  m.fullRouteOverride,
				PausedSsid:         pauseMatch,
			})
		}
		return
	}
	if cur.Status == model.StatusPausedWifi && pauseMatch == "" {
		chosen := prim
		var swReason string
		if hasSwitch {
			if swMatch := matchTrustedNetwork(snap, prim.Routing.AutoSwitchSsids, prim.Routing.AutoSwitchSubnets); swMatch != "" {
				if fb, exists := m.store.Get(*prim.Routing.AutoSwitchProfileId); exists {
					chosen = fb
					swReason = swMatch
				}
			}
		}
		m.ownerSeq++
		cCopy := chosen
		m.runningProfile = &cCopy
		_ = m.startTunnelLocked(m.ownerSeq, chosen, prim, swReason, m.fullRouteOverride)
		return
	}

	// Priority 2: Conditional Auto-Switch (e.g. WireGuard <-> HTTPS/443)
	if cur.Status == model.StatusConnected || cur.Status == model.StatusConnecting {
		onFallback := m.runningProfile != nil && m.runningProfile.ID != prim.ID
		if hasSwitch {
			swMatch := matchTrustedNetwork(snap, prim.Routing.AutoSwitchSsids, prim.Routing.AutoSwitchSubnets)
			if swMatch != "" && !onFallback {
				if fb, exists := m.store.Get(*prim.Routing.AutoSwitchProfileId); exists {
					prevDone := m.stopActiveLocked()
					m.activeDone = prevDone
					m.ownerSeq++
					fbCopy := fb
					m.runningProfile = &fbCopy
					_ = m.startTunnelLocked(m.ownerSeq, fb, prim, swMatch, m.fullRouteOverride)
				}
			} else if swMatch == "" && onFallback {
				prevDone := m.stopActiveLocked()
				m.activeDone = prevDone
				m.ownerSeq++
				pCopy := prim
				m.runningProfile = &pCopy
				_ = m.startTunnelLocked(m.ownerSeq, prim, prim, "", m.fullRouteOverride)
			}
		} else if onFallback {
			prevDone := m.stopActiveLocked()
			m.activeDone = prevDone
			m.ownerSeq++
			pCopy := prim
			m.runningProfile = &pCopy
			_ = m.startTunnelLocked(m.ownerSeq, prim, prim, "", m.fullRouteOverride)
		}
	}
}
