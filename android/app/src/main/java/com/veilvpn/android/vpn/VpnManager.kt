package com.veilvpn.android.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.veilvpn.android.model.ConnectionStatus
import com.veilvpn.android.model.TrafficStats
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.routing.IPv4Cidr
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Pure, testable decision logic for Trusted Wi-Fi auto-pause/resume AND conditional
 * tunnel auto-switching (e.g. WireGuard by default, HTTPS/443 on specific Wi-Fi SSIDs/subnets).
 */
internal object WifiAutoPauseLogic {
    enum class Action {
        NONE,
        PAUSE_ON_WIFI,
        UPDATE_PAUSED_LABEL,
        SCHEDULE_RESUME,
        SWITCH_TO_FALLBACK,
        UPDATE_SWITCH_REASON,
        SCHEDULE_SWITCH_TO_PRIMARY
    }

    data class Decision(
        val action: Action,
        val matchedLabel: String? = null,
        val clearManualOverride: Boolean = false
    )

    private fun isSignalPending(
        event: WifiSsidMonitor.WifiEvent.Connected,
        ssids: List<String>,
        subnets: List<String>,
        activeLabel: String?
    ): Boolean {
        val ssidResolved = WifiSsidMonitor.normalizeSsid(event.ssid) != null
        val subnetResolved = event.localIpv4Addresses.isNotEmpty()
        val matchedOnSubnet = activeLabel != null &&
            subnets.any { IPv4Cidr.parse(it)?.toString() == activeLabel }
        return when {
            matchedOnSubnet -> !subnetResolved && !(ssids.isNotEmpty() && ssidResolved)
            activeLabel != null && ssids.isNotEmpty() ->
                !ssidResolved && !(subnets.isNotEmpty() && subnetResolved)
            else -> (ssids.isEmpty() || !ssidResolved) &&
                (subnets.isEmpty() || !subnetResolved)
        }
    }

    fun evaluate(
        status: ConnectionStatus,
        wasConnectedBeforeError: Boolean,
        hasActiveProfile: Boolean,
        trustedSsids: List<String>,
        trustedSubnets: List<String>,
        pausedLabel: String?,
        manualOverrideActive: Boolean,
        event: WifiSsidMonitor.WifiEvent,
        primaryProfileId: String? = if (hasActiveProfile) "primary" else null,
        runningProfileId: String? = primaryProfileId,
        switchProfileId: String? = null,
        switchSsids: List<String> = emptyList(),
        switchSubnets: List<String> = emptyList(),
        autoSwitchedReason: String? = null
    ): Decision {
        val hasPauseRules = trustedSsids.isNotEmpty() || trustedSubnets.isNotEmpty()
        val hasSwitchRules = switchProfileId != null &&
            switchProfileId != primaryProfileId &&
            (switchSsids.isNotEmpty() || switchSubnets.isNotEmpty())

        if (!hasActiveProfile || primaryProfileId == null || (!hasPauseRules && !hasSwitchRules)) {
            return Decision(Action.NONE, clearManualOverride = event is WifiSsidMonitor.WifiEvent.Disconnected)
        }

        val isPausableOrSwitchable = status == ConnectionStatus.CONNECTED ||
            status == ConnectionStatus.CONNECTING ||
            (status == ConnectionStatus.ERROR && wasConnectedBeforeError)
        val isOnFallback = runningProfileId != null && runningProfileId != primaryProfileId

        return when (event) {
            is WifiSsidMonitor.WifiEvent.Connected -> {
                val pauseMatch = if (hasPauseRules) {
                    WifiSsidMonitor.matchesTrustedNetwork(event, trustedSsids, trustedSubnets)
                } else {
                    null
                }
                val pauseStillPending = if (hasPauseRules) {
                    isSignalPending(event, trustedSsids, trustedSubnets, pausedLabel)
                } else {
                    false
                }

                val clearOverride = manualOverrideActive && pauseMatch == null && !pauseStillPending
                val effectiveOverride = manualOverrideActive && !clearOverride

                // Priority 1: Auto-disable (pause) on trusted Wi-Fi
                if (pauseMatch != null) {
                    if (status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI) {
                        return if (pausedLabel != pauseMatch) {
                            Decision(Action.UPDATE_PAUSED_LABEL, matchedLabel = pauseMatch, clearManualOverride = clearOverride)
                        } else {
                            Decision(Action.NONE, clearManualOverride = clearOverride)
                        }
                    }
                    if (isPausableOrSwitchable && !effectiveOverride) {
                        return Decision(Action.PAUSE_ON_WIFI, matchedLabel = pauseMatch, clearManualOverride = clearOverride)
                    }
                } else if (status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI) {
                    return if (pauseStillPending) {
                        Decision(Action.NONE)
                    } else {
                        Decision(Action.SCHEDULE_RESUME, clearManualOverride = clearOverride)
                    }
                }

                // Priority 2: Conditional auto-switch between primary and fallback tunnel (e.g. WG <-> HTTPS)
                if (isPausableOrSwitchable) {
                    if (hasSwitchRules) {
                        val switchMatch = WifiSsidMonitor.matchesTrustedNetwork(event, switchSsids, switchSubnets)
                        if (switchMatch != null) {
                            return when {
                                runningProfileId != switchProfileId ->
                                    Decision(Action.SWITCH_TO_FALLBACK, matchedLabel = switchMatch, clearManualOverride = clearOverride)
                                autoSwitchedReason != switchMatch ->
                                    Decision(Action.UPDATE_SWITCH_REASON, matchedLabel = switchMatch, clearManualOverride = clearOverride)
                                else ->
                                    Decision(Action.NONE, clearManualOverride = clearOverride)
                            }
                        } else if (isOnFallback) {
                            val switchPending = isSignalPending(event, switchSsids, switchSubnets, autoSwitchedReason)
                            return if (switchPending) {
                                Decision(Action.NONE, clearManualOverride = clearOverride)
                            } else {
                                Decision(Action.SCHEDULE_SWITCH_TO_PRIMARY, clearManualOverride = clearOverride)
                            }
                        }
                    } else if (isOnFallback) {
                        return Decision(Action.SCHEDULE_SWITCH_TO_PRIMARY, clearManualOverride = clearOverride)
                    }
                }

                Decision(Action.NONE, clearManualOverride = clearOverride)
            }
            WifiSsidMonitor.WifiEvent.Disconnected -> {
                when {
                    status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI ->
                        Decision(Action.SCHEDULE_RESUME, clearManualOverride = true)
                    isOnFallback && isPausableOrSwitchable ->
                        Decision(Action.SCHEDULE_SWITCH_TO_PRIMARY, clearManualOverride = true)
                    else ->
                        Decision(Action.NONE, clearManualOverride = true)
                }
            }
        }
    }
}

/**
 * Unified VPN orchestrator handling both WireGuard and VeilTLS (HTTPS/443) tunnels
 * cleanly within one native Android application with atomic, serialized state transitions,
 * automatic pause/resume on trusted Wi-Fi, and conditional tunnel auto-switching.
 */
class VpnManager(
    private val context: Context,
    private val profileLookup: (String) -> VpnProfile? = { null }
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @OptIn(ExperimentalCoroutinesApi::class)
    private val wifiEventDispatcher = Dispatchers.IO.limitedParallelism(1)

    private val opMutex = Mutex()
    private val wgController = WireGuardController(context.applicationContext)
    private val wifiMonitor = WifiSsidMonitor(context.applicationContext) { event, eventSeq ->
        onWifiEvent(event, monitorEventSeq = eventSeq)
    }

    /** Leaf lock guarding atomic (ownerSeq, _state, auto-pause/auto-switch metadata, pendingTransitionJob)
     *  reads/writes. Never held across I/O, opMutex, wifiServiceLock, or tunEstablishLock. */
    private val stateLock = Any()
    private var ownerSeq = 0L
    private var primaryProfileId: String? = null
    private var primaryProfileName: String? = null
    private var runningProfileId: String? = null
    private var activeTrustedSsids: List<String> = emptyList()
    private var activeTrustedSubnets: List<String> = emptyList()
    private var activeSwitchProfileId: String? = null
    private var activeSwitchSsids: List<String> = emptyList()
    private var activeSwitchSubnets: List<String> = emptyList()
    private var pausedForLabel: String? = null
    private var autoSwitchedReason: String? = null
    private var fullRouteOverride: Boolean = false
    private var activeCanToggleFullRoute: Boolean = false
    private var manualOverrideActive: Boolean = false
    private var wasConnectedForOwner: Boolean = false
    private var lastWifiEvent: WifiSsidMonitor.WifiEvent = WifiSsidMonitor.WifiEvent.Disconnected
    private var lastMonitorEventSeq: Long = 0L
    private var pendingTransitionJob: Job? = null
    private var pendingTransitionKind: WifiAutoPauseLogic.Action? = null

    /** Serializes WifiSsidMonitor & WifiAutoPauseService start/stop transitions.
     *  Lock order: opMutex / sessionLock -> wifiServiceLock -> stateLock / wifiMonitor.lock. */
    private val wifiServiceLock = Any()

    /** Coordinates TUN establishment between WireGuard and VeilTlsVpnService so a superseded
     *  VeilTLS worker cannot call builder.establish() concurrently with a newly started WireGuard tunnel. */
    internal val tunEstablishLock = Any()

    private val _state = MutableStateFlow(TunnelState())
    val state: StateFlow<TunnelState> = _state.asStateFlow()

    @Volatile
    private var wgStatsJob: Job? = null

    fun connect(profile: VpnProfile) {
        synchronized(stateLock) { cancelPendingTransitionLocked() }
        scope.launch {
            opMutex.withLock {
                val currentWifi = WifiSsidMonitor.readCurrentWifiState(context)

                // If the user connects a primary profile while already on a Wi-Fi SSID/subnet that
                // triggers its fallback profile (e.g., WireGuard -> HTTPS/443), pick the fallback immediately.
                val sanitizedSwitchId = profile.routing.autoSwitchProfileId?.takeIf { it != profile.id }
                val fallbackProfile = sanitizedSwitchId?.let { profileLookup(it) }
                val hasSwitchCondition = fallbackProfile != null &&
                    (profile.routing.autoSwitchSsids.isNotEmpty() || profile.routing.autoSwitchSubnets.isNotEmpty())

                val plan = synchronized(stateLock) {
                    val prev = _state.value
                    val shouldStopVeil = prev.activeVpnType == VpnType.VEIL_TLS &&
                        prev.status != ConnectionStatus.DISCONNECTED &&
                        prev.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI

                    val effectiveWifi = mergeConnectedWifi(currentWifi, lastWifiEvent)
                    val ssids = profile.routing.autoDisableSsids
                    val subnets = profile.routing.autoDisableSubnets
                    val switchSsids = profile.routing.autoSwitchSsids
                    val switchSubnets = profile.routing.autoSwitchSubnets

                    val pauseMatch = (effectiveWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                        WifiSsidMonitor.matchesTrustedNetwork(it, ssids, subnets)
                    }
                    val wasPausedSameProfile = prev.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI &&
                        primaryProfileId == profile.id

                    val initialSwitchMatch = if (hasSwitchCondition && effectiveWifi is WifiSsidMonitor.WifiEvent.Connected) {
                        WifiSsidMonitor.matchesTrustedNetwork(effectiveWifi, switchSsids, switchSubnets)
                    } else {
                        null
                    }
                    val chosen = if (initialSwitchMatch != null && fallbackProfile != null) fallbackProfile else profile
                    val chosenReason = if (chosen.id != profile.id) initialSwitchMatch else null
                    val canToggleFullRoute = !FullRouteOverride.isAlreadyFullRoute(chosen.routing)

                    ownerSeq++
                    val nextOwner = ownerSeq
                    primaryProfileId = profile.id
                    primaryProfileName = profile.name
                    runningProfileId = chosen.id
                    activeTrustedSsids = ssids
                    activeTrustedSubnets = subnets
                    activeSwitchProfileId = if (fallbackProfile != null) fallbackProfile.id else null
                    activeSwitchSsids = if (fallbackProfile != null) switchSsids else emptyList()
                    activeSwitchSubnets = if (fallbackProfile != null) switchSubnets else emptyList()
                    pausedForLabel = null
                    autoSwitchedReason = chosenReason
                    fullRouteOverride = false
                    activeCanToggleFullRoute = canToggleFullRoute
                    manualOverrideActive = (pauseMatch != null) || wasPausedSameProfile
                    wasConnectedForOwner = false
                    lastWifiEvent = effectiveWifi
                    cancelPendingTransitionLocked()

                    _state.value = TunnelState(
                        status = ConnectionStatus.CONNECTING,
                        activeProfileId = chosen.id,
                        activeProfileName = chosen.name,
                        activeVpnType = chosen.type,
                        primaryProfileId = profile.id,
                        primaryProfileName = profile.name,
                        autoSwitchedReason = chosenReason,
                        fullRouteOverride = false,
                        canToggleFullRoute = canToggleFullRoute
                    )
                    ConnectPlan(nextOwner, shouldStopVeil, hasAnyWifiRulesLocked(), chosen, chosenReason, false)
                }

                stopExistingOutsideStateLock(plan.ownerToken, plan.stopVeilTls)

                if (plan.hasWifiRules) {
                    val monitorText = if (plan.switchReason != null) {
                        "${plan.targetProfile.name} active (auto-switched on ${plan.switchReason})"
                    } else {
                        formatArmedNotificationText(
                            profile.routing.autoDisableSsids,
                            profile.routing.autoDisableSubnets,
                            hasSwitchCondition
                        )
                    }
                    startOrUpdateWifiMonitorService(text = monitorText, isPaused = false)
                } else {
                    stopWifiMonitorAndService()
                }

                when (plan.targetProfile.type) {
                    VpnType.WIREGUARD -> connectWireGuardLocked(plan.targetProfile, plan.ownerToken, plan.fullRouteOverride)
                    VpnType.VEIL_TLS -> connectVeilTlsLocked(plan.targetProfile, plan.ownerToken, plan.fullRouteOverride)
                }
            }
        }
    }

    /**
     * Temporarily overrides the active tunnel's routing rules to route all traffic (0.0.0.0/0,
     * all apps, VPN DNS) without mutating any saved profile. Preserved across WireGuard <-> HTTPS/443
     * Wi-Fi auto-switches and auto-pause/resume, and automatically resets on disconnect.
     */
    fun setFullRouteOverride(enabled: Boolean) {
        scope.launch {
            opMutex.withLock {
                val runId = synchronized(stateLock) {
                    val cur = _state.value
                    if (cur.status != ConnectionStatus.CONNECTED) return@withLock
                    if (fullRouteOverride == enabled) return@withLock
                    if (!activeCanToggleFullRoute) return@withLock
                    runningProfileId ?: cur.activeProfileId
                } ?: return@withLock

                val profile = profileLookup(runId)
                if (profile == null || VpnService.prepare(context) != null) {
                    val (revokedOwner, stopVeilTls) = synchronized(stateLock) {
                        val cur = _state.value
                        if ((runningProfileId ?: cur.activeProfileId) != runId) return@withLock
                        val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                            cur.status != ConnectionStatus.DISCONNECTED &&
                            cur.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                        ownerSeq++
                        clearAutoPauseTrackingLocked()
                        _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                        ownerSeq to shouldStopVeil
                    }
                    stopExistingOutsideStateLock(revokedOwner, stopVeilTls)
                    stopWifiMonitorAndService()
                    return@withLock
                }

                val canToggle = !FullRouteOverride.isAlreadyFullRoute(profile.routing)
                val effectiveEnabled = if (canToggle) enabled else false
                val (nextOwner, stopExisting, stopVeilTls) = synchronized(stateLock) {
                    val cur = _state.value
                    if (cur.status != ConnectionStatus.CONNECTED) return@withLock
                    if ((runningProfileId ?: cur.activeProfileId) != runId) return@withLock
                    if (canToggle && fullRouteOverride == effectiveEnabled) return@withLock

                    val isVeilToVeil = cur.activeVpnType == VpnType.VEIL_TLS && profile.type == VpnType.VEIL_TLS
                    val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS && !isVeilToVeil
                    val shouldStopExisting = cur.activeVpnType == VpnType.WIREGUARD || shouldStopVeil
                    ownerSeq++
                    val token = ownerSeq
                    fullRouteOverride = effectiveEnabled
                    activeCanToggleFullRoute = canToggle
                    _state.value = TunnelState(
                        status = ConnectionStatus.CONNECTING,
                        activeProfileId = profile.id,
                        activeProfileName = profile.name,
                        activeVpnType = profile.type,
                        primaryProfileId = primaryProfileId,
                        primaryProfileName = primaryProfileName,
                        autoSwitchedReason = autoSwitchedReason,
                        fullRouteOverride = effectiveEnabled,
                        canToggleFullRoute = canToggle
                    )
                    Triple(token, shouldStopExisting, shouldStopVeil)
                }

                if (stopExisting) {
                    stopExistingOutsideStateLock(nextOwner, stopVeilTls)
                }

                when (profile.type) {
                    VpnType.WIREGUARD -> connectWireGuardLocked(profile, nextOwner, effectiveEnabled)
                    VpnType.VEIL_TLS -> connectVeilTlsLocked(profile, nextOwner, effectiveEnabled)
                }
            }
        }
    }

    private data class ConnectPlan(
        val ownerToken: Long,
        val stopVeilTls: Boolean,
        val hasWifiRules: Boolean,
        val targetProfile: VpnProfile,
        val switchReason: String?,
        val fullRouteOverride: Boolean
    )

    fun disconnect() {
        synchronized(stateLock) { cancelPendingTransitionLocked() }
        scope.launch {
            opMutex.withLock {
                val (newOwner, stopVeilTls) = synchronized(stateLock) {
                    val prev = _state.value
                    val shouldStopVeil = prev.activeVpnType == VpnType.VEIL_TLS &&
                        prev.status != ConnectionStatus.DISCONNECTED &&
                        prev.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    ownerSeq++
                    val nextOwner = ownerSeq
                    clearAutoPauseTrackingLocked()
                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                    nextOwner to shouldStopVeil
                }
                stopExistingOutsideStateLock(newOwner, stopVeilTls)
                stopWifiMonitorAndService()
            }
        }
    }

    fun onProfileDeleted(profileId: String) {
        scope.launch {
            opMutex.withLock {
                var disconnectPlan: Pair<Long, Boolean>? = null
                var shouldStopMonitor = false

                synchronized(stateLock) {
                    val affectsActive = primaryProfileId == profileId ||
                        runningProfileId == profileId ||
                        _state.value.activeProfileId == profileId
                    if (affectsActive) {
                        val prev = _state.value
                        val shouldStopVeil = prev.activeVpnType == VpnType.VEIL_TLS &&
                            prev.status != ConnectionStatus.DISCONNECTED &&
                            prev.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                        ownerSeq++
                        clearAutoPauseTrackingLocked()
                        _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                        disconnectPlan = ownerSeq to shouldStopVeil
                        shouldStopMonitor = true
                    } else if (activeSwitchProfileId == profileId) {
                        activeSwitchProfileId = null
                        activeSwitchSsids = emptyList()
                        activeSwitchSubnets = emptyList()
                        shouldStopMonitor = !hasAnyWifiRulesLocked()
                    }
                }

                disconnectPlan?.let { (nextOwner, stopVeilTls) ->
                    stopExistingOutsideStateLock(nextOwner, stopVeilTls)
                }
                if (shouldStopMonitor) {
                    stopWifiMonitorAndService()
                }
            }
        }
    }

    fun onProfileUpdated(profile: VpnProfile) {
        scope.launch {
            var shouldEvaluateWifi = false
            var shouldResumePrimaryNow = false
            var shouldSwitchToPrimaryNow = false
            var shouldStopMonitor = false
            var isPaused = false
            var monitorText = ""

            opMutex.withLock {
                val sanitizedSwitchId = profile.routing.autoSwitchProfileId?.takeIf { it != profile.id }
                val fallbackExists = sanitizedSwitchId != null && profileLookup(sanitizedSwitchId) != null
                val currentWifi = WifiSsidMonitor.readCurrentWifiState(context)

                synchronized(stateLock) {
                    if (primaryProfileId != profile.id) return@synchronized
                    primaryProfileName = profile.name
                    activeTrustedSsids = profile.routing.autoDisableSsids
                    activeTrustedSubnets = profile.routing.autoDisableSubnets
                    activeSwitchProfileId = if (fallbackExists) sanitizedSwitchId else null
                    activeSwitchSsids = if (fallbackExists) profile.routing.autoSwitchSsids else emptyList()
                    activeSwitchSubnets = if (fallbackExists) profile.routing.autoSwitchSubnets else emptyList()

                    val cur = _state.value
                    isPaused = cur.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    val pausedName = pausedForLabel
                    val hasRules = hasAnyWifiRulesLocked()
                    val onFallback = runningProfileId != null && runningProfileId != primaryProfileId
                    val hasSwitch = activeSwitchProfileId != null &&
                        (activeSwitchSsids.isNotEmpty() || activeSwitchSubnets.isNotEmpty())

                    if (!hasRules) {
                        shouldStopMonitor = true
                        if (isPaused) {
                            shouldResumePrimaryNow = true
                        } else if (onFallback) {
                            shouldSwitchToPrimaryNow = true
                        }
                    } else {
                        val effectiveWifi = mergeConnectedWifi(currentWifi, lastWifiEvent)
                        val pauseMatchesNow = (effectiveWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                            WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                        } ?: false
                        val pauseAppliesNow = pauseMatchesNow && !manualOverrideActive
                        // Only switch straight back to primary if Auto-Switch was disabled AND we don't
                        // immediately need to pause on a newly added trusted Wi-Fi rule.
                        if (onFallback && !hasSwitch && !pauseAppliesNow) {
                            shouldSwitchToPrimaryNow = true
                        }
                        shouldEvaluateWifi = true
                        monitorText = when {
                            isPaused && pausedName != null ->
                                "Paused on $pausedName — will auto-resume when disconnected"
                            onFallback && autoSwitchedReason != null ->
                                "${cur.activeProfileName ?: "Fallback"} active (auto-switched on $autoSwitchedReason)"
                            else ->
                                formatArmedNotificationText(activeTrustedSsids, activeTrustedSubnets, hasSwitch)
                        }
                    }
                }

                if (shouldStopMonitor && !shouldResumePrimaryNow && !shouldSwitchToPrimaryNow) {
                    stopWifiMonitorAndService()
                } else if (shouldEvaluateWifi) {
                    startOrUpdateWifiMonitorService(text = monitorText, isPaused = isPaused)
                }
            }

            when {
                shouldResumePrimaryNow -> resumeFromTrustedWifi(immediate = true)
                shouldSwitchToPrimaryNow -> switchToPrimary(immediate = true)
                shouldEvaluateWifi -> {
                    val seqBefore = synchronized(stateLock) { lastMonitorEventSeq }
                    val fresh = WifiSsidMonitor.readCurrentWifiState(context)
                    onWifiEvent(fresh, monitorEventSeq = 0L, expectedSeqIfSynthetic = seqBefore)
                }
            }
        }
    }

    private fun onWifiEvent(
        event: WifiSsidMonitor.WifiEvent,
        monitorEventSeq: Long,
        expectedSeqIfSynthetic: Long = 0L
    ) {
        val effectiveEvent: WifiSsidMonitor.WifiEvent
        val expectedSeq: Long
        val accepted = synchronized(stateLock) {
            if (monitorEventSeq > 0L) {
                if (monitorEventSeq <= lastMonitorEventSeq) {
                    effectiveEvent = event
                    expectedSeq = monitorEventSeq
                    false
                } else {
                    lastMonitorEventSeq = monitorEventSeq
                    lastWifiEvent = event
                    effectiveEvent = event
                    expectedSeq = monitorEventSeq
                    true
                }
            } else {
                if (lastMonitorEventSeq != expectedSeqIfSynthetic) {
                    effectiveEvent = event
                    expectedSeq = expectedSeqIfSynthetic
                    false
                } else {
                    val merged = mergeConnectedWifi(event, lastWifiEvent)
                    lastWifiEvent = merged
                    effectiveEvent = merged
                    expectedSeq = expectedSeqIfSynthetic
                    true
                }
            }
        }
        if (!accepted) return
        scope.launch(wifiEventDispatcher) {
            var updatedText: String? = null
            var updatedIsPaused = false

            val decision = synchronized(stateLock) {
                if (lastMonitorEventSeq != expectedSeq) {
                    return@launch
                }
                val cur = _state.value
                val d = WifiAutoPauseLogic.evaluate(
                    status = cur.status,
                    wasConnectedBeforeError = wasConnectedForOwner,
                    hasActiveProfile = primaryProfileId != null,
                    trustedSsids = activeTrustedSsids,
                    trustedSubnets = activeTrustedSubnets,
                    pausedLabel = pausedForLabel,
                    manualOverrideActive = manualOverrideActive,
                    event = effectiveEvent,
                    primaryProfileId = primaryProfileId,
                    runningProfileId = runningProfileId,
                    switchProfileId = activeSwitchProfileId,
                    switchSsids = activeSwitchSsids,
                    switchSubnets = activeSwitchSubnets,
                    autoSwitchedReason = autoSwitchedReason
                )
                if (d.clearManualOverride) {
                    manualOverrideActive = false
                }
                when (d.action) {
                    WifiAutoPauseLogic.Action.UPDATE_PAUSED_LABEL -> {
                        if (d.matchedLabel != null) {
                            pausedForLabel = d.matchedLabel
                            _state.value = cur.copy(pausedSsid = d.matchedLabel)
                            updatedText = "Paused on ${d.matchedLabel} — will auto-resume when disconnected"
                            updatedIsPaused = true
                        }
                        cancelPendingTransitionLocked()
                    }
                    WifiAutoPauseLogic.Action.UPDATE_SWITCH_REASON -> {
                        if (d.matchedLabel != null) {
                            autoSwitchedReason = d.matchedLabel
                            _state.value = cur.copy(autoSwitchedReason = d.matchedLabel)
                            updatedText = "${cur.activeProfileName ?: "Fallback"} active (auto-switched on ${d.matchedLabel})"
                            updatedIsPaused = false
                        }
                        cancelPendingTransitionLocked()
                    }
                    WifiAutoPauseLogic.Action.PAUSE_ON_WIFI,
                    WifiAutoPauseLogic.Action.SWITCH_TO_FALLBACK -> {
                        cancelPendingTransitionLocked()
                    }
                    WifiAutoPauseLogic.Action.NONE -> {
                        // Cancel pending debounce if Wi-Fi returned to matching state (mesh AP roam)
                        if (effectiveEvent is WifiSsidMonitor.WifiEvent.Connected) {
                            val stillMatchesPaused = cur.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI &&
                                WifiSsidMonitor.matchesTrustedNetwork(effectiveEvent, activeTrustedSsids, activeTrustedSubnets) != null
                            val stillMatchesFallback = runningProfileId != null &&
                                runningProfileId != primaryProfileId &&
                                WifiSsidMonitor.matchesTrustedNetwork(effectiveEvent, activeSwitchSsids, activeSwitchSubnets) != null
                            if (stillMatchesPaused || stillMatchesFallback) {
                                cancelPendingTransitionLocked()
                            }
                        }
                    }
                    else -> Unit
                }
                d
            }

            when (decision.action) {
                WifiAutoPauseLogic.Action.PAUSE_ON_WIFI -> autoPauseOnTrustedWifi()
                WifiAutoPauseLogic.Action.UPDATE_PAUSED_LABEL,
                WifiAutoPauseLogic.Action.UPDATE_SWITCH_REASON -> {
                    updatedText?.let { startOrUpdateWifiMonitorService(text = it, isPaused = updatedIsPaused) }
                }
                WifiAutoPauseLogic.Action.SCHEDULE_RESUME -> resumeFromTrustedWifi(immediate = false)
                WifiAutoPauseLogic.Action.SWITCH_TO_FALLBACK -> switchToFallback()
                WifiAutoPauseLogic.Action.SCHEDULE_SWITCH_TO_PRIMARY -> switchToPrimary(immediate = false)
                WifiAutoPauseLogic.Action.NONE -> Unit
            }
        }
    }

    private suspend fun autoPauseOnTrustedWifi() {
        opMutex.withLock {
            val freshWifi = WifiSsidMonitor.readCurrentWifiState(context)
            val (nextOwner, stopVeilTls, profileName, matchedLabel) = synchronized(stateLock) {
                val cur = _state.value
                val isPausable = cur.status == ConnectionStatus.CONNECTED ||
                    cur.status == ConnectionStatus.CONNECTING ||
                    (cur.status == ConnectionStatus.ERROR && wasConnectedForOwner)
                val pid = primaryProfileId
                if (!isPausable || pid == null || manualOverrideActive) {
                    return
                }
                // Fail closed: abort if either live state or latest callback indicates Wi-Fi disconnected.
                if (freshWifi is WifiSsidMonitor.WifiEvent.Disconnected ||
                    lastWifiEvent is WifiSsidMonitor.WifiEvent.Disconnected
                ) {
                    return
                }
                val effectiveWifi = mergeConnectedWifi(freshWifi, lastWifiEvent)
                val effectiveMatch = (effectiveWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                    WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets)
                } ?: return

                val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                    cur.status != ConnectionStatus.DISCONNECTED
                ownerSeq++
                val token = ownerSeq
                pausedForLabel = effectiveMatch
                autoSwitchedReason = null
                runningProfileId = null
                cancelPendingTransitionLocked()
                val pName = primaryProfileName ?: cur.activeProfileName ?: "VPN"
                _state.value = TunnelState(
                    status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
                    activeProfileId = pid,
                    activeProfileName = pName,
                    activeVpnType = null,
                    primaryProfileId = pid,
                    primaryProfileName = pName,
                    fullRouteOverride = fullRouteOverride,
                    canToggleFullRoute = false,
                    pausedSsid = effectiveMatch
                )
                Quad(token, shouldStopVeil, pName, effectiveMatch)
            }

            stopExistingOutsideStateLock(nextOwner, stopVeilTls)
            startOrUpdateWifiMonitorService(
                text = "$profileName paused on $matchedLabel — will reconnect when disconnected",
                isPaused = true
            )
        }
    }

    private suspend fun switchToFallback() {
        opMutex.withLock {
            val freshWifi = WifiSsidMonitor.readCurrentWifiState(context)
            val (primaryId, switchId, switchMatch) = synchronized(stateLock) {
                val cur = _state.value
                val isSwitchable = cur.status == ConnectionStatus.CONNECTED ||
                    cur.status == ConnectionStatus.CONNECTING ||
                    (cur.status == ConnectionStatus.ERROR && wasConnectedForOwner)
                val pid = primaryProfileId
                val sid = activeSwitchProfileId
                if (!isSwitchable || pid == null || sid == null || sid == pid || runningProfileId == sid) {
                    return
                }
                if (freshWifi is WifiSsidMonitor.WifiEvent.Disconnected ||
                    lastWifiEvent is WifiSsidMonitor.WifiEvent.Disconnected
                ) {
                    return
                }
                val effectiveWifi = mergeConnectedWifi(freshWifi, lastWifiEvent)
                val connectedWifi = effectiveWifi as? WifiSsidMonitor.WifiEvent.Connected ?: return
                // Respect higher-priority auto-pause if currently matching trusted Wi-Fi without override
                if (WifiSsidMonitor.matchesTrustedNetwork(connectedWifi, activeTrustedSsids, activeTrustedSubnets) != null &&
                    !manualOverrideActive
                ) {
                    return
                }
                val effectiveMatch = WifiSsidMonitor.matchesTrustedNetwork(
                    connectedWifi,
                    activeSwitchSsids,
                    activeSwitchSubnets
                ) ?: return
                Triple(pid, sid, effectiveMatch)
            }

            val fallback = profileLookup(switchId)
            if (fallback == null) {
                synchronized(stateLock) {
                    if (primaryProfileId == primaryId && activeSwitchProfileId == switchId) {
                        activeSwitchProfileId = null
                        activeSwitchSsids = emptyList()
                        activeSwitchSubnets = emptyList()
                    }
                }
                return
            }

            if (VpnService.prepare(context) != null) {
                val (nextOwner, stopVeilTls) = synchronized(stateLock) {
                    if (primaryProfileId != primaryId) return
                    val cur = _state.value
                    val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                        cur.status != ConnectionStatus.DISCONNECTED &&
                        cur.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    ownerSeq++
                    clearAutoPauseTrackingLocked()
                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                    ownerSeq to shouldStopVeil
                }
                stopExistingOutsideStateLock(nextOwner, stopVeilTls)
                stopWifiMonitorAndService()
                return
            }

            val fallbackCanToggle = !FullRouteOverride.isAlreadyFullRoute(fallback.routing)
            val (newOwner, stopVeilTls, overrideEnabled) = synchronized(stateLock) {
                if (primaryProfileId != primaryId || activeSwitchProfileId != switchId) {
                    return
                }
                val cur = _state.value
                val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                    cur.status != ConnectionStatus.DISCONNECTED &&
                    cur.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                ownerSeq++
                val nextOwner = ownerSeq
                runningProfileId = fallback.id
                autoSwitchedReason = switchMatch
                activeCanToggleFullRoute = fallbackCanToggle
                pausedForLabel = null
                cancelPendingTransitionLocked()
                val overrideOn = fullRouteOverride
                _state.value = TunnelState(
                    status = ConnectionStatus.CONNECTING,
                    activeProfileId = fallback.id,
                    activeProfileName = fallback.name,
                    activeVpnType = fallback.type,
                    primaryProfileId = primaryId,
                    primaryProfileName = primaryProfileName,
                    autoSwitchedReason = switchMatch,
                    fullRouteOverride = overrideOn,
                    canToggleFullRoute = fallbackCanToggle
                )
                Triple(nextOwner, shouldStopVeil, overrideOn)
            }

            stopExistingOutsideStateLock(newOwner, stopVeilTls)
            startOrUpdateWifiMonitorService(
                text = "${fallback.name} active (auto-switched on $switchMatch)",
                isPaused = false
            )

            when (fallback.type) {
                VpnType.WIREGUARD -> connectWireGuardLocked(fallback, newOwner, overrideEnabled)
                VpnType.VEIL_TLS -> connectVeilTlsLocked(fallback, newOwner, overrideEnabled)
            }
        }
    }

    private fun switchToPrimary(immediate: Boolean) {
        val kind = WifiAutoPauseLogic.Action.SCHEDULE_SWITCH_TO_PRIMARY
        var jobRef: Job? = null
        val jobToStart = synchronized(stateLock) {
            if (!immediate && pendingTransitionKind == kind && pendingTransitionJob?.isActive == true) {
                return
            }
            cancelPendingTransitionLocked()
            val job = scope.launch(start = CoroutineStart.LAZY) {
                try {
                    if (!immediate) {
                        delay(WIFI_TRANSITION_DEBOUNCE_MS)
                        val nowWifi = WifiSsidMonitor.readCurrentWifiState(context)
                        val stillOnSwitchWifi = synchronized(stateLock) {
                            val switchStillEnabled = activeSwitchProfileId != null &&
                                activeSwitchProfileId != primaryProfileId &&
                                activeSwitchProfileId == runningProfileId
                            if (!switchStillEnabled) {
                                false
                            } else {
                                val effective = mergeConnectedWifi(nowWifi, lastWifiEvent)
                                (effective as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                                    WifiSsidMonitor.matchesTrustedNetwork(it, activeSwitchSsids, activeSwitchSubnets) != null
                                } ?: false
                            }
                        }
                        if (stillOnSwitchWifi) return@launch
                    }

                    opMutex.withLock {
                        val nowWifi = if (!immediate) WifiSsidMonitor.readCurrentWifiState(context) else null
                        val pid = synchronized(stateLock) {
                            val p = primaryProfileId ?: return@withLock
                            val cur = _state.value
                            val onFallback = runningProfileId != null && runningProfileId != p
                            val switchable = cur.status == ConnectionStatus.CONNECTED ||
                                cur.status == ConnectionStatus.CONNECTING ||
                                (cur.status == ConnectionStatus.ERROR && wasConnectedForOwner)
                            if (!onFallback || !switchable) return@withLock
                            if (!immediate && nowWifi != null) {
                                val switchStillEnabled = activeSwitchProfileId != null &&
                                    activeSwitchProfileId != p &&
                                    activeSwitchProfileId == runningProfileId
                                if (switchStillEnabled) {
                                    val effective = mergeConnectedWifi(nowWifi, lastWifiEvent)
                                    val stillMatched = (effective as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                                        WifiSsidMonitor.matchesTrustedNetwork(it, activeSwitchSsids, activeSwitchSubnets) != null
                                    } ?: false
                                    if (stillMatched) return@withLock
                                }
                            }
                            p
                        } ?: return@withLock

                        val primary = profileLookup(pid)
                        if (primary == null || VpnService.prepare(context) != null) {
                            val (nextOwner, stopVeilTls) = synchronized(stateLock) {
                                if (primaryProfileId != pid) return@withLock
                                val cur = _state.value
                                val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                                    cur.status != ConnectionStatus.DISCONNECTED
                                ownerSeq++
                                clearAutoPauseTrackingLocked()
                                _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                                ownerSeq to shouldStopVeil
                            }
                            stopExistingOutsideStateLock(nextOwner, stopVeilTls)
                            stopWifiMonitorAndService()
                            return@withLock
                        }

                        val sanitizedSwitchId = primary.routing.autoSwitchProfileId?.takeIf { it != primary.id }
                        val fallbackExists = sanitizedSwitchId != null && profileLookup(sanitizedSwitchId) != null
                        val primaryCanToggle = !FullRouteOverride.isAlreadyFullRoute(primary.routing)

                        val primaryPlan = synchronized(stateLock) {
                            if (primaryProfileId != pid || runningProfileId == pid) return@withLock
                            val cur = _state.value
                            val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                                cur.status != ConnectionStatus.DISCONNECTED &&
                                cur.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                            ownerSeq++
                            val nextOwner = ownerSeq
                            primaryProfileName = primary.name
                            runningProfileId = primary.id
                            activeTrustedSsids = primary.routing.autoDisableSsids
                            activeTrustedSubnets = primary.routing.autoDisableSubnets
                            activeSwitchProfileId = if (fallbackExists) sanitizedSwitchId else null
                            activeSwitchSsids = if (fallbackExists) primary.routing.autoSwitchSsids else emptyList()
                            activeSwitchSubnets = if (fallbackExists) primary.routing.autoSwitchSubnets else emptyList()
                            autoSwitchedReason = null
                            activeCanToggleFullRoute = primaryCanToggle
                            pausedForLabel = null
                            val overrideOn = fullRouteOverride
                            _state.value = TunnelState(
                                status = ConnectionStatus.CONNECTING,
                                activeProfileId = primary.id,
                                activeProfileName = primary.name,
                                activeVpnType = primary.type,
                                primaryProfileId = primary.id,
                                primaryProfileName = primary.name,
                                fullRouteOverride = overrideOn,
                                canToggleFullRoute = primaryCanToggle
                            )
                            val switchActive = activeSwitchProfileId != null &&
                                (activeSwitchSsids.isNotEmpty() || activeSwitchSubnets.isNotEmpty())
                            SwitchPrimaryPlan(nextOwner, shouldStopVeil, hasAnyWifiRulesLocked(), switchActive, overrideOn)
                        }

                        stopExistingOutsideStateLock(primaryPlan.ownerToken, primaryPlan.stopVeilTls)

                        if (primaryPlan.hasRules) {
                            startOrUpdateWifiMonitorService(
                                text = formatArmedNotificationText(
                                    primary.routing.autoDisableSsids,
                                    primary.routing.autoDisableSubnets,
                                    primaryPlan.hasSwitch
                                ),
                                isPaused = false
                            )
                        }

                        when (primary.type) {
                            VpnType.WIREGUARD -> connectWireGuardLocked(primary, primaryPlan.ownerToken, primaryPlan.fullRouteOverride)
                            VpnType.VEIL_TLS -> connectVeilTlsLocked(primary, primaryPlan.ownerToken, primaryPlan.fullRouteOverride)
                        }

                        if (!primaryPlan.hasRules) {
                            stopWifiMonitorAndService()
                        }
                    }
                } finally {
                    synchronized(stateLock) {
                        if (pendingTransitionJob === jobRef) {
                            pendingTransitionJob = null
                            pendingTransitionKind = null
                        }
                    }
                }
            }
            jobRef = job
            pendingTransitionJob = job
            pendingTransitionKind = kind
            job
        }
        jobToStart.start()
    }

    private fun resumeFromTrustedWifi(immediate: Boolean) {
        val kind = WifiAutoPauseLogic.Action.SCHEDULE_RESUME
        var jobRef: Job? = null
        val jobToStart = synchronized(stateLock) {
            if (!immediate && pendingTransitionKind == kind && pendingTransitionJob?.isActive == true) {
                return
            }
            cancelPendingTransitionLocked()
            val job = scope.launch(start = CoroutineStart.LAZY) {
                try {
                    if (!immediate) {
                        delay(WIFI_TRANSITION_DEBOUNCE_MS)
                        val nowWifi = WifiSsidMonitor.readCurrentWifiState(context)
                        val stillTrusted = synchronized(stateLock) {
                            val effective = mergeConnectedWifi(nowWifi, lastWifiEvent)
                            (effective as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                                WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                            } ?: false
                        }
                        if (stillTrusted) return@launch
                    }

                    opMutex.withLock {
                        val nowWifi = WifiSsidMonitor.readCurrentWifiState(context)
                        val pid = synchronized(stateLock) {
                            if (_state.value.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI) return@withLock
                            if (!immediate) {
                                val effective = mergeConnectedWifi(nowWifi, lastWifiEvent)
                                val stillTrusted = (effective as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                                    WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                                } ?: false
                                if (stillTrusted) return@withLock
                            }
                            primaryProfileId
                        } ?: return@withLock

                        val primary = profileLookup(pid)
                        if (primary == null || VpnService.prepare(context) != null) {
                            synchronized(stateLock) {
                                if (_state.value.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI && primaryProfileId == pid) {
                                    ownerSeq++
                                    clearAutoPauseTrackingLocked()
                                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                                }
                            }
                            stopWifiMonitorAndService()
                            return@withLock
                        }

                        val sanitizedSwitchId = primary.routing.autoSwitchProfileId?.takeIf { it != primary.id }
                        val fallback = sanitizedSwitchId?.let { profileLookup(it) }
                        val hasSwitch = fallback != null &&
                            (primary.routing.autoSwitchSsids.isNotEmpty() || primary.routing.autoSwitchSubnets.isNotEmpty())

                        val plan = synchronized(stateLock) {
                            if (_state.value.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI || primaryProfileId != pid) {
                                return@withLock
                            }
                            val effectiveWifi = mergeConnectedWifi(nowWifi, lastWifiEvent)
                            val switchMatch = if (hasSwitch && effectiveWifi is WifiSsidMonitor.WifiEvent.Connected) {
                                WifiSsidMonitor.matchesTrustedNetwork(
                                    effectiveWifi,
                                    primary.routing.autoSwitchSsids,
                                    primary.routing.autoSwitchSubnets
                                )
                            } else {
                                null
                            }
                            val target = if (switchMatch != null && fallback != null) fallback else primary
                            val reason = if (target.id != primary.id) switchMatch else null
                            val targetCanToggle = !FullRouteOverride.isAlreadyFullRoute(target.routing)

                            ownerSeq++
                            val nextOwner = ownerSeq
                            primaryProfileName = primary.name
                            runningProfileId = target.id
                            activeTrustedSsids = primary.routing.autoDisableSsids
                            activeTrustedSubnets = primary.routing.autoDisableSubnets
                            activeSwitchProfileId = if (fallback != null) fallback.id else null
                            activeSwitchSsids = if (fallback != null) primary.routing.autoSwitchSsids else emptyList()
                            activeSwitchSubnets = if (fallback != null) primary.routing.autoSwitchSubnets else emptyList()
                            pausedForLabel = null
                            autoSwitchedReason = reason
                            activeCanToggleFullRoute = targetCanToggle
                            manualOverrideActive = false
                            val overrideOn = fullRouteOverride
                            _state.value = TunnelState(
                                status = ConnectionStatus.CONNECTING,
                                activeProfileId = target.id,
                                activeProfileName = target.name,
                                activeVpnType = target.type,
                                primaryProfileId = primary.id,
                                primaryProfileName = primary.name,
                                autoSwitchedReason = reason,
                                fullRouteOverride = overrideOn,
                                canToggleFullRoute = targetCanToggle
                            )
                            ConnectPlan(nextOwner, false, hasAnyWifiRulesLocked(), target, reason, overrideOn)
                        }

                        if (plan.hasWifiRules) {
                            val monitorText = if (plan.switchReason != null) {
                                "${plan.targetProfile.name} active (auto-switched on ${plan.switchReason})"
                            } else {
                                formatArmedNotificationText(
                                    primary.routing.autoDisableSsids,
                                    primary.routing.autoDisableSubnets,
                                    hasSwitch
                                )
                            }
                            startOrUpdateWifiMonitorService(text = monitorText, isPaused = false)
                        }

                        when (plan.targetProfile.type) {
                            VpnType.WIREGUARD -> connectWireGuardLocked(plan.targetProfile, plan.ownerToken, plan.fullRouteOverride)
                            VpnType.VEIL_TLS -> connectVeilTlsLocked(plan.targetProfile, plan.ownerToken, plan.fullRouteOverride)
                        }

                        if (!plan.hasWifiRules) {
                            stopWifiMonitorAndService()
                        }
                    }
                } finally {
                    synchronized(stateLock) {
                        if (pendingTransitionJob === jobRef) {
                            pendingTransitionJob = null
                            pendingTransitionKind = null
                        }
                    }
                }
            }
            jobRef = job
            pendingTransitionJob = job
            pendingTransitionKind = kind
            job
        }
        jobToStart.start()
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private data class SwitchPrimaryPlan(
        val ownerToken: Long,
        val stopVeilTls: Boolean,
        val hasRules: Boolean,
        val hasSwitch: Boolean,
        val fullRouteOverride: Boolean
    )

    private fun connectWireGuardLocked(
        profile: VpnProfile,
        ownerToken: Long,
        fullRouteOverride: Boolean = false
    ) {
        try {
            val result = synchronized(tunEstablishLock) {
                if (!isOwner(ownerToken)) return
                wgController.connect(profile, fullRouteOverride = fullRouteOverride) { newState ->
                    if (newState == Tunnel.State.DOWN) {
                        var shouldStopMonitor = false
                        val cleared = synchronized(stateLock) {
                            if (ownerSeq == ownerToken) {
                                ownerSeq++
                                clearAutoPauseTrackingLocked()
                                _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                                shouldStopMonitor = true
                                true
                            } else {
                                false
                            }
                        }
                        if (cleared) {
                            wgStatsJob?.cancel()
                            if (shouldStopMonitor) {
                                stopWifiMonitorAndService()
                            }
                        }
                    }
                }
            }
            val now = System.currentTimeMillis()
            val becameConnected = synchronized(stateLock) {
                if (ownerSeq == ownerToken) {
                    wasConnectedForOwner = true
                    _state.value = TunnelState(
                        status = ConnectionStatus.CONNECTED,
                        activeProfileId = profile.id,
                        activeProfileName = profile.name,
                        activeVpnType = VpnType.WIREGUARD,
                        primaryProfileId = primaryProfileId,
                        primaryProfileName = primaryProfileName,
                        autoSwitchedReason = autoSwitchedReason,
                        fullRouteOverride = this.fullRouteOverride,
                        canToggleFullRoute = activeCanToggleFullRoute,
                        assignedIp = result.assignedIp,
                        activeDnsSummary = result.dnsSummary,
                        stats = TrafficStats(),
                        connectedSinceMs = now
                    )
                    true
                } else {
                    false
                }
            }
            if (!becameConnected) {
                wgController.disconnect()
                return
            }

            wgStatsJob?.cancel()
            wgStatsJob = scope.launch {
                while (isActive && isOwner(ownerToken)) {
                    val cur = _state.value
                    if (cur.status != ConnectionStatus.CONNECTED || cur.activeVpnType != VpnType.WIREGUARD) {
                        break
                    }
                    val stats = wgController.getStatistics()
                    updateStatsIfOwner(ownerToken, stats)
                    delay(1000L)
                }
            }
        } catch (e: Exception) {
            wgStatsJob?.cancel()
            var shouldStopMonitor = false
            synchronized(stateLock) {
                if (ownerSeq == ownerToken) {
                    ownerSeq++
                    val keepArmed = wasConnectedForOwner && hasAnyWifiRulesLocked()
                    val cur = _state.value
                    if (!keepArmed) {
                        clearAutoPauseTrackingLocked()
                        shouldStopMonitor = true
                    }
                    _state.value = TunnelState(
                        status = ConnectionStatus.ERROR,
                        activeProfileId = if (keepArmed) cur.activeProfileId else null,
                        activeProfileName = if (keepArmed) cur.activeProfileName else null,
                        activeVpnType = if (keepArmed) cur.activeVpnType else null,
                        primaryProfileId = if (keepArmed) primaryProfileId else null,
                        primaryProfileName = if (keepArmed) primaryProfileName else null,
                        autoSwitchedReason = if (keepArmed) autoSwitchedReason else null,
                        fullRouteOverride = if (keepArmed) this.fullRouteOverride else false,
                        canToggleFullRoute = if (keepArmed) activeCanToggleFullRoute else false,
                        errorMessage = e.message ?: "WireGuard failed to connect"
                    )
                }
            }
            wgController.disconnect()
            if (shouldStopMonitor) {
                stopWifiMonitorAndService()
            }
        }
    }

    private fun connectVeilTlsLocked(
        profile: VpnProfile,
        ownerToken: Long,
        fullRouteOverride: Boolean = false
    ) {
        val intent = Intent(context, VeilTlsVpnService::class.java).apply {
            action = VeilTlsVpnService.ACTION_START
            putExtra(VeilTlsVpnService.EXTRA_PROFILE_ID, profile.id)
            putExtra(VeilTlsVpnService.EXTRA_OWNER_TOKEN, ownerToken)
            putExtra(VeilTlsVpnService.EXTRA_FULL_ROUTE_OVERRIDE, fullRouteOverride)
        }
        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (e: Exception) {
            var shouldStopMonitor = false
            var failedAsOwner = false
            synchronized(stateLock) {
                if (ownerSeq == ownerToken) {
                    failedAsOwner = true
                    ownerSeq++
                    val keepArmed = wasConnectedForOwner && hasAnyWifiRulesLocked()
                    val cur = _state.value
                    if (!keepArmed) {
                        clearAutoPauseTrackingLocked()
                        shouldStopMonitor = true
                    }
                    _state.value = TunnelState(
                        status = ConnectionStatus.ERROR,
                        activeProfileId = if (keepArmed) cur.activeProfileId else null,
                        activeProfileName = if (keepArmed) cur.activeProfileName else null,
                        activeVpnType = if (keepArmed) cur.activeVpnType else null,
                        primaryProfileId = if (keepArmed) primaryProfileId else null,
                        primaryProfileName = if (keepArmed) primaryProfileName else null,
                        autoSwitchedReason = if (keepArmed) autoSwitchedReason else null,
                        fullRouteOverride = if (keepArmed) this.fullRouteOverride else false,
                        canToggleFullRoute = if (keepArmed) activeCanToggleFullRoute else false,
                        errorMessage = e.message ?: "Failed to start VeilTLS service"
                    )
                }
            }
            if (failedAsOwner) {
                // Ensure any previously running VeilTLS session (e.g. during VeilTLS -> VeilTLS
                // Full Route toggle) is torn down cleanly rather than leaking in the background.
                runCatching { context.stopService(Intent(context, VeilTlsVpnService::class.java)) }
            }
            if (shouldStopMonitor) {
                stopWifiMonitorAndService()
            }
        }
    }

    private fun stopExistingOutsideStateLock(nextOwnerToken: Long, stopVeilTls: Boolean) {
        wgStatsJob?.cancel()
        wgStatsJob = null
        wgController.disconnect()

        if (stopVeilTls) {
            val stopIntent = Intent(context, VeilTlsVpnService::class.java).apply {
                action = VeilTlsVpnService.ACTION_STOP
                putExtra(VeilTlsVpnService.EXTRA_OWNER_TOKEN, nextOwnerToken)
            }
            runCatching { context.startService(stopIntent) }
        }
    }

    /**
     * Merges a cached SSID onto a live Connected event whose SSID is temporarily redacted ONLY when
     * the cached event is compatible with the current Wi-Fi IPv4 interface (same IP or pending DHCP).
     */
    private fun mergeConnectedWifi(
        current: WifiSsidMonitor.WifiEvent,
        cached: WifiSsidMonitor.WifiEvent
    ): WifiSsidMonitor.WifiEvent {
        if (current is WifiSsidMonitor.WifiEvent.Connected &&
            current.ssid == null &&
            cached is WifiSsidMonitor.WifiEvent.Connected &&
            cached.ssid != null
        ) {
            val sameNetwork = current.localIpv4Addresses.isEmpty() ||
                cached.localIpv4Addresses.isEmpty() ||
                current.localIpv4Addresses.any { it in cached.localIpv4Addresses }
            if (sameNetwork) {
                return current.copy(ssid = cached.ssid)
            }
        }
        return current
    }

    private fun hasAnyWifiRulesLocked(): Boolean {
        val hasPause = activeTrustedSsids.isNotEmpty() || activeTrustedSubnets.isNotEmpty()
        val hasSwitch = activeSwitchProfileId != null &&
            activeSwitchProfileId != primaryProfileId &&
            (activeSwitchSsids.isNotEmpty() || activeSwitchSubnets.isNotEmpty())
        return primaryProfileId != null && (hasPause || hasSwitch)
    }

    private fun cancelPendingTransitionLocked() {
        pendingTransitionJob?.cancel()
        pendingTransitionJob = null
        pendingTransitionKind = null
    }

    private fun clearAutoPauseTrackingLocked() {
        cancelPendingTransitionLocked()
        primaryProfileId = null
        primaryProfileName = null
        runningProfileId = null
        activeTrustedSsids = emptyList()
        activeTrustedSubnets = emptyList()
        activeSwitchProfileId = null
        activeSwitchSsids = emptyList()
        activeSwitchSubnets = emptyList()
        pausedForLabel = null
        autoSwitchedReason = null
        fullRouteOverride = false
        activeCanToggleFullRoute = false
        manualOverrideActive = false
        wasConnectedForOwner = false
        lastWifiEvent = WifiSsidMonitor.WifiEvent.Disconnected
    }

    private fun startOrUpdateWifiMonitorService(text: String, isPaused: Boolean) {
        synchronized(wifiServiceLock) {
            if (!shouldKeepWifiMonitorRunning()) return
            wifiMonitor.start()
            val intent = Intent(context, WifiAutoPauseService::class.java).apply {
                action = WifiAutoPauseService.ACTION_START_OR_UPDATE
                putExtra(WifiAutoPauseService.EXTRA_NOTIFICATION_TEXT, text)
                putExtra(WifiAutoPauseService.EXTRA_IS_PAUSED, isPaused)
            }
            runCatching { ContextCompat.startForegroundService(context, intent) }
        }
    }

    private fun stopWifiMonitorAndService() {
        synchronized(wifiServiceLock) {
            if (shouldKeepWifiMonitorRunning()) return
            wifiMonitor.stop()
            runCatching {
                context.stopService(Intent(context, WifiAutoPauseService::class.java))
            }
        }
    }

    internal fun shouldKeepWifiMonitorRunning(): Boolean = synchronized(stateLock) {
        hasAnyWifiRulesLocked()
    }

    internal fun ensureWifiMonitorStarted() {
        synchronized(wifiServiceLock) {
            if (shouldKeepWifiMonitorRunning()) {
                wifiMonitor.start()
            }
        }
    }

    internal fun isOwner(ownerToken: Long): Boolean = synchronized(stateLock) {
        ownerSeq == ownerToken
    }

    internal fun updateStateIfOwner(ownerToken: Long, newState: TunnelState) {
        var shouldStopMonitor = false
        var updatedMonitorText: String? = null
        synchronized(stateLock) {
            if (ownerSeq != ownerToken) return
            val cur = _state.value
            val effectiveState = when (newState.status) {
                ConnectionStatus.CONNECTED -> {
                    wasConnectedForOwner = true
                    activeCanToggleFullRoute = newState.canToggleFullRoute
                    newState.copy(
                        primaryProfileId = primaryProfileId,
                        primaryProfileName = primaryProfileName,
                        autoSwitchedReason = autoSwitchedReason,
                        fullRouteOverride = fullRouteOverride,
                        canToggleFullRoute = activeCanToggleFullRoute
                    )
                }
                ConnectionStatus.CONNECTING -> {
                    newState.copy(
                        primaryProfileId = primaryProfileId,
                        primaryProfileName = primaryProfileName,
                        autoSwitchedReason = autoSwitchedReason,
                        fullRouteOverride = fullRouteOverride,
                        canToggleFullRoute = activeCanToggleFullRoute
                    )
                }
                ConnectionStatus.DISCONNECTED -> {
                    clearAutoPauseTrackingLocked()
                    shouldStopMonitor = true
                    newState
                }
                ConnectionStatus.ERROR -> {
                    if (!wasConnectedForOwner || !hasAnyWifiRulesLocked()) {
                        clearAutoPauseTrackingLocked()
                        shouldStopMonitor = true
                        newState
                    } else {
                        val profileLabel = newState.activeProfileName ?: cur.activeProfileName ?: "VPN"
                        updatedMonitorText = "$profileLabel disconnected (error) — Wi-Fi rules armed"
                        newState.copy(
                            activeProfileId = newState.activeProfileId ?: cur.activeProfileId,
                            activeProfileName = newState.activeProfileName ?: cur.activeProfileName,
                            activeVpnType = newState.activeVpnType ?: cur.activeVpnType,
                            primaryProfileId = primaryProfileId,
                            primaryProfileName = primaryProfileName,
                            autoSwitchedReason = autoSwitchedReason,
                            fullRouteOverride = fullRouteOverride,
                            canToggleFullRoute = activeCanToggleFullRoute
                        )
                    }
                }
                else -> newState
            }
            _state.value = effectiveState
        }
        if (shouldStopMonitor) {
            stopWifiMonitorAndService()
        } else if (updatedMonitorText != null) {
            startOrUpdateWifiMonitorService(text = updatedMonitorText, isPaused = false)
        }
    }

    internal fun markVeilTlsDisconnected(ownerToken: Long) {
        var shouldStopMonitor = false
        synchronized(stateLock) {
            if (ownerToken >= 0L) {
                if (ownerSeq == ownerToken) {
                    ownerSeq++
                    clearAutoPauseTrackingLocked()
                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                    shouldStopMonitor = true
                }
            } else {
                val cur = _state.value
                if (cur.activeVpnType == VpnType.VEIL_TLS &&
                    cur.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI &&
                    cur.status != ConnectionStatus.DISCONNECTED
                ) {
                    ownerSeq++
                    clearAutoPauseTrackingLocked()
                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                    shouldStopMonitor = true
                }
            }
        }
        if (shouldStopMonitor) {
            stopWifiMonitorAndService()
        }
    }

    internal fun updateStatsIfOwner(ownerToken: Long, stats: TrafficStats) {
        synchronized(stateLock) {
            if (ownerSeq != ownerToken) return
            val cur = _state.value
            if (cur.status == ConnectionStatus.CONNECTED) {
                _state.value = cur.copy(stats = stats)
            }
        }
    }

    companion object {
        private const val WIFI_TRANSITION_DEBOUNCE_MS = 1500L

        private fun formatArmedNotificationText(
            pauseSsids: List<String>,
            pauseSubnets: List<String>,
            hasSwitchRule: Boolean
        ): String {
            val parts = buildList {
                if (pauseSsids.isNotEmpty() || pauseSubnets.isNotEmpty()) {
                    add("Auto-pause: ${(pauseSsids + pauseSubnets).take(2).joinToString(", ")}")
                }
                if (hasSwitchRule) {
                    add("Auto-switch armed")
                }
            }
            return parts.joinToString(" • ").ifEmpty { "Wi-Fi rules armed" }
        }
    }
}
