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
 * Pure, testable decision logic for Trusted Wi-Fi (SSID and/or local IPv4 subnet)
 * auto-pause / auto-resume transitions.
 */
internal object WifiAutoPauseLogic {
    enum class Action {
        NONE,
        PAUSE_ON_WIFI,
        UPDATE_PAUSED_LABEL,
        SCHEDULE_RESUME
    }

    data class Decision(
        val action: Action,
        val matchedLabel: String? = null,
        val clearManualOverride: Boolean = false
    )

    fun evaluate(
        status: ConnectionStatus,
        wasConnectedBeforeError: Boolean,
        hasActiveProfile: Boolean,
        trustedSsids: List<String>,
        trustedSubnets: List<String>,
        pausedLabel: String?,
        manualOverrideActive: Boolean,
        event: WifiSsidMonitor.WifiEvent
    ): Decision {
        if (!hasActiveProfile || (trustedSsids.isEmpty() && trustedSubnets.isEmpty())) {
            return Decision(Action.NONE, clearManualOverride = event is WifiSsidMonitor.WifiEvent.Disconnected)
        }
        return when (event) {
            is WifiSsidMonitor.WifiEvent.Connected -> {
                val matched = WifiSsidMonitor.matchesTrustedNetwork(event, trustedSsids, trustedSubnets)
                val ssidResolved = WifiSsidMonitor.normalizeSsid(event.ssid) != null
                val subnetResolved = event.localIpv4Addresses.isNotEmpty()
                val pausedOnSubnet = pausedLabel != null &&
                    trustedSubnets.any { IPv4Cidr.parse(it)?.toString() == pausedLabel }

                // Fail closed on untrusted Wi-Fi once a definitive non-matching signal is observed,
                // while still avoiding flaps while the paused rule's own signal is temporarily pending.
                val stillPending = when {
                    pausedOnSubnet -> !subnetResolved && !(trustedSsids.isNotEmpty() && ssidResolved)
                    pausedLabel != null && trustedSsids.isNotEmpty() ->
                        !ssidResolved && !(trustedSubnets.isNotEmpty() && subnetResolved)
                    else -> (trustedSsids.isEmpty() || !ssidResolved) &&
                        (trustedSubnets.isEmpty() || !subnetResolved)
                }

                val clearOverride = manualOverrideActive && matched == null && !stillPending
                val effectiveOverride = manualOverrideActive && !clearOverride

                val isPausable = status == ConnectionStatus.CONNECTED ||
                    status == ConnectionStatus.CONNECTING ||
                    (status == ConnectionStatus.ERROR && wasConnectedBeforeError)

                when {
                    isPausable && matched != null && !effectiveOverride ->
                        Decision(Action.PAUSE_ON_WIFI, matchedLabel = matched, clearManualOverride = clearOverride)
                    status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI && matched == null -> {
                        if (stillPending) {
                            Decision(Action.NONE)
                        } else {
                            Decision(Action.SCHEDULE_RESUME, clearManualOverride = clearOverride)
                        }
                    }
                    status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI && matched != null && pausedLabel != matched ->
                        Decision(Action.UPDATE_PAUSED_LABEL, matchedLabel = matched, clearManualOverride = clearOverride)
                    else ->
                        Decision(Action.NONE, clearManualOverride = clearOverride)
                }
            }
            WifiSsidMonitor.WifiEvent.Disconnected -> {
                if (status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI) {
                    Decision(Action.SCHEDULE_RESUME, clearManualOverride = true)
                } else {
                    Decision(Action.NONE, clearManualOverride = true)
                }
            }
        }
    }
}

/**
 * Unified VPN orchestrator handling both WireGuard and VeilTLS (HTTPS/443) tunnels
 * cleanly within one native Android application with atomic, serialized state transitions
 * and automatic pause/resume on trusted Wi-Fi SSIDs or local IPv4 subnets.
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
    private val wifiMonitor = WifiSsidMonitor(context.applicationContext) { event ->
        onWifiEvent(event)
    }

    /** Leaf lock guarding atomic (ownerSeq, _state, auto-pause metadata, resumeDebounceJob) reads/writes.
     *  Never held across I/O, opMutex, or tunEstablishLock. */
    private val stateLock = Any()
    private var ownerSeq = 0L
    private var activeProfileId: String? = null
    private var activeTrustedSsids: List<String> = emptyList()
    private var activeTrustedSubnets: List<String> = emptyList()
    private var pausedForLabel: String? = null
    private var manualOverrideActive: Boolean = false
    private var wasConnectedForOwner: Boolean = false
    private var lastWifiEvent: WifiSsidMonitor.WifiEvent = WifiSsidMonitor.WifiEvent.Disconnected
    private var resumeDebounceJob: Job? = null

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
        synchronized(stateLock) { cancelResumeDebounceLocked() }
        scope.launch {
            opMutex.withLock {
                val currentWifi = WifiSsidMonitor.readCurrentWifiState(context)
                val (newOwner, stopVeilTls, hasTrustedRules) = synchronized(stateLock) {
                    val prev = _state.value
                    val shouldStopVeil = prev.activeVpnType == VpnType.VEIL_TLS &&
                        prev.status != ConnectionStatus.DISCONNECTED &&
                        prev.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    val ssids = profile.routing.autoDisableSsids
                    val subnets = profile.routing.autoDisableSubnets
                    val currentMatch = (currentWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                        WifiSsidMonitor.matchesTrustedNetwork(it, ssids, subnets)
                    }
                    val cachedMatch = if (currentWifi is WifiSsidMonitor.WifiEvent.Connected) {
                        (lastWifiEvent as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                            WifiSsidMonitor.matchesTrustedNetwork(it, ssids, subnets)
                        }
                    } else {
                        null
                    }
                    val wasPausedSameProfile = prev.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI &&
                        prev.activeProfileId == profile.id

                    ownerSeq++
                    val nextOwner = ownerSeq
                    activeProfileId = profile.id
                    activeTrustedSsids = ssids
                    activeTrustedSubnets = subnets
                    pausedForLabel = null
                    manualOverrideActive = (currentMatch != null) || (cachedMatch != null) || wasPausedSameProfile
                    wasConnectedForOwner = false
                    lastWifiEvent = when {
                        currentWifi is WifiSsidMonitor.WifiEvent.Connected && currentWifi.ssid == null -> {
                            val prevSsid = (lastWifiEvent as? WifiSsidMonitor.WifiEvent.Connected)?.ssid
                            currentWifi.copy(ssid = prevSsid)
                        }
                        else -> currentWifi
                    }
                    cancelResumeDebounceLocked()
                    _state.value = TunnelState(
                        status = ConnectionStatus.CONNECTING,
                        activeProfileId = profile.id,
                        activeProfileName = profile.name,
                        activeVpnType = profile.type
                    )
                    val hasRules = ssids.isNotEmpty() || subnets.isNotEmpty()
                    Triple(nextOwner, shouldStopVeil, hasRules)
                }

                stopExistingOutsideStateLock(newOwner, stopVeilTls)

                if (hasTrustedRules) {
                    startOrUpdateWifiMonitorService(
                        text = formatArmedNotificationText(
                            profile.routing.autoDisableSsids,
                            profile.routing.autoDisableSubnets
                        ),
                        isPaused = false
                    )
                } else {
                    stopWifiMonitorAndService()
                }

                when (profile.type) {
                    VpnType.WIREGUARD -> connectWireGuardLocked(profile, newOwner)
                    VpnType.VEIL_TLS -> connectVeilTlsLocked(profile, newOwner)
                }
            }
        }
    }

    fun disconnect() {
        synchronized(stateLock) { cancelResumeDebounceLocked() }
        scope.launch {
            opMutex.withLock {
                val (newOwner, stopVeilTls) = synchronized(stateLock) {
                    val prev = _state.value
                    val shouldStopVeil = prev.activeVpnType == VpnType.VEIL_TLS &&
                        prev.status != ConnectionStatus.DISCONNECTED &&
                        prev.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    ownerSeq++
                    val nextOwner = ownerSeq
                    cancelResumeDebounceLocked()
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
        val shouldDisconnect = synchronized(stateLock) {
            activeProfileId == profileId || _state.value.activeProfileId == profileId
        }
        if (shouldDisconnect) {
            disconnect()
        }
    }

    fun onProfileUpdated(profile: VpnProfile) {
        scope.launch {
            var shouldEvaluateWifi = false
            var shouldResumeNow = false
            var shouldStopMonitor = false
            var ssids: List<String> = emptyList()
            var subnets: List<String> = emptyList()
            var isPaused = false
            var pausedName: String? = null

            opMutex.withLock {
                synchronized(stateLock) {
                    if (activeProfileId != profile.id) return@synchronized
                    activeTrustedSsids = profile.routing.autoDisableSsids
                    activeTrustedSubnets = profile.routing.autoDisableSubnets
                    ssids = activeTrustedSsids
                    subnets = activeTrustedSubnets
                    val cur = _state.value
                    isPaused = cur.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    pausedName = pausedForLabel
                    if (ssids.isEmpty() && subnets.isEmpty()) {
                        shouldStopMonitor = true
                        if (isPaused) {
                            shouldResumeNow = true
                        }
                    } else {
                        shouldEvaluateWifi = true
                    }
                }

                if (shouldStopMonitor && !shouldResumeNow) {
                    stopWifiMonitorAndService()
                } else if (shouldEvaluateWifi) {
                    startOrUpdateWifiMonitorService(
                        text = if (isPaused && pausedName != null) {
                            "Paused on $pausedName — will auto-resume when disconnected"
                        } else {
                            formatArmedNotificationText(ssids, subnets)
                        },
                        isPaused = isPaused
                    )
                }
            }

            if (shouldResumeNow) {
                resumeFromTrustedWifi(immediate = true)
            } else if (shouldEvaluateWifi) {
                onWifiEvent(WifiSsidMonitor.readCurrentWifiState(context))
            }
        }
    }

    private fun onWifiEvent(event: WifiSsidMonitor.WifiEvent) {
        synchronized(stateLock) {
            lastWifiEvent = event
        }
        scope.launch(wifiEventDispatcher) {
            val decision = synchronized(stateLock) {
                val cur = _state.value
                val d = WifiAutoPauseLogic.evaluate(
                    status = cur.status,
                    wasConnectedBeforeError = wasConnectedForOwner,
                    hasActiveProfile = activeProfileId != null,
                    trustedSsids = activeTrustedSsids,
                    trustedSubnets = activeTrustedSubnets,
                    pausedLabel = pausedForLabel,
                    manualOverrideActive = manualOverrideActive,
                    event = event
                )
                if (d.clearManualOverride) {
                    manualOverrideActive = false
                }
                if (d.action == WifiAutoPauseLogic.Action.UPDATE_PAUSED_LABEL && d.matchedLabel != null) {
                    pausedForLabel = d.matchedLabel
                    _state.value = cur.copy(pausedSsid = d.matchedLabel)
                }
                if (d.action == WifiAutoPauseLogic.Action.PAUSE_ON_WIFI ||
                    d.action == WifiAutoPauseLogic.Action.UPDATE_PAUSED_LABEL
                ) {
                    cancelResumeDebounceLocked()
                } else if (d.action == WifiAutoPauseLogic.Action.NONE &&
                    event is WifiSsidMonitor.WifiEvent.Connected &&
                    cur.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI &&
                    WifiSsidMonitor.matchesTrustedNetwork(event, activeTrustedSsids, activeTrustedSubnets) != null
                ) {
                    cancelResumeDebounceLocked()
                }
                d
            }

            when (decision.action) {
                WifiAutoPauseLogic.Action.PAUSE_ON_WIFI -> {
                    autoPauseOnTrustedWifi()
                }
                WifiAutoPauseLogic.Action.UPDATE_PAUSED_LABEL -> {
                    decision.matchedLabel?.let { label ->
                        startOrUpdateWifiMonitorService(
                            text = "Paused on $label — will auto-resume when disconnected",
                            isPaused = true
                        )
                    }
                }
                WifiAutoPauseLogic.Action.SCHEDULE_RESUME -> {
                    resumeFromTrustedWifi(immediate = false)
                }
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
                val pid = activeProfileId
                if (!isPausable || pid == null || manualOverrideActive) {
                    return
                }
                // Re-verify against latest Wi-Fi event & live state inside opMutex so a disconnect
                // that arrived while waiting for opMutex can never leave the VPN stuck paused.
                val latestEvent = lastWifiEvent
                if (latestEvent is WifiSsidMonitor.WifiEvent.Disconnected && freshWifi is WifiSsidMonitor.WifiEvent.Disconnected) {
                    return
                }
                val liveMatch = (freshWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                    WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets)
                }
                val cachedMatch = (latestEvent as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                    WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets)
                }
                val effectiveMatch = liveMatch ?: cachedMatch ?: return

                val shouldStopVeil = cur.activeVpnType == VpnType.VEIL_TLS &&
                    cur.status != ConnectionStatus.DISCONNECTED
                ownerSeq++
                val token = ownerSeq
                pausedForLabel = effectiveMatch
                wasConnectedForOwner = false
                cancelResumeDebounceLocked()
                _state.value = TunnelState(
                    status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
                    activeProfileId = pid,
                    activeProfileName = cur.activeProfileName,
                    activeVpnType = cur.activeVpnType,
                    pausedSsid = effectiveMatch
                )
                Quad(token, shouldStopVeil, cur.activeProfileName ?: "VPN", effectiveMatch)
            }

            stopExistingOutsideStateLock(nextOwner, stopVeilTls)
            startOrUpdateWifiMonitorService(
                text = "$profileName paused on $matchedLabel — will reconnect when disconnected",
                isPaused = true
            )
        }
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private fun resumeFromTrustedWifi(immediate: Boolean) {
        val job = scope.launch {
            if (!immediate) {
                delay(WIFI_RESUME_DEBOUNCE_MS)
                val nowWifi = WifiSsidMonitor.readCurrentWifiState(context)
                val stillTrusted = synchronized(stateLock) {
                    val liveTrusted = (nowWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                        WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                    } ?: false
                    val cachedTrusted = (lastWifiEvent as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                        WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                    } ?: false
                    liveTrusted || cachedTrusted
                }
                if (stillTrusted) return@launch
            }

            opMutex.withLock {
                val nowWifi = if (!immediate) WifiSsidMonitor.readCurrentWifiState(context) else null
                val pid = synchronized(stateLock) {
                    if (_state.value.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI) return@withLock
                    if (!immediate) {
                        val liveTrusted = (nowWifi as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                            WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                        } ?: false
                        val cachedTrusted = (lastWifiEvent as? WifiSsidMonitor.WifiEvent.Connected)?.let {
                            WifiSsidMonitor.matchesTrustedNetwork(it, activeTrustedSsids, activeTrustedSubnets) != null
                        } ?: false
                        if (liveTrusted || cachedTrusted) return@withLock
                    }
                    activeProfileId
                } ?: return@withLock

                val profile = profileLookup(pid)
                if (profile == null || VpnService.prepare(context) != null) {
                    synchronized(stateLock) {
                        if (_state.value.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI && activeProfileId == pid) {
                            ownerSeq++
                            clearAutoPauseTrackingLocked()
                            _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                        }
                    }
                    stopWifiMonitorAndService()
                    return@withLock
                }

                val (newOwner, hasTrustedRules) = synchronized(stateLock) {
                    if (_state.value.status != ConnectionStatus.PAUSED_ON_TRUSTED_WIFI || activeProfileId != pid) {
                        return@withLock
                    }
                    ownerSeq++
                    val nextOwner = ownerSeq
                    activeTrustedSsids = profile.routing.autoDisableSsids
                    activeTrustedSubnets = profile.routing.autoDisableSubnets
                    pausedForLabel = null
                    manualOverrideActive = false
                    wasConnectedForOwner = false
                    _state.value = TunnelState(
                        status = ConnectionStatus.CONNECTING,
                        activeProfileId = profile.id,
                        activeProfileName = profile.name,
                        activeVpnType = profile.type
                    )
                    nextOwner to (activeTrustedSsids.isNotEmpty() || activeTrustedSubnets.isNotEmpty())
                }

                // Update monitor notification before launching tunnel when trusted rules remain active
                // (so any connect failure cleanup runs stopWifiMonitorAndService() last).
                // When !hasTrustedRules, stop WifiAutoPauseService AFTER launching the tunnel so
                // Android 12+ foreground-service eligibility remains active during VeilTlsVpnService launch.
                if (hasTrustedRules) {
                    startOrUpdateWifiMonitorService(
                        text = formatArmedNotificationText(
                            profile.routing.autoDisableSsids,
                            profile.routing.autoDisableSubnets
                        ),
                        isPaused = false
                    )
                }

                when (profile.type) {
                    VpnType.WIREGUARD -> connectWireGuardLocked(profile, newOwner)
                    VpnType.VEIL_TLS -> connectVeilTlsLocked(profile, newOwner)
                }

                if (!hasTrustedRules) {
                    stopWifiMonitorAndService()
                }
            }
        }
        synchronized(stateLock) {
            resumeDebounceJob?.cancel()
            resumeDebounceJob = job
        }
    }

    private fun connectWireGuardLocked(profile: VpnProfile, ownerToken: Long) {
        try {
            val result = synchronized(tunEstablishLock) {
                if (!isOwner(ownerToken)) return
                wgController.connect(profile) { newState ->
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
                    val hasRules = activeTrustedSsids.isNotEmpty() || activeTrustedSubnets.isNotEmpty()
                    val keepArmed = wasConnectedForOwner && hasRules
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

    private fun connectVeilTlsLocked(profile: VpnProfile, ownerToken: Long) {
        val intent = Intent(context, VeilTlsVpnService::class.java).apply {
            action = VeilTlsVpnService.ACTION_START
            putExtra(VeilTlsVpnService.EXTRA_PROFILE_ID, profile.id)
            putExtra(VeilTlsVpnService.EXTRA_OWNER_TOKEN, ownerToken)
        }
        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (e: Exception) {
            var shouldStopMonitor = false
            synchronized(stateLock) {
                if (ownerSeq == ownerToken) {
                    ownerSeq++
                    clearAutoPauseTrackingLocked()
                    _state.value = TunnelState(
                        status = ConnectionStatus.ERROR,
                        errorMessage = e.message ?: "Failed to start VeilTLS service"
                    )
                    shouldStopMonitor = true
                }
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

    private fun cancelResumeDebounceLocked() {
        resumeDebounceJob?.cancel()
        resumeDebounceJob = null
    }

    private fun clearAutoPauseTrackingLocked() {
        activeProfileId = null
        activeTrustedSsids = emptyList()
        activeTrustedSubnets = emptyList()
        pausedForLabel = null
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
        activeProfileId != null && (activeTrustedSsids.isNotEmpty() || activeTrustedSubnets.isNotEmpty())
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
        synchronized(stateLock) {
            if (ownerSeq != ownerToken) return
            val cur = _state.value
            val effectiveState = when (newState.status) {
                ConnectionStatus.CONNECTED -> {
                    wasConnectedForOwner = true
                    newState
                }
                ConnectionStatus.DISCONNECTED -> {
                    clearAutoPauseTrackingLocked()
                    shouldStopMonitor = true
                    newState
                }
                ConnectionStatus.ERROR -> {
                    val hasRules = activeTrustedSsids.isNotEmpty() || activeTrustedSubnets.isNotEmpty()
                    if (!wasConnectedForOwner || !hasRules) {
                        clearAutoPauseTrackingLocked()
                        shouldStopMonitor = true
                        newState
                    } else {
                        // Preserve active profile metadata while auto-pause monitor remains armed
                        newState.copy(
                            activeProfileId = newState.activeProfileId ?: cur.activeProfileId,
                            activeProfileName = newState.activeProfileName ?: cur.activeProfileName,
                            activeVpnType = newState.activeVpnType ?: cur.activeVpnType
                        )
                    }
                }
                else -> newState
            }
            _state.value = effectiveState
        }
        if (shouldStopMonitor) {
            stopWifiMonitorAndService()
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
            } else if (_state.value.activeVpnType == VpnType.VEIL_TLS) {
                ownerSeq++
                clearAutoPauseTrackingLocked()
                _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                shouldStopMonitor = true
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
        private const val WIFI_RESUME_DEBOUNCE_MS = 1500L

        private fun formatArmedNotificationText(ssids: List<String>, subnets: List<String>): String {
            val parts = buildList {
                if (ssids.isNotEmpty()) add("SSID: ${ssids.joinToString(", ")}")
                if (subnets.isNotEmpty()) add("Subnet: ${subnets.joinToString(", ")}")
            }
            return "Auto-pause armed (${parts.joinToString(" • ")})"
        }
    }
}
