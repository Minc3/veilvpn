package com.veilvpn.android.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.veilvpn.android.model.ConnectionStatus
import com.veilvpn.android.model.TrafficStats
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong

/**
 * Unified VPN orchestrator handling both WireGuard and VeilTLS (HTTPS/443) tunnels
 * cleanly within one native Android application with serialized state transitions.
 */
class VpnManager(private val context: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private val ownerSeq = AtomicLong(0L)
    private val wgController = WireGuardController(context.applicationContext)

    private val _state = MutableStateFlow(TunnelState())
    val state: StateFlow<TunnelState> = _state.asStateFlow()

    @Volatile
    private var wgStatsJob: Job? = null

    fun connect(profile: VpnProfile) {
        scope.launch {
            opMutex.withLock {
                val newOwner = ownerSeq.incrementAndGet()
                stopExistingLocked(newOwner)

                when (profile.type) {
                    VpnType.WIREGUARD -> connectWireGuardLocked(profile, newOwner)
                    VpnType.VEIL_TLS -> connectVeilTlsLocked(profile, newOwner)
                }
            }
        }
    }

    fun disconnect() {
        scope.launch {
            opMutex.withLock {
                val newOwner = ownerSeq.incrementAndGet()
                stopExistingLocked(newOwner)
                _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
            }
        }
    }

    private fun connectWireGuardLocked(profile: VpnProfile, ownerToken: Long) {
        _state.value = TunnelState(
            status = ConnectionStatus.CONNECTING,
            activeProfileId = profile.id,
            activeProfileName = profile.name,
            activeVpnType = VpnType.WIREGUARD
        )
        try {
            val result = wgController.connect(profile) { newState ->
                if (newState == Tunnel.State.DOWN && ownerSeq.get() == ownerToken) {
                    wgStatsJob?.cancel()
                    _state.value = TunnelState(status = ConnectionStatus.DISCONNECTED)
                }
            }
            if (ownerSeq.get() != ownerToken) {
                wgController.disconnect()
                return
            }
            val now = System.currentTimeMillis()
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
            wgStatsJob?.cancel()
            wgStatsJob = scope.launch {
                while (isActive && ownerSeq.get() == ownerToken) {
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
            wgController.disconnect()
            if (ownerSeq.get() == ownerToken) {
                _state.value = TunnelState(
                    status = ConnectionStatus.ERROR,
                    errorMessage = e.message ?: "WireGuard failed to connect"
                )
            }
        }
    }

    private fun connectVeilTlsLocked(profile: VpnProfile, ownerToken: Long) {
        _state.value = TunnelState(
            status = ConnectionStatus.CONNECTING,
            activeProfileId = profile.id,
            activeProfileName = profile.name,
            activeVpnType = VpnType.VEIL_TLS
        )
        val intent = Intent(context, VeilTlsVpnService::class.java).apply {
            action = VeilTlsVpnService.ACTION_START
            putExtra(VeilTlsVpnService.EXTRA_PROFILE_ID, profile.id)
            putExtra(VeilTlsVpnService.EXTRA_OWNER_TOKEN, ownerToken)
        }
        ContextCompat.startForegroundService(context, intent)
    }

    private fun stopExistingLocked(nextOwnerToken: Long) {
        wgStatsJob?.cancel()
        wgStatsJob = null
        wgController.disconnect()

        if (_state.value.activeVpnType == VpnType.VEIL_TLS && _state.value.status != ConnectionStatus.DISCONNECTED) {
            val stopIntent = Intent(context, VeilTlsVpnService::class.java).apply {
                action = VeilTlsVpnService.ACTION_STOP
                putExtra(VeilTlsVpnService.EXTRA_OWNER_TOKEN, nextOwnerToken)
            }
            runCatching { context.startService(stopIntent) }
        }
    }

    internal fun isOwner(ownerToken: Long): Boolean = ownerSeq.get() == ownerToken

    internal fun updateStateIfOwner(ownerToken: Long, newState: TunnelState) {
        if (ownerSeq.get() == ownerToken) {
            _state.value = newState
        }
    }

    internal fun updateStateIfVeilTls(newState: TunnelState) {
        _state.update { cur ->
            if (cur.activeVpnType == VpnType.VEIL_TLS) newState else cur
        }
    }

    internal fun updateStatsIfOwner(ownerToken: Long, stats: TrafficStats) {
        if (ownerSeq.get() != ownerToken) return
        _state.update { cur ->
            if (cur.status == ConnectionStatus.CONNECTED) cur.copy(stats = stats) else cur
        }
    }
}
