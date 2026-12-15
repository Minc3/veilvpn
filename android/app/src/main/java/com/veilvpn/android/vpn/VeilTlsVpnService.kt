package com.veilvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.veilvpn.android.MainActivity
import com.veilvpn.android.R
import com.veilvpn.android.VeilVpnApp
import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.ConnectionStatus
import com.veilvpn.android.model.TrafficStats
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VeilTlsConfig
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.routing.IPv4Cidr
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.Socket
import java.security.GeneralSecurityException
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLKeyException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException
import kotlin.concurrent.thread

/**
 * Pure, testable retry policy for transient VeilTLS (HTTPS/443) network errors
 * such as Android's `Software caused connection abort` (ECONNABORTED) when switching
 * from WireGuard or across Wi-Fi/cellular handoffs.
 */
internal object VeilTlsRetryPolicy {
    /** Retry once after a few seconds (5s), once more after 1 minute (60s), then give up. */
    val RETRY_DELAYS_MS: List<Long> = listOf(5_000L, 60_000L)

    /** A connected tunnel must remain up at least this long before resetting the retry budget. */
    const val STABLE_CONNECTION_RESET_MS: Long = 30_000L

    private const val MAX_CAUSE_DEPTH = 16

    fun nextDelayMs(retryAttempt: Int): Long? = RETRY_DELAYS_MS.getOrNull(retryAttempt)

    fun effectiveRetryAttempt(currentRetryAttempt: Int, connectedDurationMs: Long?): Int {
        return if (connectedDurationMs != null && connectedDurationMs >= STABLE_CONNECTION_RESET_MS) {
            0
        } else {
            currentRetryAttempt
        }
    }

    /**
     * Returns true for transient I/O / socket / TLS transport errors (e.g. ECONNABORTED,
     * connection reset, timeout, DNS failure), and false for permanent auth, certificate,
     * configuration, or permission failures.
     */
    fun isRetryable(error: Throwable): Boolean {
        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var hasIoException = false
        var cur: Throwable? = error
        var depth = 0
        while (cur != null && depth < MAX_CAUSE_DEPTH && visited.add(cur)) {
            if (cur is SecurityException ||
                cur is GeneralSecurityException ||
                cur is SSLPeerUnverifiedException ||
                cur is SSLKeyException ||
                cur is SSLProtocolException ||
                cur is IllegalArgumentException ||
                cur is IllegalStateException ||
                cur is InterruptedException
            ) {
                return false
            }
            if (cur is IOException) {
                hasIoException = true
            }
            cur = cur.cause
            depth++
        }
        return hasIoException
    }

    fun formatDelay(delayMs: Long): String {
        if (delayMs >= 60_000L && delayMs % 60_000L == 0L) {
            val minutes = delayMs / 60_000L
            return if (minutes == 1L) "1 minute" else "$minutes minutes"
        }
        val seconds = ((delayMs + 999L) / 1000L).coerceAtLeast(1L)
        return if (seconds == 1L) "1 second" else "$seconds seconds"
    }

    fun formatFinalError(error: Throwable, completedRetries: Int): String {
        val baseMsg = error.message?.takeIf { it.isNotBlank() } ?: "VeilTLS connection failed"
        return if (completedRetries > 0) {
            val noun = if (completedRetries == 1) "retry" else "retries"
            "$baseMsg (gave up after $completedRetries $noun)"
        } else {
            baseMsg
        }
    }
}

/**
 * Native Android VpnService implementing the VeilTLS v1 HTTPS/443 Layer-3 VPN tunnel,
 * with per-app split tunneling, IP/CIDR split routing, IPv6 leak sinkholing, and explicit DNS routing control.
 */
class VeilTlsVpnService : VpnService() {
    private val sessionLock = Any()
    private var activeSessionSeq = 0L
    private var currentSession: ActiveSession? = null

    private class ActiveSession(
        val seq: Long,
        val managerOwnerToken: Long,
        val startId: Int
    ) {
        val stopRequested = AtomicBoolean(false)
        val currentAttemptRunning = AtomicReference<AtomicBoolean?>(null)
        val rxBytes = AtomicLong(0L)
        val txBytes = AtomicLong(0L)
        val ioFailure = AtomicReference<Throwable?>(null)

        val inFlightSocket = AtomicReference<Socket?>(null)
        val tunInputStream = AtomicReference<FileInputStream?>(null)

        @Volatile
        var tunInterface: ParcelFileDescriptor? = null

        @Volatile
        var tunnel: VeilTlsClient.EstablishedTunnel? = null

        @Volatile
        var workerThread: Thread? = null

        /** Safe to call from main thread: immediately closes in-flight connect sockets and TUN stream without blocking. */
        fun signalStop() {
            stopRequested.set(true)
            currentAttemptRunning.get()?.set(false)
            tunnel?.closeSocket()
            inFlightSocket.getAndSet(null)?.let { runCatching { it.close() } }
            tunInputStream.getAndSet(null)?.let { runCatching { it.close() } }
            tunInterface?.let { runCatching { it.close() } }
            workerThread?.interrupt()
        }
    }

    private sealed interface AttemptOutcome {
        data object Stopped : AttemptOutcome
        data object CleanDisconnect : AttemptOutcome
        data class Failed(
            val error: Throwable,
            val connectedDurationMs: Long?
        ) : AttemptOutcome
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val expectedOwner = intent.getLongExtra(EXTRA_OWNER_TOKEN, -1L)
                synchronized(sessionLock) {
                    stopActiveSessionLocked(notifyDisconnected = expectedOwner < 0L, ownerToken = expectedOwner)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)
                val ownerToken = intent.getLongExtra(EXTRA_OWNER_TOKEN, 0L)
                val fullRouteOverride = intent.getBooleanExtra(EXTRA_FULL_ROUTE_OVERRIDE, false)
                val app = application as VeilVpnApp

                synchronized(sessionLock) {
                    // Satisfy Android 12+ foreground service start contract IMMEDIATELY before any checks.
                    startForegroundWithNotification("Starting VeilTLS (HTTPS/443)…")

                    // Abort immediately if VpnManager has already disconnected or switched tunnels.
                    if (!app.vpnManager.isOwner(ownerToken)) {
                        stopActiveSessionLocked(notifyDisconnected = false, ownerToken = -1L)
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                        return START_NOT_STICKY
                    }

                    val profile = profileId?.let { app.repository.getById(it) }
                    if (profile == null || profile.type != VpnType.VEIL_TLS || profile.veilTls == null) {
                        stopActiveSessionLocked(notifyDisconnected = false, ownerToken = -1L)
                        app.vpnManager.updateStateIfOwner(
                            ownerToken,
                            TunnelState(
                                status = ConnectionStatus.ERROR,
                                errorMessage = "Invalid VeilTLS profile"
                            )
                        )
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                        return START_NOT_STICKY
                    }

                    updateNotification("Connecting to ${profile.name} (HTTPS/443)…")
                    startTunnelLocked(profile, ownerToken, startId, fullRouteOverride)
                }
                return START_NOT_STICKY
            }
            else -> {
                stopSelf(startId)
                return START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        synchronized(sessionLock) {
            val prev = currentSession
            stopActiveSessionLocked(notifyDisconnected = true, ownerToken = prev?.managerOwnerToken ?: -1L)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        synchronized(sessionLock) {
            stopActiveSessionLocked(notifyDisconnected = false, ownerToken = -1L)
        }
        super.onDestroy()
    }

    private fun isCurrentSession(seq: Long): Boolean = synchronized(sessionLock) {
        activeSessionSeq == seq
    }

    private fun startTunnelLocked(
        profile: VpnProfile,
        ownerToken: Long,
        startId: Int,
        fullRouteOverride: Boolean
    ) {
        activeSessionSeq++
        val seq = activeSessionSeq
        currentSession?.signalStop()

        val session = ActiveSession(seq = seq, managerOwnerToken = ownerToken, startId = startId)
        currentSession = session

        val app = application as VeilVpnApp
        val veilCfg = profile.veilTls!!

        app.vpnManager.updateStateIfOwner(
            ownerToken,
            TunnelState(
                status = ConnectionStatus.CONNECTING,
                activeProfileId = profile.id,
                activeProfileName = profile.name,
                activeVpnType = VpnType.VEIL_TLS
            )
        )

        session.workerThread = thread(name = "VeilTlsWorker-$seq", isDaemon = true) {
            try {
                var activeProfile = profile
                var activeVeilCfg = veilCfg
                var retryAttempt = 0
                while (!session.stopRequested.get() && isCurrentSession(seq) && app.vpnManager.isOwner(ownerToken)) {
                    when (val outcome = runSingleAttempt(app, session, activeProfile, activeVeilCfg, ownerToken, seq, fullRouteOverride)) {
                        AttemptOutcome.Stopped -> break
                        AttemptOutcome.CleanDisconnect -> {
                            synchronized(sessionLock) {
                                if (activeSessionSeq == seq && !session.stopRequested.get()) {
                                    app.vpnManager.updateStateIfOwner(
                                        ownerToken,
                                        TunnelState(status = ConnectionStatus.DISCONNECTED)
                                    )
                                }
                            }
                            break
                        }
                        is AttemptOutcome.Failed -> {
                            retryAttempt = VeilTlsRetryPolicy.effectiveRetryAttempt(
                                currentRetryAttempt = retryAttempt,
                                connectedDurationMs = outcome.connectedDurationMs
                            )
                            val vpnPermissionRevoked = runCatching {
                                VpnService.prepare(this@VeilTlsVpnService) != null
                            }.getOrDefault(false)
                            if (vpnPermissionRevoked) {
                                if (isCurrentSession(seq) && !session.stopRequested.get()) {
                                    app.vpnManager.markVeilTlsDisconnected(ownerToken)
                                }
                                break
                            }

                            val delayMs = if (VeilTlsRetryPolicy.isRetryable(outcome.error)) {
                                VeilTlsRetryPolicy.nextDelayMs(retryAttempt)
                            } else {
                                null
                            }

                            if (delayMs == null) {
                                synchronized(sessionLock) {
                                    if (activeSessionSeq == seq && !session.stopRequested.get()) {
                                        app.vpnManager.updateStateIfOwner(
                                            ownerToken,
                                            TunnelState(
                                                status = ConnectionStatus.ERROR,
                                                errorMessage = VeilTlsRetryPolicy.formatFinalError(
                                                    outcome.error,
                                                    retryAttempt
                                                )
                                            )
                                        )
                                    }
                                }
                                break
                            }

                            retryAttempt++
                            val totalRetries = VeilTlsRetryPolicy.RETRY_DELAYS_MS.size
                            val delayLabel = VeilTlsRetryPolicy.formatDelay(delayMs)
                            val reason = outcome.error.message?.takeIf { it.isNotBlank() } ?: "Connection interrupted"
                            val retryUiMsg = "$reason — retrying in $delayLabel ($retryAttempt/$totalRetries)…"

                            val keepRetrying = synchronized(sessionLock) {
                                if (activeSessionSeq == seq && !session.stopRequested.get() && app.vpnManager.isOwner(ownerToken)) {
                                    updateNotification("Retrying ${activeProfile.name} in $delayLabel ($retryAttempt/$totalRetries)…")
                                    app.vpnManager.updateStateIfOwner(
                                        ownerToken,
                                        TunnelState(
                                            status = ConnectionStatus.CONNECTING,
                                            activeProfileId = activeProfile.id,
                                            activeProfileName = activeProfile.name,
                                            activeVpnType = VpnType.VEIL_TLS,
                                            retryMessage = retryUiMsg
                                        )
                                    )
                                    true
                                } else {
                                    false
                                }
                            }
                            if (!keepRetrying) break

                            try {
                                if (session.stopRequested.get()) break
                                Thread.sleep(delayMs)
                            } catch (_: InterruptedException) {
                                break
                            }

                            if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                                break
                            }

                            // If another VPN took over during the retry wait, Android will not deliver
                            // onRevoke() while no TUN is active — exit cleanly without handshaking.
                            val revokedDuringWait = runCatching {
                                VpnService.prepare(this@VeilTlsVpnService) != null
                            }.getOrDefault(false)
                            if (revokedDuringWait) {
                                if (isCurrentSession(seq) && !session.stopRequested.get()) {
                                    app.vpnManager.markVeilTlsDisconnected(ownerToken)
                                }
                                break
                            }

                            // Reload latest profile settings in case the user edited the profile while retrying.
                            val refreshed = app.repository.getById(activeProfile.id)
                            if (refreshed == null || refreshed.type != VpnType.VEIL_TLS || refreshed.veilTls == null) {
                                if (isCurrentSession(seq) && !session.stopRequested.get()) {
                                    app.vpnManager.markVeilTlsDisconnected(ownerToken)
                                }
                                break
                            }
                            activeProfile = refreshed
                            activeVeilCfg = refreshed.veilTls

                            synchronized(sessionLock) {
                                if (activeSessionSeq == seq && !session.stopRequested.get() && app.vpnManager.isOwner(ownerToken)) {
                                    updateNotification("Reconnecting to ${activeProfile.name} (retry $retryAttempt/$totalRetries)…")
                                    app.vpnManager.updateStateIfOwner(
                                        ownerToken,
                                        TunnelState(
                                            status = ConnectionStatus.CONNECTING,
                                            activeProfileId = activeProfile.id,
                                            activeProfileName = activeProfile.name,
                                            activeVpnType = VpnType.VEIL_TLS,
                                            retryMessage = "Retrying connection ($retryAttempt/$totalRetries)…"
                                        )
                                    )
                                }
                            }
                        }
                    }
                }
            } finally {
                synchronized(sessionLock) {
                    if (activeSessionSeq == seq) {
                        currentSession = null
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                    }
                }
            }
        }
    }

    private fun runSingleAttempt(
        app: VeilVpnApp,
        session: ActiveSession,
        profile: VpnProfile,
        veilCfg: VeilTlsConfig,
        ownerToken: Long,
        seq: Long,
        fullRouteOverride: Boolean
    ): AttemptOutcome {
        val attemptRunning = AtomicBoolean(true)
        session.currentAttemptRunning.set(attemptRunning)
        session.ioFailure.set(null)
        session.rxBytes.set(0L)
        session.txBytes.set(0L)

        var established: VeilTlsClient.EstablishedTunnel? = null
        var pfd: ParcelFileDescriptor? = null
        var statsThread: Thread? = null
        var keepaliveThread: Thread? = null
        var uplinkThread: Thread? = null
        var connectedAtNanos: Long? = null

        try {
            if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                return AttemptOutcome.Stopped
            }

            // 1. Connect TLS 1.3 + complete VeilTLS v1 key-authenticated handshake
            // Register each created socket on session.inFlightSocket so signalStop() aborts slow connects immediately.
            established = VeilTlsClient.connect(
                cfg = veilCfg,
                protectSocket = { sock -> protect(sock) },
                onSocketCreated = { sock ->
                    session.inFlightSocket.set(sock)
                    if (session.stopRequested.get()) {
                        runCatching { sock.close() }
                    }
                }
            )
            session.tunnel = established
            session.inFlightSocket.set(null)

            if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                return AttemptOutcome.Stopped
            }

            // 2. Validate server-assigned tunnel config and resolve IP/CIDR + DNS policy
            val assigned = established.assignedConfig
            require(isValidTunnelUnicastIPv4(assigned.clientIp)) {
                "Server assigned invalid tunnel IPv4 address: ${assigned.clientIp}"
            }
            require(assigned.prefixLen in 8..32) {
                "Server assigned invalid tunnel prefix length: /${assigned.prefixLen}"
            }
            require(isValidTunnelUnicastIPv4(assigned.dnsIp)) {
                "Server assigned invalid DNS IPv4 address: ${assigned.dnsIp}"
            }
            val effectiveMtu = assigned.mtu.coerceIn(576, 1500)
            val canToggleFullRoute = !FullRouteOverride.isAlreadyFullRoute(profile.routing)
            val overrideApplied = fullRouteOverride && canToggleFullRoute
            val effectiveRouting = FullRouteOverride.apply(profile.routing, fullRouteOverride)
            val routingPlan = NetworkDnsHelper.resolveRoutingPlan(
                context = this,
                routing = effectiveRouting,
                serverOrProfileDns = listOf(assigned.dnsIp)
            )

            // 3. Configure native Android TUN interface via VpnService.Builder
            val builder = Builder()
                .setSession("VeilTLS: ${profile.name}")
                .setBlocking(true)
                .setMtu(effectiveMtu)
                .addAddress(assigned.clientIp, assigned.prefixLen)

            for (route in routingPlan.routes) {
                builder.addRoute(route.addressString(), route.prefixLength)
            }

            // Prevent IPv6 cleartext leaks on dual-stack networks when full-tunneling:
            // route ::/0 into TUN where uplinkThread drops non-IPv4 packets, forcing IPv4 fallback over VPN.
            // When BYPASS_VPN is active and underlying IPv6 DNS servers exist, exclude those /128s on API 33+
            // (or allow AF_INET6 on API < 33 so local IPv6 DNS is not blackholed).
            // When split-tunneling (!isFullTunnel), explicitly allow AF_INET and AF_INET6 so all
            // non-VPN IPv4 and IPv6 traffic (e.g., dual-stack 4G/5G) uses the default path normally.
            if (routingPlan.isFullTunnel) {
                if (routingPlan.bypassIpv6Dns.isEmpty()) {
                    builder.addAddress("fd88::2", 128)
                    builder.addRoute("::", 0)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    builder.addAddress("fd88::2", 128)
                    builder.addRoute("::", 0)
                    for (v6Dns in routingPlan.bypassIpv6Dns) {
                        runCatching { builder.excludeRoute(IpPrefix(v6Dns, 128)) }
                    }
                } else {
                    builder.allowFamily(OsConstants.AF_INET6)
                }
            } else {
                builder.allowFamily(OsConstants.AF_INET)
                builder.allowFamily(OsConstants.AF_INET6)
            }

            for (dns in routingPlan.dnsServers) {
                builder.addDnsServer(dns)
            }

            // Apply per-app split tunneling
            when (effectiveRouting.appRoutingMode) {
                AppRoutingMode.ALL_APPS -> {
                    runCatching { builder.addDisallowedApplication(packageName) }
                }
                AppRoutingMode.EXCLUDE_SELECTED -> {
                    val excluded = (effectiveRouting.selectedPackages + packageName).distinct()
                    for (pkg in excluded) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
                AppRoutingMode.INCLUDE_SELECTED -> {
                    val allowed = effectiveRouting.selectedPackages.filter { it != packageName }.distinct()
                    var addedCount = 0
                    for (pkg in allowed) {
                        if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                            addedCount++
                        }
                    }
                    if (addedCount == 0) {
                        throw IllegalStateException("None of the selected apps for 'Only Selected' split tunneling are installed")
                    }
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Coordinate TUN establishment under VpnManager.tunEstablishLock so a superseded
            // VeilTLS worker can never revoke a newly started WireGuard TUN.
            pfd = synchronized(app.vpnManager.tunEstablishLock) {
                if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                    return AttemptOutcome.Stopped
                }
                val establishedPfd = builder.establish()
                    ?: throw IllegalStateException("Android refused to establish VPN TUN interface")
                // Track the active default underlying network (Wi-Fi/cellular) for split-tunnel & system DNS fallback
                runCatching { setUnderlyingNetworks(null) }
                establishedPfd
            }
            session.tunInterface = pfd

            val connectedSince = System.currentTimeMillis()
            val stillActive = synchronized(sessionLock) {
                if (activeSessionSeq == seq && !session.stopRequested.get() && app.vpnManager.isOwner(ownerToken)) {
                    val routeTag = if (overrideApplied) " • Full Route" else ""
                    updateNotification("Connected: ${profile.name} (${assigned.clientIp})$routeTag • ${routingPlan.dnsSummary}")
                    app.vpnManager.updateStateIfOwner(
                        ownerToken,
                        TunnelState(
                            status = ConnectionStatus.CONNECTED,
                            activeProfileId = profile.id,
                            activeProfileName = profile.name,
                            activeVpnType = VpnType.VEIL_TLS,
                            canToggleFullRoute = canToggleFullRoute,
                            assignedIp = assigned.clientIp,
                            activeDnsSummary = routingPlan.dnsSummary,
                            stats = TrafficStats(0, 0),
                            connectedSinceMs = connectedSince
                        )
                    )
                    true
                } else {
                    false
                }
            }
            if (!stillActive) {
                return AttemptOutcome.Stopped
            }
            connectedAtNanos = System.nanoTime()

            // 4. Full-duplex TUN <-> VeilTLS encrypted frame pump
            val tunIn = FileInputStream(pfd.fileDescriptor)
            session.tunInputStream.set(tunIn)
            val tunOut = FileOutputStream(pfd.fileDescriptor)
            val tunnel = established

            statsThread = thread(name = "VeilTlsStats-$seq", isDaemon = true) {
                while (attemptRunning.get() && !session.stopRequested.get()) {
                    try {
                        Thread.sleep(1000L)
                        if (!attemptRunning.get() || session.stopRequested.get()) break
                        app.vpnManager.updateStatsIfOwner(
                            ownerToken,
                            TrafficStats(rxBytes = session.rxBytes.get(), txBytes = session.txBytes.get())
                        )
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }

            keepaliveThread = thread(name = "VeilTlsKeepalive-$seq", isDaemon = true) {
                while (attemptRunning.get() && !session.stopRequested.get()) {
                    try {
                        Thread.sleep(25_000L)
                        if (!attemptRunning.get() || session.stopRequested.get()) break
                        tunnel.frames.writeFrame(VeilTlsCrypto.FRAME_PING, ByteArray(0))
                    } catch (_: InterruptedException) {
                        break
                    } catch (e: Exception) {
                        if (attemptRunning.get() && !session.stopRequested.get()) {
                            session.ioFailure.compareAndSet(null, e)
                        }
                        attemptRunning.set(false)
                        tunnel.closeSocket()
                        break
                    }
                }
            }

            uplinkThread = thread(name = "VeilTlsUplink-$seq", isDaemon = true) {
                val buf = ByteArray(effectiveMtu + 128)
                try {
                    while (attemptRunning.get() && !session.stopRequested.get()) {
                        val n = tunIn.read(buf)
                        if (n <= 0) {
                            if (attemptRunning.get() && !session.stopRequested.get()) {
                                session.ioFailure.compareAndSet(null, IOException("TUN interface closed unexpectedly"))
                            }
                            break
                        }
                        // Forward valid IPv4 packets only; IPv6 sinkholed here to prevent leaks
                        if (n !in 20..effectiveMtu || (buf[0].toInt() ushr 4) != 4) continue
                        tunnel.frames.writeFrame(VeilTlsCrypto.FRAME_DATA, buf, n)
                        session.txBytes.addAndGet(n.toLong())
                    }
                } catch (e: Exception) {
                    if (attemptRunning.get() && !session.stopRequested.get()) {
                        session.ioFailure.compareAndSet(null, e)
                    }
                } finally {
                    attemptRunning.set(false)
                    tunnel.closeSocket()
                }
            }

            // Downlink loop on worker thread
            val assignedIpUInt = IPv4Cidr.parseIPv4(assigned.clientIp)
                ?: throw IllegalStateException("Invalid assigned client IP")
            var receivedCloseFrame = false
            while (attemptRunning.get() && !session.stopRequested.get()) {
                val frame = tunnel.frames.readFrame()
                when (frame.type) {
                    VeilTlsCrypto.FRAME_DATA -> {
                        val pkt = frame.payload
                        if (isValidDownlinkIPv4(pkt, effectiveMtu, assignedIpUInt)) {
                            tunOut.write(pkt)
                            session.rxBytes.addAndGet(pkt.size.toLong())
                        }
                    }
                    VeilTlsCrypto.FRAME_PING -> {
                        val echo = if (frame.payload.size > 64) frame.payload.copyOf(64) else frame.payload
                        tunnel.frames.writeFrame(VeilTlsCrypto.FRAME_PONG, echo)
                    }
                    VeilTlsCrypto.FRAME_PONG -> Unit
                    VeilTlsCrypto.FRAME_CLOSE -> {
                        receivedCloseFrame = true
                        attemptRunning.set(false)
                        break
                    }
                    else -> {
                        attemptRunning.set(false)
                        throw IOException("Unexpected VeilTLS frame type: 0x${(frame.type.toInt() and 0xFF).toString(16)}")
                    }
                }
            }

            if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                return AttemptOutcome.Stopped
            }
            if (receivedCloseFrame) {
                return AttemptOutcome.CleanDisconnect
            }
            val failure = session.ioFailure.get()
            return if (failure != null) {
                AttemptOutcome.Failed(
                    error = failure,
                    connectedDurationMs = connectedAtNanos?.let { (System.nanoTime() - it) / 1_000_000L }
                )
            } else {
                AttemptOutcome.CleanDisconnect
            }
        } catch (e: Exception) {
            attemptRunning.set(false)
            if (session.stopRequested.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                return AttemptOutcome.Stopped
            }
            val cause = session.ioFailure.get() ?: e
            return AttemptOutcome.Failed(
                error = cause,
                connectedDurationMs = connectedAtNanos?.let { (System.nanoTime() - it) / 1_000_000L }
            )
        } finally {
            attemptRunning.set(false)
            session.currentAttemptRunning.compareAndSet(attemptRunning, null)
            // Always close socket, in-flight connect socket, TUN stream & PFD immediately without blocking
            established?.closeSocket()
            session.tunnel = null
            session.inFlightSocket.getAndSet(null)?.let { runCatching { it.close() } }
            session.tunInputStream.getAndSet(null)?.let { runCatching { it.close() } }
            pfd?.let { runCatching { it.close() } }
            session.tunInterface = null
            statsThread?.interrupt()
            keepaliveThread?.interrupt()
            uplinkThread?.interrupt()
            // Join sibling I/O threads uninterruptibly BEFORE zeroing AEAD keys so signalStop()'s
            // interrupt of workerThread cannot bypass draining in-flight encryptors/readers.
            Thread.interrupted()
            joinUninterruptibly(uplinkThread, 1500L)
            joinUninterruptibly(keepaliveThread, 1500L)
            joinUninterruptibly(statsThread, 500L)
            established?.zeroKeys()
        }
    }

    private fun joinUninterruptibly(target: Thread?, timeoutMs: Long) {
        if (target == null || !target.isAlive) return
        val deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L
        while (target.isAlive) {
            val remainingMs = (deadlineNanos - System.nanoTime() + 999_999L) / 1_000_000L
            if (remainingMs <= 0L) break
            try {
                target.join(remainingMs)
            } catch (_: InterruptedException) {
                // Continue draining sibling thread; session.stopRequested governs worker exit.
            }
        }
    }

    private fun stopActiveSessionLocked(notifyDisconnected: Boolean, ownerToken: Long) {
        activeSessionSeq++
        val prev = currentSession
        currentSession = null
        prev?.signalStop()
        if (notifyDisconnected) {
            val app = application as VeilVpnApp
            val effectiveOwner = if (ownerToken >= 0L) ownerToken else (prev?.managerOwnerToken ?: -1L)
            app.vpnManager.markVeilTlsDisconnected(effectiveOwner)
        }
    }

    private fun startForegroundWithNotification(text: String) {
        ensureNotificationChannel()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(text), fgsType)
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, VeilTlsVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("VeilVPN — HTTPS/443")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Disconnect", stopIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ID,
                        "VeilVPN Tunnel",
                        NotificationManager.IMPORTANCE_LOW
                    )
                )
            }
        }
    }

    companion object {
        const val ACTION_START = "com.veilvpn.android.action.START_VEILTLS"
        const val ACTION_STOP = "com.veilvpn.android.action.STOP_VEILTLS"
        const val EXTRA_PROFILE_ID = "profile_id"
        const val EXTRA_OWNER_TOKEN = "owner_token"
        const val EXTRA_FULL_ROUTE_OVERRIDE = "full_route_override"
        private const val CHANNEL_ID = "veilvpn_tunnel_channel"
        private const val NOTIFICATION_ID = 44301

        private fun isValidTunnelUnicastIPv4(ip: String): Boolean {
            val v = IPv4Cidr.parseIPv4(ip) ?: return false
            val firstOctet = ((v shr 24) and 0xFFu).toInt()
            // Reject 0.0.0.0/8, loopback 127.0.0.0/8, multicast 224.0.0.0/4, reserved/broadcast 240.0.0.0/4
            return firstOctet != 0 && firstOctet != 127 && firstOctet < 224
        }

        private fun isValidDownlinkIPv4(pkt: ByteArray, maxMtu: Int, expectedDstIp: UInt): Boolean {
            if (pkt.size !in 20..maxMtu) return false
            val ver = (pkt[0].toInt() ushr 4) and 0x0F
            if (ver != 4) return false
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || ihl > pkt.size) return false
            val totalLen = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
            if (totalLen != pkt.size || totalLen < ihl) return false
            val srcIp = ((pkt[12].toUInt() and 0xFFu) shl 24) or
                ((pkt[13].toUInt() and 0xFFu) shl 16) or
                ((pkt[14].toUInt() and 0xFFu) shl 8) or
                (pkt[15].toUInt() and 0xFFu)
            val srcFirstOctet = ((srcIp shr 24) and 0xFFu).toInt()
            if (srcFirstOctet == 0 || srcFirstOctet == 127 || srcFirstOctet >= 224 || srcIp == expectedDstIp) {
                return false
            }
            val dstIp = ((pkt[16].toUInt() and 0xFFu) shl 24) or
                ((pkt[17].toUInt() and 0xFFu) shl 16) or
                ((pkt[18].toUInt() and 0xFFu) shl 8) or
                (pkt[19].toUInt() and 0xFFu)
            return dstIp == expectedDstIp
        }
    }
}
