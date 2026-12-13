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
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.routing.IPv4Cidr
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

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
        val running = AtomicBoolean(true)
        val stopRequested = AtomicBoolean(false)
        val rxBytes = AtomicLong(0L)
        val txBytes = AtomicLong(0L)

        @Volatile
        var ioFailure: Throwable? = null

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
            running.set(false)
            tunnel?.closeSocket()
            inFlightSocket.getAndSet(null)?.let { runCatching { it.close() } }
            tunInputStream.getAndSet(null)?.let { runCatching { it.close() } }
            tunInterface?.let { runCatching { it.close() } }
            workerThread?.interrupt()
        }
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
                    startTunnelLocked(profile, ownerToken, startId)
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

    private fun startTunnelLocked(profile: VpnProfile, ownerToken: Long, startId: Int) {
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
            var established: VeilTlsClient.EstablishedTunnel? = null
            var pfd: ParcelFileDescriptor? = null
            var statsThread: Thread? = null
            var keepaliveThread: Thread? = null
            var uplinkThread: Thread? = null

            try {
                // 1. Connect TLS 1.3 + complete VeilTLS v1 key-authenticated handshake
                // Register each created socket on session.inFlightSocket so signalStop() aborts slow connects immediately.
                established = VeilTlsClient.connect(
                    cfg = veilCfg,
                    protectSocket = { sock -> protect(sock) },
                    onSocketCreated = { sock ->
                        session.inFlightSocket.set(sock)
                        if (!session.running.get()) {
                            runCatching { sock.close() }
                        }
                    }
                )
                session.tunnel = established
                session.inFlightSocket.set(null)

                if (!session.running.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                    return@thread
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
                val routingPlan = NetworkDnsHelper.resolveRoutingPlan(
                    context = this,
                    routing = profile.routing,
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
                when (profile.routing.appRoutingMode) {
                    AppRoutingMode.ALL_APPS -> {
                        runCatching { builder.addDisallowedApplication(packageName) }
                    }
                    AppRoutingMode.EXCLUDE_SELECTED -> {
                        val excluded = (profile.routing.selectedPackages + packageName).distinct()
                        for (pkg in excluded) {
                            runCatching { builder.addDisallowedApplication(pkg) }
                        }
                    }
                    AppRoutingMode.INCLUDE_SELECTED -> {
                        val allowed = profile.routing.selectedPackages.filter { it != packageName }.distinct()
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
                    if (!session.running.get() || !isCurrentSession(seq) || !app.vpnManager.isOwner(ownerToken)) {
                        return@thread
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
                    if (activeSessionSeq == seq && session.running.get() && app.vpnManager.isOwner(ownerToken)) {
                        updateNotification("Connected: ${profile.name} (${assigned.clientIp}) • ${routingPlan.dnsSummary}")
                        app.vpnManager.updateStateIfOwner(
                            ownerToken,
                            TunnelState(
                                status = ConnectionStatus.CONNECTED,
                                activeProfileId = profile.id,
                                activeProfileName = profile.name,
                                activeVpnType = VpnType.VEIL_TLS,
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
                    return@thread
                }

                // 4. Full-duplex TUN <-> VeilTLS encrypted frame pump
                val tunIn = FileInputStream(pfd.fileDescriptor)
                session.tunInputStream.set(tunIn)
                val tunOut = FileOutputStream(pfd.fileDescriptor)
                val tunnel = established

                statsThread = thread(name = "VeilTlsStats-$seq", isDaemon = true) {
                    while (session.running.get()) {
                        try {
                            Thread.sleep(1000L)
                            if (!session.running.get()) break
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
                    while (session.running.get()) {
                        try {
                            Thread.sleep(25_000L)
                            if (!session.running.get()) break
                            tunnel.frames.writeFrame(VeilTlsCrypto.FRAME_PING, ByteArray(0))
                        } catch (_: InterruptedException) {
                            break
                        } catch (e: Exception) {
                            if (!session.stopRequested.get()) {
                                session.ioFailure = e
                            }
                            session.running.set(false)
                            tunnel.closeSocket()
                            break
                        }
                    }
                }

                uplinkThread = thread(name = "VeilTlsUplink-$seq", isDaemon = true) {
                    val buf = ByteArray(effectiveMtu + 128)
                    try {
                        while (session.running.get()) {
                            val n = tunIn.read(buf)
                            if (n <= 0) break
                            // Forward valid IPv4 packets only; IPv6 sinkholed here to prevent leaks
                            if (n !in 20..effectiveMtu || (buf[0].toInt() ushr 4) != 4) continue
                            tunnel.frames.writeFrame(VeilTlsCrypto.FRAME_DATA, buf, n)
                            session.txBytes.addAndGet(n.toLong())
                        }
                    } catch (e: Exception) {
                        if (!session.stopRequested.get()) {
                            session.ioFailure = e
                        }
                    } finally {
                        session.running.set(false)
                        tunnel.closeSocket()
                    }
                }

                // Downlink loop on worker thread
                val assignedIpUInt = IPv4Cidr.parseIPv4(assigned.clientIp)
                    ?: throw IllegalStateException("Invalid assigned client IP")
                while (session.running.get()) {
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
                        VeilTlsCrypto.FRAME_CLOSE -> break
                        else -> break
                    }
                }

                synchronized(sessionLock) {
                    if (activeSessionSeq == seq) {
                        val failure = session.ioFailure
                        if (failure != null && !session.stopRequested.get()) {
                            app.vpnManager.updateStateIfOwner(
                                ownerToken,
                                TunnelState(
                                    status = ConnectionStatus.ERROR,
                                    errorMessage = failure.message ?: "VeilTLS connection interrupted"
                                )
                            )
                        } else {
                            app.vpnManager.updateStateIfOwner(ownerToken, TunnelState(status = ConnectionStatus.DISCONNECTED))
                        }
                    }
                }
            } catch (e: Exception) {
                session.running.set(false)
                synchronized(sessionLock) {
                    if (activeSessionSeq == seq) {
                        if (!session.stopRequested.get()) {
                            val cause = session.ioFailure ?: e
                            app.vpnManager.updateStateIfOwner(
                                ownerToken,
                                TunnelState(
                                    status = ConnectionStatus.ERROR,
                                    errorMessage = cause.message ?: "VeilTLS connection failed"
                                )
                            )
                        } else {
                            app.vpnManager.updateStateIfOwner(ownerToken, TunnelState(status = ConnectionStatus.DISCONNECTED))
                        }
                    }
                }
            } finally {
                session.running.set(false)
                // Always close socket, in-flight connect socket, TUN stream & PFD immediately without blocking
                established?.closeSocket()
                session.inFlightSocket.getAndSet(null)?.let { runCatching { it.close() } }
                session.tunInputStream.getAndSet(null)?.let { runCatching { it.close() } }
                pfd?.let { runCatching { it.close() } }
                statsThread?.interrupt()
                keepaliveThread?.interrupt()
                uplinkThread?.interrupt()
                // Join sibling I/O threads BEFORE zeroing AEAD keys so no in-flight encryption uses zeroed keys
                runCatching { uplinkThread?.join(1500L) }
                runCatching { keepaliveThread?.join(1500L) }
                runCatching { statsThread?.join(500L) }
                established?.zeroKeys()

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
