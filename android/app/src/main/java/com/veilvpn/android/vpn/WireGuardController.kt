package com.veilvpn.android.vpn

import android.content.Context
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.TrafficStats
import com.veilvpn.android.model.VpnProfile
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import java.net.InetAddress

/**
 * Controls native WireGuard userspace tunnels via the official `com.wireguard.android:tunnel`
 * GoBackend, applying per-app split tunneling, IP/CIDR split routing, and DNS routing control.
 */
class WireGuardController(private val context: Context) {
    private val backend: GoBackend by lazy { GoBackend(context.applicationContext) }
    private val lock = Any()

    @Volatile
    private var activeTunnel: NamedTunnel? = null

    private class NamedTunnel(
        private val tunnelName: String,
        private val onState: (Tunnel.State) -> Unit
    ) : Tunnel {
        override fun getName(): String = tunnelName
        override fun onStateChange(newState: Tunnel.State) {
            onState(newState)
        }
    }

    data class ConnectResult(
        val assignedIp: String,
        val dnsSummary: String
    )

    fun connect(
        profile: VpnProfile,
        fullRouteOverride: Boolean = false,
        onState: (Tunnel.State) -> Unit
    ): ConnectResult = synchronized(lock) {
        disconnect()
        val wg = requireNotNull(profile.wireGuard) { "Missing WireGuard configuration" }
        val effectiveRouting = FullRouteOverride.apply(profile.routing, fullRouteOverride)

        val profileDnsList = wg.dns.split(",", " ", "\n")
            .map { it.trim() }
            .filter { it.isNotEmpty() }

        val routingPlan = NetworkDnsHelper.resolveRoutingPlan(
            context = context,
            routing = effectiveRouting,
            serverOrProfileDns = profileDnsList
        )

        val ifaceBuilder = Interface.Builder()
            .parsePrivateKey(wg.privateKey.trim())
            .setMtu(wg.mtu.coerceIn(576, 1500))

        val addressTokens = wg.addresses.split(",", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        require(addressTokens.isNotEmpty()) { "At least one WireGuard interface address is required" }
        var hasIPv6Address = false
        for (addr in addressTokens) {
            val parsed = InetNetwork.parse(addr)
            if (parsed.address.address.size == 16) {
                hasIPv6Address = true
            }
            ifaceBuilder.addAddress(parsed)
        }

        // Apply DNS routing decision (empty when BYPASS_VPN is selected)
        for (dns in routingPlan.dnsServers) {
            ifaceBuilder.addDnsServer(InetAddress.getByName(dns))
        }

        // Apply per-app split tunneling
        when (effectiveRouting.appRoutingMode) {
            AppRoutingMode.ALL_APPS -> {
                ifaceBuilder.excludeApplication(context.packageName)
            }
            AppRoutingMode.EXCLUDE_SELECTED -> {
                (effectiveRouting.selectedPackages + context.packageName)
                    .distinct()
                    .forEach { ifaceBuilder.excludeApplication(it) }
            }
            AppRoutingMode.INCLUDE_SELECTED -> {
                val pm = context.packageManager
                val allowed = effectiveRouting.selectedPackages
                    .filter { it != context.packageName }
                    .distinct()
                    .filter { pkg -> runCatching { pm.getApplicationInfo(pkg, 0) }.isSuccess }
                require(allowed.isNotEmpty()) {
                    "None of the selected apps for 'Only Selected' split tunneling are installed"
                }
                allowed.forEach { ifaceBuilder.includeApplication(it) }
            }
        }

        val peerBuilder = Peer.Builder()
            .parsePublicKey(wg.peerPublicKey.trim())
            .setEndpoint(InetEndpoint.parse(wg.endpoint.trim()))

        if (wg.presharedKey.isNotBlank()) {
            peerBuilder.setPreSharedKey(Key.fromBase64(wg.presharedKey.trim()))
        }
        if (wg.persistentKeepalive > 0) {
            peerBuilder.setPersistentKeepalive(wg.persistentKeepalive)
        }

        // Apply computed IPv4 split routes as WireGuard AllowedIPs.
        // When full-tunneling with BYPASS_VPN on an IPv6-DNS network, split any 0.0.0.0/0 route into
        // 0.0.0.0/1 + 128.0.0.0/1 so GoBackend does not treat mask==0 as a single-peer kill-switch
        // that omits allowFamily(AF_INET6) and blackholes underlying IPv6 DNS resolvers.
        val needsIpv6Bypass = routingPlan.isFullTunnel && routingPlan.bypassIpv6Dns.isNotEmpty()
        for (cidr in routingPlan.routes) {
            if (needsIpv6Bypass && cidr.prefixLength == 0) {
                val (left, right) = cidr.split()
                peerBuilder.addAllowedIp(InetNetwork.parse(left.toString()))
                peerBuilder.addAllowedIp(InetNetwork.parse(right.toString()))
            } else {
                peerBuilder.addAllowedIp(InetNetwork.parse(cidr.toString()))
            }
        }
        // Prevent IPv6 cleartext leaks on dual-stack networks during full-tunneling:
        // route ::/0 over the tunnel (using a ULA placeholder if IPv4-only), unless BYPASS_VPN
        // needs underlying IPv6 DNS resolvers to stay reachable outside the tunnel.
        if (routingPlan.isFullTunnel && routingPlan.bypassIpv6Dns.isEmpty()) {
            if (!hasIPv6Address) {
                ifaceBuilder.addAddress(InetNetwork.parse("fd88::2/128"))
            }
            peerBuilder.addAllowedIp(InetNetwork.parse("::/0"))
        }

        val config = Config.Builder()
            .setInterface(ifaceBuilder.build())
            .addPeer(peerBuilder.build())
            .build()

        val safeName = sanitizeTunnelName(profile.name)
        val tunnel = NamedTunnel(safeName, onState)
        activeTunnel = tunnel
        backend.setState(tunnel, Tunnel.State.UP, config)

        ConnectResult(
            assignedIp = addressTokens.first().substringBefore("/"),
            dnsSummary = routingPlan.dnsSummary
        )
    }

    fun disconnect() {
        synchronized(lock) {
            val current = activeTunnel ?: return
            activeTunnel = null
            runCatching { backend.setState(current, Tunnel.State.DOWN, null) }
        }
    }

    fun getStatistics(): TrafficStats {
        val current = activeTunnel ?: return TrafficStats()
        return runCatching {
            val stats = backend.getStatistics(current)
            TrafficStats(rxBytes = stats.totalRx(), txBytes = stats.totalTx())
        }.getOrDefault(TrafficStats())
    }

    companion object {
        fun generateKeyPair(): Pair<String, String> {
            val kp = KeyPair()
            return kp.privateKey.toBase64() to kp.publicKey.toBase64()
        }

        private fun sanitizeTunnelName(name: String): String {
            val cleaned = name.replace(Regex("[^a-zA-Z0-9_=+.-]"), "_")
                .take(15)
                .ifBlank { "veilwg0" }
            return cleaned
        }
    }
}
