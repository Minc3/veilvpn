package com.veilvpn.android.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.routing.CidrCalculator
import com.veilvpn.android.routing.IPv4Cidr
import java.net.Inet4Address

data class ResolvedRoutingPlan(
    val routes: List<IPv4Cidr>,
    val dnsServers: List<String>,
    val dnsSummary: String,
    val isFullTunnel: Boolean
)

object NetworkDnsHelper {
    /**
     * Discovers active non-VPN underlying network IPv4 DNS servers so they can be
     * explicitly bypassed when DnsRoutingMode.BYPASS_VPN is selected.
     * Prioritizes the active non-VPN network, then validated internet networks.
     */
    fun getUnderlyingIPv4DnsServers(context: Context): List<String> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()

        fun extractIPv4Dns(net: Network): List<String> {
            val caps = cm.getNetworkCapabilities(net) ?: return emptyList()
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return emptyList()
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return emptyList()
            val lp = cm.getLinkProperties(net) ?: return emptyList()
            return lp.dnsServers
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
        }

        // 1. Prefer the active underlying network if it is not a VPN
        cm.activeNetwork?.let { active ->
            val dns = extractIPv4Dns(active)
            if (dns.isNotEmpty()) return dns.distinct()
        }

        // 2. Otherwise inspect validated non-VPN networks first, then any internet-capable non-VPN network
        @Suppress("DEPRECATION")
        val all = cm.allNetworks
        val validated = linkedSetOf<String>()
        val fallback = linkedSetOf<String>()
        for (net in all) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val dns = extractIPv4Dns(net)
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                validated.addAll(dns)
            } else {
                fallback.addAll(dns)
            }
        }
        return if (validated.isNotEmpty()) validated.toList() else fallback.toList()
    }

    /**
     * Computes final IPv4 routes and tunnel DNS servers honoring both IP split-tunneling
     * and the user's explicit DNS routing policy (Over VPN Server, Over VPN Custom, or Bypass VPN).
     */
    fun resolveRoutingPlan(
        context: Context,
        routing: RoutingConfig,
        serverOrProfileDns: List<String>
    ): ResolvedRoutingPlan {
        val included = CidrCalculator.parseListStrict(routing.includedCidrs)
        val excluded = CidrCalculator.parseListStrict(routing.excludedCidrs).toMutableList()
        val forceIncluded = mutableListOf<IPv4Cidr>()

        val isFullTunnel = included.isEmpty() || included.any { it.prefixLength == 0 }

        val dnsServers: List<String>
        val dnsSummary: String

        when (routing.dnsRoutingMode) {
            DnsRoutingMode.VPN_SERVER -> {
                dnsServers = serverOrProfileDns
                    .map { it.trim() }
                    .filter { IPv4Cidr.parseIPv4(it) != null }
                    .ifEmpty { listOf("1.1.1.1") }
                dnsServers.mapNotNull { IPv4Cidr.host(it) }.forEach { forceIncluded.add(it) }
                dnsSummary = "Over VPN (${dnsServers.joinToString(", ")})"
            }
            DnsRoutingMode.VPN_CUSTOM -> {
                dnsServers = routing.customDnsServers
                    .flatMap { it.split(",", " ", "\n") }
                    .map { it.trim() }
                    .filter { IPv4Cidr.parseIPv4(it) != null }
                    .ifEmpty { listOf("1.1.1.1") }
                dnsServers.mapNotNull { IPv4Cidr.host(it) }.forEach { forceIncluded.add(it) }
                dnsSummary = "Over VPN Custom (${dnsServers.joinToString(", ")})"
            }
            DnsRoutingMode.BYPASS_VPN -> {
                dnsServers = emptyList()
                val localDns = getUnderlyingIPv4DnsServers(context)
                localDns.mapNotNull { IPv4Cidr.host(it) }.forEach { excluded.add(it) }
                dnsSummary = if (localDns.isNotEmpty()) {
                    "Bypass VPN (System: ${localDns.joinToString(", ")})"
                } else {
                    "Bypass VPN (System DNS)"
                }
            }
        }

        val effectiveRoutes = CidrCalculator.computeEffectiveRoutes(
            included = included,
            excluded = excluded,
            forceIncludedHosts = forceIncluded
        )
        require(effectiveRoutes.isNotEmpty()) {
            "Effective VPN routes are empty: excluded CIDRs cover all included CIDRs"
        }

        return ResolvedRoutingPlan(
            routes = effectiveRoutes,
            dnsServers = dnsServers,
            dnsSummary = dnsSummary,
            isFullTunnel = isFullTunnel
        )
    }
}
