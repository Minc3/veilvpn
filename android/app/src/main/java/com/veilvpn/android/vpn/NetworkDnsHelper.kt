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
import java.net.Inet6Address

data class ResolvedRoutingPlan(
    val routes: List<IPv4Cidr>,
    val dnsServers: List<String>,
    val dnsSummary: String,
    val isFullTunnel: Boolean,
    /** Underlying non-VPN IPv6 DNS servers that must not be sinkholed when BYPASS_VPN is selected. */
    val bypassIpv6Dns: List<Inet6Address> = emptyList()
)

object NetworkDnsHelper {
    private fun extractUnderlyingDns(context: Context): Pair<List<String>, List<Inet6Address>> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList<String>() to emptyList()

        fun dnsFor(net: Network): Pair<List<String>, List<Inet6Address>> {
            val caps = cm.getNetworkCapabilities(net) ?: return emptyList<String>() to emptyList()
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return emptyList<String>() to emptyList()
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return emptyList<String>() to emptyList()
            val lp = cm.getLinkProperties(net) ?: return emptyList<String>() to emptyList()
            val v4 = lp.dnsServers.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
            val v6 = lp.dnsServers.filterIsInstance<Inet6Address>()
            return v4 to v6
        }

        // 1. Prefer the active underlying network if it is not a VPN
        cm.activeNetwork?.let { active ->
            val (v4, v6) = dnsFor(active)
            if (v4.isNotEmpty() || v6.isNotEmpty()) {
                return v4.distinct() to v6.distinct()
            }
        }

        // 2. Otherwise inspect validated non-VPN networks first, then any internet-capable non-VPN network
        @Suppress("DEPRECATION")
        val all = cm.allNetworks
        val validatedV4 = linkedSetOf<String>()
        val validatedV6 = linkedSetOf<Inet6Address>()
        val fallbackV4 = linkedSetOf<String>()
        val fallbackV6 = linkedSetOf<Inet6Address>()
        for (net in all) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val (v4, v6) = dnsFor(net)
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                validatedV4.addAll(v4)
                validatedV6.addAll(v6)
            } else {
                fallbackV4.addAll(v4)
                fallbackV6.addAll(v6)
            }
        }
        return if (validatedV4.isNotEmpty() || validatedV6.isNotEmpty()) {
            validatedV4.toList() to validatedV6.toList()
        } else {
            fallbackV4.toList() to fallbackV6.toList()
        }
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
        val (localV4, localV6) = if (
            routing.dnsRoutingMode == DnsRoutingMode.BYPASS_VPN ||
            (routing.dnsRoutingMode == DnsRoutingMode.VPN_SERVER && serverOrProfileDns.none { IPv4Cidr.parseIPv4(it.trim()) != null })
        ) {
            extractUnderlyingDns(context)
        } else {
            emptyList<String>() to emptyList()
        }
        return resolveRoutingPlanInternal(
            routing = routing,
            serverOrProfileDns = serverOrProfileDns,
            localV4Dns = localV4,
            localV6Dns = localV6
        )
    }

    internal fun resolveRoutingPlanInternal(
        routing: RoutingConfig,
        serverOrProfileDns: List<String>,
        localV4Dns: List<String> = emptyList(),
        localV6Dns: List<Inet6Address> = emptyList()
    ): ResolvedRoutingPlan {
        val included = CidrCalculator.parseListStrict(routing.includedCidrs)
        val excluded = CidrCalculator.parseListStrict(routing.excludedCidrs).toMutableList()
        val forceIncluded = mutableListOf<IPv4Cidr>()

        // Coalesce included CIDRs before testing full-tunnel status so split defaults
        // like `0.0.0.0/1, 128.0.0.0/1` are accurately recognized as 0.0.0.0/0.
        val coalescedIncluded = CidrCalculator.coalesce(included)
        val isFullTunnel = coalescedIncluded.isEmpty() || coalescedIncluded.any { it.prefixLength == 0 }

        val dnsServers: List<String>
        val dnsSummary: String
        var bypassIpv6Dns: List<Inet6Address> = emptyList()

        fun formatBypassSummary(): String {
            val allLocal = localV4Dns + localV6Dns.mapNotNull { it.hostAddress }
            return if (allLocal.isNotEmpty()) {
                "Bypass VPN (System: ${allLocal.take(2).joinToString(", ")})"
            } else {
                "Bypass VPN (System DNS)"
            }
        }

        when (routing.dnsRoutingMode) {
            DnsRoutingMode.VPN_SERVER -> {
                val configured = serverOrProfileDns
                    .map { it.trim() }
                    .filter { IPv4Cidr.parseIPv4(it) != null }
                if (configured.isEmpty() && !isFullTunnel) {
                    // Split tunnel with no VPN DNS configured: keep system DNS on the default path
                    // rather than forcing 1.1.1.1/32 into a LAN-only tunnel.
                    dnsServers = emptyList()
                    localV4Dns.mapNotNull { IPv4Cidr.host(it) }.forEach { excluded.add(it) }
                    bypassIpv6Dns = localV6Dns
                    dnsSummary = formatBypassSummary()
                } else {
                    dnsServers = configured.ifEmpty { listOf("1.1.1.1") }
                    dnsServers.mapNotNull { IPv4Cidr.host(it) }.forEach { forceIncluded.add(it) }
                    dnsSummary = "Over VPN (${dnsServers.joinToString(", ")})"
                }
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
                localV4Dns.mapNotNull { IPv4Cidr.host(it) }.forEach { excluded.add(it) }
                bypassIpv6Dns = localV6Dns
                dnsSummary = formatBypassSummary()
            }
        }

        val effectiveRoutes = CidrCalculator.computeEffectiveRoutes(
            included = coalescedIncluded,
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
            isFullTunnel = isFullTunnel,
            bypassIpv6Dns = bypassIpv6Dns
        )
    }
}
