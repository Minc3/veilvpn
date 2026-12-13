package com.veilvpn.android.vpn

import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.routing.IPv4Cidr
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet6Address
import java.net.InetAddress

class NetworkDnsHelperTest {

    @Test
    fun splitTunnelBypassVpnRoutesOnlyIncludedSubnet() {
        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = RoutingConfig(
                includedCidrs = listOf("10.0.0.0/8"),
                excludedCidrs = emptyList(),
                dnsRoutingMode = DnsRoutingMode.BYPASS_VPN
            ),
            serverOrProfileDns = listOf("1.1.1.1"),
            localV4Dns = listOf("192.168.1.1"),
            localV6Dns = listOf(InetAddress.getByName("2001:4860:4860::8888") as Inet6Address)
        )
        assertFalse(plan.isFullTunnel)
        assertTrue(plan.dnsServers.isEmpty())
        assertEquals(listOf("10.0.0.0/8"), plan.routes.map { it.toString() })
        assertEquals(1, plan.bypassIpv6Dns.size)
    }

    @Test
    fun splitTunnelBypassVpnExcludesCarrierDnsInsideIncludedSubnet() {
        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = RoutingConfig(
                includedCidrs = listOf("10.0.0.0/8"),
                excludedCidrs = emptyList(),
                dnsRoutingMode = DnsRoutingMode.BYPASS_VPN
            ),
            serverOrProfileDns = emptyList(),
            localV4Dns = listOf("10.1.2.3")
        )
        assertFalse(plan.isFullTunnel)
        assertTrue(plan.dnsServers.isEmpty())
        val carrierDns = IPv4Cidr.host("10.1.2.3")!!
        val internalHost = IPv4Cidr.host("10.20.30.40")!!
        val publicHost = IPv4Cidr.host("8.8.8.8")!!
        assertFalse(plan.routes.any { it.contains(carrierDns) })
        assertTrue(plan.routes.any { it.contains(internalHost) })
        assertFalse(plan.routes.any { it.contains(publicHost) })
    }

    @Test
    fun splitTunnelVpnServerModeWithEmptyDnsDoesNotForcePublicDnsIntoTunnel() {
        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = RoutingConfig(
                includedCidrs = listOf("10.0.0.0/8"),
                excludedCidrs = emptyList(),
                dnsRoutingMode = DnsRoutingMode.VPN_SERVER
            ),
            serverOrProfileDns = emptyList(),
            localV4Dns = listOf("192.168.1.1")
        )
        assertFalse(plan.isFullTunnel)
        assertTrue(plan.dnsServers.isEmpty())
        assertEquals(listOf("10.0.0.0/8"), plan.routes.map { it.toString() })
    }

    @Test
    fun fullTunnelSplitDefaultWithEmptyDnsFailsClosedToVpnDns() {
        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = RoutingConfig(
                includedCidrs = listOf("0.0.0.0/1", "128.0.0.0/1"),
                excludedCidrs = emptyList(),
                dnsRoutingMode = DnsRoutingMode.VPN_SERVER
            ),
            serverOrProfileDns = emptyList()
        )
        assertTrue(plan.isFullTunnel)
        assertEquals(listOf("1.1.1.1"), plan.dnsServers)
        assertEquals(listOf("0.0.0.0/0"), plan.routes.map { it.toString() })
    }

    @Test
    fun splitTunnelWithExplicitInternalDnsRoutesInternalDnsOverTunnel() {
        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = RoutingConfig(
                includedCidrs = listOf("10.0.0.0/8"),
                excludedCidrs = emptyList(),
                dnsRoutingMode = DnsRoutingMode.VPN_SERVER
            ),
            serverOrProfileDns = listOf("10.0.0.53")
        )
        assertFalse(plan.isFullTunnel)
        assertEquals(listOf("10.0.0.53"), plan.dnsServers)
        assertEquals(listOf("10.0.0.0/8"), plan.routes.map { it.toString() })
    }
}
