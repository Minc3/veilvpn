package com.veilvpn.android.vpn

import com.veilvpn.android.model.AppRoutingMode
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

    @Test
    fun detectsAlreadyFullRouteProfilesAccurately() {
        assertTrue(FullRouteOverride.isAlreadyFullRoute(RoutingConfig()))
        assertTrue(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(includedCidrs = listOf("0.0.0.0/1", "128.0.0.0/1"))
            )
        )
        assertTrue(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(includedCidrs = emptyList(), excludedCidrs = emptyList())
            )
        )

        // Split IP included routes -> NOT already full route (button should show)
        assertFalse(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(includedCidrs = listOf("10.0.0.0/8"))
            )
        )
        // Excluded LAN CIDRs -> NOT already full route (button should show)
        assertFalse(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(includedCidrs = listOf("0.0.0.0/0"), excludedCidrs = listOf("192.168.0.0/16"))
            )
        )
        // Per-app split tunneling -> NOT already full route (button should show)
        assertFalse(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(
                    appRoutingMode = AppRoutingMode.INCLUDE_SELECTED,
                    selectedPackages = listOf("com.example.browser"),
                    includedCidrs = listOf("0.0.0.0/0")
                )
            )
        )
        assertFalse(
            FullRouteOverride.isAlreadyFullRoute(
                RoutingConfig(
                    appRoutingMode = AppRoutingMode.EXCLUDE_SELECTED,
                    selectedPackages = listOf("com.example.lan"),
                    includedCidrs = listOf("0.0.0.0/0")
                )
            )
        )
    }

    @Test
    fun fullRouteOverrideForcesAllTrafficAllAppsAndVpnDnsWithoutLosingWifiRules() {
        val saved = RoutingConfig(
            appRoutingMode = AppRoutingMode.INCLUDE_SELECTED,
            selectedPackages = listOf("com.example.app"),
            includedCidrs = listOf("10.0.0.0/8"),
            excludedCidrs = listOf("10.1.0.0/16"),
            dnsRoutingMode = DnsRoutingMode.BYPASS_VPN,
            autoDisableSsids = listOf("HomeWiFi"),
            autoSwitchProfileId = "https-fallback",
            autoSwitchSsids = listOf("CorpWiFi")
        )

        // Disabled -> returns original unchanged
        assertEquals(saved, FullRouteOverride.apply(saved, fullRouteOverride = false))

        // Enabled -> overrides routes, apps, and BYPASS_VPN DNS while keeping Wi-Fi auto-switch/pause rules
        val overridden = FullRouteOverride.apply(saved, fullRouteOverride = true)
        assertEquals(AppRoutingMode.ALL_APPS, overridden.appRoutingMode)
        assertTrue(overridden.selectedPackages.isEmpty())
        assertEquals(listOf("0.0.0.0/0"), overridden.includedCidrs)
        assertTrue(overridden.excludedCidrs.isEmpty())
        assertEquals(DnsRoutingMode.VPN_SERVER, overridden.dnsRoutingMode)
        assertEquals(listOf("HomeWiFi"), overridden.autoDisableSsids)
        assertEquals("https-fallback", overridden.autoSwitchProfileId)
        assertEquals(listOf("CorpWiFi"), overridden.autoSwitchSsids)

        val plan = NetworkDnsHelper.resolveRoutingPlanInternal(
            routing = overridden,
            serverOrProfileDns = listOf("10.0.0.53"),
            localV4Dns = listOf("192.168.1.1"),
            localV6Dns = listOf(InetAddress.getByName("2001:4860:4860::8888") as Inet6Address)
        )
        assertTrue(plan.isFullTunnel)
        assertEquals(listOf("0.0.0.0/0"), plan.routes.map { it.toString() })
        assertEquals(listOf("10.0.0.53"), plan.dnsServers)
        assertTrue(plan.bypassIpv6Dns.isEmpty())
    }

    @Test
    fun fullRouteOverridePreservesCustomVpnDnsAndIsNoOpOnFullRouteProfile() {
        val splitWithCustomDns = RoutingConfig(
            includedCidrs = listOf("10.0.0.0/8"),
            dnsRoutingMode = DnsRoutingMode.VPN_CUSTOM,
            customDnsServers = listOf("9.9.9.9")
        )
        val overridden = FullRouteOverride.apply(splitWithCustomDns, fullRouteOverride = true)
        assertEquals(DnsRoutingMode.VPN_CUSTOM, overridden.dnsRoutingMode)
        assertEquals(listOf("9.9.9.9"), overridden.customDnsServers)
        assertEquals(listOf("0.0.0.0/0"), overridden.includedCidrs)

        // Already full-route profile -> untouched even if override flag is carried across auto-switch
        val alreadyFullBypassDns = RoutingConfig(
            appRoutingMode = AppRoutingMode.ALL_APPS,
            includedCidrs = listOf("0.0.0.0/0"),
            excludedCidrs = emptyList(),
            dnsRoutingMode = DnsRoutingMode.BYPASS_VPN
        )
        assertEquals(alreadyFullBypassDns, FullRouteOverride.apply(alreadyFullBypassDns, fullRouteOverride = true))
    }
}
