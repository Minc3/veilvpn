package com.veilvpn.android.routing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CidrCalculatorTest {

    @Test
    fun subtractsLanAndDnsHostFromDefaultRouteAccurately() {
        val included = listOf(IPv4Cidr.parse("0.0.0.0/0")!!)
        val excluded = listOf(
            IPv4Cidr.parse("192.168.0.0/16")!!,
            IPv4Cidr.parse("10.0.0.0/8")!!,
            IPv4Cidr.host("8.8.8.8")!!
        )

        val routes = CidrCalculator.computeEffectiveRoutes(included, excluded)
        assertTrue(routes.isNotEmpty())

        // Excluded hosts must NOT be covered by any output route
        val lanHost = IPv4Cidr.host("192.168.1.50")!!
        val tenHost = IPv4Cidr.host("10.12.34.56")!!
        val bypassedDns = IPv4Cidr.host("8.8.8.8")!!
        assertFalse(routes.any { it.contains(lanHost) })
        assertFalse(routes.any { it.contains(tenHost) })
        assertFalse(routes.any { it.contains(bypassedDns) })

        // Public hosts MUST remain covered
        val cloudflare = IPv4Cidr.host("1.1.1.1")!!
        val googleAlt = IPv4Cidr.host("8.8.4.4")!!
        assertTrue(routes.any { it.contains(cloudflare) })
        assertTrue(routes.any { it.contains(googleAlt) })
    }

    @Test
    fun forceIncludesCustomVpnDnsEvenWhenSplitRouting() {
        val included = listOf(IPv4Cidr.parse("10.50.0.0/16")!!)
        val excluded = emptyList<IPv4Cidr>()
        val vpnDns = listOf(IPv4Cidr.host("1.1.1.1")!!)

        val routes = CidrCalculator.computeEffectiveRoutes(included, excluded, forceIncludedHosts = vpnDns)
        assertEquals(listOf("1.1.1.1/32", "10.50.0.0/16"), routes.map { it.toString() })
    }

    @Test
    fun coalescesAdjacentSubnets() {
        val routes = CidrCalculator.coalesce(
            listOf(
                IPv4Cidr.parse("192.168.0.0/24")!!,
                IPv4Cidr.parse("192.168.1.0/24")!!
            )
        )
        assertEquals(listOf("192.168.0.0/23"), routes.map { it.toString() })
    }
}
