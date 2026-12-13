package com.veilvpn.android.data

import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.VpnType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WireGuardConfParserTest {

    @Test
    fun parsesStandardWireGuardQrPayload() {
        val client = VeilTlsCrypto.generateKeyPair()
        val server = VeilTlsCrypto.generateKeyPair()
        val psk = VeilTlsCrypto.generatePresharedKeyBase64()

        val qrPayload = """
            [Interface]
            PrivateKey = ${client.privateKeyBase64()}
            Address = 10.6.0.2/24, fd00::2/64
            DNS = 1.1.1.1, 9.9.9.9
            MTU = 1380

            [Peer]
            PublicKey = ${server.publicKeyBase64()}
            PresharedKey = $psk
            Endpoint = vpn.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()

        val profile = ProfileRepository.parseWireGuardConf("Home WG", qrPayload)
        assertEquals(VpnType.WIREGUARD, profile.type)
        assertEquals("Home WG", profile.name)
        assertEquals(1380, profile.wireGuard?.mtu)
        assertEquals("vpn.example.com:51820", profile.wireGuard?.endpoint)
        assertEquals(psk, profile.wireGuard?.presharedKey)
        assertEquals(DnsRoutingMode.VPN_SERVER, profile.routing.dnsRoutingMode)
        assertEquals(listOf("0.0.0.0/0"), profile.routing.includedCidrs)
        assertEquals(listOf("1.1.1.1", "9.9.9.9"), profile.routing.customDnsServers)
    }

    @Test
    fun rejectsNonWireGuardQrPayload() {
        assertThrows(IllegalArgumentException::class.java) {
            ProfileRepository.parseWireGuardConf("Bad", "https://example.com/not-a-wireguard-config")
        }
    }
}
