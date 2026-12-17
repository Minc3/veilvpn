package com.veilvpn.android.data

import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.PortRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.model.VeilTlsConfig
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.model.WireGuardConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigExportImportTest {

    @Test
    fun roundTripsWireGuardConfExportAndImport() {
        val client = VeilTlsCrypto.generateKeyPair()
        val server = VeilTlsCrypto.generateKeyPair()
        val psk = VeilTlsCrypto.generatePresharedKeyBase64()

        val original = VpnProfile(
            name = "Home WireGuard",
            type = VpnType.WIREGUARD,
            wireGuard = WireGuardConfig(
                privateKey = client.privateKeyBase64(),
                addresses = "10.6.0.2/24",
                dns = "10.6.0.1",
                mtu = 1380,
                peerPublicKey = server.publicKeyBase64(),
                presharedKey = psk,
                endpoint = "vpn.example.com:51820",
                persistentKeepalive = 25
            ),
            routing = RoutingConfig(
                includedCidrs = listOf("10.0.0.0/8", "172.16.0.0/12"),
                excludedCidrs = listOf("10.1.0.0/16"),
                dnsRoutingMode = DnsRoutingMode.VPN_CUSTOM,
                customDnsServers = listOf("1.1.1.1", "9.9.9.9")
            )
        )

        val conf = ConfigExporter.exportWireGuardConf(original)
        assertTrue(conf.contains("[Interface]"))
        assertTrue(conf.contains("[Peer]"))
        assertTrue(conf.contains("DNS = 1.1.1.1, 9.9.9.9"))
        assertTrue(conf.contains("PresharedKey = $psk"))

        val parsed = ConfigExporter.parseAnyConfig("Home WireGuard", conf)
        assertEquals(1, parsed.size)
        val imported = parsed.first()
        assertEquals(VpnType.WIREGUARD, imported.type)
        assertEquals(original.wireGuard?.privateKey, imported.wireGuard?.privateKey)
        assertEquals(original.wireGuard?.peerPublicKey, imported.wireGuard?.peerPublicKey)
        assertEquals(original.wireGuard?.presharedKey, imported.wireGuard?.presharedKey)
        assertEquals(original.wireGuard?.endpoint, imported.wireGuard?.endpoint)
        assertEquals(1380, imported.wireGuard?.mtu)
    }

    @Test
    fun roundTripsVeilTlsUriExportAndImport() {
        val server = VeilTlsCrypto.generateKeyPair()
        val client = VeilTlsCrypto.generateKeyPair()
        val psk = VeilTlsCrypto.generatePresharedKeyBase64()
        val pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

        val original = VpnProfile(
            name = "Work HTTPS",
            type = VpnType.VEIL_TLS,
            veilTls = VeilTlsConfig(
                serverHost = "vpn.example.com",
                serverPort = 8443,
                sniHost = "cdn.example.com",
                upgradePath = "/ws/v2/sync",
                tokenHeader = "X-Auth-Sync",
                responseHeader = "X-Resp-Sync",
                serverPublicKey = server.publicKeyBase64(),
                clientPrivateKey = client.privateKeyBase64(),
                presharedKey = psk,
                spkiPin = pin,
                maxPadding = 32
            )
        )

        val uri = ConfigExporter.exportVeilTlsUri(original)
        assertTrue(uri.startsWith("veiltls://v1/vpn.example.com:8443?"))

        val parsed = ConfigExporter.parseAnyConfig("ignored", uri)
        assertEquals(1, parsed.size)
        val imported = parsed.first()
        assertEquals("Work HTTPS", imported.name)
        assertEquals(VpnType.VEIL_TLS, imported.type)
        assertEquals(original.veilTls, imported.veilTls)
    }

    @Test
    fun roundTripsMultiProfileBundlePreservingAutoSwitchAndPortRouting() {
        val wgClient = VeilTlsCrypto.generateKeyPair()
        val wgServer = VeilTlsCrypto.generateKeyPair()
        val vtClient = VeilTlsCrypto.generateKeyPair()
        val vtServer = VeilTlsCrypto.generateKeyPair()

        val fallback = VpnProfile(
            id = "orig-fallback-id",
            name = "Stealth HTTPS",
            type = VpnType.VEIL_TLS,
            isDefault = false,
            veilTls = VeilTlsConfig(
                serverHost = "stealth.example.com",
                serverPort = 443,
                serverPublicKey = vtServer.publicKeyBase64(),
                clientPrivateKey = vtClient.privateKeyBase64()
            ),
            routing = RoutingConfig(
                portRoutingMode = PortRoutingMode.ONLY_SELECTED_PORTS,
                routedPorts = listOf("tcp/22", "3389", "udp/53", "tcp/8000-8080")
            )
        )

        val primary = VpnProfile(
            id = "orig-primary-id",
            name = "Primary WireGuard",
            type = VpnType.WIREGUARD,
            isDefault = true,
            wireGuard = WireGuardConfig(
                privateKey = wgClient.privateKeyBase64(),
                addresses = "10.0.0.2/32",
                dns = "1.1.1.1",
                peerPublicKey = wgServer.publicKeyBase64(),
                endpoint = "wg.example.com:51820"
            ),
            routing = RoutingConfig(
                appRoutingMode = AppRoutingMode.ALL_APPS,
                includedCidrs = listOf("0.0.0.0/0"),
                excludedCidrs = listOf("192.168.0.0/16"),
                dnsRoutingMode = DnsRoutingMode.VPN_SERVER,
                autoDisableSsids = listOf("HomeWiFi"),
                autoDisableSubnets = listOf("192.168.1.0/24"),
                autoSwitchProfileId = fallback.id,
                autoSwitchSsids = listOf("CorpWiFi")
            )
        )

        val json = ConfigExporter.exportBundleJson(listOf(primary, fallback))
        val imported = ConfigExporter.parseAnyConfig("ignored", json)
        assertEquals(2, imported.size)

        val impPrimary = imported[0]
        val impFallback = imported[1]
        assertNotEquals("orig-primary-id", impPrimary.id)
        assertNotEquals("orig-fallback-id", impFallback.id)
        // Auto-switch link must be remapped to the new fallback UUID!
        assertEquals(impFallback.id, impPrimary.routing.autoSwitchProfileId)
        assertEquals(true, impPrimary.isDefault)
        assertEquals(false, impFallback.isDefault)
        assertEquals(PortRoutingMode.ONLY_SELECTED_PORTS, impFallback.routing.portRoutingMode)
        assertEquals(listOf("tcp/22", "3389", "udp/53", "tcp/8000-8080"), impFallback.routing.routedPorts)
    }

    @Test
    fun singleProfileBundleStripsDanglingAutoSwitchReference() {
        val wgClient = VeilTlsCrypto.generateKeyPair()
        val wgServer = VeilTlsCrypto.generateKeyPair()
        val profile = VpnProfile(
            id = "p1",
            name = "Solo",
            type = VpnType.WIREGUARD,
            wireGuard = WireGuardConfig(
                privateKey = wgClient.privateKeyBase64(),
                addresses = "10.0.0.2/32",
                peerPublicKey = wgServer.publicKeyBase64(),
                endpoint = "wg.example.com:51820"
            ),
            routing = RoutingConfig(autoSwitchProfileId = "missing-target")
        )
        val json = ConfigExporter.exportBundleJson(listOf(profile))
        val imported = ConfigExporter.parseBundleJson(json)
        assertNull(imported.first().routing.autoSwitchProfileId)
    }

    @Test
    fun rejectsInvalidPortRulesAndMalformedBundles() {
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.validatePortRules(listOf("tcp/70000"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.validatePortRules(listOf("8080-8000"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.validatePortRules(listOf("icmp/22"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.parseBundleJson("""{"format":"unknown","version":1,"profiles":[]}""")
        }
    }

    @Test
    fun sanitizesExportFileSlugsSafely() {
        assertEquals("my-office-vpn.veilvpn.json", ConfigExporter.suggestedFileName(
            VpnProfile(name = "../../My Office / VPN!!", type = VpnType.VEIL_TLS),
            ExportFormat.VEILVPN_BUNDLE
        ))
        assertEquals("veilvpn-all-profiles.veilvpn.json", ConfigExporter.suggestedFileName(null, ExportFormat.VEILVPN_BUNDLE))
    }

    @Test
    fun rejectsWireGuardDnsIniInjectionOnExportAndImport() {
        val client = VeilTlsCrypto.generateKeyPair()
        val server = VeilTlsCrypto.generateKeyPair()
        val malicious = VpnProfile(
            name = "Injected",
            type = VpnType.WIREGUARD,
            wireGuard = WireGuardConfig(
                privateKey = client.privateKeyBase64(),
                addresses = "10.0.0.2/32",
                dns = "1.1.1.1\nPostUp = id",
                peerPublicKey = server.publicKeyBase64(),
                endpoint = "vpn.example.com:51820"
            )
        )
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.exportWireGuardConf(malicious)
        }
        val bundleJson = ConfigExporter.exportBundleJson(listOf(malicious))
        assertThrows(IllegalArgumentException::class.java) {
            ConfigExporter.parseBundleJson(bundleJson)
        }
    }
}
