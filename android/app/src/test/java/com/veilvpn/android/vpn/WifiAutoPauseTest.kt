package com.veilvpn.android.vpn

import com.veilvpn.android.model.ConnectionStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiAutoPauseTest {

    @Test
    fun normalizesAndroidWifiSsids() {
        assertEquals("lava", WifiSsidMonitor.normalizeSsid("\"lava\""))
        assertEquals("My Home Wi-Fi", WifiSsidMonitor.normalizeSsid("  \"My Home Wi-Fi\"  "))
        assertEquals("lava", WifiSsidMonitor.normalizeSsid("lava"))
        assertNull(WifiSsidMonitor.normalizeSsid("<unknown ssid>"))
        assertNull(WifiSsidMonitor.normalizeSsid("\"<unknown ssid>\""))
        assertNull(WifiSsidMonitor.normalizeSsid("0x"))
        assertNull(WifiSsidMonitor.normalizeSsid(""))
        assertNull(WifiSsidMonitor.normalizeSsid(null))
    }

    @Test
    fun parsesAndValidatesSsidListStrictly() {
        assertEquals(
            listOf("lava", "Home 5G"),
            WifiSsidMonitor.parseSsidListStrict("\"lava\", Home 5G, lava\n")
        )
        assertThrows(IllegalArgumentException::class.java) {
            WifiSsidMonitor.parseSsidListStrict("bad\u202Essid")
        }
        assertThrows(IllegalArgumentException::class.java) {
            WifiSsidMonitor.parseSsidListStrict("a".repeat(33))
        }
        assertThrows(IllegalArgumentException::class.java) {
            WifiSsidMonitor.parseSsidListStrict("<unknown ssid>")
        }
        assertThrows(IllegalArgumentException::class.java) {
            WifiSsidMonitor.parseSsidListStrict("0x")
        }
    }

    @Test
    fun matchesTrustedSubnetsWithoutLocationPermission() {
        assertEquals(
            "10.0.0.0/24",
            WifiSsidMonitor.matchesTrustedSubnet(
                localIpv4Addresses = listOf("10.0.0.42"),
                trustedSubnets = listOf("192.168.50.0/24", "10.0.0.0/24")
            )
        )
        assertNull(
            WifiSsidMonitor.matchesTrustedSubnet(
                localIpv4Addresses = listOf("172.16.1.5"),
                trustedSubnets = listOf("10.0.0.0/24")
            )
        )
    }

    @Test
    fun pausesWhenJoiningTrustedSsidAndResumesOnDisconnect() {
        val pauseDecision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava")
        )
        assertEquals(WifiAutoPauseLogic.Action.PAUSE_ON_WIFI, pauseDecision.action)
        assertEquals("lava", pauseDecision.matchedLabel)

        val resumeDecision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = "lava",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Disconnected
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, resumeDecision.action)
    }

    @Test
    fun doesNotAutoResumeWhenUserManuallyDisconnected() {
        val decision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.DISCONNECTED,
            wasConnectedBeforeError = false,
            hasActiveProfile = false,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Disconnected
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, decision.action)
    }

    @Test
    fun pausesAndResumesByLocalSubnetWithNullSsid() {
        val pause = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = listOf("192.168.10.0/24"),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("192.168.10.55"))
        )
        assertEquals(WifiAutoPauseLogic.Action.PAUSE_ON_WIFI, pause.action)
        assertEquals("192.168.10.0/24", pause.matchedLabel)

        val resumeOnOtherWifi = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = listOf("192.168.10.0/24"),
            pausedLabel = "192.168.10.0/24",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("172.20.10.3"))
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, resumeOnOtherWifi.action)

        val resumeOnCell = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = listOf("192.168.10.0/24"),
            pausedLabel = "192.168.10.0/24",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Disconnected
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, resumeOnCell.action)
    }

    @Test
    fun failsClosedOnUntrustedWifiWhenBothSsidAndSubnetConfigured() {
        // Location off (ssid = null), switched to untrusted public subnet -> MUST resume!
        val untrustedSubnet = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = listOf("192.168.1.0/24"),
            pausedLabel = "192.168.1.0/24",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("172.20.10.5"))
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, untrustedSubnet.action)

        // IPv6-only untrusted public Wi-Fi (ipv4 = empty, ssid = Starbucks) -> MUST resume!
        val untrustedSsidIpv6Only = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = listOf("192.168.1.0/24"),
            pausedLabel = "lava",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "Starbucks", localIpv4Addresses = emptyList())
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, untrustedSsidIpv6Only.action)

        // Paused on subnet, roamed Make-Before-Break onto IPv6-only untrusted SSID -> MUST resume!
        val pausedSubnetRoamedToUntrustedSsid = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = listOf("192.168.1.0/24"),
            pausedLabel = "192.168.1.0/24",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "Starbucks", localIpv4Addresses = emptyList())
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_RESUME, pausedSubnetRoamedToUntrustedSsid.action)
    }

    @Test
    fun doesNotFlapWhenSsidTemporarilyRedactedWhilePausedSsidOnly() {
        val decision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.PAUSED_ON_TRUSTED_WIFI,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = "lava",
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("192.168.1.5"))
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, decision.action)
    }

    @Test
    fun respectsManualOverrideAcrossSsidAndSubnetResolutionUntilLeaving() {
        // User forced connect while on trusted Wi-Fi; SSID resolves after subnet -> stays connected
        val stayConnected = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = listOf("192.168.1.0/24"),
            pausedLabel = null,
            manualOverrideActive = true,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava", localIpv4Addresses = listOf("192.168.1.5"))
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, stayConnected.action)
        assertFalse(stayConnected.clearManualOverride)

        val leftWifi = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = listOf("192.168.1.0/24"),
            pausedLabel = null,
            manualOverrideActive = true,
            event = WifiSsidMonitor.WifiEvent.Disconnected
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, leftWifi.action)
        assertTrue(leftWifi.clearManualOverride)
    }

    @Test
    fun pausesEstablishedTunnelAfterHandoffErrorButIgnoresInitialBadConfigError() {
        val handoffDrop = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.ERROR,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava")
        )
        assertEquals(WifiAutoPauseLogic.Action.PAUSE_ON_WIFI, handoffDrop.action)

        val initialFailure = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.ERROR,
            wasConnectedBeforeError = false,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava")
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, initialFailure.action)
    }

    @Test
    fun switchesFromWireGuardToHttpsOnMatchingSsidAndBackOnDisconnect() {
        val switchToHttps = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "CorpWiFi"),
            primaryProfileId = "wg-default",
            runningProfileId = "wg-default",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = null
        )
        assertEquals(WifiAutoPauseLogic.Action.SWITCH_TO_FALLBACK, switchToHttps.action)
        assertEquals("CorpWiFi", switchToHttps.matchedLabel)

        // Duplicate event while already on HTTPS fallback is a no-op
        val alreadyOnHttps = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "CorpWiFi"),
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = "CorpWiFi"
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, alreadyOnHttps.action)

        // Leaving CorpWiFi switches back to WireGuard primary
        val switchBackToWg = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Disconnected,
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = "CorpWiFi"
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_SWITCH_TO_PRIMARY, switchBackToWg.action)
    }

    @Test
    fun switchesTunnelByLocalSubnetWithoutLocationPermission() {
        val toFallback = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("172.16.4.20")),
            primaryProfileId = "wg-default",
            runningProfileId = "wg-default",
            switchProfileId = "https-stealth",
            switchSsids = emptyList(),
            switchSubnets = listOf("172.16.0.0/16"),
            autoSwitchedReason = null
        )
        assertEquals(WifiAutoPauseLogic.Action.SWITCH_TO_FALLBACK, toFallback.action)
        assertEquals("172.16.0.0/16", toFallback.matchedLabel)

        val backOnOtherSubnet = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = null, localIpv4Addresses = listOf("192.168.99.5")),
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = emptyList(),
            switchSubnets = listOf("172.16.0.0/16"),
            autoSwitchedReason = "172.16.0.0/16"
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_SWITCH_TO_PRIMARY, backOnOtherSubnet.action)
    }

    @Test
    fun trustedWifiPauseTakesPriorityOverTunnelAutoSwitch() {
        val decision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava", localIpv4Addresses = listOf("172.16.1.10")),
            primaryProfileId = "wg-default",
            runningProfileId = "wg-default",
            switchProfileId = "https-stealth",
            switchSsids = emptyList(),
            switchSubnets = listOf("172.16.0.0/16"),
            autoSwitchedReason = null
        )
        assertEquals(WifiAutoPauseLogic.Action.PAUSE_ON_WIFI, decision.action)
        assertEquals("lava", decision.matchedLabel)
    }

    @Test
    fun ignoresSelfReferenceSwitchProfile() {
        val decision = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "CorpWiFi"),
            primaryProfileId = "wg-default",
            runningProfileId = "wg-default",
            switchProfileId = "wg-default",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = null
        )
        assertEquals(WifiAutoPauseLogic.Action.NONE, decision.action)
    }

    @Test
    fun pausesFromFallbackWhenJoiningTrustedWifiAndUpdatesSwitchReason() {
        // Running HTTPS fallback, then joins trusted home Wi-Fi "lava" -> pauses VPN
        val pauseFromFallback = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = listOf("lava"),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "lava"),
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = "CorpWiFi"
        )
        assertEquals(WifiAutoPauseLogic.Action.PAUSE_ON_WIFI, pauseFromFallback.action)
        assertEquals("lava", pauseFromFallback.matchedLabel)

        // Running HTTPS fallback matched by subnet, then SSID resolves to CorpWiFi -> updates switch reason without reconnecting
        val updateReason = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.CONNECTED,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Connected(ssid = "CorpWiFi", localIpv4Addresses = listOf("172.16.1.5")),
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = listOf("172.16.0.0/16"),
            autoSwitchedReason = "172.16.0.0/16"
        )
        assertEquals(WifiAutoPauseLogic.Action.UPDATE_SWITCH_REASON, updateReason.action)
        assertEquals("CorpWiFi", updateReason.matchedLabel)

        // Fallback hit handoff ERROR (wasConnectedBeforeError = true), then user leaves CorpWiFi -> switches back to primary
        val recoverFromFallbackError = WifiAutoPauseLogic.evaluate(
            status = ConnectionStatus.ERROR,
            wasConnectedBeforeError = true,
            hasActiveProfile = true,
            trustedSsids = emptyList(),
            trustedSubnets = emptyList(),
            pausedLabel = null,
            manualOverrideActive = false,
            event = WifiSsidMonitor.WifiEvent.Disconnected,
            primaryProfileId = "wg-default",
            runningProfileId = "https-stealth",
            switchProfileId = "https-stealth",
            switchSsids = listOf("CorpWiFi"),
            switchSubnets = emptyList(),
            autoSwitchedReason = "CorpWiFi"
        )
        assertEquals(WifiAutoPauseLogic.Action.SCHEDULE_SWITCH_TO_PRIMARY, recoverFromFallbackError.action)
    }
}
