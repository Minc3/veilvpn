package com.veilvpn.android.model

import kotlinx.serialization.Serializable
import java.util.UUID

@Serializable
enum class VpnType {
    WIREGUARD,
    VEIL_TLS
}

@Serializable
enum class AppRoutingMode {
    /** Route all apps through the VPN (automatically excludes VeilVPN itself). */
    ALL_APPS,
    /** Route ONLY the selected apps through the VPN; all other apps bypass. */
    INCLUDE_SELECTED,
    /** Route all apps EXCEPT the selected apps through the VPN. */
    EXCLUDE_SELECTED
}

@Serializable
enum class DnsRoutingMode {
    /** Route DNS queries over the VPN using server-provided (VeilTLS) or profile DNS (WireGuard). */
    VPN_SERVER,
    /** Route DNS queries over the VPN using the user's custom DNS server IPv4 addresses. */
    VPN_CUSTOM,
    /** Do not route DNS over the VPN; keep DNS on the underlying local/system network. */
    BYPASS_VPN
}

@Serializable
enum class PortRoutingMode {
    /** Standard IP/CIDR routing (default). */
    DISABLED,
    /** Desktop (Linux/Windows): route ONLY outbound traffic matching [RoutingConfig.routedPorts] through the VPN. */
    ONLY_SELECTED_PORTS,
    /** Desktop (Linux/Windows): route [RoutingConfig.includedCidrs] PLUS outbound traffic matching [RoutingConfig.routedPorts] through the VPN. */
    INCLUDE_WITH_CIDRS
}

@Serializable
data class RoutingConfig(
    val appRoutingMode: AppRoutingMode = AppRoutingMode.ALL_APPS,
    val selectedPackages: List<String> = emptyList(),
    val includedCidrs: List<String> = listOf("0.0.0.0/0"),
    val excludedCidrs: List<String> = emptyList(),
    val dnsRoutingMode: DnsRoutingMode = DnsRoutingMode.VPN_SERVER,
    val customDnsServers: List<String> = listOf("1.1.1.1", "9.9.9.9"),
    /** Desktop (Linux/Windows) port-based routing mode (preserved across config exports/imports). */
    val portRoutingMode: PortRoutingMode = PortRoutingMode.DISABLED,
    /** Destination port rules for port-based routing, e.g. "22", "tcp/22", "udp/53", "tcp/8000-8080". */
    val routedPorts: List<String> = emptyList(),
    /** Trusted Wi-Fi SSID names on which the VPN automatically pauses and auto-resumes when disconnected. */
    val autoDisableSsids: List<String> = emptyList(),
    /** Trusted local Wi-Fi IPv4 CIDRs/subnets (e.g. 192.168.1.0/24) on which the VPN auto-pauses (no Location permission needed). */
    val autoDisableSubnets: List<String> = emptyList(),
    /** Optional fallback profile ID (e.g. HTTPS/443 when primary is WireGuard) to auto-switch to on matching Wi-Fi SSIDs/subnets. */
    val autoSwitchProfileId: String? = null,
    /** Wi-Fi SSID names that trigger switching to autoSwitchProfileId. */
    val autoSwitchSsids: List<String> = emptyList(),
    /** Local Wi-Fi IPv4 CIDRs/subnets that trigger switching to autoSwitchProfileId (no Location permission needed). */
    val autoSwitchSubnets: List<String> = emptyList()
)

@Serializable
data class WireGuardConfig(
    val privateKey: String = "",
    val addresses: String = "10.0.0.2/32",
    val dns: String = "1.1.1.1",
    val mtu: Int = 1420,
    val peerPublicKey: String = "",
    val presharedKey: String = "",
    val endpoint: String = "",
    val persistentKeepalive: Int = 25
)

@Serializable
data class VeilTlsConfig(
    val serverHost: String = "",
    val serverPort: Int = 443,
    val sniHost: String = "",
    val upgradePath: String = "/api/v1/sync",
    val tokenHeader: String = "X-Veil-Token",
    val responseHeader: String = "X-Veil-Session",
    val serverPublicKey: String = "",
    val clientPrivateKey: String = "",
    val presharedKey: String = "",
    /** Optional TLS SPKI pin in format "sha256/<base64>" (enables secure pinning / self-signed certs). */
    val spkiPin: String = "",
    val maxPadding: Int = 48
)

@Serializable
data class VpnProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val type: VpnType,
    val isDefault: Boolean = false,
    val wireGuard: WireGuardConfig? = null,
    val veilTls: VeilTlsConfig? = null,
    val routing: RoutingConfig = RoutingConfig()
)

enum class ConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    PAUSED_ON_TRUSTED_WIFI,
    ERROR
}

data class TrafficStats(
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L
)

data class TunnelState(
    val status: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val activeProfileId: String? = null,
    val activeProfileName: String? = null,
    val activeVpnType: VpnType? = null,
    val primaryProfileId: String? = null,
    val primaryProfileName: String? = null,
    val autoSwitchedReason: String? = null,
    val fullRouteOverride: Boolean = false,
    val canToggleFullRoute: Boolean = false,
    val assignedIp: String? = null,
    val activeDnsSummary: String? = null,
    val pausedSsid: String? = null,
    val stats: TrafficStats = TrafficStats(),
    val errorMessage: String? = null,
    val retryMessage: String? = null,
    val connectedSinceMs: Long? = null
)
