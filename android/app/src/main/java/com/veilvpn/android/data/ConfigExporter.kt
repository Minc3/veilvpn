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
import com.veilvpn.android.routing.CidrCalculator
import com.veilvpn.android.routing.IPv4Cidr
import com.veilvpn.android.vpn.VeilTlsClient
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URLEncoder
import java.time.Instant
import java.util.UUID

enum class ExportFormat(val mimeType: String, val extension: String) {
    VEILVPN_BUNDLE("application/json", "veilvpn.json"),
    WIREGUARD_CONF("text/plain", "conf"),
    VEILTLS_URI("text/plain", "veiltls.txt")
}

@Serializable
data class VeilVpnExportBundle(
    val format: String = BUNDLE_FORMAT_V1,
    val version: Int = BUNDLE_VERSION_V1,
    val exportedAt: String = Instant.now().toString(),
    val profiles: List<VpnProfile>
) {
    companion object {
        const val BUNDLE_FORMAT_V1 = "veilvpn-bundle-v1"
        const val BUNDLE_VERSION_V1 = 1
    }
}

/**
 * Portable config serializer/deserializer shared across VeilVPN Android, Linux, and Windows apps.
 * Supports:
 * 1. VeilVPN Bundle (`.veilvpn.json`) — full fidelity (WireGuard + VeilTLS + routing + DNS + Wi-Fi rules)
 * 2. Standard WireGuard `.conf` — compatible with VeilVPN and official WireGuard clients
 * 3. Standard VeilTLS `veiltls://v1/...` URI — compatible with VeilVPN QR/URI import & desktop app
 */
object ConfigExporter {
    private const val MAX_BUNDLE_SIZE_BYTES = 262_144 // 256 KB
    private const val MAX_BUNDLE_PROFILES = 64
    private val HEADER_NAME_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")

    private val prettyJson = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = true
    }

    fun suggestedFileName(profile: VpnProfile?, format: ExportFormat): String {
        val base = if (profile == null) {
            "veilvpn-all-profiles"
        } else {
            sanitizeFileSlug(profile.name).ifEmpty { "veilvpn-profile" }
        }
        return "$base.${format.extension}"
    }

    fun sanitizeFileSlug(name: String): String {
        val sb = StringBuilder()
        var lastDash = false
        for (c in name.trim()) {
            when {
                c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' -> {
                    sb.append(c.lowercaseChar())
                    lastDash = false
                }
                c == '-' || c == '_' || c == ' ' -> {
                    if (!lastDash && sb.isNotEmpty()) {
                        sb.append('-')
                        lastDash = true
                    }
                }
            }
            if (sb.length >= 48) break
        }
        return sb.toString().trimEnd('-')
    }

    /**
     * Exports one or more profiles as a portable `veilvpn-bundle-v1` JSON document.
     * Dangling `autoSwitchProfileId` references (pointing outside [profiles]) are stripped so
     * single-profile exports remain clean and self-contained.
     */
    fun exportBundleJson(profiles: List<VpnProfile>): String {
        require(profiles.isNotEmpty()) { "At least one profile is required to export" }
        require(profiles.size <= MAX_BUNDLE_PROFILES) { "Too many profiles to export (max $MAX_BUNDLE_PROFILES)" }

        val exportedIds = profiles.map { it.id }.toSet()
        val cleaned = profiles.map { p ->
            val validSwitchId = p.routing.autoSwitchProfileId?.takeIf { it != p.id && it in exportedIds }
            if (validSwitchId != p.routing.autoSwitchProfileId) {
                p.copy(routing = p.routing.copy(autoSwitchProfileId = validSwitchId))
            } else {
                p
            }
        }
        val bundle = VeilVpnExportBundle(
            format = VeilVpnExportBundle.BUNDLE_FORMAT_V1,
            version = VeilVpnExportBundle.BUNDLE_VERSION_V1,
            exportedAt = Instant.now().toString(),
            profiles = cleaned
        )
        return prettyJson.encodeToString(bundle)
    }

    /**
     * Exports a WireGuard profile as a standard WireGuard `.conf` INI file.
     * Effective `AllowedIPs` is computed via binary-prefix CIDR subtraction (`included \ excluded`).
     */
    fun exportWireGuardConf(profile: VpnProfile): String {
        require(profile.type == VpnType.WIREGUARD) { "Profile is not a WireGuard profile" }
        val wg = requireNotNull(profile.wireGuard) { "WireGuard configuration is missing" }
        val cleanWg = validateAndNormalizeWireGuard(wg)

        val included = CidrCalculator.parseListStrict(profile.routing.includedCidrs)
        val excluded = CidrCalculator.parseListStrict(profile.routing.excludedCidrs)
        val effectiveRoutes = CidrCalculator.computeEffectiveRoutes(included, excluded)
        require(effectiveRoutes.isNotEmpty()) {
            "Effective WireGuard AllowedIPs is empty after subtracting excluded CIDRs"
        }
        val allowedIps = effectiveRoutes.joinToString(", ") { it.toString() }

        val dnsValue = when (profile.routing.dnsRoutingMode) {
            DnsRoutingMode.VPN_SERVER -> cleanWg.dns
            DnsRoutingMode.VPN_CUSTOM -> profile.routing.customDnsServers
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .onEach { ip ->
                    require(IPv4Cidr.parseIPv4(ip) != null) { "Invalid custom DNS IPv4 address: '$ip'" }
                }
                .distinct()
                .joinToString(", ")
            DnsRoutingMode.BYPASS_VPN -> ""
        }

        // Defense-in-depth: never allow CR/LF INI directive injection in emitted .conf values
        listOf(
            cleanWg.privateKey,
            cleanWg.addresses,
            dnsValue,
            cleanWg.peerPublicKey,
            cleanWg.presharedKey,
            cleanWg.endpoint,
            allowedIps
        ).forEach { field ->
            require(!field.contains('\n') && !field.contains('\r')) {
                "Invalid newline character in WireGuard config field"
            }
        }

        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = ${cleanWg.privateKey}")
            appendLine("Address = ${cleanWg.addresses}")
            if (dnsValue.isNotEmpty()) {
                appendLine("DNS = $dnsValue")
            }
            if (cleanWg.mtu in 576..1500) {
                appendLine("MTU = ${cleanWg.mtu}")
            }
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${cleanWg.peerPublicKey}")
            if (cleanWg.presharedKey.isNotEmpty()) {
                appendLine("PresharedKey = ${cleanWg.presharedKey}")
            }
            appendLine("Endpoint = ${cleanWg.endpoint}")
            appendLine("AllowedIPs = $allowedIps")
            if (cleanWg.persistentKeepalive > 0) {
                appendLine("PersistentKeepalive = ${cleanWg.persistentKeepalive.coerceIn(1, 65535)}")
            }
        }
    }

    /**
     * Exports a VeilTLS (HTTPS/443) profile as a canonical `veiltls://v1/` provisioning URI.
     * Compatible with VeilVPN Android QR/URI import, Desktop app, and server CLI.
     */
    fun exportVeilTlsUri(profile: VpnProfile): String {
        require(profile.type == VpnType.VEIL_TLS) { "Profile is not a VeilTLS (HTTPS/443) profile" }
        val cfg = requireNotNull(profile.veilTls) { "VeilTLS configuration is missing" }
        validateVeilTlsConfig(cfg)

        val host = cfg.serverHost.trim()
        val port = cfg.serverPort
        val serverPub = cfg.serverPublicKey.trim()
        val clientPriv = cfg.clientPrivateKey.trim()

        val hostPort = if (host.contains(":")) "[$host]:$port" else "$host:$port"
        val params = LinkedHashMap<String, String>()
        params["pub"] = serverPub
        params["priv"] = clientPriv
        if (cfg.presharedKey.isNotBlank()) {
            params["psk"] = cfg.presharedKey.trim()
        }
        val sni = cfg.sniHost.trim()
        if (sni.isNotEmpty() && sni != host) {
            params["sni"] = sni
        }
        val pin = cfg.spkiPin.trim()
        if (pin.isNotEmpty()) {
            params["pin"] = pin
        }
        val path = cfg.upgradePath.trim()
        if (path.isNotEmpty() && path != "/api/v1/sync") {
            params["path"] = path
        }
        val th = cfg.tokenHeader.trim()
        if (th.isNotEmpty() && th != "X-Veil-Token") {
            params["th"] = th
        }
        val rh = cfg.responseHeader.trim()
        if (rh.isNotEmpty() && rh != "X-Veil-Session") {
            params["rh"] = rh
        }
        if (cfg.maxPadding != 48) {
            params["pad"] = cfg.maxPadding.coerceIn(0, VeilTlsCrypto.MAX_PADDING_LEN).toString()
        }
        val cleanName = ProfileRepository.sanitizeDisplayName(profile.name, fallback = "")
        if (cleanName.isNotEmpty()) {
            params["name"] = cleanName
        }

        val query = params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
        }
        return "veiltls://v1/$hostPort?$query"
    }

    /**
     * Parses a `.veilvpn.json` bundle, validating every field and remapping profile UUIDs
     * while preserving intra-bundle `autoSwitchProfileId` references.
     */
    fun parseBundleJson(rawJson: String): List<VpnProfile> {
        val rawBytesLen = rawJson.toByteArray(Charsets.UTF_8).size
        require(rawBytesLen <= MAX_BUNDLE_SIZE_BYTES) { "Config bundle exceeds 256 KB limit" }
        val trimmed = rawJson.trim()
        require(trimmed.isNotEmpty()) { "Config bundle is empty" }

        val bundle = prettyJson.decodeFromString<VeilVpnExportBundle>(trimmed)
        require(bundle.format == VeilVpnExportBundle.BUNDLE_FORMAT_V1) {
            "Unsupported VeilVPN bundle format: ${bundle.format}"
        }
        require(bundle.version == VeilVpnExportBundle.BUNDLE_VERSION_V1) {
            "Unsupported VeilVPN bundle version: ${bundle.version}"
        }
        require(bundle.profiles.isNotEmpty()) { "Config bundle contains no profiles" }
        require(bundle.profiles.size <= MAX_BUNDLE_PROFILES) {
            "Config bundle has too many profiles (max $MAX_BUNDLE_PROFILES)"
        }

        // Map original IDs to fresh UUIDs so importing never silently overwrites unrelated local profiles,
        // while keeping intra-bundle autoSwitchProfileId links intact.
        val idMap = LinkedHashMap<String, String>(bundle.profiles.size)
        for (p in bundle.profiles) {
            if (p.id.isNotBlank()) {
                require(!idMap.containsKey(p.id)) { "Duplicate profile ID in config bundle: ${p.id}" }
                idMap[p.id] = UUID.randomUUID().toString()
            }
        }

        var seenDefault = false
        return bundle.profiles.map { raw ->
            val validated = validateProfile(raw)
            val newId = idMap[raw.id] ?: UUID.randomUUID().toString()
            val mappedSwitch = validated.routing.autoSwitchProfileId
                ?.let { idMap[it] }
                ?.takeIf { it != newId }
            val effectiveDefault = if (validated.isDefault && !seenDefault) {
                seenDefault = true
                true
            } else {
                false
            }
            validated.copy(
                id = newId,
                isDefault = effectiveDefault,
                routing = validated.routing.copy(autoSwitchProfileId = mappedSwitch)
            )
        }
    }

    /**
     * Auto-detects and parses a VeilVPN JSON bundle, `veiltls://v1/` URI, or WireGuard `.conf`.
     */
    fun parseAnyConfig(suggestedName: String, rawText: String): List<VpnProfile> {
        val trimmed = rawText.trim()
        require(trimmed.isNotEmpty()) { "Configuration content is empty" }
        return when {
            trimmed.startsWith("{") -> parseBundleJson(trimmed)
            trimmed.startsWith("veiltls://", ignoreCase = true) ->
                listOf(ProfileRepository.parseVeilTlsUri(trimmed))
            else ->
                listOf(ProfileRepository.parseWireGuardConf(suggestedName, trimmed))
        }
    }

    private fun validateProfile(profile: VpnProfile): VpnProfile {
        val cleanName = ProfileRepository.sanitizeDisplayName(profile.name, fallback = "Imported VPN")
        val routing = validateRouting(profile.routing)

        return when (profile.type) {
            VpnType.WIREGUARD -> {
                val wg = requireNotNull(profile.wireGuard) { "Missing wireGuard config in profile '$cleanName'" }
                val normalizedWg = validateAndNormalizeWireGuard(wg)
                profile.copy(
                    name = cleanName,
                    wireGuard = normalizedWg,
                    veilTls = null,
                    routing = routing
                )
            }
            VpnType.VEIL_TLS -> {
                val vt = requireNotNull(profile.veilTls) { "Missing veilTls config in profile '$cleanName'" }
                validateVeilTlsConfig(vt)
                profile.copy(
                    name = cleanName,
                    wireGuard = null,
                    veilTls = vt.copy(
                        serverHost = vt.serverHost.trim(),
                        serverPort = vt.serverPort.coerceIn(1, 65535),
                        sniHost = vt.sniHost.trim(),
                        upgradePath = vt.upgradePath.trim().ifEmpty { "/api/v1/sync" },
                        tokenHeader = vt.tokenHeader.trim().ifEmpty { "X-Veil-Token" },
                        responseHeader = vt.responseHeader.trim().ifEmpty { "X-Veil-Session" },
                        serverPublicKey = vt.serverPublicKey.trim(),
                        clientPrivateKey = vt.clientPrivateKey.trim(),
                        presharedKey = vt.presharedKey.trim(),
                        spkiPin = vt.spkiPin.trim(),
                        maxPadding = vt.maxPadding.coerceIn(0, VeilTlsCrypto.MAX_PADDING_LEN)
                    ),
                    routing = routing
                )
            }
        }
    }

    private fun validateAndNormalizeWireGuard(wg: WireGuardConfig): WireGuardConfig {
        val priv = wg.privateKey.trim()
        val pub = wg.peerPublicKey.trim()
        val psk = wg.presharedKey.trim()
        val addrs = wg.addresses.trim()
        val endpoint = wg.endpoint.trim()

        require(priv.isNotEmpty() && isStrictPrintableAscii(priv)) { "Missing or invalid WireGuard privateKey" }
        require(pub.isNotEmpty() && isStrictPrintableAscii(pub)) { "Missing or invalid WireGuard peerPublicKey" }
        require(addrs.isNotEmpty()) { "Missing WireGuard addresses" }
        require(endpoint.isNotEmpty() && isStrictPrintableAscii(endpoint)) { "Missing or invalid WireGuard endpoint" }

        val privBytes = VeilTlsCrypto.parseKey(priv)
        try {
            VeilTlsCrypto.publicKeyFromPrivate(privBytes)
        } finally {
            privBytes.fill(0)
        }
        val pubBytes = VeilTlsCrypto.parseKey(pub)
        require(pubBytes.any { it != 0.toByte() }) { "WireGuard peerPublicKey cannot be all zeros" }
        if (psk.isNotEmpty()) {
            require(isStrictPrintableAscii(psk)) { "Invalid WireGuard presharedKey" }
            val pskBytes = VeilTlsCrypto.parseKey(psk)
            try {
                require(pskBytes.any { it != 0.toByte() }) { "WireGuard presharedKey cannot be all zeros" }
            } finally {
                pskBytes.fill(0)
            }
        }
        val addrTokens = addrs.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        require(addrTokens.size in 1..16) { "Invalid number of WireGuard addresses" }
        val canonicalAddrs = addrTokens.map { InetNetwork.parse(it).toString() }
        val parsedEndpoint = InetEndpoint.parse(endpoint)
        require(isStrictPrintableAscii(parsedEndpoint.host)) { "Invalid WireGuard endpoint host" }

        // Strictly validate WireGuard DNS IPv4 addresses (prevents INI/PostUp injection on export)
        val dnsTokens = wg.dns.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        val canonicalDns = dnsTokens.onEach { ip ->
            require(IPv4Cidr.parseIPv4(ip) != null) { "Invalid WireGuard DNS IPv4 address: '$ip'" }
        }.distinct()

        return wg.copy(
            privateKey = priv,
            addresses = canonicalAddrs.joinToString(", "),
            dns = canonicalDns.joinToString(", "),
            mtu = wg.mtu.coerceIn(576, 1500),
            peerPublicKey = pub,
            presharedKey = psk,
            endpoint = parsedEndpoint.toString(),
            persistentKeepalive = wg.persistentKeepalive.coerceIn(0, 65535)
        )
    }

    private fun validateVeilTlsConfig(vt: VeilTlsConfig) {
        val host = vt.serverHost.trim()
        val sni = vt.sniHost.trim()
        val path = vt.upgradePath.trim().ifEmpty { "/api/v1/sync" }
        val th = vt.tokenHeader.trim().ifEmpty { "X-Veil-Token" }
        val rh = vt.responseHeader.trim().ifEmpty { "X-Veil-Session" }
        val serverPub = vt.serverPublicKey.trim()
        val clientPriv = vt.clientPrivateKey.trim()
        val psk = vt.presharedKey.trim()
        val pin = vt.spkiPin.trim()

        require(isStrictPrintableAscii(host) && host.none { it in "/@?#[]%" }) { "Invalid VeilTLS serverHost" }
        if (host.contains(':')) {
            require(isValidZoneLessIPv6(host)) { "Invalid VeilTLS IPv6 serverHost" }
        }
        require(vt.serverPort in 1..65535) { "Invalid VeilTLS serverPort" }
        if (sni.isNotEmpty()) {
            require(isStrictPrintableAscii(sni) && sni.none { it in "/@?#[]%" }) { "Invalid VeilTLS sniHost" }
            if (sni.contains(':')) {
                require(isValidZoneLessIPv6(sni)) { "Invalid VeilTLS IPv6 sniHost" }
            }
        }
        require(path.startsWith("/") && isStrictPrintableAscii(path) && !path.contains('?') && !path.contains('#')) {
            "Invalid VeilTLS upgradePath"
        }
        require(HEADER_NAME_REGEX.matches(th)) { "Invalid VeilTLS tokenHeader" }
        require(HEADER_NAME_REGEX.matches(rh)) { "Invalid VeilTLS responseHeader" }
        require(VeilTlsClient.isValidSpkiPin(pin)) { "Invalid VeilTLS spkiPin" }
        require(vt.maxPadding in 0..VeilTlsCrypto.MAX_PADDING_LEN) { "Invalid VeilTLS maxPadding" }

        val pubBytes = VeilTlsCrypto.parseKey(serverPub)
        require(pubBytes.any { it != 0.toByte() }) { "VeilTLS serverPublicKey cannot be all zeros" }
        val privBytes = VeilTlsCrypto.parseKey(clientPriv)
        try {
            VeilTlsCrypto.publicKeyFromPrivate(privBytes)
        } finally {
            privBytes.fill(0)
        }
        if (psk.isNotEmpty()) {
            val pskBytes = VeilTlsCrypto.parseKey(psk)
            try {
                require(pskBytes.any { it != 0.toByte() }) { "VeilTLS presharedKey cannot be all zeros" }
            } finally {
                pskBytes.fill(0)
            }
        }
    }

    private fun validateRouting(routing: RoutingConfig): RoutingConfig {
        val included = CidrCalculator.parseListStrict(routing.includedCidrs)
            .map { it.toString() }
            .ifEmpty { listOf("0.0.0.0/0") }
        val excluded = CidrCalculator.parseListStrict(routing.excludedCidrs)
            .map { it.toString() }
        val customDns = routing.customDnsServers
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .onEach { ip ->
                require(IPv4Cidr.parseIPv4(ip) != null) { "Invalid custom DNS IPv4 address: '$ip'" }
            }
        val disableSubnets = CidrCalculator.parseListStrict(routing.autoDisableSubnets).map { it.toString() }
        val switchSubnets = CidrCalculator.parseListStrict(routing.autoSwitchSubnets).map { it.toString() }
        val disableSsids = routing.autoDisableSsids.map { it.trim() }.filter { it.isNotEmpty() }.take(32)
        val switchSsids = routing.autoSwitchSsids.map { it.trim() }.filter { it.isNotEmpty() }.take(32)
        val normalizedPorts = validatePortRules(routing.routedPorts)
        if (routing.portRoutingMode != PortRoutingMode.DISABLED) {
            require(normalizedPorts.isNotEmpty()) {
                "Port-based routing requires at least one port rule (e.g. tcp/22)"
            }
        }

        return routing.copy(
            appRoutingMode = routing.appRoutingMode,
            selectedPackages = routing.selectedPackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
            includedCidrs = included,
            excludedCidrs = excluded,
            dnsRoutingMode = routing.dnsRoutingMode,
            customDnsServers = customDns.ifEmpty { listOf("1.1.1.1", "9.9.9.9") },
            portRoutingMode = routing.portRoutingMode,
            routedPorts = normalizedPorts,
            autoDisableSsids = disableSsids,
            autoDisableSubnets = disableSubnets,
            autoSwitchSsids = switchSsids,
            autoSwitchSubnets = switchSubnets
        )
    }

    /**
     * Validates and canonicalizes port routing rules (e.g. "22", "tcp/22", "udp/53", "tcp/8000-8080").
     */
    fun validatePortRules(rawRules: List<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (entry in rawRules) {
            for (tok in entry.split(",", "\n", " ", "\t")) {
                val trimmed = tok.trim().lowercase()
                if (trimmed.isEmpty()) continue
                val (proto, portPart) = if ('/' in trimmed) {
                    val parts = trimmed.split('/')
                    require(parts.size == 2) { "Invalid port rule: '$tok'" }
                    val p = parts[0]
                    require(p == "tcp" || p == "udp" || p == "both") {
                        "Invalid port protocol '$p' (expected tcp, udp, or both)"
                    }
                    p to parts[1]
                } else {
                    "both" to trimmed
                }
                val (startPort, endPort) = if ('-' in portPart) {
                    val parts = portPart.split('-')
                    require(parts.size == 2) { "Invalid port range: '$tok'" }
                    val s = parts[0].toIntOrNull() ?: throw IllegalArgumentException("Invalid port in '$tok'")
                    val e = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid port in '$tok'")
                    require(s in 1..65535 && e in 1..65535 && s <= e) {
                        "Port range out of bounds (1..65535, start <= end): '$tok'"
                    }
                    s to e
                } else {
                    val p = portPart.toIntOrNull() ?: throw IllegalArgumentException("Invalid port in '$tok'")
                    require(p in 1..65535) { "Port out of bounds (1..65535): '$tok'" }
                    p to p
                }
                val canonicalRange = if (startPort == endPort) "$startPort" else "$startPort-$endPort"
                val canonical = if (proto == "both") canonicalRange else "$proto/$canonicalRange"
                out.add(canonical)
                require(out.size <= 128) { "Too many port routing rules (max 128)" }
            }
        }
        return out.toList()
    }

    private fun isValidZoneLessIPv6(host: String): Boolean {
        if (!host.contains(':') || !host.all { it in "0123456789abcdefABCDEF:." }) return false
        return runCatching { InetAddress.getByName("[$host]") is Inet6Address }.getOrDefault(false)
    }

    private fun isStrictPrintableAscii(s: String): Boolean =
        s.isNotEmpty() && s.all { it.code in 0x21..0x7E }
}
