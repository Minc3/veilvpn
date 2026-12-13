package com.veilvpn.android.vpn

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.veilvpn.android.routing.IPv4Cidr
import java.net.Inet4Address

/**
 * Event-driven Wi-Fi monitor (zero polling, negligible battery usage) that resolves both:
 *  - Active Wi-Fi SSID (via API 31+ FLAG_INCLUDE_LOCATION_INFO NetworkCallback)
 *  - Active Wi-Fi local IPv4 addresses / subnets (via LinkProperties — requires NO Location permission)
 */
class WifiSsidMonitor(
    private val context: Context,
    private val onWifiEvent: (WifiEvent, Long) -> Unit
) {
    sealed interface WifiEvent {
        data class Connected(
            val ssid: String?,
            val localIpv4Addresses: List<String> = emptyList()
        ) : WifiEvent
        data object Disconnected : WifiEvent
    }

    private data class NetworkSnapshot(
        val ssid: String? = null,
        val ipv4s: List<String> = emptyList()
    )

    private val lock = Any()
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val activeWifiNetworks = linkedMapOf<Network, NetworkSnapshot>()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var started = false
    private var sessionSeq = 0L
    private var eventSeq = 0L
    private var lastEmittedEvent: WifiEvent? = null

    fun start() {
        var startedSeq = 0L
        synchronized(lock) {
            if (started) return
            sessionSeq++
            val mySeq = sessionSeq
            lastEmittedEvent = null
            val cb = createCallback(mySeq)
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()
            val registered = runCatching {
                connectivityManager.registerNetworkCallback(request, cb)
            }.isSuccess
            if (registered) {
                callback = cb
                started = true
                startedSeq = mySeq
            }
        }
        if (startedSeq != 0L) {
            val initial = readCurrentWifiState(context)
            val emitSeq = synchronized(lock) {
                if (!started || sessionSeq != startedSeq || lastEmittedEvent != null || activeWifiNetworks.isNotEmpty()) {
                    return
                }
                lastEmittedEvent = initial
                ++eventSeq
            }
            onWifiEvent(initial, emitSeq)
        }
    }

    fun stop() {
        val toUnregister: ConnectivityManager.NetworkCallback?
        synchronized(lock) {
            if (!started) return
            started = false
            sessionSeq++
            toUnregister = callback
            callback = null
            activeWifiNetworks.clear()
            lastEmittedEvent = null
        }
        if (toUnregister != null) {
            runCatching { connectivityManager.unregisterNetworkCallback(toUnregister) }
        }
    }

    private fun createCallback(mySeq: Long): ConnectivityManager.NetworkCallback {
        val handler = object {
            fun handleAvailable(network: Network) {
                val caps = runCatching { connectivityManager.getNetworkCapabilities(network) }.getOrNull()
                val lp = runCatching { connectivityManager.getLinkProperties(network) }.getOrNull()
                val ssid = extractSsid(context, caps)
                val ipv4s = extractIpv4s(lp)
                val (event, seq) = synchronized(lock) {
                    if (!started || sessionSeq != mySeq) return
                    activeWifiNetworks[network] = NetworkSnapshot(ssid = ssid, ipv4s = ipv4s)
                    emitIfChangedLocked() ?: return
                }
                onWifiEvent(event, seq)
            }

            fun handleCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return
                val ssid = extractSsid(context, caps)
                val lp = runCatching { connectivityManager.getLinkProperties(network) }.getOrNull()
                val ipv4s = extractIpv4s(lp)
                val (event, seq) = synchronized(lock) {
                    if (!started || sessionSeq != mySeq) return
                    val prev = activeWifiNetworks[network]
                    activeWifiNetworks[network] = NetworkSnapshot(
                        ssid = ssid ?: prev?.ssid,
                        ipv4s = if (ipv4s.isNotEmpty()) ipv4s else prev?.ipv4s.orEmpty()
                    )
                    emitIfChangedLocked() ?: return
                }
                onWifiEvent(event, seq)
            }

            fun handleLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                val ipv4s = extractIpv4s(lp)
                val (event, seq) = synchronized(lock) {
                    if (!started || sessionSeq != mySeq) return
                    val prev = activeWifiNetworks[network]
                    activeWifiNetworks[network] = NetworkSnapshot(
                        ssid = prev?.ssid,
                        ipv4s = ipv4s
                    )
                    emitIfChangedLocked() ?: return
                }
                onWifiEvent(event, seq)
            }

            fun handleLost(network: Network) {
                val (event, seq) = synchronized(lock) {
                    if (!started || sessionSeq != mySeq) return
                    activeWifiNetworks.remove(network)
                    emitIfChangedLocked() ?: return
                }
                onWifiEvent(event, seq)
            }
        }

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = handler.handleAvailable(network)
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    handler.handleCapabilitiesChanged(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) =
                    handler.handleLinkPropertiesChanged(network, lp)
                override fun onLost(network: Network) = handler.handleLost(network)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = handler.handleAvailable(network)
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    handler.handleCapabilitiesChanged(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) =
                    handler.handleLinkPropertiesChanged(network, lp)
                override fun onLost(network: Network) = handler.handleLost(network)
            }
        }
    }

    private fun emitIfChangedLocked(): Pair<WifiEvent, Long>? {
        val next = computeAggregateEventLocked()
        if (next == lastEmittedEvent) return null
        lastEmittedEvent = next
        return next to (++eventSeq)
    }

    private fun computeAggregateEventLocked(): WifiEvent {
        if (activeWifiNetworks.isEmpty()) return WifiEvent.Disconnected
        val ssid = activeWifiNetworks.values.lastOrNull { it.ssid != null }?.ssid
        val ipv4s = activeWifiNetworks.values.flatMap { it.ipv4s }.distinct()
        return WifiEvent.Connected(ssid = ssid, localIpv4Addresses = ipv4s)
    }

    companion object {
        const val MAX_TRUSTED_SSIDS = 32
        const val MAX_TRUSTED_SUBNETS = 32
        private const val MAX_SSID_UTF8_BYTES = 32

        fun hasForegroundLocationPermission(context: Context): Boolean {
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
        }

        fun hasBackgroundLocationPermission(context: Context): Boolean {
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_BACKGROUND_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
        }

        fun isLocationServicesEnabled(context: Context): Boolean {
            val lm = context.applicationContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                ?: return false
            return runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    lm.isLocationEnabled
                } else {
                    true
                }
            }.getOrDefault(false)
        }

        fun readCurrentWifiState(context: Context): WifiEvent {
            val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return WifiEvent.Disconnected

            @Suppress("DEPRECATION")
            val networks = cm.allNetworks
            var anyWifi = false
            var foundSsid: String? = null
            val foundIpv4s = linkedSetOf<String>()
            for (net in networks) {
                val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
                anyWifi = true
                if (foundSsid == null) {
                    foundSsid = extractSsid(context, caps)
                }
                val lp = runCatching { cm.getLinkProperties(net) }.getOrNull()
                foundIpv4s.addAll(extractIpv4s(lp))
            }
            return if (anyWifi) {
                WifiEvent.Connected(ssid = foundSsid, localIpv4Addresses = foundIpv4s.toList())
            } else {
                WifiEvent.Disconnected
            }
        }

        /**
         * Returns the normalized IPv4 subnets (e.g. `192.168.1.0/24`) of the currently connected Wi-Fi network.
         * Does NOT require Location permission.
         */
        fun readCurrentWifiSubnets(context: Context): List<String> {
            val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            @Suppress("DEPRECATION")
            val networks = cm.allNetworks
            val out = linkedSetOf<String>()
            for (net in networks) {
                val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
                val lp = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: continue
                for (la in lp.linkAddresses) {
                    val v4 = la.address as? Inet4Address ?: continue
                    val host = v4.hostAddress ?: continue
                    val prefix = la.prefixLength.coerceIn(0, 32)
                    val cidr = IPv4Cidr.parse("$host/$prefix") ?: continue
                    out.add(cidr.toString())
                }
            }
            return out.toList()
        }

        private fun extractIpv4s(lp: LinkProperties?): List<String> {
            if (lp == null) return emptyList()
            return lp.linkAddresses
                .mapNotNull { (it.address as? Inet4Address)?.hostAddress }
                .distinct()
        }

        private fun extractSsid(context: Context, caps: NetworkCapabilities?): String? {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && caps != null) {
                val info = caps.transportInfo as? WifiInfo
                val fromCaps = normalizeSsid(info?.ssid)
                if (fromCaps != null) return fromCaps
            }
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                ?: return null
            @Suppress("DEPRECATION")
            val raw = runCatching { wm.connectionInfo?.ssid }.getOrNull()
            return normalizeSsid(raw)
        }

        /**
         * Normalizes an Android Wi-Fi SSID string by stripping surrounding double quotes
         * and rejecting redacted/unconnected sentinel values (`<unknown ssid>`, `0x`).
         */
        fun normalizeSsid(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val unquoted = if (trimmed.length >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
                trimmed.substring(1, trimmed.length - 1)
            } else {
                trimmed
            }
            if (unquoted.isEmpty()) return null
            if (unquoted.equals("<unknown ssid>", ignoreCase = true) || unquoted.equals("0x", ignoreCase = true)) {
                return null
            }
            return unquoted
        }

        /**
         * Strictly parses a comma/newline-separated list of trusted Wi-Fi SSIDs.
         */
        fun parseSsidListStrict(raw: String): List<String> {
            val out = linkedSetOf<String>()
            for (token in raw.split(",", "\n")) {
                val cleaned = token.trim().let { t ->
                    if (t.length >= 2 && t.startsWith("\"") && t.endsWith("\"")) {
                        t.substring(1, t.length - 1)
                    } else {
                        t
                    }
                }
                if (cleaned.isEmpty()) continue
                require(cleaned.none { isUnsafeControlOrBidi(it) }) {
                    "Wi-Fi SSID cannot contain control or directional override characters"
                }
                require(!cleaned.equals("<unknown ssid>", ignoreCase = true) && !cleaned.equals("0x", ignoreCase = true)) {
                    "Invalid Wi-Fi SSID placeholder: $cleaned"
                }
                require(cleaned.toByteArray(Charsets.UTF_8).size <= MAX_SSID_UTF8_BYTES) {
                    "Wi-Fi SSID exceeds 32-byte IEEE 802.11 limit: $cleaned"
                }
                out.add(cleaned)
                require(out.size <= MAX_TRUSTED_SSIDS) {
                    "Too many trusted Wi-Fi SSIDs (max $MAX_TRUSTED_SSIDS)"
                }
            }
            return out.toList()
        }

        fun matchesTrustedSsid(currentSsid: String?, trustedSsids: List<String>): String? {
            val norm = normalizeSsid(currentSsid) ?: return null
            return trustedSsids.firstOrNull { normalizeSsid(it) == norm }
        }

        /**
         * Returns the first trusted IPv4 CIDR/subnet that contains any of the current Wi-Fi IPv4 addresses.
         */
        fun matchesTrustedSubnet(localIpv4Addresses: List<String>, trustedSubnets: List<String>): String? {
            if (localIpv4Addresses.isEmpty() || trustedSubnets.isEmpty()) return null
            val hostCidrs = localIpv4Addresses.mapNotNull { IPv4Cidr.host(it) }
            if (hostCidrs.isEmpty()) return null
            for (rawSubnet in trustedSubnets) {
                val subnet = IPv4Cidr.parse(rawSubnet) ?: continue
                if (hostCidrs.any { subnet.contains(it) }) {
                    return subnet.toString()
                }
            }
            return null
        }

        /**
         * Returns a human-readable match label if the connected Wi-Fi matches either a trusted SSID
         * or a trusted local IPv4 subnet (e.g. `lava` or `192.168.1.0/24`).
         */
        fun matchesTrustedNetwork(
            event: WifiEvent.Connected,
            trustedSsids: List<String>,
            trustedSubnets: List<String>
        ): String? {
            matchesTrustedSsid(event.ssid, trustedSsids)?.let { return it }
            matchesTrustedSubnet(event.localIpv4Addresses, trustedSubnets)?.let { return it }
            return null
        }

        private fun isUnsafeControlOrBidi(c: Char): Boolean {
            if (c < ' ' || c.code == 0x7F || c.code in 0x80..0x9F) return true
            return c == '\u200E' || c == '\u200F' ||
                c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069'
        }
    }
}
