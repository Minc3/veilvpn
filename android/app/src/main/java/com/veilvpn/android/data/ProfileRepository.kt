package com.veilvpn.android.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.model.VeilTlsConfig
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.model.WireGuardConfig
import com.veilvpn.android.routing.IPv4Cidr
import com.veilvpn.android.vpn.VeilTlsClient
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import java.net.URLDecoder
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores VPN profiles (containing WireGuard and VeilTLS private keys) encrypted at rest
 * using an Android Keystore hardware-backed AES-256-GCM key.
 */
class ProfileRepository(context: Context) {
    private val appContext = context.applicationContext
    private val storeFile = File(appContext.filesDir, "veilvpn_profiles.enc")
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = false
    }

    private val _profiles = MutableStateFlow<List<VpnProfile>>(emptyList())
    val profiles: StateFlow<List<VpnProfile>> = _profiles.asStateFlow()

    private val _storageError = MutableStateFlow<String?>(null)
    val storageError: StateFlow<String?> = _storageError.asStateFlow()

    @Volatile
    private var loadFailed = false

    init {
        _profiles.value = loadFromDisk()
    }

    @Synchronized
    fun upsert(profile: VpnProfile): Result<Unit> = runCatching {
        if (loadFailed && storeFile.exists()) {
            // Preserve the unreadable encrypted file as a 0600 backup rather than silently destroying keys.
            val backup = File(storeFile.parentFile, "veilvpn_profiles.enc.bak.${System.currentTimeMillis()}")
            runCatching {
                storeFile.copyTo(backup, overwrite = true)
                enforceOwnerOnlyMode(backup)
            }
            loadFailed = false
        }
        val list = _profiles.value.toMutableList()
        val idx = list.indexOfFirst { it.id == profile.id }
        if (idx >= 0) {
            list[idx] = profile
        } else {
            list.add(profile)
        }
        saveToDisk(list)
        _profiles.value = list
        _storageError.value = null
    }.onFailure { err ->
        _storageError.value = "Failed to save encrypted profile store: ${err.message}"
    }

    @Synchronized
    fun delete(profileId: String): Result<Unit> = runCatching {
        val list = _profiles.value.filterNot { it.id == profileId }
        saveToDisk(list)
        _profiles.value = list
        _storageError.value = null
    }.onFailure { err ->
        _storageError.value = "Failed to update encrypted profile store: ${err.message}"
    }

    fun getById(profileId: String): VpnProfile? = _profiles.value.firstOrNull { it.id == profileId }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        kg.init(spec)
        return kg.generateKey()
    }

    private fun saveToDisk(profiles: List<VpnProfile>) {
        val plaintext = json.encodeToString(profiles).toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance(CIPHER_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        cipher.updateAAD(STORAGE_AAD)
        val iv = cipher.iv
        val ciphertext = try {
            cipher.doFinal(plaintext)
        } finally {
            plaintext.fill(0)
        }

        val tmp = File(storeFile.parentFile, "${storeFile.name}.tmp")
        try {
            tmp.outputStream().use { out ->
                out.write(iv.size)
                out.write(iv)
                out.write(ciphertext)
                out.fd.sync()
            }
            enforceOwnerOnlyMode(tmp)
            try {
                Files.move(
                    tmp.toPath(),
                    storeFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE
                )
            } catch (_: Exception) {
                Files.move(tmp.toPath(), storeFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            enforceOwnerOnlyMode(storeFile)
        } finally {
            if (tmp.exists()) {
                runCatching { tmp.delete() }
            }
        }
    }

    private fun loadFromDisk(): List<VpnProfile> {
        if (!storeFile.exists()) return emptyList()
        return try {
            val bytes = storeFile.readBytes()
            if (bytes.size < 14) throw IllegalStateException("Encrypted profile file is truncated")
            val ivLen = bytes[0].toInt() and 0xFF
            if (ivLen < 12 || bytes.size <= 1 + ivLen) throw IllegalStateException("Corrupt GCM IV header")
            val iv = bytes.copyOfRange(1, 1 + ivLen)
            val ct = bytes.copyOfRange(1 + ivLen, bytes.size)
            val key = getOrCreateKey()
            val plaintext = try {
                val cipher = Cipher.getInstance(CIPHER_TRANSFORM)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                cipher.updateAAD(STORAGE_AAD)
                cipher.doFinal(ct)
            } catch (_: Exception) {
                // Backward-compatible read for pre-AAD encrypted stores; re-saved with AAD on next write.
                val legacy = Cipher.getInstance(CIPHER_TRANSFORM)
                legacy.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                legacy.doFinal(ct)
            }
            val text = try {
                String(plaintext, Charsets.UTF_8)
            } finally {
                plaintext.fill(0)
            }
            loadFailed = false
            _storageError.value = null
            json.decodeFromString<List<VpnProfile>>(text)
        } catch (e: Exception) {
            loadFailed = true
            _storageError.value = "Could not decrypt saved profiles (${e.message}); existing file preserved."
            emptyList()
        }
    }

    private fun enforceOwnerOnlyMode(file: File) {
        runCatching { Os.chmod(file.absolutePath, 0x180) } // 0600 octal
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "veilvpn_profile_storage_v1"
        private const val CIPHER_TRANSFORM = "AES/GCM/NoPadding"
        private val STORAGE_AAD = "veilvpn_profiles_v1".toByteArray(Charsets.UTF_8)
        private val HEADER_NAME_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")

        /**
         * Unified QR payload parser: dispatches `veiltls://` URIs to VeilTLS (HTTPS/443)
         * and standard `[Interface]`/`[Peer]` configs to WireGuard.
         */
        fun parseQrPayload(rawQr: String): VpnProfile {
            val trimmed = rawQr.trim()
            require(trimmed.isNotEmpty() && trimmed.length <= 4096) {
                "QR payload is empty or exceeds 4 KB limit"
            }
            return if (trimmed.startsWith("veiltls://", ignoreCase = true)) {
                parseVeilTlsUri(trimmed)
            } else {
                parseWireGuardConf("WireGuard Tunnel", trimmed)
            }
        }

        /**
         * Parses a `veiltls://v1/<host>:<port>?pub=...&priv=...` provisioning URI generated by
         * `veiltls-server qr` into a validated VeilTLS VpnProfile.
         * Supports both RFC 3986 percent-encoded IPv6 brackets (`%5B...%5D`) and literal `[...]`.
         */
        fun parseVeilTlsUri(rawUri: String): VpnProfile {
            val trimmed = rawUri.trim()
            require(trimmed.length <= 4096) { "VeilTLS URI exceeds maximum allowed size" }
            require(!trimmed.contains("#")) { "Unexpected fragment in VeilTLS URI" }

            val schemeSep = trimmed.indexOf("://")
            require(schemeSep > 0) { "Malformed VeilTLS URI" }
            val scheme = trimmed.substring(0, schemeSep)
            require(scheme.equals("veiltls", ignoreCase = true)) {
                "Expected veiltls:// scheme"
            }

            val afterScheme = trimmed.substring(schemeSep + 3)
            val queryIdx = afterScheme.indexOf('?')
            require(queryIdx > 0) { "Missing query parameters in VeilTLS URI" }

            val authorityAndPath = afterScheme.substring(0, queryIdx)
            val rawQuery = afterScheme.substring(queryIdx + 1)

            val slashIdx = authorityAndPath.indexOf('/')
            require(slashIdx > 0) { "Missing host path in VeilTLS URI" }
            val versionSegment = authorityAndPath.substring(0, slashIdx)
            require(versionSegment.equals("v1", ignoreCase = true)) {
                "Unsupported VeilTLS URI version: $versionSegment"
            }

            val hostPortRaw = decodePercentPath(authorityAndPath.substring(slashIdx + 1)).trim()
            require(hostPortRaw.isNotEmpty() && !hostPortRaw.contains("/")) {
                "Invalid server host path in VeilTLS URI"
            }
            val (host, port) = parseHostAndPort(hostPortRaw)
            require(host.isNotEmpty() && host.none { it <= ' ' || it.code == 127 } && host.none { it in "/@?#[]" }) {
                "Invalid server host"
            }
            require(port in 1..65535) { "Invalid server port: $port" }

            val params = parseQueryParams(rawQuery)
            val serverPub = params["pub"].orEmpty().trim()
            val clientPriv = params["priv"].orEmpty().trim()
            val psk = params["psk"].orEmpty().trim()
            val sni = params["sni"].orEmpty().trim()
            val pin = params["pin"].orEmpty().trim()
            val path = params["path"].orEmpty().trim().ifEmpty { "/api/v1/sync" }
            val tokenHeader = params["th"].orEmpty().trim().ifEmpty { "X-Veil-Token" }
            val responseHeader = params["rh"].orEmpty().trim().ifEmpty { "X-Veil-Session" }
            val maxPadStr = params["pad"].orEmpty().trim()
            val maxPad = if (maxPadStr.isEmpty()) 48 else {
                maxPadStr.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid padding value")
            }
            val name = params["name"].orEmpty().trim().take(64).ifEmpty { "HTTPS/443 ($host)" }

            require(serverPub.isNotEmpty()) { "Missing server public key (pub)" }
            require(clientPriv.isNotEmpty()) { "Missing client private key (priv)" }

            val serverPubBytes = VeilTlsCrypto.parseKey(serverPub)
            require(serverPubBytes.any { it != 0.toByte() }) { "Server public key cannot be all zeros" }

            val clientPrivBytes = VeilTlsCrypto.parseKey(clientPriv)
            try {
                VeilTlsCrypto.publicKeyFromPrivate(clientPrivBytes)
            } finally {
                clientPrivBytes.fill(0)
            }

            if (psk.isNotEmpty()) {
                val pskBytes = VeilTlsCrypto.parseKey(psk)
                try {
                    require(pskBytes.any { it != 0.toByte() }) { "Preshared key cannot be all zeros" }
                } finally {
                    pskBytes.fill(0)
                }
            }

            require(sni.none { it <= ' ' || it.code == 127 }) { "Invalid SNI hostname" }
            require(VeilTlsClient.isValidSpkiPin(pin)) { "Invalid TLS SPKI pin" }
            require(path.startsWith("/") && path.none { it <= ' ' || it.code == 127 }) {
                "Invalid HTTPS upgrade path"
            }
            require(HEADER_NAME_REGEX.matches(tokenHeader)) { "Invalid token header name" }
            require(HEADER_NAME_REGEX.matches(responseHeader)) { "Invalid response header name" }
            require(maxPad in 0..VeilTlsCrypto.MAX_PADDING_LEN) {
                "Invalid padding range (0..${VeilTlsCrypto.MAX_PADDING_LEN})"
            }

            return VpnProfile(
                name = name,
                type = VpnType.VEIL_TLS,
                veilTls = VeilTlsConfig(
                    serverHost = host,
                    serverPort = port,
                    sniHost = sni,
                    upgradePath = path,
                    tokenHeader = tokenHeader,
                    responseHeader = responseHeader,
                    serverPublicKey = serverPub,
                    clientPrivateKey = clientPriv,
                    presharedKey = psk,
                    spkiPin = pin,
                    maxPadding = maxPad
                ),
                routing = RoutingConfig(
                    appRoutingMode = AppRoutingMode.ALL_APPS,
                    includedCidrs = listOf("0.0.0.0/0"),
                    excludedCidrs = emptyList(),
                    dnsRoutingMode = DnsRoutingMode.VPN_SERVER
                )
            )
        }

        private fun parseHostAndPort(hostPort: String): Pair<String, Int> {
            return if (hostPort.startsWith("[")) {
                val closeIdx = hostPort.indexOf(']')
                require(closeIdx > 1) { "Invalid IPv6 host literal" }
                val host = hostPort.substring(1, closeIdx)
                require(host.contains(':')) { "Bracketed host must be an IPv6 literal" }
                val rest = hostPort.substring(closeIdx + 1)
                val port = when {
                    rest.isEmpty() -> 443
                    rest.startsWith(":") -> rest.substring(1).toIntOrNull()
                        ?: throw IllegalArgumentException("Invalid port")
                    else -> throw IllegalArgumentException("Invalid host:port syntax")
                }
                host to port
            } else {
                val colon = hostPort.lastIndexOf(':')
                require(colon != 0) { "Missing server host before port" }
                if (colon > 0) {
                    val host = hostPort.substring(0, colon)
                    require(!host.contains(':')) { "IPv6 addresses must be enclosed in [brackets]" }
                    val port = hostPort.substring(colon + 1).toIntOrNull()
                        ?: throw IllegalArgumentException("Invalid port")
                    host to port
                } else {
                    hostPort to 443
                }
            }
        }

        private fun decodePercentPath(raw: String): String {
            val out = StringBuilder(raw.length)
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                if (c == '%' && i + 2 < raw.length) {
                    val hex = raw.substring(i + 1, i + 3).toIntOrNull(16)
                        ?: throw IllegalArgumentException("Invalid percent-encoding in host path")
                    out.append(hex.toChar())
                    i += 3
                } else {
                    out.append(c)
                    i++
                }
            }
            return out.toString()
        }

        private fun parseQueryParams(rawQuery: String): Map<String, String> {
            if (rawQuery.isEmpty()) return emptyMap()
            val out = mutableMapOf<String, String>()
            for (pair in rawQuery.split("&")) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val k = URLDecoder.decode(pair.substring(0, eq), Charsets.UTF_8.name())
                val v = URLDecoder.decode(pair.substring(eq + 1), Charsets.UTF_8.name())
                out[k] = v
            }
            return out
        }

        /**
         * Parses and validates a standard WireGuard `.conf` INI configuration into a VpnProfile.
         */
        fun parseWireGuardConf(name: String, confText: String): VpnProfile {
            require(confText.length <= 8192) { "WireGuard configuration exceeds maximum allowed size (8 KB)" }
            var section = ""
            var peerCount = 0
            var privKey = ""
            var addresses = ""
            var dns = ""
            var mtu = 1420
            var pubKey = ""
            var psk = ""
            var endpoint = ""
            val allowedIps = mutableListOf<String>()
            var keepalive = 25

            for (rawLine in confText.lines()) {
                val line = rawLine.substringBefore("#").trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length - 1).trim().lowercase()
                    if (section == "peer") {
                        peerCount++
                    }
                    continue
                }
                val eq = line.indexOf('=')
                if (eq <= 0) continue
                val key = line.substring(0, eq).trim().lowercase()
                val value = line.substring(eq + 1).trim()
                when (section) {
                    "interface" -> when (key) {
                        "privatekey" -> privKey = value
                        "address" -> addresses = if (addresses.isEmpty()) value else "$addresses, $value"
                        "dns" -> dns = if (dns.isEmpty()) value else "$dns, $value"
                        "mtu" -> value.toIntOrNull()?.let { mtu = it }
                    }
                    "peer" -> if (peerCount == 1) {
                        when (key) {
                            "publickey" -> pubKey = value
                            "presharedkey" -> psk = value
                            "endpoint" -> endpoint = value
                            "allowedips" -> allowedIps.addAll(value.split(",").map { it.trim() }.filter { it.isNotEmpty() })
                            "persistentkeepalive" -> value.toIntOrNull()?.let { keepalive = it }
                        }
                    }
                }
            }

            require(privKey.isNotBlank()) { "Missing Interface.PrivateKey in WireGuard config" }
            require(addresses.isNotBlank()) { "Missing Interface.Address in WireGuard config" }
            require(pubKey.isNotBlank()) { "Missing Peer.PublicKey in WireGuard config" }
            require(endpoint.isNotBlank()) { "Missing Peer.Endpoint in WireGuard config" }

            // Strictly validate cryptographic keys (rejecting all-zero keys) and zero decoded buffers
            val privBytes = VeilTlsCrypto.parseKey(privKey)
            try {
                VeilTlsCrypto.publicKeyFromPrivate(privBytes)
            } finally {
                privBytes.fill(0)
            }
            val pubBytes = VeilTlsCrypto.parseKey(pubKey)
            require(pubBytes.any { it != 0.toByte() }) { "Peer.PublicKey cannot be all zeros" }
            if (psk.isNotBlank()) {
                val pskBytes = VeilTlsCrypto.parseKey(psk)
                try {
                    require(pskBytes.any { it != 0.toByte() }) { "Peer.PresharedKey cannot be all zeros" }
                } finally {
                    pskBytes.fill(0)
                }
            }
            addresses.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { InetNetwork.parse(it) }
            InetEndpoint.parse(endpoint)

            val ipv4Allowed = allowedIps
                .filter { !it.contains(":") }
                .map { token ->
                    IPv4Cidr.parse(token)?.toString()
                        ?: throw IllegalArgumentException("Invalid IPv4 AllowedIPs entry: $token")
                }
                .ifEmpty { listOf("0.0.0.0/0") }

            val dnsList = dns.split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() && IPv4Cidr.parseIPv4(it) != null }

            return VpnProfile(
                name = name.ifBlank { "Imported WireGuard" },
                type = VpnType.WIREGUARD,
                wireGuard = WireGuardConfig(
                    privateKey = privKey,
                    addresses = addresses,
                    dns = dnsList.joinToString(", ").ifEmpty { "1.1.1.1" },
                    mtu = mtu.coerceIn(576, 1500),
                    peerPublicKey = pubKey,
                    presharedKey = psk,
                    endpoint = endpoint,
                    persistentKeepalive = keepalive.coerceIn(0, 65535)
                ),
                routing = RoutingConfig(
                    appRoutingMode = AppRoutingMode.ALL_APPS,
                    includedCidrs = ipv4Allowed,
                    excludedCidrs = emptyList(),
                    dnsRoutingMode = if (dnsList.isNotEmpty()) DnsRoutingMode.VPN_SERVER else DnsRoutingMode.BYPASS_VPN,
                    customDnsServers = dnsList.ifEmpty { listOf("1.1.1.1", "9.9.9.9") }
                )
            )
        }
    }
}
