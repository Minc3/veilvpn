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
import com.veilvpn.android.routing.CidrCalculator
import com.veilvpn.android.routing.IPv4Cidr
import com.veilvpn.android.vpn.VeilTlsClient
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores VPN profiles (containing WireGuard and VeilTLS private keys) encrypted at rest
 * using an Android Keystore hardware-backed (StrongBox when available, TEE fallback) AES-256-GCM key.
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
            backupUnreadableStoreLocked()
            loadFailed = false
        }
        val sanitizedSwitchId = profile.routing.autoSwitchProfileId?.takeIf { targetId ->
            targetId != profile.id && _profiles.value.any { it.id == targetId }
        }
        val sanitized = if (sanitizedSwitchId != profile.routing.autoSwitchProfileId) {
            profile.copy(routing = profile.routing.copy(autoSwitchProfileId = sanitizedSwitchId))
        } else {
            profile
        }
        val list = _profiles.value.map { existing ->
            if (sanitized.isDefault && existing.id != sanitized.id && existing.isDefault) {
                existing.copy(isDefault = false)
            } else {
                existing
            }
        }.toMutableList()
        val idx = list.indexOfFirst { it.id == sanitized.id }
        if (idx >= 0) {
            list[idx] = sanitized
        } else {
            list.add(sanitized)
        }
        saveToDisk(list)
        _profiles.value = list
        _storageError.value = null
    }.onFailure { err ->
        _storageError.value = "Failed to save encrypted profile store: ${err.message}"
    }

    @Synchronized
    fun upsertAll(imported: List<VpnProfile>): Result<Unit> = runCatching {
        if (imported.isEmpty()) return@runCatching
        if (loadFailed && storeFile.exists()) {
            backupUnreadableStoreLocked()
            loadFailed = false
        }
        var seenIncomingDefault = false
        val normalizedIncoming = imported.map { p ->
            if (p.isDefault) {
                if (seenIncomingDefault) {
                    p.copy(isDefault = false)
                } else {
                    seenIncomingDefault = true
                    p
                }
            } else {
                p
            }
        }.let { list ->
            if (_profiles.value.isEmpty() && !seenIncomingDefault && list.isNotEmpty()) {
                seenIncomingDefault = true
                listOf(list.first().copy(isDefault = true)) + list.drop(1)
            } else {
                list
            }
        }

        val baseList = _profiles.value.map { existing ->
            if (seenIncomingDefault && existing.isDefault) existing.copy(isDefault = false) else existing
        }.toMutableList()

        val allIds = (baseList.map { it.id } + normalizedIncoming.map { it.id }).toSet()
        for (raw in normalizedIncoming) {
            val validSwitch = raw.routing.autoSwitchProfileId?.takeIf { it != raw.id && it in allIds }
            val sanitized = if (validSwitch != raw.routing.autoSwitchProfileId) {
                raw.copy(routing = raw.routing.copy(autoSwitchProfileId = validSwitch))
            } else {
                raw
            }
            val idx = baseList.indexOfFirst { it.id == sanitized.id }
            if (idx >= 0) {
                baseList[idx] = sanitized
            } else {
                baseList.add(sanitized)
            }
        }
        saveToDisk(baseList)
        _profiles.value = baseList
        _storageError.value = null
    }.onFailure { err ->
        _storageError.value = "Failed to save encrypted profile store: ${err.message}"
    }

    private fun backupUnreadableStoreLocked() {
        val backup = File(storeFile.parentFile, "veilvpn_profiles.enc.bak.${System.currentTimeMillis()}")
        runCatching {
            backup.createNewFile()
            enforceOwnerOnlyMode(backup)
            storeFile.inputStream().use { input ->
                backup.outputStream().use { output ->
                    input.copyTo(output)
                    output.fd.sync()
                }
            }
            enforceOwnerOnlyMode(backup)
        }
    }

    @Synchronized
    fun setDefault(profileId: String): Result<Unit> = runCatching {
        if (_profiles.value.none { it.id == profileId }) return@runCatching
        val list = _profiles.value.map { it.copy(isDefault = (it.id == profileId)) }
        saveToDisk(list)
        _profiles.value = list
        _storageError.value = null
    }.onFailure { err ->
        _storageError.value = "Failed to update default profile: ${err.message}"
    }

    @Synchronized
    fun delete(profileId: String): Result<Unit> = runCatching {
        val list = _profiles.value
            .filterNot { it.id == profileId }
            .map { p ->
                if (p.routing.autoSwitchProfileId == profileId) {
                    p.copy(routing = p.routing.copy(autoSwitchProfileId = null))
                } else {
                    p
                }
            }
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

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        fun buildSpec(strongBox: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .apply {
                    if (strongBox) setIsStrongBoxBacked(true)
                }
                .build()

        return try {
            kg.init(buildSpec(strongBox = true))
            kg.generateKey()
        } catch (_: Exception) {
            kg.init(buildSpec(strongBox = false))
            kg.generateKey()
        }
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
            var migratedFromLegacy = false
            val plaintext = try {
                val cipher = Cipher.getInstance(CIPHER_TRANSFORM)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                cipher.updateAAD(STORAGE_AAD)
                cipher.doFinal(ct)
            } catch (_: AEADBadTagException) {
                // Backward-compatible read for pre-AAD encrypted stores; immediately re-encrypted with AAD below.
                migratedFromLegacy = true
                val legacy = Cipher.getInstance(CIPHER_TRANSFORM)
                legacy.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                legacy.doFinal(ct)
            }
            val text = try {
                String(plaintext, Charsets.UTF_8)
            } finally {
                plaintext.fill(0)
            }
            val decoded = json.decodeFromString<List<VpnProfile>>(text)
            if (migratedFromLegacy) {
                runCatching { saveToDisk(decoded) }
            }
            loadFailed = false
            _storageError.value = null
            decoded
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
        private const val MAX_QR_QUERY_PARAMS = 32
        private const val MAX_WG_ALLOWED_IPS = 128
        private const val MAX_WG_ADDRESSES = 16
        private val STORAGE_AAD = "veilvpn_profiles_v1".toByteArray(Charsets.UTF_8)
        private val HEADER_NAME_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")

        /**
         * Validates and normalizes a user-visible profile name (1..64 chars, no control or BiDi override chars).
         */
        fun sanitizeDisplayName(raw: String, fallback: String = "VPN Profile"): String {
            require(raw.none { isUnsafeControlOrBidi(it) }) {
                "Profile name cannot contain control or directional override characters"
            }
            val trimmed = raw.trim().take(64)
            return trimmed.ifEmpty { fallback.take(64) }
        }

        private fun isUnsafeControlOrBidi(c: Char): Boolean {
            if (c < ' ' || c.code == 0x7F || c.code in 0x80..0x9F) return true
            return c == '\u200E' || c == '\u200F' ||
                c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069'
        }

        private fun isStrictPrintableAscii(s: String): Boolean =
            s.isNotEmpty() && s.all { it.code in 0x21..0x7E }

        /**
         * Unified QR payload parser: dispatches `veiltls://` URIs to VeilTLS (HTTPS/443)
         * and standard `[Interface]`/`[Peer]` configs to WireGuard.
         */
        fun parseQrPayload(rawQr: String): VpnProfile {
            require(rawQr.length <= 4096) { "QR payload exceeds 4 KB limit" }
            val trimmed = rawQr.trim()
            require(trimmed.isNotEmpty()) { "QR payload is empty" }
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
            require(rawUri.length <= 4096) { "VeilTLS URI exceeds maximum allowed size" }
            require(rawUri.none { it.code < 0x20 || it.code == 0x7F }) {
                "VeilTLS URI contains control characters"
            }
            val trimmed = rawUri.trim()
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
                "Unsupported VeilTLS URI version"
            }

            val hostPortDecoded = decodePercentStrict(authorityAndPath.substring(slashIdx + 1), plusAsSpace = false)
            require(isStrictPrintableAscii(hostPortDecoded) && !hostPortDecoded.contains("/")) {
                "Invalid server host path in VeilTLS URI"
            }
            val (host, port) = parseHostAndPort(hostPortDecoded)
            require(isStrictPrintableAscii(host) && host.none { it in "/@?#[]" }) {
                "Invalid server host"
            }
            require(port in 1..65535) { "Invalid server port" }

            val params = parseQueryParamsStrict(rawQuery)
            val serverPub = params["pub"].orEmpty()
            val clientPriv = params["priv"].orEmpty()
            val psk = params["psk"].orEmpty()
            val sni = params["sni"].orEmpty()
            val pin = params["pin"].orEmpty()
            val path = params["path"].orEmpty().ifEmpty { "/api/v1/sync" }
            val tokenHeader = params["th"].orEmpty().ifEmpty { "X-Veil-Token" }
            val responseHeader = params["rh"].orEmpty().ifEmpty { "X-Veil-Session" }
            val maxPadStr = params["pad"].orEmpty()
            val maxPad = if (maxPadStr.isEmpty()) 48 else {
                maxPadStr.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid padding value")
            }
            val rawName = params["name"].orEmpty()
            val name = sanitizeDisplayName(rawName, fallback = "HTTPS/443 ($host)")

            require(serverPub.isNotEmpty() && isStrictPrintableAscii(serverPub)) { "Missing or invalid server public key" }
            require(clientPriv.isNotEmpty() && isStrictPrintableAscii(clientPriv)) { "Missing or invalid client private key" }

            val serverPubBytes = VeilTlsCrypto.parseKey(serverPub)
            require(serverPubBytes.any { it != 0.toByte() }) { "Server public key cannot be all zeros" }

            val clientPrivBytes = VeilTlsCrypto.parseKey(clientPriv)
            try {
                VeilTlsCrypto.publicKeyFromPrivate(clientPrivBytes)
            } finally {
                clientPrivBytes.fill(0)
            }

            if (psk.isNotEmpty()) {
                require(isStrictPrintableAscii(psk)) { "Invalid preshared key encoding" }
                val pskBytes = VeilTlsCrypto.parseKey(psk)
                try {
                    require(pskBytes.any { it != 0.toByte() }) { "Preshared key cannot be all zeros" }
                } finally {
                    pskBytes.fill(0)
                }
            }

            if (sni.isNotEmpty()) {
                require(isStrictPrintableAscii(sni) && sni.none { it in "/@?#[]" }) {
                    "Invalid SNI hostname"
                }
            }
            require(VeilTlsClient.isValidSpkiPin(pin)) { "Invalid TLS SPKI pin" }
            require(path.startsWith("/") && isStrictPrintableAscii(path) && !path.contains('?') && !path.contains('#')) {
                "Invalid HTTPS upgrade path"
            }
            require(HEADER_NAME_REGEX.matches(tokenHeader)) { "Invalid token header name" }
            require(HEADER_NAME_REGEX.matches(responseHeader)) { "Invalid response header name" }
            require(maxPad in 0..VeilTlsCrypto.MAX_PADDING_LEN) {
                "Invalid padding range"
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
                require(isValidIPv6Literal(host)) { "Bracketed host must be a valid IPv6 literal" }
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

        private fun isValidIPv6Literal(host: String): Boolean {
            if (!host.contains(':') || !host.all { it in "0123456789abcdefABCDEF:." }) return false
            return runCatching { InetAddress.getByName("[$host]") is Inet6Address }.getOrDefault(false)
        }

        private fun parseQueryParamsStrict(rawQuery: String): Map<String, String> {
            if (rawQuery.isEmpty()) return emptyMap()
            val pairs = rawQuery.split("&")
            require(pairs.size <= MAX_QR_QUERY_PARAMS) { "Too many query parameters" }
            val out = LinkedHashMap<String, String>(pairs.size)
            for (pair in pairs) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                require(eq > 0) { "Malformed query parameter" }
                val k = decodePercentStrict(pair.substring(0, eq), plusAsSpace = true)
                val v = decodePercentStrict(pair.substring(eq + 1), plusAsSpace = true)
                require(!out.containsKey(k)) { "Duplicate query parameter rejected" }
                out[k] = v
            }
            return out
        }

        /**
         * Strict RFC 3986 byte-level percent decoder:
         * - Accepts only ASCII hex pairs [0-9A-Fa-f]{2} (rejects signed hex like %-1 or truncated %)
         * - Rejects NUL bytes (%00)
         * - Validates UTF-8 strictly with CodingErrorAction.REPORT
         */
        private fun decodePercentStrict(raw: String, plusAsSpace: Boolean): String {
            val bytes = ByteArrayOutputStream(raw.length)
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                when {
                    c == '%' -> {
                        require(i + 2 < raw.length) { "Truncated percent-encoding" }
                        val hi = hexNibble(raw[i + 1])
                        val lo = hexNibble(raw[i + 2])
                        require(hi >= 0 && lo >= 0) { "Invalid hex escape in URI" }
                        val b = (hi shl 4) or lo
                        require(b != 0) { "NUL byte rejected in URI" }
                        bytes.write(b)
                        i += 3
                    }
                    c == '+' && plusAsSpace -> {
                        bytes.write(' '.code)
                        i++
                    }
                    else -> {
                        require(c.code != 0) { "NUL character rejected in URI" }
                        when {
                            Character.isHighSurrogate(c) -> {
                                require(i + 1 < raw.length && Character.isLowSurrogate(raw[i + 1])) {
                                    "Invalid UTF-16 surrogate in URI"
                                }
                                bytes.write(raw.substring(i, i + 2).toByteArray(Charsets.UTF_8))
                                i += 2
                            }
                            Character.isLowSurrogate(c) -> {
                                throw IllegalArgumentException("Invalid UTF-16 surrogate in URI")
                            }
                            else -> {
                                bytes.write(c.toString().toByteArray(Charsets.UTF_8))
                                i++
                            }
                        }
                    }
                }
            }
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            return try {
                decoder.decode(ByteBuffer.wrap(bytes.toByteArray())).toString()
            } catch (_: Exception) {
                throw IllegalArgumentException("Invalid UTF-8 sequence in URI")
            }
        }

        private fun hexNibble(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> 10 + (c - 'a')
            in 'A'..'F' -> 10 + (c - 'A')
            else -> -1
        }

        /**
         * Parses and validates a standard WireGuard `.conf` INI configuration into a VpnProfile.
         */
        fun parseWireGuardConf(name: String, confText: String): VpnProfile {
            require(confText.length <= 8192) { "WireGuard configuration exceeds maximum allowed size (8 KB)" }
            val cleanName = sanitizeDisplayName(name, fallback = "Imported WireGuard")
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
                            "allowedips" -> {
                                val tokens = value.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                                require(allowedIps.size + tokens.size <= MAX_WG_ALLOWED_IPS) {
                                    "Too many AllowedIPs entries (max $MAX_WG_ALLOWED_IPS)"
                                }
                                allowedIps.addAll(tokens)
                            }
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
            val addrTokens = addresses.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            require(addrTokens.size in 1..MAX_WG_ADDRESSES) { "Invalid number of Interface.Address entries" }
            addrTokens.forEach { InetNetwork.parse(it) }
            InetEndpoint.parse(endpoint)

            val parsedIpv4Allowed = allowedIps
                .filter { !it.contains(":") }
                .map { token ->
                    IPv4Cidr.parse(token)
                        ?: throw IllegalArgumentException("Invalid IPv4 AllowedIPs entry")
                }
            val coalescedAllowed = CidrCalculator.coalesce(parsedIpv4Allowed)
            val isFullTunnel = coalescedAllowed.isEmpty() || coalescedAllowed.any { it.prefixLength == 0 }
            val ipv4Allowed = parsedIpv4Allowed
                .map { it.toString() }
                .ifEmpty { listOf("0.0.0.0/0") }

            val dnsList = dns.split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() && IPv4Cidr.parseIPv4(it) != null }

            // Full-tunnel configs fail closed to VPN_SERVER (with 1.1.1.1 fallback) so DNS never leaks.
            // Split-tunnel configs (e.g. AllowedIPs = 10.0.0.0/8) that omit DNS keep BYPASS_VPN so
            // public internet DNS continues using the phone's default Wi-Fi/cellular path.
            val dnsRoutingMode: DnsRoutingMode
            val effectiveDns: List<String>
            if (!isFullTunnel && dnsList.isEmpty()) {
                dnsRoutingMode = DnsRoutingMode.BYPASS_VPN
                effectiveDns = emptyList()
            } else {
                dnsRoutingMode = DnsRoutingMode.VPN_SERVER
                effectiveDns = dnsList.ifEmpty { listOf("1.1.1.1") }
            }

            return VpnProfile(
                name = cleanName,
                type = VpnType.WIREGUARD,
                wireGuard = WireGuardConfig(
                    privateKey = privKey,
                    addresses = addresses,
                    dns = effectiveDns.joinToString(", "),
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
                    dnsRoutingMode = dnsRoutingMode,
                    customDnsServers = dnsList.ifEmpty { listOf("1.1.1.1", "9.9.9.9") }
                )
            )
        }
    }
}
