package com.veilvpn.android.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.model.WireGuardConfig
import com.veilvpn.android.routing.IPv4Cidr
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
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
