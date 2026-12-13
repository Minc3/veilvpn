package com.veilvpn.android.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64

/**
 * VeilTLS v1 cryptographic implementation — byte-for-byte compatible with the Go server
 * (`server/internal/crypto`). Uses X25519, HKDF-SHA256, HMAC-SHA256, and ChaCha20-Poly1305.
 */
object VeilTlsCrypto {
    const val PROTOCOL_VERSION: Byte = 0x01
    const val KEY_SIZE = 32
    const val NONCE_SIZE = 16
    const val AEAD_TAG_BITS = 128
    const val AEAD_OVERHEAD = 16
    const val INIT_PLAINTEXT_SIZE = KEY_SIZE + 8 + NONCE_SIZE // 56
    const val INIT_CIPHERTEXT_SIZE = INIT_PLAINTEXT_SIZE + AEAD_OVERHEAD // 72
    const val AUTH_MAC_SIZE = 32
    const val CLIENT_TOKEN_RAW_SIZE = 1 + KEY_SIZE + INIT_CIPHERTEXT_SIZE + AUTH_MAC_SIZE // 137

    const val RESP_PLAINTEXT_SIZE = 4 + 1 + 2 + 4 // 11
    const val RESP_CIPHERTEXT_SIZE = RESP_PLAINTEXT_SIZE + AEAD_OVERHEAD // 27
    const val SERVER_TOKEN_RAW_SIZE = KEY_SIZE + RESP_CIPHERTEXT_SIZE // 59

    const val FRAME_DATA: Byte = 0x01
    const val FRAME_PING: Byte = 0x02
    const val FRAME_PONG: Byte = 0x03
    const val FRAME_CLOSE: Byte = 0x04

    const val MIN_CIPHERTEXT_LEN = 2 + AEAD_OVERHEAD // 18
    const val MAX_CIPHERTEXT_LEN = 16384
    const val MAX_PADDING_LEN = 64
    const val MAX_PAYLOAD_LEN = MAX_CIPHERTEXT_LEN - MIN_CIPHERTEXT_LEN - MAX_PADDING_LEN
    const val MAX_FRAME_COUNTER = 1L shl 62

    private val INFO_INIT_ENC = "veiltls-v1-init-enc".toByteArray(Charsets.UTF_8)
    private val AAD_INIT_PREFIX = "veiltls-v1-init".toByteArray(Charsets.UTF_8)
    private val INFO_CLIENT_AUTH = "veiltls-v1-client-auth".toByteArray(Charsets.UTF_8)
    private val INFO_SESSION = "veiltls-v1-session".toByteArray(Charsets.UTF_8)
    private val AAD_RESP_PREFIX = "veiltls-v1-resp".toByteArray(Charsets.UTF_8)

    private val secureRandom = SecureRandom()

    data class KeyPairBytes(val privateKey: ByteArray, val publicKey: ByteArray) {
        fun privateKeyBase64(): String = Base64.getEncoder().encodeToString(privateKey)
        fun publicKeyBase64(): String = Base64.getEncoder().encodeToString(publicKey)
        fun zero() {
            privateKey.fill(0)
        }
    }

    data class AssignedTunnelConfig(
        val clientIp: String,
        val prefixLen: Int,
        val mtu: Int,
        val dnsIp: String
    )

    data class SessionKeys(
        val c2sKey: ByteArray,
        val s2cKey: ByteArray
    ) {
        fun zero() {
            c2sKey.fill(0)
            s2cKey.fill(0)
        }
    }

    class ClientHandshakeState internal constructor(
        private val clientPub: ByteArray,
        private val psk: ByteArray,
        private val ephemPriv: ByteArray,
        private val ephemPub: ByteArray,
        private val nonce: ByteArray,
        private val certHash: ByteArray,
        private val ssES: ByteArray,
        private val ssSS: ByteArray
    ) {
        fun complete(respTokenB64: String): Pair<SessionKeys, AssignedTunnelConfig> {
            val raw = try {
                Base64.getUrlDecoder().decode(respTokenB64.trim())
            } catch (e: IllegalArgumentException) {
                throw SecurityException("Invalid VeilTLS response token encoding", e)
            }
            if (raw.size != SERVER_TOKEN_RAW_SIZE) {
                throw SecurityException("Invalid VeilTLS response token length: ${raw.size}")
            }
            val ephemServerPub = raw.copyOfRange(0, KEY_SIZE)
            val cfgCt = raw.copyOfRange(KEY_SIZE, SERVER_TOKEN_RAW_SIZE)

            val ssEE = x25519(ephemPriv, ephemServerPub)
            val km = try {
                deriveSessionMaterial(ssEE, ssES, ssSS, psk, nonce, ephemPub, ephemServerPub, certHash)
            } finally {
                ssEE.fill(0)
            }

            val c2s = km.copyOfRange(0, 32)
            val s2c = km.copyOfRange(32, 64)
            val confirmKey = km.copyOfRange(64, 96)
            km.fill(0)

            val aad = concat(AAD_RESP_PREFIX, ephemPub, ephemServerPub, clientPub, certHash)
            val cfgPt = try {
                chacha20Poly1305Open(confirmKey, ByteArray(12), cfgCt, aad)
            } catch (e: Exception) {
                c2s.fill(0)
                s2c.fill(0)
                confirmKey.fill(0)
                throw SecurityException("Server handshake authentication failed", e)
            }
            confirmKey.fill(0)

            if (cfgPt.size != RESP_PLAINTEXT_SIZE) {
                c2s.fill(0)
                s2c.fill(0)
                throw SecurityException("Invalid server config length")
            }

            val clientIp = "${cfgPt[0].toInt() and 0xFF}.${cfgPt[1].toInt() and 0xFF}.${cfgPt[2].toInt() and 0xFF}.${cfgPt[3].toInt() and 0xFF}"
            val prefixLen = cfgPt[4].toInt() and 0xFF
            val mtu = ((cfgPt[5].toInt() and 0xFF) shl 8) or (cfgPt[6].toInt() and 0xFF)
            val dnsIp = "${cfgPt[7].toInt() and 0xFF}.${cfgPt[8].toInt() and 0xFF}.${cfgPt[9].toInt() and 0xFF}.${cfgPt[10].toInt() and 0xFF}"

            return SessionKeys(c2s, s2c) to AssignedTunnelConfig(clientIp, prefixLen, mtu, dnsIp)
        }

        fun zero() {
            psk.fill(0)
            ephemPriv.fill(0)
            ssES.fill(0)
            ssSS.fill(0)
        }
    }

    fun generateKeyPair(): KeyPairBytes {
        val priv = ByteArray(KEY_SIZE)
        X25519.generatePrivateKey(secureRandom, priv)
        val pub = ByteArray(KEY_SIZE)
        X25519.generatePublicKey(priv, 0, pub, 0)
        return KeyPairBytes(priv, pub)
    }

    fun generatePresharedKeyBase64(): String {
        val psk = ByteArray(KEY_SIZE)
        secureRandom.nextBytes(psk)
        return Base64.getEncoder().encodeToString(psk)
    }

    fun parseKey(base64Str: String): ByteArray {
        val trimmed = base64Str.trim()
        require(trimmed.isNotEmpty()) { "Key cannot be empty" }
        val raw = Base64.getDecoder().decode(trimmed)
        require(raw.size == KEY_SIZE) { "Key must be 32 bytes (got ${raw.size})" }
        return raw
    }

    fun publicKeyFromPrivate(priv: ByteArray): ByteArray {
        require(priv.size == KEY_SIZE && !isAllZero(priv)) { "Invalid X25519 private key" }
        val pub = ByteArray(KEY_SIZE)
        X25519.generatePublicKey(priv, 0, pub, 0)
        return pub
    }

    fun x25519(priv: ByteArray, peerPub: ByteArray): ByteArray {
        require(priv.size == KEY_SIZE && peerPub.size == KEY_SIZE) { "Invalid X25519 key size" }
        require(!isAllZero(priv) && !isAllZero(peerPub)) { "Weak all-zero X25519 key rejected" }
        val out = ByteArray(KEY_SIZE)
        X25519.scalarMult(priv, 0, peerPub, 0, out, 0)
        if (isAllZero(out)) {
            throw SecurityException("Weak X25519 shared secret rejected")
        }
        return out
    }

    fun buildClientToken(
        clientPriv: ByteArray,
        serverPub: ByteArray,
        psk: ByteArray,
        certHash: ByteArray,
        unixSec: Long = System.currentTimeMillis() / 1000L
    ): Pair<String, ClientHandshakeState> {
        val ephem = generateKeyPair()
        val nonce = ByteArray(NONCE_SIZE)
        secureRandom.nextBytes(nonce)
        return try {
            buildClientTokenDeterministic(
                clientPriv = clientPriv,
                serverPub = serverPub,
                psk = psk,
                certHash = certHash,
                ephemPriv = ephem.privateKey,
                ephemPub = ephem.publicKey,
                nonce = nonce,
                unixSec = unixSec
            )
        } finally {
            ephem.zero()
        }
    }

    internal fun buildClientTokenDeterministic(
        clientPriv: ByteArray,
        serverPub: ByteArray,
        psk: ByteArray,
        certHash: ByteArray,
        ephemPriv: ByteArray,
        ephemPub: ByteArray,
        nonce: ByteArray,
        unixSec: Long
    ): Pair<String, ClientHandshakeState> {
        require(certHash.size == 32) { "certHash must be 32 bytes" }
        require(nonce.size == NONCE_SIZE) { "nonce must be 16 bytes" }
        val psk32 = if (psk.isEmpty()) ByteArray(KEY_SIZE) else psk.copyOf(KEY_SIZE)

        val clientPub = publicKeyFromPrivate(clientPriv)
        val ssES = x25519(ephemPriv, serverPub)
        val ssSS = try {
            x25519(clientPriv, serverPub)
        } catch (e: Exception) {
            ssES.fill(0)
            psk32.fill(0)
            throw e
        }

        val ct: ByteArray
        val authMac: ByteArray
        try {
            val encKey = hkdfSha256(
                ikm = ssES,
                salt = concat(serverPub, certHash),
                info = concat(INFO_INIT_ENC, ephemPub),
                len = 32
            )
            val pt = ByteBuffer.allocate(INIT_PLAINTEXT_SIZE)
                .put(clientPub)
                .putLong(unixSec)
                .put(nonce)
                .array()
            val aad = concat(AAD_INIT_PREFIX, ephemPub, serverPub, certHash)
            ct = try {
                chacha20Poly1305Seal(encKey, ByteArray(12), pt, aad)
            } finally {
                encKey.fill(0)
                pt.fill(0)
            }

            val authIkm = concat(ssES, ssSS, psk32)
            val authKey = try {
                hkdfSha256(
                    ikm = authIkm,
                    salt = concat(nonce, serverPub, certHash),
                    info = INFO_CLIENT_AUTH,
                    len = 32
                )
            } finally {
                authIkm.fill(0)
            }
            val tsBytes = ByteBuffer.allocate(8).putLong(unixSec).array()
            val authData = concat(byteArrayOf(PROTOCOL_VERSION), ephemPub, clientPub, tsBytes, nonce, certHash)
            authMac = try {
                hmacSha256(authKey, authData)
            } finally {
                authKey.fill(0)
            }
        } catch (e: Exception) {
            ssES.fill(0)
            ssSS.fill(0)
            psk32.fill(0)
            throw e
        }

        val raw = ByteArray(CLIENT_TOKEN_RAW_SIZE)
        raw[0] = PROTOCOL_VERSION
        System.arraycopy(ephemPub, 0, raw, 1, KEY_SIZE)
        System.arraycopy(ct, 0, raw, 1 + KEY_SIZE, INIT_CIPHERTEXT_SIZE)
        System.arraycopy(authMac, 0, raw, 1 + KEY_SIZE + INIT_CIPHERTEXT_SIZE, AUTH_MAC_SIZE)

        val tokenB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        val state = ClientHandshakeState(
            clientPub = clientPub,
            psk = psk32,
            ephemPriv = ephemPriv.copyOf(),
            ephemPub = ephemPub.copyOf(),
            nonce = nonce.copyOf(),
            certHash = certHash.copyOf(),
            ssES = ssES,
            ssSS = ssSS
        )
        return tokenB64 to state
    }

    private fun deriveSessionMaterial(
        ssEE: ByteArray,
        ssES: ByteArray,
        ssSS: ByteArray,
        psk: ByteArray,
        nonce: ByteArray,
        ephemClientPub: ByteArray,
        ephemServerPub: ByteArray,
        certHash: ByteArray
    ): ByteArray {
        val ikm = concat(ssEE, ssES, ssSS, psk)
        val salt = concat(nonce, ephemClientPub, ephemServerPub, certHash)
        val out = hkdfSha256(ikm, salt, INFO_SESSION, 96)
        ikm.fill(0)
        return out
    }

    internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(len)
        hkdf.generateBytes(out, 0, len)
        return out
    }

    internal fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        val out = ByteArray(32)
        mac.doFinal(out, 0)
        return out
    }

    internal fun chacha20Poly1305Seal(key: ByteArray, nonce12: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), AEAD_TAG_BITS, nonce12, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }

    internal fun chacha20Poly1305Open(key: ByteArray, nonce12: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), AEAD_TAG_BITS, nonce12, aad))
        val out = ByteArray(cipher.getOutputSize(ciphertext.size))
        return try {
            val len = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            val finalLen = cipher.doFinal(out, len)
            val total = len + finalLen
            if (total == out.size) {
                out
            } else {
                val trimmed = out.copyOf(total)
                out.fill(0)
                trimmed
            }
        } catch (e: Exception) {
            out.fill(0)
            throw e
        }
    }

    private fun isAllZero(bytes: ByteArray): Boolean {
        var diff = 0
        for (b in bytes) {
            diff = diff or (b.toInt() and 0xFF)
        }
        return diff == 0
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        var total = 0
        for (a in arrays) total += a.size
        val out = ByteArray(total)
        var pos = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, pos, a.size)
            pos += a.size
        }
        return out
    }
}

/**
 * Length-prefixed ChaCha20-Poly1305 AEAD frame transport over the upgraded HTTPS/TLS 1.3 stream.
 */
class VeilTlsFrameConn(
    inputStream: InputStream,
    private val outputStream: OutputStream,
    sendKey: ByteArray,
    recvKey: ByteArray,
    maxPad: Int = 48
) {
    private val input = DataInputStream(inputStream)
    private val sendKeyCopy = sendKey.copyOf(VeilTlsCrypto.KEY_SIZE)
    private val recvKeyCopy = recvKey.copyOf(VeilTlsCrypto.KEY_SIZE)
    private val sendPadMax = maxPad.coerceIn(0, VeilTlsCrypto.MAX_PADDING_LEN)
    private val random = SecureRandom()

    private val sendLock = Any()
    private val recvLock = Any()
    @Volatile
    private var closed = false
    private var sendCounter = 0L
    private var recvCounter = 0L

    data class Frame(val type: Byte, val payload: ByteArray)

    fun writeFrame(frameType: Byte, payload: ByteArray, length: Int = payload.size) {
        synchronized(sendLock) {
            if (closed) {
                throw IOException("FrameConn closed; refusing to encrypt with zeroed key")
            }
            if (sendCounter >= VeilTlsCrypto.MAX_FRAME_COUNTER) {
                closed = true
                throw IOException("AEAD nonce counter exhausted; reconnect required")
            }
            if (length < 0 || length > VeilTlsCrypto.MAX_PAYLOAD_LEN) {
                throw IOException("Payload exceeds max frame length: $length")
            }
            val padLen = if (sendPadMax > 0) random.nextInt(sendPadMax + 1) else 0
            val ptLen = 2 + length + padLen
            val ctLen = ptLen + VeilTlsCrypto.AEAD_OVERHEAD
            if (ctLen > VeilTlsCrypto.MAX_CIPHERTEXT_LEN) {
                throw IOException("Ciphertext exceeds max length")
            }

            val pt = ByteArray(ptLen)
            pt[0] = frameType
            pt[1] = padLen.toByte()
            if (length > 0) {
                System.arraycopy(payload, 0, pt, 2, length)
            }
            if (padLen > 0) {
                val pad = ByteArray(padLen)
                random.nextBytes(pad)
                System.arraycopy(pad, 0, pt, 2 + length, padLen)
            }

            val nonce = ByteBuffer.allocate(12).putInt(0).putLong(sendCounter).array()
            val aad = ByteBuffer.allocate(10).putLong(sendCounter).putShort(ctLen.toShort()).array()
            val ct = try {
                VeilTlsCrypto.chacha20Poly1305Seal(sendKeyCopy, nonce, pt, aad)
            } finally {
                pt.fill(0)
            }

            val wire = ByteArray(2 + ct.size)
            wire[0] = ((ctLen ushr 8) and 0xFF).toByte()
            wire[1] = (ctLen and 0xFF).toByte()
            System.arraycopy(ct, 0, wire, 2, ct.size)

            sendCounter++
            try {
                outputStream.write(wire)
                outputStream.flush()
            } catch (e: IOException) {
                closed = true
                throw e
            }
        }
    }

    fun readFrame(): Frame {
        synchronized(recvLock) {
            if (closed) {
                throw IOException("FrameConn closed")
            }
            if (recvCounter >= VeilTlsCrypto.MAX_FRAME_COUNTER) {
                closed = true
                throw IOException("AEAD recv counter exhausted")
            }
            try {
                val hi = input.read()
                if (hi == -1) throw EOFException("Stream closed")
                val lo = input.read()
                if (lo == -1) throw EOFException("Truncated frame length")
                val ctLen = ((hi and 0xFF) shl 8) or (lo and 0xFF)

                if (ctLen < VeilTlsCrypto.MIN_CIPHERTEXT_LEN || ctLen > VeilTlsCrypto.MAX_CIPHERTEXT_LEN) {
                    throw IOException("Invalid frame ciphertext length: $ctLen")
                }

                val ct = ByteArray(ctLen)
                input.readFully(ct)

                val nonce = ByteBuffer.allocate(12).putInt(0).putLong(recvCounter).array()
                val aad = ByteBuffer.allocate(10).putLong(recvCounter).putShort(ctLen.toShort()).array()
                val pt = try {
                    VeilTlsCrypto.chacha20Poly1305Open(recvKeyCopy, nonce, ct, aad)
                } catch (e: Exception) {
                    throw IOException("Frame AEAD verification failed", e)
                }
                recvCounter++

                try {
                    if (pt.size < 2) throw IOException("Truncated frame plaintext")
                    val frameType = pt[0]
                    val padLen = pt[1].toInt() and 0xFF
                    if (padLen > VeilTlsCrypto.MAX_PADDING_LEN || 2 + padLen > pt.size) {
                        throw IOException("Invalid frame padding length: $padLen")
                    }
                    val payloadLen = pt.size - 2 - padLen
                    val payload = pt.copyOfRange(2, 2 + payloadLen)
                    return Frame(frameType, payload)
                } finally {
                    pt.fill(0)
                }
            } catch (e: IOException) {
                closed = true
                throw e
            }
        }
    }

    fun zeroKeys() {
        closed = true
        synchronized(sendLock) {
            closed = true
            sendKeyCopy.fill(0)
        }
        synchronized(recvLock) {
            closed = true
            recvKeyCopy.fill(0)
        }
    }
}
