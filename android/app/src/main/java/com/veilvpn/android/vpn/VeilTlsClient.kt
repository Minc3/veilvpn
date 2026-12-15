package com.veilvpn.android.vpn

import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.crypto.VeilTlsFrameConn
import com.veilvpn.android.model.VeilTlsConfig
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Establishes a TLS 1.3-only HTTPS/443 VeilTLS v1 tunnel connection with optional SPKI pinning
 * and socket protection (so tunnel sockets never loop through Android's VpnService TUN).
 */
object VeilTlsClient {
    private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val HANDSHAKE_TIMEOUT_MS = 12_000
    private val HEADER_NAME_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")

    data class EstablishedTunnel(
        val socket: SSLSocket,
        val frames: VeilTlsFrameConn,
        val assignedConfig: VeilTlsCrypto.AssignedTunnelConfig
    ) {
        private val socketClosed = AtomicBoolean(false)

        /**
         * Immediately closes the underlying TLS socket without blocking on frame locks.
         * Safe to call from any thread (including Android main thread) and idempotent.
         * Call [zeroKeys] strictly AFTER all reader/writer threads using [frames] have stopped.
         */
        fun closeSocket() {
            if (!socketClosed.compareAndSet(false, true)) return
            runCatching { socket.close() }
        }

        fun zeroKeys() {
            frames.zeroKeys()
        }
    }

    fun connect(
        cfg: VeilTlsConfig,
        protectSocket: (Socket) -> Boolean,
        onSocketCreated: (Socket) -> Unit = {}
    ): EstablishedTunnel {
        val host = cfg.serverHost.trim()
        require(isStrictPrintableAscii(host) && host.none { it in "/@?#[]" }) { "Invalid VeilTLS server host" }
        val port = cfg.serverPort.coerceIn(1, 65535)
        val sniHost = cfg.sniHost.trim().ifEmpty { host }
        require(isStrictPrintableAscii(sniHost) && sniHost.none { it in "/@?#[]" }) { "Invalid TLS SNI hostname" }
        val upgradePath = cfg.upgradePath.trim().ifEmpty { "/api/v1/sync" }
        require(upgradePath.startsWith("/") && isStrictPrintableAscii(upgradePath) && !upgradePath.contains('?') && !upgradePath.contains('#')) {
            "Upgrade path must start with '/', be printable ASCII, and contain no '?', '#', or whitespace"
        }
        val tokenHeader = cfg.tokenHeader.trim().ifEmpty { "X-Veil-Token" }
        val responseHeader = cfg.responseHeader.trim().ifEmpty { "X-Veil-Session" }
        require(HEADER_NAME_REGEX.matches(tokenHeader)) { "Invalid token header name" }
        require(HEADER_NAME_REGEX.matches(responseHeader)) { "Invalid response header name" }
        require(isValidSpkiPin(cfg.spkiPin)) { "Invalid TLS SPKI pin format (expected sha256/<base64>)" }

        val clientPriv = VeilTlsCrypto.parseKey(cfg.clientPrivateKey)
        val serverPub = VeilTlsCrypto.parseKey(cfg.serverPublicKey)
        val psk = if (cfg.presharedKey.isBlank()) ByteArray(0) else VeilTlsCrypto.parseKey(cfg.presharedKey)

        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null
        onSocketCreated(rawSocket)
        try {
            // Bind to an ephemeral local port BEFORE protectSocket() so the OS file descriptor
            // is allocated prior to VpnService.protect(socket) on real Android devices.
            rawSocket.bind(null)
            if (!protectSocket(rawSocket)) {
                throw IOException("Failed to protect VeilTLS socket from VPN loop")
            }
            rawSocket.tcpNoDelay = true
            rawSocket.keepAlive = true
            rawSocket.soTimeout = HANDSHAKE_TIMEOUT_MS
            rawSocket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)

            val sslContext = buildSslContext(cfg.spkiPin.trim())
            val wrappedSocket = sslContext.socketFactory.createSocket(rawSocket, sniHost, port, true) as SSLSocket
            sslSocket = wrappedSocket
            onSocketCreated(wrappedSocket)
            wrappedSocket.enabledProtocols = arrayOf("TLSv1.3")
            val params = wrappedSocket.sslParameters
            if (isValidHostname(sniHost)) {
                params.serverNames = listOf(SNIHostName(sniHost))
            }
            // Enforce strict hostname verification unless user explicitly pinned a leaf SPKI hash
            if (cfg.spkiPin.isBlank()) {
                params.endpointIdentificationAlgorithm = "HTTPS"
            }
            params.applicationProtocols = arrayOf("http/1.1")
            wrappedSocket.sslParameters = params
            wrappedSocket.soTimeout = HANDSHAKE_TIMEOUT_MS
            wrappedSocket.startHandshake()

            val peerCerts = wrappedSocket.session.peerCertificates
            if (peerCerts.isEmpty() || peerCerts[0] !is X509Certificate) {
                throw SecurityException("Server presented no X.509 certificate")
            }
            val leafCert = peerCerts[0] as X509Certificate
            if (cfg.spkiPin.isBlank()) {
                val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
                if (!verifier.verify(sniHost, wrappedSocket.session)) {
                    throw SecurityException("TLS hostname/IP SAN verification failed for $sniHost")
                }
            }
            val certHash = MessageDigest.getInstance("SHA-256").digest(leafCert.encoded)

            val (clientToken, hsState) = VeilTlsCrypto.buildClientToken(
                clientPriv = clientPriv,
                serverPub = serverPub,
                psk = psk,
                certHash = certHash
            )
            clientPriv.fill(0)
            psk.fill(0)

            try {
                val wsKeyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val wsKey = Base64.getEncoder().encodeToString(wsKeyBytes)
                val expectedAccept = computeWsAccept(wsKey)

                val hostHeader = if (sniHost.contains(":") && !sniHost.startsWith("[")) {
                    "[$sniHost]"
                } else {
                    sniHost
                }

                val request = buildString {
                    append("GET ").append(upgradePath).append(" HTTP/1.1\r\n")
                    append("Host: ").append(hostHeader).append("\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                    append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                    append(tokenHeader).append(": ").append(clientToken).append("\r\n")
                    append("User-Agent: Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\n")
                    append("\r\n")
                }

                val out = wrappedSocket.outputStream
                out.write(request.toByteArray(Charsets.US_ASCII))
                out.flush()

                val bufferedIn = BufferedInputStream(wrappedSocket.inputStream, 16384)
                val (statusCode, headers) = readHttpResponseHeaders(bufferedIn)
                if (statusCode != 101) {
                    throw SecurityException("VeilTLS handshake rejected (server responded HTTP $statusCode — check keys, clock, and path)")
                }

                val gotAccept = headers["sec-websocket-accept"]?.trim()
                if (gotAccept != expectedAccept) {
                    throw SecurityException("Invalid Sec-WebSocket-Accept header")
                }

                val respToken = headers[responseHeader.lowercase()]?.trim()
                    ?: throw SecurityException("Missing VeilTLS response header $responseHeader")

                val (sessionKeys, assignedCfg) = hsState.complete(respToken)
                val frameConn = try {
                    // Steady-state read timeout; keepalive probes keep active tunnels alive
                    wrappedSocket.soTimeout = 95_000
                    VeilTlsFrameConn(
                        inputStream = bufferedIn,
                        outputStream = out,
                        sendKey = sessionKeys.c2sKey,
                        recvKey = sessionKeys.s2cKey,
                        maxPad = cfg.maxPadding
                    )
                } finally {
                    sessionKeys.zero()
                }

                return EstablishedTunnel(
                    socket = wrappedSocket,
                    frames = frameConn,
                    assignedConfig = assignedCfg
                )
            } finally {
                hsState.zero()
            }
        } catch (e: Exception) {
            clientPriv.fill(0)
            psk.fill(0)
            runCatching { sslSocket?.close() }
            runCatching { rawSocket.close() }
            throw e
        }
    }

    fun isValidSpkiPin(spkiPin: String): Boolean {
        val trimmed = spkiPin.trim()
        if (trimmed.isEmpty()) return true
        if (!trimmed.startsWith("sha256/")) return false
        val b64 = trimmed.removePrefix("sha256/")
        if (!isStrictPrintableAscii(b64)) return false
        return runCatching { Base64.getDecoder().decode(b64).size == 32 }.getOrDefault(false)
    }

    private fun buildSslContext(spkiPin: String): SSLContext {
        val ctx = SSLContext.getInstance("TLSv1.3")
        if (spkiPin.isEmpty()) {
            ctx.init(null, null, SecureRandom())
            return ctx
        }

        if (!isValidSpkiPin(spkiPin)) {
            throw SecurityException("Invalid SPKI pin format (expected sha256/<32-byte-base64>)")
        }
        val expectedHash = Base64.getDecoder().decode(spkiPin.removePrefix("sha256/"))

        val pinningTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("Client auth not supported")
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw CertificateException("Empty server certificate chain")
                }
                val leaf = chain[0]
                leaf.checkValidity()
                val spki = leaf.publicKey.encoded
                val actualHash = MessageDigest.getInstance("SHA-256").digest(spki)
                if (!MessageDigest.isEqual(actualHash, expectedHash)) {
                    val actualB64 = Base64.getEncoder().encodeToString(actualHash)
                    throw CertificateException("TLS SPKI pin mismatch! Got sha256/$actualB64")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        ctx.init(null, arrayOf(pinningTm), SecureRandom())
        return ctx
    }

    private fun readHttpResponseHeaders(input: BufferedInputStream): Pair<Int, Map<String, String>> {
        val headerBuf = ByteArrayOutputStream()
        var matched = 0
        var total = 0
        while (total < 16384) {
            val b = input.read()
            if (b == -1) throw IOException("EOF while reading HTTP response headers")
            headerBuf.write(b)
            total++
            matched = when {
                matched == 0 && b == '\r'.code -> 1
                matched == 1 && b == '\n'.code -> 2
                matched == 2 && b == '\r'.code -> 3
                matched == 3 && b == '\n'.code -> 4
                b == '\r'.code -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        if (matched != 4) throw IOException("HTTP response header too large or malformed")

        val text = headerBuf.toString(Charsets.ISO_8859_1.name())
        val lines = text.split("\r\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) throw IOException("Empty HTTP response")

        val statusParts = lines[0].split(" ")
        if (statusParts.size < 2 || !statusParts[0].startsWith("HTTP/1.")) {
            throw IOException("Invalid HTTP status line: ${lines[0]}")
        }
        val statusCode = statusParts[1].toIntOrNull()
            ?: throw IOException("Invalid HTTP status code: ${lines[0]}")

        val headers = mutableMapOf<String, String>()
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                val k = lines[i].substring(0, idx).trim().lowercase()
                val v = lines[i].substring(idx + 1).trim()
                headers[k] = v
            }
        }
        return statusCode to headers
    }

    private fun computeWsAccept(wsKey: String): String {
        val sha1 = MessageDigest.getInstance("SHA-1").digest((wsKey + WS_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(sha1)
    }

    private fun isValidHostname(host: String): Boolean {
        if (host.isEmpty() || host.contains(":")) return false
        val ipv4 = host.split(".")
        if (ipv4.size == 4 && ipv4.all { it.toIntOrNull() in 0..255 }) return false
        return true
    }

    private fun isStrictPrintableAscii(s: String): Boolean =
        s.isNotEmpty() && s.all { it.code in 0x21..0x7E }
}
