package com.veilvpn.android.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64

/**
 * Cross-platform cryptographic verification against exact deterministic vectors produced by
 * the Go server (`server/internal/crypto/crypto_test.go :: TestCrossPlatformVector`).
 */
class VeilTlsCryptoTest {

    @Test
    fun matchesGoServerCrossPlatformVectorsByteForByte() {
        val serverPriv = ByteArray(32) { (0x10 + it).toByte() }
        val clientPriv = ByteArray(32) { (0x40 + it).toByte() }
        val psk = ByteArray(32) { (0x70 + it).toByte() }
        val ecPriv = ByteArray(32) { (0x90 + it).toByte() }
        val nonce = ByteArray(16) { (0xd0 + it).toByte() }

        val serverPub = VeilTlsCrypto.publicKeyFromPrivate(serverPriv)
        val clientPub = VeilTlsCrypto.publicKeyFromPrivate(clientPriv)
        val ecPub = VeilTlsCrypto.publicKeyFromPrivate(ecPriv)

        assertEquals(
            "2J47rXlDfb7Z+ENBgwT0YP8Fx/6B/kqVd6gEy5Nn/2Y=",
            Base64.getEncoder().encodeToString(serverPub)
        )
        assertEquals(
            "eaYx7t4b+cmPEgMs3q3Q56B5OY/HhriMyEbsia+FpRo=",
            Base64.getEncoder().encodeToString(clientPub)
        )

        val certHash = MessageDigest.getInstance("SHA-256")
            .digest("veiltls-cross-platform-test-cert".toByteArray(Charsets.UTF_8))

        val (reqToken, state) = VeilTlsCrypto.buildClientTokenDeterministic(
            clientPriv = clientPriv,
            serverPub = serverPub,
            psk = psk,
            certHash = certHash,
            ephemPriv = ecPriv,
            ephemPub = ecPub,
            nonce = nonce,
            unixSec = 1770000123L
        )

        assertEquals(
            "AZ_XrW3P9CmN0_ltWxsq-RCgU1sUiNf4-rs0mpgogLYVtgn1peIoHtF1eV5VdNJaEhtISYs8NqCAVzidtH19A3lslDRPwbqkXOerInMvaTL-JZ1E_uFWKF2f5_Kc0lnTBhEvLidyk4lN1iPv-Pp9fPuYKtl0wZZfZZYOMG9KhOqsWxATthQ7MiY",
            reqToken
        )

        val goRespToken = "Pz5fbYaSbJwSjPhFgVdPloQNmO5atTsew7duK7JblF4tMoF9V-H0f28lgvuUDsHG8XdiKgtTK0-3w7A"
        val (keys, cfg) = state.complete(goRespToken)

        assertEquals("d1db114badd80f2c7df5067402fca3c40a882a346d0c945efcb064bdc87120d5", keys.c2sKey.toHex())
        assertEquals("08d02017ba8d85e646a4d137f7ddb8a72d17113528672b7b0eb3e38beba6df55", keys.s2cKey.toHex())
        assertEquals("10.88.0.42", cfg.clientIp)
        assertEquals(24, cfg.prefixLen)
        assertEquals(1360, cfg.mtu)
        assertEquals("1.1.1.1", cfg.dnsIp)

        // Verify exact AEAD frame bytes match Go server output
        val wireOut = ByteArrayOutputStream()
        val fc = VeilTlsFrameConn(
            inputStream = ByteArrayInputStream(ByteArray(0)),
            outputStream = wireOut,
            sendKey = keys.c2sKey,
            recvKey = keys.s2cKey,
            maxPad = 0
        )
        fc.writeFrame(VeilTlsCrypto.FRAME_DATA, "VEIL-TEST-PACKET".toByteArray(Charsets.UTF_8))

        val expectedFrameHex = "0022443d0fa85c9a7fff1ae4065bfc9e80a2860bde7ab261bf6fde6a8f47db1829b926a1"
        assertEquals(expectedFrameHex, wireOut.toByteArray().toHex())

        // Verify decryption of that exact frame using peer receiver
        val rxConn = VeilTlsFrameConn(
            inputStream = ByteArrayInputStream(wireOut.toByteArray()),
            outputStream = ByteArrayOutputStream(),
            sendKey = keys.s2cKey,
            recvKey = keys.c2sKey,
            maxPad = 0
        )
        val frame = rxConn.readFrame()
        assertEquals(VeilTlsCrypto.FRAME_DATA, frame.type)
        assertArrayEquals("VEIL-TEST-PACKET".toByteArray(Charsets.UTF_8), frame.payload)
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
