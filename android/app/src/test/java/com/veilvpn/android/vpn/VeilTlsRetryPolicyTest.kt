package com.veilvpn.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.GeneralSecurityException
import java.security.cert.CertPathBuilderException
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLKeyException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException

class VeilTlsRetryPolicyTest {

    @Test
    fun retryScheduleRetriesAfterFiveSecondsAndOneMinuteThenGivesUp() {
        assertEquals(listOf(5_000L, 60_000L), VeilTlsRetryPolicy.RETRY_DELAYS_MS)
        assertNull(VeilTlsRetryPolicy.nextDelayMs(-1))
        assertEquals(5_000L, VeilTlsRetryPolicy.nextDelayMs(0))
        assertEquals(60_000L, VeilTlsRetryPolicy.nextDelayMs(1))
        assertNull(VeilTlsRetryPolicy.nextDelayMs(2))
        assertNull(VeilTlsRetryPolicy.nextDelayMs(99))
    }

    @Test
    fun treatsTransientNetworkAndSoftwareConnectionAbortAsRetryable() {
        assertTrue(VeilTlsRetryPolicy.isRetryable(SocketException("Software caused connection abort")))
        assertTrue(
            VeilTlsRetryPolicy.isRetryable(
                SSLException("Read error: I/O error during system call, Software caused connection abort")
            )
        )
        assertTrue(
            VeilTlsRetryPolicy.isRetryable(
                SSLHandshakeException("Connection closed by peer")
            )
        )
        assertTrue(VeilTlsRetryPolicy.isRetryable(ConnectException("Failed to connect")))
        assertTrue(VeilTlsRetryPolicy.isRetryable(SocketTimeoutException("Read timed out")))
        assertTrue(VeilTlsRetryPolicy.isRetryable(UnknownHostException("Unable to resolve host")))
        assertTrue(VeilTlsRetryPolicy.isRetryable(EOFException("Stream closed")))
        assertTrue(VeilTlsRetryPolicy.isRetryable(IOException("Failed to protect VeilTLS socket from VPN loop")))
        assertTrue(
            VeilTlsRetryPolicy.isRetryable(
                RuntimeException("Wrapped transport failure", SocketException("Software caused connection abort"))
            )
        )
    }

    @Test
    fun doesNotRetryAuthCertProtocolConfigOrPermissionFailures() {
        assertFalse(VeilTlsRetryPolicy.isRetryable(SecurityException("VeilTLS handshake rejected (HTTP 404)")))
        assertFalse(
            VeilTlsRetryPolicy.isRetryable(
                SSLHandshakeException("Pin mismatch").apply {
                    initCause(CertificateException("TLS SPKI pin mismatch"))
                }
            )
        )
        assertFalse(
            VeilTlsRetryPolicy.isRetryable(
                IOException("Wrapped cert path failure", CertPathValidatorException("Untrusted chain"))
            )
        )
        assertFalse(
            VeilTlsRetryPolicy.isRetryable(
                IOException("Wrapped cert builder failure", CertPathBuilderException("No trust anchor"))
            )
        )
        assertFalse(
            VeilTlsRetryPolicy.isRetryable(
                IOException("Wrapped JCA failure", GeneralSecurityException("Keystore error"))
            )
        )
        assertFalse(VeilTlsRetryPolicy.isRetryable(SSLPeerUnverifiedException("Hostname not verified")))
        assertFalse(VeilTlsRetryPolicy.isRetryable(SSLKeyException("Bad key")))
        assertFalse(VeilTlsRetryPolicy.isRetryable(SSLProtocolException("TLSv1.3 protocol version alert")))
        assertFalse(
            VeilTlsRetryPolicy.isRetryable(
                SSLHandshakeException("Handshake failed").apply {
                    initCause(SSLProtocolException("SSL handshake aborted: CERTIFICATE_VERIFY_FAILED"))
                }
            )
        )
        assertFalse(VeilTlsRetryPolicy.isRetryable(IllegalArgumentException("Invalid VeilTLS server host")))
        assertFalse(VeilTlsRetryPolicy.isRetryable(IllegalStateException("Android refused to establish VPN TUN interface")))
        assertFalse(VeilTlsRetryPolicy.isRetryable(InterruptedException("Cancelled")))
        assertFalse(VeilTlsRetryPolicy.isRetryable(RuntimeException("Unexpected non-IO failure")))
    }

    @Test
    fun handlesCyclicCauseChainsSafely() {
        val cyclic = object : IOException("cyclic") {
            override val cause: Throwable
                get() = this
        }
        assertTrue(VeilTlsRetryPolicy.isRetryable(cyclic))

        val nonIoCyclic = object : RuntimeException("cyclic-non-io") {
            override val cause: Throwable
                get() = this
        }
        assertFalse(VeilTlsRetryPolicy.isRetryable(nonIoCyclic))
    }

    @Test
    fun resetsRetryBudgetOnlyAfterStableConnectionDuration() {
        assertEquals(1, VeilTlsRetryPolicy.effectiveRetryAttempt(1, connectedDurationMs = null))
        assertEquals(1, VeilTlsRetryPolicy.effectiveRetryAttempt(1, connectedDurationMs = 0L))
        assertEquals(1, VeilTlsRetryPolicy.effectiveRetryAttempt(1, connectedDurationMs = 5_000L))
        assertEquals(2, VeilTlsRetryPolicy.effectiveRetryAttempt(2, connectedDurationMs = 29_999L))
        assertEquals(0, VeilTlsRetryPolicy.effectiveRetryAttempt(2, connectedDurationMs = 30_000L))
        assertEquals(0, VeilTlsRetryPolicy.effectiveRetryAttempt(1, connectedDurationMs = 120_000L))
    }

    @Test
    fun formatsDelaysAndFinalErrorsReadably() {
        assertEquals("1 second", VeilTlsRetryPolicy.formatDelay(0L))
        assertEquals("1 second", VeilTlsRetryPolicy.formatDelay(500L))
        assertEquals("1 second", VeilTlsRetryPolicy.formatDelay(1_000L))
        assertEquals("5 seconds", VeilTlsRetryPolicy.formatDelay(5_000L))
        assertEquals("1 minute", VeilTlsRetryPolicy.formatDelay(60_000L))
        assertEquals("90 seconds", VeilTlsRetryPolicy.formatDelay(90_000L))
        assertEquals("2 minutes", VeilTlsRetryPolicy.formatDelay(120_000L))

        val abort = SocketException("Software caused connection abort")
        assertEquals(
            "Software caused connection abort",
            VeilTlsRetryPolicy.formatFinalError(abort, completedRetries = 0)
        )
        assertEquals(
            "Software caused connection abort (gave up after 1 retry)",
            VeilTlsRetryPolicy.formatFinalError(abort, completedRetries = 1)
        )
        assertEquals(
            "Software caused connection abort (gave up after 2 retries)",
            VeilTlsRetryPolicy.formatFinalError(abort, completedRetries = 2)
        )
        assertEquals(
            "VeilTLS connection failed (gave up after 2 retries)",
            VeilTlsRetryPolicy.formatFinalError(IOException(), completedRetries = 2)
        )
        assertEquals(
            "VeilTLS connection failed",
            VeilTlsRetryPolicy.formatFinalError(IOException("   "), completedRetries = 0)
        )
    }
}
