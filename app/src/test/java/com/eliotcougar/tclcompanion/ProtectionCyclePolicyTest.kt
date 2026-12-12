package com.eliotcougar.tclcompanion

import dadb.AdbAuthException
import dadb.AdbConnectException
import dadb.AdbTimeoutException
import java.net.ConnectException
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectionCyclePolicyTest {
    private val success = ProtectionReport(
        connectionState = ConnectionState.CONNECTED,
        complete = true,
        guardAvailable = true,
        guardChanged = false,
        summary = "Verified",
        details = emptyList(),
        fullVerification = true
    )

    @Test
    fun explicitApplySkipsOnlyAnAlreadySuccessfulFullCheck() {
        assertFalse(ProtectionCyclePolicy(verifiedByApply = true).fullCycleRequired)
        assertTrue(ProtectionCyclePolicy(verifiedByApply = false).fullCycleRequired)
    }

    @Test
    fun rejectedOrTimedOutHandshakeStopsBothBootModes() {
        val failures = listOf(
            AdbAuthException("Rejected"),
            AdbTimeoutException("Timed out"),
            AdbConnectException("Connection handshake failed", SocketTimeoutException())
        )
        failures.forEach { error ->
            val report = adbFailureReport(error, duringHandshake = true)
            assertEquals(ConnectionState.AUTHORIZATION_REQUIRED, report.connectionState)
            assertNull(ProtectionCyclePolicy().nextDelayMillis(report, runOnce = true))
            assertNull(ProtectionCyclePolicy().nextDelayMillis(report, runOnce = false))
        }
    }

    @Test
    fun unavailablePortAndCommandTimeoutRemainRetryable() {
        val policy = ProtectionCyclePolicy()
        val refused = adbFailureReport(
            AdbConnectException("Connection refused", ConnectException()), duringHandshake = true
        )
        val timeout = adbFailureReport(AdbTimeoutException("Shell timeout"), duringHandshake = false)
        assertEquals(ConnectionState.ADB_UNAVAILABLE, refused.connectionState)
        assertEquals(ConnectionState.ADB_UNAVAILABLE, timeout.connectionState)
        assertEquals(15_000L, policy.nextDelayMillis(refused, runOnce = false))
        assertEquals(30_000L, policy.nextDelayMillis(timeout, runOnce = false))
        assertTrue(policy.fullCycleRequired)
    }

    @Test
    fun oneShotWaitsForGuardAndSuccessfulFullVerification() {
        val policy = ProtectionCyclePolicy()
        val waiting = success.copy(complete = false, guardAvailable = false)
        assertEquals(2_000L, policy.nextDelayMillis(waiting, runOnce = true))
        assertTrue(policy.fullCycleRequired)
        assertEquals(15_000L, policy.nextDelayMillis(success.copy(complete = false), runOnce = true))
        assertTrue(policy.fullCycleRequired)
        assertNull(policy.nextDelayMillis(success, runOnce = true))
    }

    @Test
    fun monitorBacksOffUntilFullSuccessThenKeepsLightweightChecks() {
        val policy = ProtectionCyclePolicy()
        val partial = success.copy(complete = false)
        val light = success.copy(fullVerification = false)
        listOf(15L, 30L, 60L, 120L, 300L, 300L).forEach { seconds ->
            assertEquals(seconds * 1000, policy.nextDelayMillis(partial, runOnce = false))
            assertTrue(policy.fullCycleRequired)
        }
        assertEquals(300_000L, policy.nextDelayMillis(light, runOnce = false))
        assertTrue(policy.fullCycleRequired)
        assertEquals(15_000L, policy.nextDelayMillis(success, runOnce = false))
        assertFalse(policy.fullCycleRequired)
        assertEquals(15_000L, policy.nextDelayMillis(light, runOnce = false))
        assertFalse(policy.fullCycleRequired)
    }
}
