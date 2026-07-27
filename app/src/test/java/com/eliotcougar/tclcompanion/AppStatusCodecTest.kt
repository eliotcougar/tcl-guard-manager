package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Test

class AppStatusCodecTest {
    @Test
    fun roundTripsStructuredStatusRows() {
        val statuses = listOf(
            AppProtectionStatus(
                packageName = "com.example.vpn",
                running = ProtectionState.ACTIVE,
                killWhitelist = ProtectionState.ACTIVE,
                bootPermission = ProtectionState.NOT_APPLICABLE,
                associationPermission = ProtectionState.INACTIVE,
                batteryExemption = ProtectionState.ACTIVE,
                alwaysOnVpn = ProtectionState.ACTIVE
            )
        )

        assertEquals(statuses, AppStatusCodec.decode(AppStatusCodec.encode(statuses)))
    }

    @Test
    fun readsLegacyRowsAsNotRunningUntilNextVerification() {
        val legacy =
            "com.example.vpn\tACTIVE\tNOT_APPLICABLE\tINACTIVE\tACTIVE\tACTIVE"

        val status = AppStatusCodec.decode(legacy).single()

        assertEquals(ProtectionState.INACTIVE, status.running)
        assertEquals(ProtectionState.ACTIVE, status.killWhitelist)
        assertEquals(ProtectionState.ACTIVE, status.alwaysOnVpn)
    }

    @Test
    fun ignoresMalformedOrUnknownRows() {
        val encoded = """
            malformed
            com.example.app	ACTIVE	UNKNOWN	ACTIVE	ACTIVE	NOT_APPLICABLE
        """.trimIndent()

        assertEquals(emptyList<AppProtectionStatus>(), AppStatusCodec.decode(encoded))
    }
}
