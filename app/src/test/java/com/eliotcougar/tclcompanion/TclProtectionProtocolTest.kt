package com.eliotcougar.tclcompanion

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TclProtectionProtocolTest {
    @Test
    fun backgroundPolicyAddsIgnoreEntriesAndRemovesBothKillPaths() {
        val output = """
            Row: 0 project_id=BackgroundProcess, config_content=[
              {"name":"backgroundProcessBlackList","value":["com.example.vpn","oem.black"]},
              {"name":"backgroundProcessIgnoreList","value":["oem.protected"]},
              {"name":"backgroundProcesKillList","value":["com.example.vpn","oem.kill"]},
              {"name":"unknown","value":["preserved"]}
            ]
        """.trimIndent().replace("\n", "")

        val snapshot = TclProtectionProtocol.parseConfig(
            TclProtectionProtocol.BACKGROUND_PROCESS,
            output
        )

        assertNotNull(snapshot)
        assertTrue(snapshot!!.protect(setOf("com.example.vpn")))
        assertTrue(snapshot.isProtected("com.example.vpn"))
        assertTrue("oem.protected" in snapshot.protectedPackages())
        assertTrue("\"unknown\"" in snapshot.encoded())
        assertTrue("\"oem.black\"" in snapshot.encoded())
        assertTrue("\"oem.kill\"" in snapshot.encoded())
        assertFalse(
            """"backgroundProcessBlackList","value":["com.example.vpn""" in
                snapshot.encoded()
        )
        assertFalse(
            """"backgroundProcesKillList","value":["com.example.vpn""" in
                snapshot.encoded()
        )
    }

    @Test
    fun standbyPolicyOnlyRemovesSelectedPackagesFromVendorBlacklists() {
        val output = """
            Row: 0 project_id=StandbyProcess, config_content=[
              {"name":"standbyProcessBlackList","value":["com.example.vpn","oem.black"]},
              {"name":"standbyWakeLockBlackList","value":["com.example.vpn"]}
            ]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseConfig(
            TclProtectionProtocol.STANDBY_PROCESS,
            output
        )!!

        assertTrue(snapshot.protect(setOf("com.example.vpn")))
        assertTrue(snapshot.isProtected("com.example.vpn"))
        assertTrue("\"oem.black\"" in snapshot.encoded())
    }

    @Test
    fun malformedProviderOutputIsNeverAccepted() {
        val snapshot = TclProtectionProtocol.parseConfig(
            TclProtectionProtocol.BACKGROUND_PROCESS,
            "Row: 0 project_id=BackgroundProcess, config_content=not-json"
        )

        assertTrue(snapshot == null)
    }
}
