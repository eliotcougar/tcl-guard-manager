package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardProtocolTest {
    @Test
    fun parsesOnlyExactKillWhitelistEntries() {
        val output = """
            KillWhiteList
            KillWhiteList:          com.tcl.tvinput
            OneKeyCleanWhiteList:    com.example.cleaner
            KillWhiteList:          invalid package
            KillWhiteList:          com.v2ray.ang
        """.trimIndent()

        assertEquals(
            linkedSetOf("com.tcl.tvinput", "com.v2ray.ang"),
            GuardProtocol.parseKillWhitelist(output)
        )
    }

    @Test
    fun mergeIsAdditiveAndKeepsVendorOrder() {
        assertEquals(
            linkedSetOf(
                "com.tcl.tvinput",
                "com.google.android.katniss",
                "com.eliotcougar.tclcompanion",
                "com.v2ray.ang"
            ),
            GuardProtocol.mergeWhitelist(
                current = listOf("com.tcl.tvinput", "com.google.android.katniss"),
                requested = listOf("com.eliotcougar.tclcompanion", "com.v2ray.ang")
            )
        )
    }

    @Test
    fun generatesGuardDumpSetCommand() {
        assertEquals(
            "${GuardProtocol.DUMP_COMMAND} mKillWhiteList com.tcl.tvinput,com.v2ray.ang",
            GuardProtocol.setWhitelistCommand(
                listOf("com.tcl.tvinput", "com.v2ray.ang")
            )
        )
    }

    @Test
    fun packageValidationRejectsShellSyntax() {
        assertTrue(GuardProtocol.isValidPackageName("com.v2ray.ang"))
        assertTrue(GuardProtocol.isValidPackageName("com.example.app_2"))
        assertFalse(GuardProtocol.isValidPackageName("single"))
        assertFalse(GuardProtocol.isValidPackageName("com.example.app;reboot"))
        assertFalse(GuardProtocol.isValidPackageName("com.example.app fake"))
    }

    @Test
    fun verificationDoesNotAcceptPackagePrefixes() {
        assertTrue(
            GuardProtocol.containsPackage(
                "system-excidle,com.v2ray.ang",
                "com.v2ray.ang"
            )
        )
        assertFalse(
            GuardProtocol.containsPackage(
                "system-excidle,com.v2ray.ang.fake",
                "com.v2ray.ang"
            )
        )
    }

    @Test
    fun recognizesAllowedAppOpsAndExactSettings() {
        assertTrue(
            GuardProtocol.isAppOpAllowed(
                "APP_AUTO_START: allow; time=+1h",
                "APP_AUTO_START"
            )
        )
        assertFalse(
            GuardProtocol.isAppOpAllowed(
                "APP_AUTO_START: deny",
                "APP_AUTO_START"
            )
        )
        assertTrue(GuardProtocol.isSettingValue("com.v2ray.ang\n", "com.v2ray.ang"))
        assertFalse(GuardProtocol.isSettingValue("com.v2ray.ang.fake", "com.v2ray.ang"))
        assertTrue(GuardProtocol.isSettingEmpty("null\n"))
        assertTrue(GuardProtocol.isSettingEmpty(""))
    }

    @Test
    fun detectsMainOrSecondaryPackageProcessesWithoutPrefixMatches() {
        val output = """
            USER PID PPID VSZ RSS WCHAN ADDR S NAME
            u0_a12 100 1 0 0 0 0 S com.example.player
            u0_a13 101 1 0 0 0 0 S com.example.vpn:tunnel
            u0_a14 102 1 0 0 0 0 S com.example.player.fake
        """.trimIndent()

        assertTrue(GuardProtocol.isProcessRunning(output, "com.example.player"))
        assertTrue(GuardProtocol.isProcessRunning(output, "com.example.vpn"))
        assertFalse(GuardProtocol.isProcessRunning(output, "com.example.missing"))
    }
}
