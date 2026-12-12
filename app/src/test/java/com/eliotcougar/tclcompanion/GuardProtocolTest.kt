package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardProtocolTest {
    @Test
    fun rejectsPartialWhitelistInsteadOfOverwritingUnknownEntries() {
        val dump = """
            KillWhiteList
            KillWhiteList:          com.tcl.tvinput
            OneKeyCleanWhiteList:    com.example.cleaner
            KillWhiteList:          com.v2ray.ang
        """.trimIndent()
        assertEquals(linkedSetOf("com.tcl.tvinput", "com.v2ray.ang"), GuardProtocol.parseKillWhitelist(dump))
        assertTrue(GuardProtocol.parseKillWhitelist("$dump\nKillWhiteList: invalid package").isEmpty())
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
    fun fullIdleExemptionsExcludeExceptIdleEntriesAndPackagePrefixes() {
        val output = "system-excidle,com.example.vpn,1001\nsystem,com.example.vpn.beta,1002\nuser,com.example.player,1003"
        assertEquals(setOf("com.example.vpn.beta", "com.example.player"), GuardProtocol.idleExemptions(output))
    }

    @Test
    fun packageListMatchesOnlyExactPackageLinesAndRejectsCommandErrors() {
        val app = "com.example.player"
        assertEquals(setOf("$app.beta", app), GuardProtocol.listedPackages("package:$app.beta\r\npackage:$app"))
        assertEquals(emptySet<String>(), GuardProtocol.listedPackages(""))
        assertNull(GuardProtocol.listedPackages("Error: Package manager unavailable"))
        assertNull(GuardProtocol.listedPackages("package:$app\nFailure"))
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
    fun operationNamesAndModesAreExact() {
        assertFalse(GuardProtocol.isAppOpAllowed("MY_APP_AUTO_START: allow", "APP_AUTO_START"))
        assertFalse(GuardProtocol.isAppOpAllowed("APP_AUTO_START: deny; previous=allow", "APP_AUTO_START"))
        assertTrue(TclProtectionProtocol.isAnyAppOpAllowed("AUTO_LAUNCH: allow; time=5"))
        assertFalse(TclProtectionProtocol.isAnyAppOpAllowed("AUTO_LAUNCH: deny; previous=allow"))
    }

    @Test
    fun detectsMainOrSecondaryPackageProcessesWithoutPrefixMatches() {
        val output = """
            USER PID PPID VSZ RSS WCHAN ADDR S NAME
            u0_a12 100 1 0 0 0 0 S com.example.player
            u0_a13 101 1 0 0 0 0 S com.example.vpn:tunnel
            u0_a14 102 1 0 0 0 0 S com.example.player.fake
        """.trimIndent()

        assertTrue("com.example.player" in GuardProtocol.runningPackages(output))
        assertTrue("com.example.vpn" in GuardProtocol.runningPackages(output))
        assertFalse("com.example.missing" in GuardProtocol.runningPackages(output))
    }
}
