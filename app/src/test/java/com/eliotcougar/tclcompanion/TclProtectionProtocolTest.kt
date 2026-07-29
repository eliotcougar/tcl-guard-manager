package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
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
    fun v189BackgroundPolicyUsesBlacklistAbsenceAsEffectiveProtection() {
        val output = """
            Row: 0 project_id=BackgroundProcess, config_content=[
              {"name":"backgroundProcessBlackList","value":["com.example.blocked"]},
              {"name":"backgroundProcessIgnoreList","value":["com.oem.protected"]}
            ]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseConfig(
            TclProtectionProtocol.BACKGROUND_PROCESS,
            output
        )!!

        assertFalse(snapshot.isProtected("com.example.vpn"))
        assertTrue(
            snapshot.isProtected(
                "com.example.vpn",
                requirePositiveProtection = false
            )
        )
        assertFalse(
            snapshot.isProtected(
                "com.example.blocked",
                requirePositiveProtection = false
            )
        )
    }

    @Test
    fun recognizesMissingVendorAppOpsWithoutConfusingNoRecordedOperations() {
        assertTrue(
            TclProtectionProtocol.isUnknownAppOp(
                "Error: Unknown operation string: APP_AUTO_START"
            )
        )
        assertFalse(TclProtectionProtocol.isUnknownAppOp("No operations."))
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

    @Test
    fun legacyAuthorityPersistsRuntimeAndRequestedTguardEntriesAdditively() {
        val output = """
            Row: 0 project_id=TGuardMemoryManager, config_content=[
              {"name":"KillWhiteList","value":["com.tcl.tvinput"]},
              {"name":"OneKeyCleanWhiteList","value":["com.tcl.launcher"]},
              {"name":"unknown","value":{"preserved":true}}
            ]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseConfig(
            TclProtectionProtocol.TGUARD_MEMORY_MANAGER,
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
            output
        )!!

        assertTrue(
            snapshot.protect(
                setOf(
                    "com.tcl.tvinput",
                    "com.eliotcougar.tclcompanion",
                    "com.v2ray.ang"
                )
            )
        )
        assertTrue(snapshot.isProtected("com.v2ray.ang"))
        assertTrue("\"OneKeyCleanWhiteList\"" in snapshot.encoded())
        assertTrue("\"unknown\"" in snapshot.encoded())
        assertTrue(
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY in
                TclProtectionProtocol.updateCommand(snapshot)
        )
    }

    @Test
    fun t653AppBootPolicyAddsCompanionToForegroundAndProcessWhitelists() {
        val output = """
            Row: 0 project_id=AppBootPolicy, config_content=[{
              "version":"1.0",
              "serviceStartForegroundWhiteList":{
                "packageName":["com.tcl.system"],
                "componentName":[],
                "actionName":[]
              },
              "procWhiteList":{
                "packageName":["com.tcl.guard"],
                "componentName":[],
                "actionName":[]
              },
              "unknown":{"preserved":true}
            }]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseAppBootPolicy(
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
            output
        )!!

        assertEquals(
            TclProtectionProtocol.ForegroundPolicyMode.WHITELIST,
            snapshot.foregroundPolicyMode
        )
        assertFalse(snapshot.isCompanionProtected(COMPANION)!!)
        assertTrue(snapshot.protectCompanion(COMPANION))
        assertTrue(snapshot.isCompanionProtected(COMPANION)!!)
        assertTrue("\"unknown\"" in snapshot.encoded())
    }

    @Test
    fun r51AppBootPolicyAdvancesNumericSubVersionForFrameworkReload() {
        val output = """
            Row: 0 project_id=AppBootPolicy, config_content=[{
              "version":1,
              "subVersion":0,
              "serviceStartForegroundWhiteList":{"packageName":[]},
              "procWhiteList":{"packageName":[]}
            }]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseAppBootPolicy(
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
            output
        )!!

        assertTrue(snapshot.protectCompanion(COMPANION))
        assertTrue(snapshot.advanceDynamicVersion())

        val encoded = snapshot.encoded()
        assertTrue("\"version\":1" in encoded)
        assertTrue("\"subVersion\":1" in encoded)
        assertTrue(snapshot.isCompanionProtected(COMPANION)!!)
    }

    @Test
    fun r51AppBootPolicyProtectsEveryManagedPackage() {
        val output = """
            Row: 0 project_id=AppBootPolicy, config_content=[{
              "version":1,
              "subVersion":0,
              "serviceStartForegroundWhiteList":{"packageName":[]},
              "procWhiteList":{"packageName":[]}
            }]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseAppBootPolicy(
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
            output
        )!!
        val packages = setOf(COMPANION, "com.v2ray.ang")

        assertTrue(snapshot.protectPackages(packages))
        assertTrue(snapshot.arePackagesProtected(packages)!!)
    }

    @Test
    fun r51AppBootPolicyRollsOverMaximumSubVersion() {
        val output = """
            Row: 0 project_id=AppBootPolicy, config_content=[{
              "version":3,
              "subVersion":511,
              "serviceStartForegroundWhiteList":{"packageName":[]},
              "procWhiteList":{"packageName":[]}
            }]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseAppBootPolicy(
            TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
            output
        )!!

        assertTrue(snapshot.advanceDynamicVersion())
        val encoded = snapshot.encoded()
        assertTrue("\"version\":4" in encoded)
        assertTrue("\"subVersion\":0" in encoded)
    }

    @Test
    fun r75AppBootPolicyRemovesCompanionFromForegroundBlacklist() {
        val output = """
            Row: 0 project_id=AppBootPolicy, config_content=[{
              "serviceStartForegroundBlackList":{
                "packageName":["$COMPANION","com.example.blocked"],
                "componentName":[],
                "actionName":[]
              },
              "unknown":["preserved"]
            }]
        """.trimIndent().replace("\n", "")
        val snapshot = TclProtectionProtocol.parseAppBootPolicy(
            TclProtectionProtocol.MODERN_CONFIG_AUTHORITY,
            output
        )!!

        assertEquals(
            TclProtectionProtocol.ForegroundPolicyMode.BLACKLIST,
            snapshot.foregroundPolicyMode
        )
        assertFalse(snapshot.isCompanionProtected(COMPANION)!!)
        assertTrue(snapshot.protectCompanion(COMPANION))
        assertTrue(snapshot.isCompanionProtected(COMPANION)!!)
        assertTrue("com.example.blocked" in snapshot.encoded())
        assertTrue("\"unknown\"" in snapshot.encoded())
    }

    private companion object {
        const val COMPANION = "com.eliotcougar.tclcompanion"
    }
}
