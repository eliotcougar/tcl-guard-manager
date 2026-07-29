package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectionRunnerTest {
    @Test
    fun appliesAndVerifiesEveryRequestedProtectionAdditively() {
        val installed = setOf(COMPANION, PLAYER, VPN)
        val device = FakeShell(guardPackages = linkedSetOf(OEM)).apply {
            runningPackages += COMPANION
            runningPackages += "$VPN:tunnel"
        }
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { it == VPN },
            isAppOpRequested = { _, _ -> true }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = setOf(PLAYER),
                manageAlwaysOnVpn = true,
                alwaysOnVpnPackage = VPN,
                vpnLockdown = true
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertTrue(report.fullVerification)
        assertTrue(report.guardAvailable)
        assertTrue(report.guardChanged)
        assertEquals(setOf(OEM), report.observedGuardPackages)
        assertEquals(linkedSetOf(OEM, COMPANION, PLAYER, VPN), device.guardPackages)
        assertEquals(installed, device.idlePackages)
        installed.forEach { packageName ->
            assertEquals(
                setOf("APP_AUTO_START", "APP_ASSOC_START"),
                device.allowedAppOps[packageName]
            )
        }
        assertEquals(VPN, device.alwaysOnVpnPackage)
        assertEquals("1", device.alwaysOnVpnLockdown)
        assertEquals(3, report.appStatuses.size)
        assertTrue(
            report.appStatuses.single { it.packageName == VPN }.let {
                it.running == ProtectionState.ACTIVE &&
                    it.killWhitelist == ProtectionState.ACTIVE &&
                    it.bootPermission == ProtectionState.ACTIVE &&
                    it.associationPermission == ProtectionState.ACTIVE &&
                    it.batteryExemption == ProtectionState.ACTIVE &&
                    it.alwaysOnVpn == ProtectionState.ACTIVE
            }
        )
    }

    @Test
    fun guardMonitorDoesNotReplaceTheFullVerificationSnapshot() {
        val device = FakeShell(guardPackages = linkedSetOf(OEM, COMPANION))
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = { it == COMPANION },
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> true }
        )

        val report = runner.monitorGuard(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertFalse(report.fullVerification)
        assertTrue(report.guardAvailable)
    }

    @Test
    fun verificationReadsEveryProtectionWithoutMutatingIt() {
        val installed = setOf(COMPANION, VPN)
        val device = FakeShell(
            guardPackages = linkedSetOf(OEM, COMPANION, VPN)
        ).apply {
            installed.forEach { packageName ->
                allowedAppOps.getOrPut(packageName, ::linkedSetOf).addAll(
                    setOf("APP_AUTO_START", "APP_ASSOC_START")
                )
                idlePackages += packageName
            }
            alwaysOnVpnPackage = VPN
            alwaysOnVpnLockdown = "1"
        }
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { it == VPN },
            isAppOpRequested = { _, _ -> true }
        )

        val report = runner.verify(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = true,
                alwaysOnVpnPackage = VPN,
                vpnLockdown = true
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertTrue(report.fullVerification)
        assertEquals(setOf(OEM, COMPANION, VPN), report.observedGuardPackages)
        assertTrue(
            device.commands.none {
                it.startsWith("appops set ") ||
                    it.startsWith("dumpsys deviceidle whitelist +") ||
                    it.startsWith("settings put ") ||
                    it.startsWith("settings delete ") ||
                    " mKillWhiteList " in it
            }
        )
    }

    @Test
    fun invalidOrMissingPackagesNeverReachShellCommands() {
        val device = FakeShell(guardPackages = linkedSetOf(OEM))
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = { it == COMPANION },
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> true }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = setOf("com.missing.app", "com.evil.app;reboot"),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertFalse(report.complete)
        assertTrue(report.details.any { it.startsWith("Invalid package name:") })
        assertTrue(report.details.any { it.startsWith("App is not installed:") })
        assertTrue(device.commands.none { "com.evil.app;reboot" in it })
        assertTrue(device.commands.none { "com.missing.app" in it })
        assertEquals(linkedSetOf(OEM, COMPANION), device.guardPackages)
    }

    @Test
    fun emptyGuardDumpNeverIssuesDestructiveWhitelistUpdate() {
        val device = FakeShell(guardPackages = linkedSetOf())
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = { it == COMPANION },
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> true }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertFalse(report.complete)
        assertFalse(report.guardAvailable)
        assertTrue(
            device.commands.none {
                it.startsWith("${GuardProtocol.DUMP_COMMAND} mKillWhiteList ")
            }
        )
        assertEquals(
            setOf("APP_AUTO_START", "APP_ASSOC_START"),
            device.allowedAppOps[COMPANION]
        )
        assertTrue(COMPANION in device.idlePackages)
    }

    @Test
    fun unrequestedStartOperationsAreSkippedAndReportedAsNotApplicable() {
        val device = FakeShell(guardPackages = linkedSetOf(OEM))
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = { it == COMPANION },
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> false }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertTrue(device.commands.none { it.startsWith("appops set ") })
        val status = report.appStatuses.single()
        assertEquals(ProtectionState.NOT_APPLICABLE, status.bootPermission)
        assertEquals(ProtectionState.NOT_APPLICABLE, status.associationPermission)
    }

    @Test
    fun appliesR75BackgroundProcessProtectionThroughConfigProvider() {
        val device = ModernPolicyShell()
        val installed = setOf(
            COMPANION,
            TclProtectionProtocol.TGUARD_PACKAGE
        )
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> false }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertTrue(report.guardAvailable)
        assertTrue(report.guardChanged)
        assertTrue("BackgroundProcess" in report.oemArchitecture)
        assertTrue(
            report.appStatuses.single().killWhitelist ==
                ProtectionState.ACTIVE
        )
        assertTrue(
            device.commands.any {
                it.startsWith("content update --uri ") &&
                    "BackgroundProcess" in it
            }
        )
        assertTrue("com.oem.protected" in report.observedGuardPackages)
        assertTrue("\"com.example.blocked\"" in device.backgroundJson)
        assertFalse(
            """"backgroundProcessBlackList","value":["$COMPANION""" in
                device.backgroundJson
        )
        assertTrue(COMPANION in device.backgroundJson)
    }

    @Test
    fun earlyR75UsesBlacklistRemovalAndBootReceiverComponents() {
        val device = EarlyR75PolicyShell()
        val installed = setOf(
            COMPANION,
            VPN,
            TclProtectionProtocol.TGUARD_PACKAGE,
            TclProtectionProtocol.CONFIG_PROVIDER_PACKAGE
        )
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { it == VPN },
            isAppOpRequested = { _, _ -> true },
            packageVersionName = {
                if (it == TclProtectionProtocol.TGUARD_PACKAGE) {
                    "1.01.09_11efb92_240320"
                } else {
                    null
                }
            },
            bootReceiverComponents = device::bootReceiverComponents
        )

        val config = ProtectionConfig(
            additionalPackages = setOf(VPN),
            manageAlwaysOnVpn = false,
            alwaysOnVpnPackage = null,
            vpnLockdown = false
        )
        val report = runner.apply(config, device::execute)

        assertTrue(report.complete)
        assertTrue(report.guardAvailable)
        assertTrue(report.guardChanged)
        assertTrue("Early R75" in report.oemArchitecture)
        assertTrue("boot receivers" in report.oemArchitecture)
        assertEquals(emptySet<String>(), report.observedGuardPackages)
        assertFalse(COMPANION in device.backgroundBlackList())
        assertFalse(VPN in device.backgroundBlackList())
        assertFalse(COMPANION in device.standbyBlackList())
        assertFalse(VPN in device.standbyBlackList())
        assertTrue(
            device.commands.none {
                it.startsWith("content update") &&
                    (
                        "TGuardMemoryManager" in it ||
                            "AppBootPolicy" in it
                        )
            }
        )
        assertTrue(device.commands.none { it.startsWith("appops set ") })
        assertEquals(
            device.allBootReceivers.values.flatten().toSet(),
            device.enabledBootReceivers
        )
        report.appStatuses.forEach { status ->
            assertEquals(ProtectionState.ACTIVE, status.killWhitelist)
            assertEquals(ProtectionState.ACTIVE, status.bootPermission)
            assertEquals(
                ProtectionState.NOT_APPLICABLE,
                status.associationPermission
            )
        }

        device.commands.clear()
        val verification = runner.verify(config, device::execute)

        assertTrue(verification.complete)
        verification.appStatuses.forEach { status ->
            assertEquals(ProtectionState.ACTIVE, status.killWhitelist)
            assertEquals(ProtectionState.ACTIVE, status.bootPermission)
            assertEquals(
                ProtectionState.NOT_APPLICABLE,
                status.associationPermission
            )
        }
        assertTrue(
            device.commands.none {
                it.startsWith("content update ") ||
                    it.startsWith("pm enable ") ||
                    it.startsWith("appops set ")
            }
        )
    }

    @Test
    fun legacyTvweishiUsesGuardedNumericAutoLaunchOnly() {
        val allowed = mutableSetOf<String>()
        val idle = mutableSetOf<String>()
        val commands = mutableListOf<String>()
        val installed = setOf(
            COMPANION,
            TclProtectionProtocol.TVWEISHI_PACKAGE
        )
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> false }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            )
        ) { command ->
            commands += command
            when {
                command == GuardProtocol.DUMP_COMMAND ->
                    ShellResult("No services match", 0)
                command.startsWith("content query --uri ") ->
                    ShellResult("No result found.", 0)
                command == "appops set $COMPANION 28 allow" -> {
                    allowed += COMPANION
                    ShellResult("", 0)
                }
                command == "appops get $COMPANION 28" ->
                    ShellResult(
                        if (COMPANION in allowed) "AUTO_LAUNCH: allow" else "No operations.",
                        0
                    )
                command == "dumpsys deviceidle whitelist +$COMPANION" -> {
                    idle += COMPANION
                    ShellResult("", 0)
                }
                command == "dumpsys deviceidle whitelist" ->
                    ShellResult(idle.joinToString(","), 0)
                command == "settings get secure always_on_vpn_app" ->
                    ShellResult("null", 0)
                command == "ps -A" -> ShellResult("", 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }

        assertTrue(report.complete)
        val status = report.appStatuses.single()
        assertEquals(ProtectionState.NOT_APPLICABLE, status.killWhitelist)
        assertEquals(ProtectionState.ACTIVE, status.bootPermission)
        assertEquals(
            ProtectionState.NOT_APPLICABLE,
            status.associationPermission
        )
        assertTrue(commands.any { it == "appops set $COMPANION 28 allow" })
        assertTrue(commands.none { "APP_ASSOC_START" in it })
    }

    @Test
    fun earlyBootKeepsRetryingUntilKnownLegacyServiceAppears() {
        val installed = setOf(
            COMPANION,
            TclProtectionProtocol.TGUARD_PACKAGE
        )
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { false },
            isAppOpRequested = { _, _ -> false },
            packageVersionName = {
                if (it == TclProtectionProtocol.TGUARD_PACKAGE) {
                    "1.01.00_build"
                } else {
                    null
                }
            }
        )

        val report = runner.monitorGuard(
            ProtectionConfig(
                additionalPackages = emptySet(),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            )
        ) { command ->
            when {
                command == GuardProtocol.DUMP_COMMAND ->
                    ShellResult("No services match", 0)
                command.startsWith("content query --uri ") ->
                    ShellResult("Error while accessing provider", 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }

        assertFalse(report.complete)
        assertFalse(report.guardAvailable)
        assertTrue(report.details.any { "waiting for" in it })
    }

    @Test
    fun tguardOnePersistsWhitelistAndSelfStartPolicyBeforeReboot() {
        val device = LegacyPersistentPolicyShell()
        val installed = setOf(
            COMPANION,
            VPN,
            TclProtectionProtocol.TGUARD_PACKAGE,
            TclProtectionProtocol.CONFIG_PROVIDER_PACKAGE
        )
        val runner = ProtectionRunner(
            companionPackage = COMPANION,
            isInstalled = installed::contains,
            isVpnApp = { it == VPN },
            isAppOpRequested = { _, _ -> false },
            packageVersionName = {
                if (it == TclProtectionProtocol.TGUARD_PACKAGE) "1.01.00"
                else null
            }
        )

        val report = runner.apply(
            ProtectionConfig(
                additionalPackages = setOf(VPN),
                manageAlwaysOnVpn = false,
                alwaysOnVpnPackage = null,
                vpnLockdown = false
            ),
            device::execute
        )

        assertTrue(report.complete)
        assertTrue("persistent" in report.oemArchitecture)
        assertEquals(
            linkedSetOf(OEM, COMPANION, VPN),
            device.guardPackages
        )
        assertTrue(COMPANION in device.tguardJson)
        assertTrue(VPN in device.tguardJson)
        assertTrue("OneKeyCleanWhiteList" in device.tguardJson)
        assertTrue(device.appBootSnapshot().isCompanionProtected(COMPANION)!!)
        assertTrue(device.appBootSnapshot().isCompanionProtected(VPN)!!)
        assertTrue("\"version\":1" in device.appBootJson)
        assertTrue("\"subVersion\":1" in device.appBootJson)
        assertTrue(
            device.commands.any {
                it.startsWith(
                    "content update --uri content://" +
                        TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY +
                        "/TGuardMemoryManager"
                )
            }
        )
        assertTrue(
            device.commands.any {
                it.startsWith(
                    "content update --uri content://" +
                        TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY +
                        "/AppBootPolicy"
                )
            }
        )
    }

    private class LegacyPersistentPolicyShell {
        val commands = mutableListOf<String>()
        val guardPackages = linkedSetOf(OEM)
        val idlePackages = linkedSetOf<String>()
        var tguardJson =
            """[{"name":"KillWhiteList","value":["$OEM"]},{"name":"OneKeyCleanWhiteList","value":["com.tcl.launcher"]}]"""
        var appBootJson =
            """[{"version":1,"subVersion":0,"serviceStartForegroundWhiteList":{"packageName":["com.tcl.system"],"componentName":[],"actionName":[]},"procWhiteList":{"packageName":["com.tcl.guard"],"componentName":[],"actionName":[]},"unknown":{"preserved":true}}]"""

        fun appBootSnapshot(): TclProtectionProtocol.AppBootPolicySnapshot =
            TclProtectionProtocol.parseAppBootPolicy(
                TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY,
                "Row: 0 project_id=AppBootPolicy, config_content=$appBootJson"
            )!!

        fun execute(command: String): ShellResult {
            commands += command
            val legacyPrefix =
                "content://${TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY}/"
            return when {
                command == GuardProtocol.DUMP_COMMAND -> ShellResult(
                    guardPackages.joinToString("\n") {
                        "KillWhiteList: $it"
                    },
                    0
                )
                command.startsWith(
                    "${GuardProtocol.DUMP_COMMAND} mKillWhiteList "
                ) -> {
                    guardPackages.clear()
                    command.substringAfter(" mKillWhiteList ")
                        .split(',')
                        .filter(String::isNotBlank)
                        .forEach(guardPackages::add)
                    ShellResult("", 0)
                }
                command ==
                    TclProtectionProtocol.TGUARD_MEMORY_MANAGER.queryCommand(
                        TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY
                    ) -> ShellResult(
                    "Row: 0 project_id=TGuardMemoryManager, config_content=$tguardJson",
                    0
                )
                command ==
                    TclProtectionProtocol.appBootPolicyQueryCommand(
                        TclProtectionProtocol.LEGACY_CONFIG_AUTHORITY
                    ) -> ShellResult(
                    "Row: 0 project_id=AppBootPolicy, config_content=$appBootJson",
                    0
                )
                command.startsWith(
                    "content update --uri ${legacyPrefix}TGuardMemoryManager "
                ) -> {
                    tguardJson = boundJson(command)
                    ShellResult("Updated 1 row(s).", 0)
                }
                command.startsWith(
                    "content update --uri ${legacyPrefix}AppBootPolicy "
                ) -> {
                    appBootJson = boundJson(command)
                    ShellResult("Updated 1 row(s).", 0)
                }
                command.startsWith("content query --uri $legacyPrefix") ->
                    ShellResult("No result found.", 0)
                command.startsWith("content query --uri ") ->
                    ShellResult("Could not find provider", 0)
                command.startsWith("appops get ") ->
                    ShellResult("No operations.", 0)
                command.startsWith("dumpsys deviceidle whitelist +") -> {
                    idlePackages += command.substringAfter('+')
                    ShellResult("", 0)
                }
                command == "dumpsys deviceidle whitelist" ->
                    ShellResult(idlePackages.joinToString(","), 0)
                command == "settings get secure always_on_vpn_app" ->
                    ShellResult("null", 0)
                command == "ps -A" -> ShellResult("", 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }

        private fun boundJson(command: String): String =
            command.substringAfter("config_content:s:'")
                .substringBeforeLast("'")
    }

    private class EarlyR75PolicyShell {
        val commands = mutableListOf<String>()
        val idlePackages = linkedSetOf<String>()
        val enabledBootReceivers = linkedSetOf<String>()
        val allBootReceivers = linkedMapOf(
            COMPANION to setOf("$COMPANION/.BootReceiver"),
            VPN to setOf("$VPN/com.v2ray.ang.receiver.BootReceiver")
        )
        var tguardJson =
            """[{"name":"KillWhiteList","value":["$OEM"]}]"""
        var backgroundJson =
            """[{"name":"backgroundProcessBlackList","value":["$COMPANION","$VPN","com.example.blocked"]},{"name":"backgroundProcessIgnoreList","value":["com.oem.protected"]}]"""
        var standbyJson =
            """[{"name":"standbyProcessBlackList","value":["$VPN","com.example.standby"]}]"""
        var appBootJson =
            """[{"version":1.4,"assocCtlEnable":false,"serviceStartForegroundWhiteList":{"packageName":["com.tcl.system"]},"procWhiteList":{"packageName":["com.tcl.guard"]}}]"""

        fun bootReceiverComponents(
            packageName: String,
            includeDisabled: Boolean
        ): Set<String> = if (includeDisabled) {
            allBootReceivers[packageName].orEmpty()
        } else {
            allBootReceivers[packageName].orEmpty()
                .filterTo(linkedSetOf()) { it in enabledBootReceivers }
        }

        fun backgroundBlackList(): Set<String> =
            configValues(
                TclProtectionProtocol.BACKGROUND_PROCESS,
                backgroundJson,
                "backgroundProcessBlackList"
            )

        fun standbyBlackList(): Set<String> =
            configValues(
                TclProtectionProtocol.STANDBY_PROCESS,
                standbyJson,
                "standbyProcessBlackList"
            )

        fun execute(command: String): ShellResult {
            commands += command
            val modernPrefix =
                "content://${TclProtectionProtocol.MODERN_CONFIG_AUTHORITY}/"
            return when {
                command == GuardProtocol.DUMP_COMMAND ->
                    ShellResult("No services match", 0)
                command ==
                    TclProtectionProtocol.TGUARD_MEMORY_MANAGER.queryCommand ->
                    ShellResult(
                        "Row: 0 project_id=TGuardMemoryManager, config_content=$tguardJson",
                        0
                    )
                command ==
                    TclProtectionProtocol.BACKGROUND_PROCESS.queryCommand ->
                    ShellResult(
                        "Row: 0 project_id=BackgroundProcess, config_content=$backgroundJson",
                        0
                    )
                command ==
                    TclProtectionProtocol.STANDBY_PROCESS.queryCommand ->
                    ShellResult(
                        "Row: 0 project_id=StandbyProcess, config_content=$standbyJson",
                        0
                    )
                command ==
                    TclProtectionProtocol.appBootPolicyQueryCommand(
                        TclProtectionProtocol.MODERN_CONFIG_AUTHORITY
                    ) -> ShellResult(
                    "Row: 0 project_id=AppBootPolicy, config_content=$appBootJson",
                    0
                )
                command.startsWith(
                    "content update --uri ${modernPrefix}BackgroundProcess "
                ) -> {
                    backgroundJson = boundJson(command)
                    ShellResult("Updated 1 row(s).", 0)
                }
                command.startsWith(
                    "content update --uri ${modernPrefix}StandbyProcess "
                ) -> {
                    standbyJson = boundJson(command)
                    ShellResult("Updated 1 row(s).", 0)
                }
                command.startsWith("content query --uri ") ->
                    ShellResult("Could not find provider", 0)
                command.startsWith("appops get ") ->
                    ShellResult(
                        "Error: Unknown operation string: " +
                            command.substringAfterLast(' '),
                        1
                    )
                command.startsWith("pm enable --user 0 ") -> {
                    enabledBootReceivers +=
                        command.substringAfter("pm enable --user 0 ")
                    ShellResult("Component enabled", 0)
                }
                command.startsWith("dumpsys deviceidle whitelist +") -> {
                    idlePackages += command.substringAfter('+')
                    ShellResult("", 0)
                }
                command == "dumpsys deviceidle whitelist" ->
                    ShellResult(idlePackages.joinToString(","), 0)
                command == "settings get secure always_on_vpn_app" ->
                    ShellResult("null", 0)
                command == "ps -A" -> ShellResult("", 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }

        private fun configValues(
            spec: TclProtectionProtocol.ConfigSpec,
            json: String,
            key: String
        ): Set<String> {
            val snapshot = TclProtectionProtocol.parseConfigContent(
                spec,
                TclProtectionProtocol.MODERN_CONFIG_AUTHORITY,
                json
            )!!
            val encoded = snapshot.encoded()
            val valueStart = encoded.substringAfter("\"name\":\"$key\",\"value\":[")
                .substringBefore(']')
            return Regex("\"([^\"]+)\"").findAll(valueStart)
                .map { it.groupValues[1] }
                .toSet()
        }

        private fun boundJson(command: String): String =
            command.substringAfter("config_content:s:'")
                .substringBeforeLast("'")
    }

    private class ModernPolicyShell {
        val commands = mutableListOf<String>()
        val idlePackages = linkedSetOf<String>()
        var backgroundJson =
            """[{"name":"backgroundProcessBlackList","value":["$COMPANION","com.example.blocked"]},{"name":"backgroundProcessIgnoreList","value":["com.oem.protected"]},{"name":"backgroundProcesKillList","value":["$COMPANION"]}]"""

        fun execute(command: String): ShellResult {
            commands += command
            return when {
                command == GuardProtocol.DUMP_COMMAND ->
                    ShellResult("No services match", 0)
                command == TclProtectionProtocol.BACKGROUND_PROCESS.queryCommand ->
                    ShellResult(
                        "Row: 0 project_id=BackgroundProcess, config_content=$backgroundJson",
                        0
                    )
                command == TclProtectionProtocol.STANDBY_PROCESS.queryCommand ->
                    ShellResult("No result found.", 0)
                command.startsWith(
                    "content update --uri ${TclProtectionProtocol.BACKGROUND_PROCESS.uri} "
                ) -> {
                    backgroundJson = command
                        .substringAfter("config_content:s:'")
                        .substringBeforeLast("'")
                    ShellResult("Updated 1 row(s).", 0)
                }
                command.startsWith("appops get ") ->
                    ShellResult("No operations.", 0)
                command.startsWith("dumpsys deviceidle whitelist +") -> {
                    idlePackages += command.substringAfter('+')
                    ShellResult("", 0)
                }
                command == "dumpsys deviceidle whitelist" ->
                    ShellResult(idlePackages.joinToString(","), 0)
                command == "settings get secure always_on_vpn_app" ->
                    ShellResult("null", 0)
                command == "ps -A" -> ShellResult("", 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }
    }

    private class FakeShell(
        val guardPackages: LinkedHashSet<String>
    ) {
        val commands = mutableListOf<String>()
        val allowedAppOps = mutableMapOf<String, MutableSet<String>>()
        val idlePackages = linkedSetOf<String>()
        val runningPackages = linkedSetOf<String>()
        var alwaysOnVpnPackage: String? = null
        var alwaysOnVpnLockdown = "0"

        fun execute(command: String): ShellResult {
            commands += command
            return when {
                command == GuardProtocol.DUMP_COMMAND -> ShellResult(
                    guardPackages.joinToString("\n") { "KillWhiteList: $it" },
                    0
                )
                command.startsWith("${GuardProtocol.DUMP_COMMAND} mKillWhiteList ") -> {
                    guardPackages.clear()
                    command.substringAfter(" mKillWhiteList ")
                        .split(',')
                        .filter(String::isNotBlank)
                        .forEach(guardPackages::add)
                    ShellResult("", 0)
                }
                command.startsWith("appops set ") -> {
                    val parts = command.split(' ')
                    allowedAppOps.getOrPut(parts[2], ::linkedSetOf).add(parts[3])
                    ShellResult("", 0)
                }
                command.startsWith("appops get ") -> {
                    val parts = command.split(' ')
                    val operation = parts[3]
                    val recorded = operation in allowedAppOps[parts[2]].orEmpty()
                    if (recorded) {
                        ShellResult("$operation: allow", 0)
                    } else {
                        ShellResult("No operations.", 0)
                    }
                }
                command.startsWith("dumpsys deviceidle whitelist +") -> {
                    idlePackages += command.substringAfter('+')
                    ShellResult("", 0)
                }
                command == "dumpsys deviceidle whitelist" -> ShellResult(
                    idlePackages.joinToString(","),
                    0
                )
                command == "ps -A" -> ShellResult(
                    runningPackages.mapIndexed { index, processName ->
                        "u0_a$index ${100 + index} 1 0 0 0 0 S $processName"
                    }.joinToString("\n"),
                    0
                )
                command.startsWith("settings put secure always_on_vpn_app ") -> {
                    alwaysOnVpnPackage = command.substringAfterLast(' ')
                    ShellResult("", 0)
                }
                command == "settings delete secure always_on_vpn_app" -> {
                    alwaysOnVpnPackage = null
                    ShellResult("", 0)
                }
                command.startsWith("settings put secure always_on_vpn_lockdown ") -> {
                    alwaysOnVpnLockdown = command.substringAfterLast(' ')
                    ShellResult("", 0)
                }
                command == "settings get secure always_on_vpn_app" ->
                    ShellResult(alwaysOnVpnPackage ?: "null", 0)
                command == "settings get secure always_on_vpn_lockdown" ->
                    ShellResult(alwaysOnVpnLockdown, 0)
                else -> ShellResult("unexpected command: $command", 1)
            }
        }
    }

    private companion object {
        const val COMPANION = "com.eliotcougar.tclcompanion"
        const val PLAYER = "com.example.player"
        const val VPN = "com.v2ray.ang"
        const val OEM = "com.tcl.tvinput"
    }
}
