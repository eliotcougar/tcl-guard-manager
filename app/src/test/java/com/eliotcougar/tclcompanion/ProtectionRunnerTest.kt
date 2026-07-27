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
