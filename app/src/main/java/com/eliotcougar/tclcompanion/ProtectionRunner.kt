package com.eliotcougar.tclcompanion

internal class ProtectionRunner(
    private val companionPackage: String,
    private val isInstalled: (String) -> Boolean,
    private val isVpnApp: (String) -> Boolean,
    private val isAppOpRequested: (String, String) -> Boolean
) {
    fun apply(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val details = mutableListOf<String>()
        val failures = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)

        val guardResult = ensureGuardWhitelist(installedPackages, shell)
        details += guardResult.message
        if (!guardResult.success) failures += guardResult.message

        installedPackages.forEach { packageName ->
            applyBootPermissions(packageName, shell, details, failures)
            applyDeviceIdleExemption(packageName, shell, details, failures)
        }

        if (config.manageAlwaysOnVpn) {
            applyAlwaysOnVpn(config, shell, details, failures)
        } else {
            details += "Always-on VPN left unchanged"
        }

        if (installedPackages.isNotEmpty()) {
            details.add(
                0,
                "Managed packages: ${installedPackages.joinToString(", ")}"
            )
        }
        failures.filterNot(details::contains).forEach(details::add)

        val complete = failures.isEmpty()
        val summary = if (complete) {
            "All requested protections verified"
        } else {
            "Protection applied with ${failures.distinct().size} issue(s)"
        }
        val appStatuses = readAppStatuses(
            installedPackages,
            guardResult.effectivePackages,
            shell
        )
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = complete,
            guardAvailable = guardResult.available,
            guardChanged = guardResult.changed,
            summary = summary,
            details = details.distinct(),
            fullVerification = true,
            observedGuardPackages = guardResult.observedPackages,
            appStatuses = appStatuses
        )
    }

    fun verify(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val details = mutableListOf<String>()
        val failures = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)

        val guardResult = verifyGuardWhitelist(installedPackages, shell)
        details += guardResult.message
        if (!guardResult.success) failures += guardResult.message

        installedPackages.forEach { packageName ->
            verifyBootPermissions(packageName, shell, details, failures)
            verifyDeviceIdleExemption(packageName, shell, details, failures)
        }

        if (config.manageAlwaysOnVpn) {
            verifyAlwaysOnVpn(config, shell, details, failures)
        } else {
            details += "Always-on VPN is not managed"
        }

        if (installedPackages.isNotEmpty()) {
            details.add(
                0,
                "Managed packages: ${installedPackages.joinToString(", ")}"
            )
        }
        failures.filterNot(details::contains).forEach(details::add)

        val issueCount = failures.distinct().size
        val appStatuses = readAppStatuses(
            installedPackages,
            guardResult.effectivePackages,
            shell
        )
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = issueCount == 0,
            guardAvailable = guardResult.available,
            guardChanged = false,
            summary = if (issueCount == 0) {
                "All requested protections are currently active"
            } else {
                "Verification found $issueCount issue(s)"
            },
            details = details.distinct(),
            fullVerification = true,
            observedGuardPackages = guardResult.observedPackages,
            appStatuses = appStatuses
        )
    }

    fun monitorGuard(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val failures = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)
        val guardResult = ensureGuardWhitelist(installedPackages, shell)
        if (!guardResult.success) failures += guardResult.message
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = failures.isEmpty(),
            guardAvailable = guardResult.available,
            guardChanged = guardResult.changed,
            summary = if (guardResult.success) {
                guardResult.message
            } else {
                "Guard monitoring failed"
            },
            details = (listOf(guardResult.message) + failures).distinct(),
            observedGuardPackages = guardResult.observedPackages
        )
    }

    private fun resolveInstalledPackages(
        config: ProtectionConfig,
        failures: MutableList<String>
    ): LinkedHashSet<String> {
        val requestedPackages = config.managedPackages(companionPackage)
        return requestedPackages.filterTo(linkedSetOf()) { packageName ->
            when {
                !GuardProtocol.isValidPackageName(packageName) -> {
                    failures += "Invalid package name: $packageName"
                    false
                }
                !isInstalled(packageName) -> {
                    failures += "App is not installed: $packageName"
                    false
                }
                else -> true
            }
        }
    }

    private fun ensureGuardWhitelist(
        packages: Set<String>,
        shell: (String) -> ShellResult
    ): GuardResult {
        val currentDump = shell(GuardProtocol.DUMP_COMMAND)
        if (currentDump.exitCode != 0) {
            return GuardResult(
                success = false,
                available = false,
                changed = false,
                message = "TCL Guard service is unavailable: ${brief(currentDump.output)}",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }

        val current = GuardProtocol.parseKillWhitelist(currentDump.output)
        if (current.isEmpty()) {
            return GuardResult(
                success = false,
                available = false,
                changed = false,
                message = "TCL Guard returned no parseable whitelist; no vendor entries were changed",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }

        val updated = GuardProtocol.mergeWhitelist(current, packages)
        if (updated == current) {
            return GuardResult(
                success = true,
                available = true,
                changed = false,
                message = "TCL Guard whitelist verified (${current.size} entries)",
                observedPackages = current,
                effectivePackages = current
            )
        }

        val setCommand = GuardProtocol.setWhitelistCommand(updated)
        val setResult = shell(setCommand)
        if (setResult.exitCode != 0) {
            return GuardResult(
                success = false,
                available = true,
                changed = false,
                message = "TCL Guard rejected whitelist update: ${brief(setResult.output)}",
                observedPackages = current,
                effectivePackages = current
            )
        }

        val verification = shell(GuardProtocol.DUMP_COMMAND)
        if (verification.exitCode != 0) {
            return GuardResult(
                success = false,
                available = true,
                changed = false,
                message = "TCL Guard whitelist update could not be verified",
                observedPackages = current,
                effectivePackages = current
            )
        }
        val verified = GuardProtocol.parseKillWhitelist(verification.output)
        val missing = packages - verified
        return if (missing.isEmpty()) {
            GuardResult(
                success = true,
                available = true,
                changed = true,
                message = "TCL Guard whitelist restored (${updated.size} entries)",
                observedPackages = current,
                effectivePackages = verified
            )
        } else {
            GuardResult(
                success = false,
                available = true,
                changed = false,
                message = "TCL Guard whitelist is still missing: ${missing.joinToString(", ")}",
                observedPackages = current,
                effectivePackages = verified
            )
        }
    }

    private fun verifyGuardWhitelist(
        packages: Set<String>,
        shell: (String) -> ShellResult
    ): GuardResult {
        val dump = shell(GuardProtocol.DUMP_COMMAND)
        if (dump.exitCode != 0) {
            return GuardResult(
                success = false,
                available = false,
                changed = false,
                message = "TCL Guard service is unavailable: ${brief(dump.output)}",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }
        val current = GuardProtocol.parseKillWhitelist(dump.output)
        if (current.isEmpty()) {
            return GuardResult(
                success = false,
                available = false,
                changed = false,
                message = "TCL Guard returned no parseable whitelist",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }
        val missing = packages - current
        return GuardResult(
            success = missing.isEmpty(),
            available = true,
            changed = false,
            message = if (missing.isEmpty()) {
                "TCL Guard whitelist is active (${current.size} entries)"
            } else {
                "TCL Guard whitelist is missing: ${missing.joinToString(", ")}"
            },
            observedPackages = current,
            effectivePackages = current
        )
    }

    private fun applyBootPermissions(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val applicableOperations = START_APP_OPS.filter { operation ->
            readAppOpState(packageName, operation, shell) !=
                ProtectionState.NOT_APPLICABLE
        }
        applicableOperations.forEach { operation ->
            val command = "appops set $packageName $operation allow"
            val result = shell(command)
            if (result.exitCode != 0) {
                failures += "$operation update failed for $packageName: ${brief(result.output)}"
            }
        }

        val missing = applicableOperations.filter {
            readAppOpState(packageName, it, shell) != ProtectionState.ACTIVE
        }
        if (applicableOperations.isEmpty()) {
            details += "No TCL start permissions requested by $packageName"
        } else if (missing.isEmpty()) {
            details += "TCL boot and association permissions verified for $packageName"
        } else {
            failures += "Boot permissions not verified for $packageName: ${missing.joinToString(", ")}"
        }
    }

    private fun verifyBootPermissions(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val states = START_APP_OPS.associateWith { operation ->
            readAppOpState(packageName, operation, shell)
        }
        val applicableOperations = states.filterValues {
            it != ProtectionState.NOT_APPLICABLE
        }
        val missing = applicableOperations.filterValues {
            it != ProtectionState.ACTIVE
        }.keys
        if (applicableOperations.isEmpty()) {
            details += "No TCL start permissions requested by $packageName"
        } else if (missing.isEmpty()) {
            details += "TCL boot and association permissions are active for $packageName"
        } else {
            failures +=
                "Boot permissions are not active for $packageName: ${missing.joinToString(", ")}"
        }
    }

    private fun applyDeviceIdleExemption(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val command = "dumpsys deviceidle whitelist +$packageName"
        val result = shell(command)
        if (result.exitCode != 0) {
            failures += "Battery exemption update failed for $packageName: ${brief(result.output)}"
            return
        }
        val verification = shell("dumpsys deviceidle whitelist")
        if (verification.exitCode == 0 &&
            GuardProtocol.containsPackage(verification.output, packageName)
        ) {
            details += "Battery exemption verified for $packageName"
        } else {
            failures += "Battery exemption not verified for $packageName"
        }
    }

    private fun verifyDeviceIdleExemption(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val verification = shell("dumpsys deviceidle whitelist")
        if (verification.exitCode == 0 &&
            GuardProtocol.containsPackage(verification.output, packageName)
        ) {
            details += "Battery exemption is active for $packageName"
        } else {
            failures += "Battery exemption is not active for $packageName"
        }
    }

    private fun applyAlwaysOnVpn(
        config: ProtectionConfig,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val vpnPackage = config.alwaysOnVpnPackage
        if (vpnPackage != null &&
            (!GuardProtocol.isValidPackageName(vpnPackage) || !isVpnApp(vpnPackage))
        ) {
            failures += "Selected package is not an installed VPN app: $vpnPackage"
            return
        }

        val commands = if (vpnPackage == null) {
            listOf(
                "settings delete secure always_on_vpn_app",
                "settings put secure always_on_vpn_lockdown 0"
            )
        } else {
            listOf(
                "settings put secure always_on_vpn_app $vpnPackage",
                "settings put secure always_on_vpn_lockdown ${if (config.vpnLockdown) 1 else 0}"
            )
        }
        commands.forEach { command ->
            val result = shell(command)
            if (result.exitCode != 0) {
                failures += "Always-on VPN command failed: $command: ${brief(result.output)}"
                return
            }
        }

        val currentVpn = shell("settings get secure always_on_vpn_app")
        val currentLockdown = shell("settings get secure always_on_vpn_lockdown")
        val vpnMatches = if (vpnPackage == null) {
            GuardProtocol.isSettingEmpty(currentVpn.output)
        } else {
            GuardProtocol.isSettingValue(currentVpn.output, vpnPackage)
        }
        val expectedLockdown = if (vpnPackage != null && config.vpnLockdown) "1" else "0"
        val lockdownMatches =
            GuardProtocol.isSettingValue(currentLockdown.output, expectedLockdown)
        if (currentVpn.exitCode == 0 && currentLockdown.exitCode == 0 &&
            vpnMatches && lockdownMatches
        ) {
            details += if (vpnPackage == null) {
                "Always-on VPN cleared"
            } else {
                "Always-on VPN verified for $vpnPackage (lockdown $expectedLockdown)"
            }
        } else {
            failures += "Always-on VPN setting could not be verified"
        }
    }

    private fun verifyAlwaysOnVpn(
        config: ProtectionConfig,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val vpnPackage = config.alwaysOnVpnPackage
        if (vpnPackage != null &&
            (!GuardProtocol.isValidPackageName(vpnPackage) || !isVpnApp(vpnPackage))
        ) {
            failures += "Selected package is not an installed VPN app: $vpnPackage"
            return
        }

        val currentVpn = shell("settings get secure always_on_vpn_app")
        val currentLockdown = shell("settings get secure always_on_vpn_lockdown")
        val vpnMatches = if (vpnPackage == null) {
            GuardProtocol.isSettingEmpty(currentVpn.output)
        } else {
            GuardProtocol.isSettingValue(currentVpn.output, vpnPackage)
        }
        val expectedLockdown = if (vpnPackage != null && config.vpnLockdown) "1" else "0"
        val lockdownMatches =
            GuardProtocol.isSettingValue(currentLockdown.output, expectedLockdown)
        if (currentVpn.exitCode == 0 && currentLockdown.exitCode == 0 &&
            vpnMatches && lockdownMatches
        ) {
            details += if (vpnPackage == null) {
                "Always-on VPN is cleared"
            } else {
                "Always-on VPN is active for $vpnPackage (lockdown $expectedLockdown)"
            }
        } else {
            failures += "Always-on VPN does not match the selected configuration"
        }
    }

    private fun brief(output: String): String =
        output.lineSequence().firstOrNull { it.isNotBlank() }?.take(160) ?: "no output"

    private fun readAppStatuses(
        packages: Set<String>,
        guardPackages: Set<String>,
        shell: (String) -> ShellResult
    ): List<AppProtectionStatus> {
        val processDump = shell("ps -A")
        val batteryDump = shell("dumpsys deviceidle whitelist")
        val currentVpn = shell("settings get secure always_on_vpn_app")
        return packages.sorted().map { packageName ->
            AppProtectionStatus(
                packageName = packageName,
                running = state(
                    processDump.exitCode == 0 &&
                        GuardProtocol.isProcessRunning(
                            processDump.output,
                            packageName
                        )
                ),
                killWhitelist = state(
                    packageName in guardPackages
                ),
                bootPermission = readAppOpState(
                    packageName,
                    AppOpRequestClassifier.AUTO_START,
                    shell
                ),
                associationPermission = readAppOpState(
                    packageName,
                    AppOpRequestClassifier.ASSOCIATION_START,
                    shell
                ),
                batteryExemption = state(
                    batteryDump.exitCode == 0 &&
                        GuardProtocol.containsPackage(batteryDump.output, packageName)
                ),
                alwaysOnVpn = if (
                    currentVpn.exitCode == 0 &&
                    GuardProtocol.isSettingValue(currentVpn.output, packageName)
                ) {
                    ProtectionState.ACTIVE
                } else {
                    ProtectionState.NOT_APPLICABLE
                }
            )
        }
    }

    private fun readAppOpState(
        packageName: String,
        operation: String,
        shell: (String) -> ShellResult
    ): ProtectionState {
        val result = shell("appops get $packageName $operation")
        val hasExistingRecord =
            result.exitCode == 0 && GuardProtocol.hasAppOp(result.output, operation)
        val applicable = hasExistingRecord || isAppOpRequested(packageName, operation)
        return when {
            !applicable -> ProtectionState.NOT_APPLICABLE
            result.exitCode == 0 &&
                GuardProtocol.isAppOpAllowed(result.output, operation) ->
                ProtectionState.ACTIVE
            else -> ProtectionState.INACTIVE
        }
    }

    private fun state(active: Boolean): ProtectionState =
        if (active) ProtectionState.ACTIVE else ProtectionState.INACTIVE

    private data class GuardResult(
        val success: Boolean,
        val available: Boolean,
        val changed: Boolean,
        val message: String,
        val observedPackages: Set<String>,
        val effectivePackages: Set<String>
    )

    private companion object {
        val START_APP_OPS = listOf(
            AppOpRequestClassifier.AUTO_START,
            AppOpRequestClassifier.ASSOCIATION_START
        )
    }
}
