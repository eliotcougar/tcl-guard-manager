package com.eliotcougar.tclcompanion

internal class ProtectionRunner(
    private val companionPackage: String,
    private val isInstalled: (String) -> Boolean,
    private val isVpnApp: (String) -> Boolean,
    private val isAppOpRequested: (String, String) -> Boolean,
    private val packageVersionName: (String) -> String? = { null },
    private val bootReceiverComponents: (String, Boolean) -> Set<String>? =
        { _, _ -> null }
) {
    fun apply(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val details = mutableListOf<String>()
        val failures = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)
        val capabilities = detectCapabilities(shell)

        details += "Detected OEM architecture: ${capabilities.label}"
        val guardResult = ensureOemProtection(installedPackages, capabilities, shell)
        details += guardResult.message
        if (!guardResult.success) failures += guardResult.message
        val appBootResult = ensureAppBootPolicy(
            installedPackages,
            capabilities,
            shell
        )
        details += appBootResult.message
        if (appBootResult.applicable && !appBootResult.success) {
            failures += appBootResult.message
        }

        installedPackages.forEach { packageName ->
            applyBootPermissions(
                packageName,
                capabilities,
                shell,
                details,
                failures
            )
            applyDeviceIdleExemption(packageName, shell, details, failures)
        }
        applyAppStateController(
            packages = installedPackages,
            capabilities = capabilities,
            requestEnrollment = true,
            shell = shell,
            details = details,
            failures = failures
        )

        if (config.manageAlwaysOnVpn) {
            applyAlwaysOnVpn(config, shell, details, failures)
        } else {
            details += "Always-on VPN left unchanged"
        }

        prependManagedPackages(installedPackages, details)
        failures.filterNot(details::contains).forEach(details::add)
        val complete = failures.isEmpty()
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = complete,
            guardAvailable = guardResult.available,
            guardChanged = guardResult.changed,
            summary = if (complete) {
                "All available protections verified (${capabilities.label})"
            } else {
                "Protection applied with ${failures.distinct().size} issue(s)"
            },
            details = details.distinct(),
            fullVerification = true,
            observedGuardPackages = guardResult.observedPackages,
            appStatuses = readAppStatuses(
                installedPackages,
                guardResult,
                capabilities,
                shell
            ),
            oemArchitecture = capabilities.label
        )
    }

    fun verify(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val details = mutableListOf<String>()
        val failures = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)
        val capabilities = detectCapabilities(shell)

        details += "Detected OEM architecture: ${capabilities.label}"
        val guardResult = verifyOemProtection(installedPackages, capabilities)
        details += guardResult.message
        if (!guardResult.success) failures += guardResult.message
        val appBootResult = verifyAppBootPolicy(
            installedPackages,
            capabilities
        )
        details += appBootResult.message
        if (appBootResult.applicable && !appBootResult.success) {
            failures += appBootResult.message
        }

        installedPackages.forEach { packageName ->
            verifyBootPermissions(
                packageName,
                capabilities,
                shell,
                details,
                failures
            )
            verifyDeviceIdleExemption(packageName, shell, details, failures)
        }
        verifyAppStateController(
            packages = installedPackages,
            capabilities = capabilities,
            shell = shell,
            details = details,
            failures = failures
        )

        if (config.manageAlwaysOnVpn) {
            verifyAlwaysOnVpn(config, shell, details, failures)
        } else {
            details += "Always-on VPN is not managed"
        }

        prependManagedPackages(installedPackages, details)
        failures.filterNot(details::contains).forEach(details::add)
        val issueCount = failures.distinct().size
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = issueCount == 0,
            guardAvailable = guardResult.available,
            guardChanged = false,
            summary = if (issueCount == 0) {
                "All available protections are active (${capabilities.label})"
            } else {
                "Verification found $issueCount issue(s)"
            },
            details = details.distinct(),
            fullVerification = true,
            observedGuardPackages = guardResult.observedPackages,
            appStatuses = readAppStatuses(
                installedPackages,
                guardResult,
                capabilities,
                shell
            ),
            oemArchitecture = capabilities.label
        )
    }

    fun monitorGuard(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val failures = mutableListOf<String>()
        val details = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)
        val capabilities = detectCapabilities(shell)
        val guardResult = ensureOemProtection(installedPackages, capabilities, shell)
        details += guardResult.message
        if (!guardResult.success) failures += guardResult.message
        val appBootResult = ensureAppBootPolicy(
            installedPackages,
            capabilities,
            shell
        )
        details += appBootResult.message
        if (appBootResult.applicable && !appBootResult.success) {
            failures += appBootResult.message
        }
        applyAppStateController(
            packages = installedPackages,
            capabilities = capabilities,
            requestEnrollment = false,
            shell = shell,
            details = details,
            failures = failures
        )
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = failures.isEmpty(),
            guardAvailable = guardResult.available,
            guardChanged = guardResult.changed,
            summary = if (failures.isEmpty()) {
                guardResult.message
            } else {
                "OEM protection monitoring failed"
            },
            details = (details + failures).distinct(),
            observedGuardPackages = guardResult.observedPackages,
            oemArchitecture = capabilities.label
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

    private fun detectCapabilities(
        shell: (String) -> ShellResult
    ): OemCapabilities {
        val legacyDump = shell(GuardProtocol.DUMP_COMMAND)
        val legacyPackages = if (legacyDump.exitCode == 0) {
            GuardProtocol.parseKillWhitelist(legacyDump.output)
        } else {
            linkedSetOf()
        }

        val detectedConfigSnapshots =
            mutableListOf<TclProtectionProtocol.ConfigSnapshot>()
        val malformedModules = mutableSetOf<String>()
        var configProviderReachable = false
        CONFIG_SPECS.forEach { spec ->
            val probe = probeConfig(spec, shell)
            configProviderReachable =
                configProviderReachable || probe.providerReachable
            if (probe.snapshot != null) {
                detectedConfigSnapshots += probe.snapshot
            } else if (probe.malformed) {
                malformedModules += spec.module
            }
        }
        val appBootProbe = probeAppBootPolicy(shell)
        configProviderReachable =
            configProviderReachable || appBootProbe.providerReachable

        val tguardInstalled = isInstalled(TclProtectionProtocol.TGUARD_PACKAGE)
        val tguardVersionName = packageVersionName(
            TclProtectionProtocol.TGUARD_PACKAGE
        )
        val tguardMajorVersion =
            tguardVersionName?.substringBefore('.')?.toIntOrNull()
        val tvweishiInstalled = isInstalled(TclProtectionProtocol.TVWEISHI_PACKAGE)
        val appStateController =
            isInstalled(TclProtectionProtocol.APP_STATE_CONTROLLER_PACKAGE)
        val legacyLooksPresent = legacyDump.exitCode == 0 &&
            !legacyDump.output.contains("No services match", ignoreCase = true) &&
            !legacyDump.output.contains("not found", ignoreCase = true)
        val persistentTguard = detectedConfigSnapshots.any {
            it.spec.module == TclProtectionProtocol.TGUARD_MEMORY_MANAGER.module
        }
        val backgroundProcess = detectedConfigSnapshots.any {
            it.spec.module == TclProtectionProtocol.BACKGROUND_PROCESS.module
        }
        val namedAppOpAvailability = if (tguardInstalled || legacyLooksPresent) {
            START_APP_OPS.associateWith { operation ->
                probeNamedAppOpAvailability(operation, shell)
            }
        } else {
            emptyMap()
        }
        val earlyR75 = tguardMajorVersion == 1 &&
            backgroundProcess &&
            (
                namedAppOpAvailability[AppOpRequestClassifier.AUTO_START] ==
                    AppOpAvailability.UNSUPPORTED ||
                    tguardVersionName?.startsWith(KNOWN_V189_TGUARD_VERSION) == true
                )
        val configSnapshots = if (earlyR75) {
            detectedConfigSnapshots.filter {
                it.spec.module in EARLY_R75_ENFORCEABLE_CONFIG_MODULES
            }
        } else {
            detectedConfigSnapshots
        }
        val activeMalformedModules = if (earlyR75) {
            malformedModules.filterTo(mutableSetOf()) {
                it in EARLY_R75_ENFORCEABLE_CONFIG_MODULES
            }
        } else {
            malformedModules
        }

        val label = when {
            earlyR75 ->
                "Early R75 / TGuard 1.x (blacklists + boot receivers)"
            legacyPackages.isNotEmpty() && persistentTguard ->
                "TGuard 1.x legacy + persistent whitelist"
            legacyPackages.isNotEmpty() -> "TGuard 1.x legacy whitelist"
            configSnapshots.any {
                it.spec.module == TclProtectionProtocol.BACKGROUND_PROCESS.module
            } -> "TGuard 3.x / system BackgroundProcess"
            configSnapshots.any {
                it.spec.module == TclProtectionProtocol.STANDBY_PROCESS.module
            } -> "TGuard 2.x / system StandbyProcess"
            persistentTguard -> "TGuard persistent kill whitelist"
            tguardMajorVersion == 1 -> "TGuard 1.x legacy service unavailable"
            legacyLooksPresent -> "TGuard legacy service (unreadable whitelist)"
            tguardInstalled -> "Modern TGuard (no writable kill policy found)"
            tvweishiInstalled -> "Legacy TV Safety Guard"
            appStateController -> "TCL AppStateController"
            else -> "No supported TCL protection architecture"
        }
        val startPermissionMode = when {
            earlyR75 -> StartPermissionMode.TCL_BOOT_RECEIVERS
            tguardInstalled || legacyLooksPresent -> StartPermissionMode.TCL_NAMED
            tvweishiInstalled -> StartPermissionMode.TVWEISHI_NUMERIC
            else -> StartPermissionMode.NONE
        }
        return OemCapabilities(
            label = label,
            legacyDump = legacyDump.takeIf { legacyLooksPresent },
            legacyPackages = legacyPackages,
            configSnapshots = configSnapshots,
            malformedConfigModules = activeMalformedModules,
            appBootPolicy = appBootProbe.snapshot,
            malformedAppBootPolicy = appBootProbe.malformed,
            appBootPolicyEnforceable = !earlyR75,
            blacklistOnlyConfigProtection = earlyR75,
            startPermissionMode = startPermissionMode,
            supportedNamedAppOps = namedAppOpAvailability
                .filterValues { it != AppOpAvailability.UNSUPPORTED }
                .keys,
            appStateController = appStateController,
            tguardMajorVersion = tguardMajorVersion,
            configProviderInstalled = isInstalled(
                TclProtectionProtocol.CONFIG_PROVIDER_PACKAGE
            ),
            configProviderReachable = configProviderReachable,
            oemDetected = tguardInstalled || tvweishiInstalled ||
                appStateController || legacyLooksPresent ||
                detectedConfigSnapshots.isNotEmpty()
        )
    }

    private fun probeNamedAppOpAvailability(
        operation: String,
        shell: (String) -> ShellResult
    ): AppOpAvailability {
        val result = shell("appops get $companionPackage $operation")
        return when {
            TclProtectionProtocol.isUnknownAppOp(result.output) ->
                AppOpAvailability.UNSUPPORTED
            result.exitCode == 0 -> AppOpAvailability.SUPPORTED
            else -> AppOpAvailability.UNKNOWN
        }
    }

    private fun probeConfig(
        spec: TclProtectionProtocol.ConfigSpec,
        shell: (String) -> ShellResult
    ): ConfigProbe {
        var providerReachable = false
        var malformed = false
        TclProtectionProtocol.CONFIG_AUTHORITIES.forEach { authority ->
            val result = shell(spec.queryCommand(authority))
            if (!isUsableConfigQuery(result)) return@forEach
            providerReachable = true
            val snapshot = TclProtectionProtocol.parseConfig(
                spec,
                authority,
                result.output
            )
            if (snapshot != null) {
                return ConfigProbe(
                    snapshot = snapshot,
                    providerReachable = true,
                    malformed = false
                )
            }
            if ("config_content=" in result.output) malformed = true
        }
        return ConfigProbe(
            snapshot = null,
            providerReachable = providerReachable,
            malformed = malformed
        )
    }

    private fun probeAppBootPolicy(
        shell: (String) -> ShellResult
    ): AppBootProbe {
        var providerReachable = false
        var malformed = false
        TclProtectionProtocol.CONFIG_AUTHORITIES.forEach { authority ->
            val result = shell(
                TclProtectionProtocol.appBootPolicyQueryCommand(authority)
            )
            if (!isUsableConfigQuery(result)) return@forEach
            providerReachable = true
            val snapshot = TclProtectionProtocol.parseAppBootPolicy(
                authority,
                result.output
            )
            if (snapshot != null) {
                return AppBootProbe(
                    snapshot = snapshot,
                    providerReachable = true,
                    malformed = false
                )
            }
            if ("config_content=" in result.output) malformed = true
        }
        return AppBootProbe(
            snapshot = null,
            providerReachable = providerReachable,
            malformed = malformed
        )
    }

    private fun ensureOemProtection(
        packages: Set<String>,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult
    ): GuardResult {
        val results = mutableListOf<GuardResult>()
        if (capabilities.malformedConfigModules.isNotEmpty()) {
            results += GuardResult(
                success = false,
                available = true,
                changed = false,
                applicable = true,
                message = "TCL config is unreadable (${capabilities.malformedConfigModules.joinToString()}); nothing was changed",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        } else if (capabilities.configSnapshots.isNotEmpty()) {
            results += ensureConfigProtection(packages, capabilities, shell)
        }
        if (capabilities.legacyPackages.isNotEmpty()) {
            results += ensureLegacyWhitelist(
                packages,
                capabilities.legacyPackages,
                shell
            )
        } else if (capabilities.legacyDump != null &&
            capabilities.configSnapshots.isEmpty()
        ) {
            results += GuardResult(
                success = false,
                available = false,
                changed = false,
                applicable = true,
                message = "TCL Guard returned no parseable whitelist; no vendor entries were changed",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }
        return if (results.isEmpty()) {
            unsupportedOemResult(capabilities)
        } else {
            combineGuardResults(packages, results)
        }
    }

    private fun verifyOemProtection(
        packages: Set<String>,
        capabilities: OemCapabilities
    ): GuardResult {
        val results = mutableListOf<GuardResult>()
        if (capabilities.malformedConfigModules.isNotEmpty()) {
            results += GuardResult(
                success = false,
                available = true,
                changed = false,
                applicable = true,
                message = "TCL config is unreadable (${capabilities.malformedConfigModules.joinToString()})",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        } else if (capabilities.configSnapshots.isNotEmpty()) {
            results += configProtectionResult(
                packages = packages,
                snapshots = capabilities.configSnapshots,
                observed = observedConfigPackages(
                    capabilities.configSnapshots,
                    capabilities.blacklistOnlyConfigProtection
                ),
                changed = false,
                blacklistOnly = capabilities.blacklistOnlyConfigProtection
            )
        }
        if (capabilities.legacyPackages.isNotEmpty()) {
            val missing = packages - capabilities.legacyPackages
            results += GuardResult(
                success = missing.isEmpty(),
                available = true,
                changed = false,
                applicable = true,
                message = if (missing.isEmpty()) {
                    "TCL Guard whitelist is active (${capabilities.legacyPackages.size} entries)"
                } else {
                    "TCL Guard whitelist is missing: ${missing.joinToString(", ")}"
                },
                observedPackages = capabilities.legacyPackages,
                effectivePackages = capabilities.legacyPackages
            )
        } else if (capabilities.legacyDump != null &&
            capabilities.configSnapshots.isEmpty()
        ) {
            results += GuardResult(
                success = false,
                available = false,
                changed = false,
                applicable = true,
                message = "TCL Guard returned no parseable whitelist",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }
        return if (results.isEmpty()) {
            unsupportedOemResult(capabilities)
        } else {
            combineGuardResults(packages, results)
        }
    }

    private fun combineGuardResults(
        packages: Set<String>,
        results: List<GuardResult>
    ): GuardResult {
        val applicableResults = results.filter { it.applicable }
        val effective = packages.filterTo(linkedSetOf()) { packageName ->
            applicableResults.all { packageName in it.effectivePackages }
        }
        return GuardResult(
            success = results.all { it.success },
            available = results.any { it.available },
            changed = results.any { it.changed },
            applicable = applicableResults.isNotEmpty(),
            message = results.joinToString("; ") { it.message },
            observedPackages = results.flatMapTo(linkedSetOf()) {
                it.observedPackages
            },
            effectivePackages = effective
        )
    }

    private fun ensureLegacyWhitelist(
        packages: Set<String>,
        current: Set<String>,
        shell: (String) -> ShellResult
    ): GuardResult {
        val updated = GuardProtocol.mergeWhitelist(current, packages)
        if (updated == current) {
            return GuardResult(
                success = true,
                available = true,
                changed = false,
                applicable = true,
                message = "TCL Guard whitelist verified (${current.size} entries)",
                observedPackages = current,
                effectivePackages = current
            )
        }
        val setResult = shell(GuardProtocol.setWhitelistCommand(updated))
        if (setResult.exitCode != 0) {
            return GuardResult(
                success = false,
                available = true,
                changed = false,
                applicable = true,
                message = "TCL Guard rejected whitelist update: ${brief(setResult.output)}",
                observedPackages = current,
                effectivePackages = current
            )
        }
        val verification = shell(GuardProtocol.DUMP_COMMAND)
        val verified = if (verification.exitCode == 0) {
            GuardProtocol.parseKillWhitelist(verification.output)
        } else {
            emptySet()
        }
        val missing = packages - verified
        return GuardResult(
            success = missing.isEmpty(),
            available = true,
            changed = missing.isEmpty(),
            applicable = true,
            message = if (missing.isEmpty()) {
                "TCL Guard whitelist restored (${verified.size} entries)"
            } else {
                "TCL Guard whitelist is still missing: ${missing.joinToString(", ")}"
            },
            observedPackages = current,
            effectivePackages = verified
        )
    }

    private fun ensureConfigProtection(
        packages: Set<String>,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult
    ): GuardResult {
        val observed = observedConfigPackages(
            capabilities.configSnapshots,
            capabilities.blacklistOnlyConfigProtection
        )
        var changed = false
        val verifiedSnapshots =
            mutableListOf<TclProtectionProtocol.ConfigSnapshot>()
        val errors = mutableListOf<String>()

        capabilities.configSnapshots.forEach { original ->
            val latestResult = shell(original.queryCommand)
            val snapshot = if (isUsableConfigQuery(latestResult)) {
                TclProtectionProtocol.parseConfig(
                    original.spec,
                    original.authority,
                    latestResult.output
                )
            } else {
                null
            }
            if (snapshot == null) {
                errors += "${original.spec.label} could not be reread safely"
                return@forEach
            }
            val packagesToPersist = if (
                snapshot.spec.module ==
                TclProtectionProtocol.TGUARD_MEMORY_MANAGER.module
            ) {
                packages + capabilities.legacyPackages
            } else {
                packages
            }
            val moduleChanged = snapshot.protect(packagesToPersist)
            if (moduleChanged) {
                val update = shell(TclProtectionProtocol.updateCommand(snapshot))
                if (update.exitCode != 0 ||
                    !TclProtectionProtocol.isContentUpdateSuccessful(update.output)
                ) {
                    errors += "${snapshot.spec.label} update failed: ${brief(update.output)}"
                    return@forEach
                }
                changed = true
            }
            val verification = shell(snapshot.queryCommand)
            val verified = TclProtectionProtocol.parseConfig(
                snapshot.spec,
                snapshot.authority,
                verification.output
            )
            if (verification.exitCode != 0 || verified == null) {
                errors += "${snapshot.spec.label} could not be verified"
            } else {
                verifiedSnapshots += verified
            }
        }

        if (errors.isNotEmpty()) {
            return GuardResult(
                success = false,
                available = true,
                changed = changed,
                applicable = true,
                message = errors.joinToString("; "),
                observedPackages = observed,
                effectivePackages = if (
                    verifiedSnapshots.size == capabilities.configSnapshots.size
                ) {
                    effectiveConfigPackages(
                        packages,
                        verifiedSnapshots,
                        capabilities.blacklistOnlyConfigProtection
                    )
                } else {
                    emptySet()
                }
            )
        }
        return configProtectionResult(
            packages = packages,
            snapshots = verifiedSnapshots,
            observed = observed,
            changed = changed,
            blacklistOnly = capabilities.blacklistOnlyConfigProtection
        )
    }

    private fun configProtectionResult(
        packages: Set<String>,
        snapshots: List<TclProtectionProtocol.ConfigSnapshot>,
        observed: Set<String>,
        changed: Boolean,
        blacklistOnly: Boolean
    ): GuardResult {
        val effective = effectiveConfigPackages(
            packages,
            snapshots,
            blacklistOnly
        )
        val missing = packages - effective
        val modules = snapshots.joinToString(" + ") { it.spec.module }
        val protectionKind = if (blacklistOnly) {
            "blacklist removal"
        } else {
            "process protection"
        }
        return GuardResult(
            success = missing.isEmpty(),
            available = true,
            changed = changed && missing.isEmpty(),
            applicable = true,
            message = if (missing.isEmpty()) {
                if (changed) {
                    "TCL $modules $protectionKind restored"
                } else {
                    "TCL $modules $protectionKind verified"
                }
            } else {
                "TCL $modules protection is missing: ${missing.joinToString(", ")}"
            },
            observedPackages = observed,
            effectivePackages = effective
        )
    }

    private fun ensureAppBootPolicy(
        packages: Set<String>,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult
    ): PolicyResult {
        if (!capabilities.appBootPolicyEnforceable) {
            return dormantEarlyR75AppBootPolicyResult()
        }
        if (capabilities.malformedAppBootPolicy) {
            return PolicyResult(
                success = false,
                applicable = true,
                changed = false,
                message = "TCL AppBootPolicy is unreadable; startup policy was not changed"
            )
        }
        val detected = capabilities.appBootPolicy
            ?: return unsupportedAppBootPolicyResult()
        if (detected.foregroundPolicyMode == null) {
            return PolicyResult(
                success = true,
                applicable = false,
                changed = false,
                message = "TCL AppBootPolicy has no recognized foreground-service policy"
            )
        }

        val latestResult = shell(detected.queryCommand)
        val latest = if (isUsableConfigQuery(latestResult)) {
            TclProtectionProtocol.parseAppBootPolicy(
                detected.authority,
                latestResult.output
            )
        } else {
            null
        }
        if (latest == null || latest.foregroundPolicyMode == null) {
            return PolicyResult(
                success = false,
                applicable = true,
                changed = false,
                message = "TCL AppBootPolicy could not be reread safely"
            )
        }

        val changed = latest.protectPackages(packages)
        if (changed) {
            latest.advanceDynamicVersion()
            val update = shell(TclProtectionProtocol.updateCommand(latest))
            if (update.exitCode != 0 ||
                !TclProtectionProtocol.isContentUpdateSuccessful(update.output)
            ) {
                return PolicyResult(
                    success = false,
                    applicable = true,
                    changed = false,
                    message = "TCL AppBootPolicy update failed: ${brief(update.output)}"
                )
            }
        }

        val verification = shell(latest.queryCommand)
        val verified = if (isUsableConfigQuery(verification)) {
            TclProtectionProtocol.parseAppBootPolicy(
                latest.authority,
                verification.output
            )
        } else {
            null
        }
        val protected = verified?.arePackagesProtected(packages)
        return PolicyResult(
            success = protected == true,
            applicable = true,
            changed = changed && protected == true,
            message = when {
                protected == true && changed ->
                    "TCL AppBootPolicy startup and foreground protection restored"
                protected == true ->
                    "TCL AppBootPolicy startup and foreground protection verified"
                else ->
                    "TCL AppBootPolicy did not retain Guard Manager protection"
            }
        )
    }

    private fun verifyAppBootPolicy(
        packages: Set<String>,
        capabilities: OemCapabilities
    ): PolicyResult {
        if (!capabilities.appBootPolicyEnforceable) {
            return dormantEarlyR75AppBootPolicyResult()
        }
        if (capabilities.malformedAppBootPolicy) {
            return PolicyResult(
                success = false,
                applicable = true,
                changed = false,
                message = "TCL AppBootPolicy is unreadable"
            )
        }
        val snapshot = capabilities.appBootPolicy
            ?: return unsupportedAppBootPolicyResult()
        val protected = snapshot.arePackagesProtected(packages)
        return when (protected) {
            true -> PolicyResult(
                success = true,
                applicable = true,
                changed = false,
                message = "TCL AppBootPolicy startup and foreground protection is active"
            )
            false -> PolicyResult(
                success = false,
                applicable = true,
                changed = false,
                message = "TCL AppBootPolicy is missing Guard Manager startup or foreground protection"
            )
            null -> PolicyResult(
                success = true,
                applicable = false,
                changed = false,
                message = "TCL AppBootPolicy has no recognized foreground-service policy"
            )
        }
    }

    private fun unsupportedAppBootPolicyResult(): PolicyResult =
        PolicyResult(
            success = true,
            applicable = false,
            changed = false,
            message = "No writable TCL AppBootPolicy foreground-service control was detected"
        )

    private fun dormantEarlyR75AppBootPolicyResult(): PolicyResult =
        PolicyResult(
            success = true,
            applicable = false,
            changed = false,
            message =
                "TCL AppBootPolicy is dormant on this early R75 build; " +
                    "boot receivers are managed directly"
        )

    private fun unsupportedOemResult(
        capabilities: OemCapabilities
    ): GuardResult {
        val expectedEndpointUnavailable =
            capabilities.tguardMajorVersion == 1 ||
                (
                    capabilities.tguardMajorVersion in 2..3 &&
                        capabilities.configProviderInstalled &&
                        !capabilities.configProviderReachable
                    )
        if (expectedEndpointUnavailable) {
            return GuardResult(
                success = false,
                available = false,
                changed = false,
                applicable = false,
                message = "${capabilities.label}; waiting for its protection endpoint",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        }
        val message = if (capabilities.oemDetected) {
            "${capabilities.label}; persistent process protection is unavailable, other protections remain usable"
        } else {
            "No supported TCL process-protection service or policy was detected"
        }
        return GuardResult(
            success = capabilities.oemDetected,
            available = capabilities.oemDetected,
            changed = false,
            applicable = false,
            message = message,
            observedPackages = emptySet(),
            effectivePackages = emptySet()
        )
    }

    private fun observedConfigPackages(
        snapshots: List<TclProtectionProtocol.ConfigSnapshot>,
        blacklistOnly: Boolean
    ): Set<String> = if (blacklistOnly) {
        emptySet()
    } else {
        snapshots.flatMapTo(linkedSetOf()) {
            it.protectedPackages()
        }
    }

    private fun effectiveConfigPackages(
        requested: Set<String>,
        snapshots: List<TclProtectionProtocol.ConfigSnapshot>,
        blacklistOnly: Boolean
    ): Set<String> {
        if (snapshots.isEmpty()) return emptySet()
        return requested.filterTo(linkedSetOf()) { packageName ->
            snapshots.all {
                it.isProtected(
                    packageName,
                    requirePositiveProtection = !blacklistOnly
                )
            }
        }
    }

    private fun applyBootPermissions(
        packageName: String,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        when (capabilities.startPermissionMode) {
            StartPermissionMode.NONE ->
                details += "No supported TCL start app-ops on this architecture"
            StartPermissionMode.TVWEISHI_NUMERIC ->
                applyTvweishiAutoLaunch(packageName, shell, details, failures)
            StartPermissionMode.TCL_NAMED ->
                applyNamedBootPermissions(
                    packageName,
                    capabilities.supportedNamedAppOps,
                    shell,
                    details,
                    failures
                )
            StartPermissionMode.TCL_BOOT_RECEIVERS ->
                applyBootReceiverPermission(
                    packageName,
                    shell,
                    details,
                    failures
                )
        }
    }

    private fun applyNamedBootPermissions(
        packageName: String,
        supportedOperations: Set<String>,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val applicableOperations = START_APP_OPS.filter { operation ->
            operation in supportedOperations &&
            readNamedAppOpState(packageName, operation, shell) !=
                ProtectionState.NOT_APPLICABLE
        }
        applicableOperations.forEach { operation ->
            val result = shell("appops set $packageName $operation allow")
            if (result.exitCode != 0) {
                failures += "$operation update failed for $packageName: ${brief(result.output)}"
            }
        }
        val missing = applicableOperations.filter {
            readNamedAppOpState(packageName, it, shell) != ProtectionState.ACTIVE
        }
        if (applicableOperations.isEmpty()) {
            details += "No TCL start permissions requested by $packageName"
        } else if (missing.isEmpty()) {
            details += "TCL boot and association permissions verified for $packageName"
        } else {
            failures += "Boot permissions not verified for $packageName: ${missing.joinToString(", ")}"
        }
    }

    private fun applyBootReceiverPermission(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val allReceivers = bootReceiverComponents(packageName, true)
        if (allReceivers == null) {
            failures += "BOOT_COMPLETED receiver discovery failed for $packageName"
            return
        }
        if (allReceivers.isEmpty()) {
            details += "No BOOT_COMPLETED receiver requested by $packageName"
            return
        }
        val enabledBefore = bootReceiverComponents(packageName, false)
        if (enabledBefore == null) {
            failures += "Enabled boot receivers could not be read for $packageName"
            return
        }
        val initiallyMissing = allReceivers - enabledBefore
        initiallyMissing.forEach { componentName ->
            val command = BootReceiverProtocol.enableCommand(
                packageName,
                componentName
            )
            if (command == null) {
                failures += "Unsafe boot receiver name rejected for $packageName"
                return@forEach
            }
            val result = shell(command)
            if (result.exitCode != 0) {
                failures +=
                    "Boot receiver enable failed for $componentName: " +
                    brief(result.output)
            }
        }
        val enabledAfter = bootReceiverComponents(packageName, false)
        val missingAfter = if (enabledAfter == null) {
            allReceivers
        } else {
            allReceivers - enabledAfter
        }
        when {
            enabledAfter == null ->
                failures += "Boot receivers could not be verified for $packageName"
            missingAfter.isNotEmpty() ->
                failures +=
                    "Boot receivers remain disabled for $packageName: " +
                    missingAfter.joinToString(", ")
            initiallyMissing.isNotEmpty() ->
                details +=
                    "BOOT_COMPLETED receivers restored for $packageName " +
                    "(${allReceivers.size})"
            else ->
                details +=
                    "BOOT_COMPLETED receivers verified for $packageName " +
                    "(${allReceivers.size})"
        }
    }

    private fun applyTvweishiAutoLaunch(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val result = shell(
            "appops set $packageName ${TclProtectionProtocol.LEGACY_AUTO_LAUNCH_OP} allow"
        )
        if (result.exitCode != 0 ||
            readTvweishiAutoLaunchState(packageName, shell) != ProtectionState.ACTIVE
        ) {
            failures += "Legacy TV Safety Guard auto-launch was not verified for $packageName"
        } else {
            details += "Legacy TV Safety Guard auto-launch verified for $packageName"
        }
    }

    private fun verifyBootPermissions(
        packageName: String,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        when (capabilities.startPermissionMode) {
            StartPermissionMode.NONE ->
                details += "No supported TCL start app-ops on this architecture"
            StartPermissionMode.TVWEISHI_NUMERIC -> {
                if (readTvweishiAutoLaunchState(packageName, shell) ==
                    ProtectionState.ACTIVE
                ) {
                    details += "Legacy TV Safety Guard auto-launch is active for $packageName"
                } else {
                    failures += "Legacy TV Safety Guard auto-launch is not active for $packageName"
                }
            }
            StartPermissionMode.TCL_NAMED ->
                verifyNamedBootPermissions(
                    packageName,
                    capabilities.supportedNamedAppOps,
                    shell,
                    details,
                    failures
                )
            StartPermissionMode.TCL_BOOT_RECEIVERS ->
                verifyBootReceiverPermission(packageName, details, failures)
        }
    }

    private fun verifyNamedBootPermissions(
        packageName: String,
        supportedOperations: Set<String>,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val states = START_APP_OPS
            .filter { it in supportedOperations }
            .associateWith { operation ->
                readNamedAppOpState(packageName, operation, shell)
            }
        val applicable = states.filterValues {
            it != ProtectionState.NOT_APPLICABLE
        }
        val missing = applicable.filterValues {
            it != ProtectionState.ACTIVE
        }.keys
        if (applicable.isEmpty()) {
            details += "No TCL start permissions requested by $packageName"
        } else if (missing.isEmpty()) {
            details += "TCL boot and association permissions are active for $packageName"
        } else {
            failures +=
                "Boot permissions are not active for $packageName: ${missing.joinToString(", ")}"
        }
    }

    private fun verifyBootReceiverPermission(
        packageName: String,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        when (readBootReceiverState(packageName)) {
            ProtectionState.ACTIVE ->
                details += "BOOT_COMPLETED receivers are active for $packageName"
            ProtectionState.NOT_APPLICABLE ->
                details += "No BOOT_COMPLETED receiver requested by $packageName"
            ProtectionState.INACTIVE ->
                failures += "BOOT_COMPLETED receivers are not active for $packageName"
        }
    }

    private fun applyAppStateController(
        packages: Set<String>,
        capabilities: OemCapabilities,
        requestEnrollment: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        if (!capabilities.appStateController) return
        packages.forEach { packageName ->
            val disabledBefore = readPackageDisabled(packageName, shell)
            if (disabledBefore == null) {
                failures += "AppStateController package state could not be read for $packageName"
                return@forEach
            }
            if (disabledBefore || requestEnrollment) {
                val enable = shell("pm enable --user 0 $packageName")
                if (enable.exitCode != 0) {
                    failures += "AppStateController enable request failed for $packageName: ${brief(enable.output)}"
                    return@forEach
                }
            }
            val disabledAfter = readPackageDisabled(packageName, shell)
            if (disabledAfter == null) {
                failures += "AppStateController package state could not be verified for $packageName"
            } else if (disabledAfter) {
                failures += "AppStateController left $packageName disabled"
            } else {
                details += if (requestEnrollment) {
                    "AppStateController enable-list enrollment requested for $packageName (experimental)"
                } else if (disabledBefore) {
                    "AppStateController package state restored for $packageName"
                } else {
                    "AppStateController package state verified for $packageName"
                }
            }
        }
    }

    private fun verifyAppStateController(
        packages: Set<String>,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        if (!capabilities.appStateController) return
        packages.forEach { packageName ->
            val disabled = readPackageDisabled(packageName, shell)
            if (disabled == null) {
                failures += "AppStateController package state could not be read for $packageName"
            } else if (disabled) {
                failures += "AppStateController package is disabled: $packageName"
            } else {
                details += "AppStateController package is enabled: $packageName"
            }
        }
    }

    private fun readPackageDisabled(
        packageName: String,
        shell: (String) -> ShellResult
    ): Boolean? {
        val result = shell("pm list packages -d $packageName")
        if (result.exitCode != 0) return null
        return GuardProtocol.containsPackage(result.output, packageName)
    }

    private fun applyDeviceIdleExemption(
        packageName: String,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        val result = shell("dumpsys deviceidle whitelist +$packageName")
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
        verifyAlwaysOnVpnResult(config, shell, details, failures, "verified")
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
        verifyAlwaysOnVpnResult(config, shell, details, failures, "active")
    }

    private fun verifyAlwaysOnVpnResult(
        config: ProtectionConfig,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>,
        activeWord: String
    ) {
        val vpnPackage = config.alwaysOnVpnPackage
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
                "Always-on VPN is $activeWord for $vpnPackage (lockdown $expectedLockdown)"
            }
        } else {
            failures += "Always-on VPN does not match the selected configuration"
        }
    }

    private fun readAppStatuses(
        packages: Set<String>,
        guardResult: GuardResult,
        capabilities: OemCapabilities,
        shell: (String) -> ShellResult
    ): List<AppProtectionStatus> {
        val processDump = shell("ps -A")
        val batteryDump = shell("dumpsys deviceidle whitelist")
        val currentVpn = shell("settings get secure always_on_vpn_app")
        return packages.sorted().map { packageName ->
            val bootState = when (capabilities.startPermissionMode) {
                StartPermissionMode.NONE -> ProtectionState.NOT_APPLICABLE
                StartPermissionMode.TVWEISHI_NUMERIC ->
                    readTvweishiAutoLaunchState(packageName, shell)
                StartPermissionMode.TCL_NAMED -> if (
                    AppOpRequestClassifier.AUTO_START in
                    capabilities.supportedNamedAppOps
                ) {
                    readNamedAppOpState(
                        packageName,
                        AppOpRequestClassifier.AUTO_START,
                        shell
                    )
                } else {
                    ProtectionState.NOT_APPLICABLE
                }
                StartPermissionMode.TCL_BOOT_RECEIVERS ->
                    readBootReceiverState(packageName)
            }
            val associationState = when (capabilities.startPermissionMode) {
                StartPermissionMode.TCL_NAMED -> if (
                    AppOpRequestClassifier.ASSOCIATION_START in
                    capabilities.supportedNamedAppOps
                ) {
                    readNamedAppOpState(
                        packageName,
                        AppOpRequestClassifier.ASSOCIATION_START,
                        shell
                    )
                } else {
                    ProtectionState.NOT_APPLICABLE
                }
                else -> ProtectionState.NOT_APPLICABLE
            }
            AppProtectionStatus(
                packageName = packageName,
                running = state(
                    processDump.exitCode == 0 &&
                        GuardProtocol.isProcessRunning(
                            processDump.output,
                            packageName
                        )
                ),
                killWhitelist = if (guardResult.applicable) {
                    state(packageName in guardResult.effectivePackages)
                } else {
                    ProtectionState.NOT_APPLICABLE
                },
                bootPermission = bootState,
                associationPermission = associationState,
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

    private fun readBootReceiverState(packageName: String): ProtectionState {
        val allReceivers = bootReceiverComponents(packageName, true)
            ?: return ProtectionState.INACTIVE
        if (allReceivers.isEmpty()) return ProtectionState.NOT_APPLICABLE
        val enabledReceivers = bootReceiverComponents(packageName, false)
            ?: return ProtectionState.INACTIVE
        return state(enabledReceivers.containsAll(allReceivers))
    }

    private fun readNamedAppOpState(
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

    private fun readTvweishiAutoLaunchState(
        packageName: String,
        shell: (String) -> ShellResult
    ): ProtectionState {
        val result = shell(
            "appops get $packageName ${TclProtectionProtocol.LEGACY_AUTO_LAUNCH_OP}"
        )
        return if (result.exitCode == 0 &&
            TclProtectionProtocol.isAnyAppOpAllowed(result.output)
        ) {
            ProtectionState.ACTIVE
        } else {
            ProtectionState.INACTIVE
        }
    }

    private fun prependManagedPackages(
        packages: Set<String>,
        details: MutableList<String>
    ) {
        if (packages.isNotEmpty()) {
            details.add(0, "Managed packages: ${packages.joinToString(", ")}")
        }
    }

    private fun brief(output: String): String =
        output.lineSequence().firstOrNull { it.isNotBlank() }?.take(160) ?: "no output"

    private fun state(active: Boolean): ProtectionState =
        if (active) ProtectionState.ACTIVE else ProtectionState.INACTIVE

    private fun isUsableConfigQuery(result: ShellResult): Boolean =
        result.exitCode == 0 &&
            !result.output.contains("Could not find provider", ignoreCase = true) &&
            !result.output.contains("Error while accessing provider", ignoreCase = true) &&
            !result.output.contains("Unknown URI", ignoreCase = true)

    private enum class StartPermissionMode {
        TCL_NAMED,
        TCL_BOOT_RECEIVERS,
        TVWEISHI_NUMERIC,
        NONE
    }

    private enum class AppOpAvailability {
        SUPPORTED,
        UNSUPPORTED,
        UNKNOWN
    }

    private data class OemCapabilities(
        val label: String,
        val legacyDump: ShellResult?,
        val legacyPackages: Set<String>,
        val configSnapshots: List<TclProtectionProtocol.ConfigSnapshot>,
        val malformedConfigModules: Set<String>,
        val appBootPolicy: TclProtectionProtocol.AppBootPolicySnapshot?,
        val malformedAppBootPolicy: Boolean,
        val appBootPolicyEnforceable: Boolean,
        val blacklistOnlyConfigProtection: Boolean,
        val startPermissionMode: StartPermissionMode,
        val supportedNamedAppOps: Set<String>,
        val appStateController: Boolean,
        val tguardMajorVersion: Int? = null,
        val configProviderInstalled: Boolean = false,
        val configProviderReachable: Boolean = false,
        val oemDetected: Boolean
    )

    private data class GuardResult(
        val success: Boolean,
        val available: Boolean,
        val changed: Boolean,
        val applicable: Boolean,
        val message: String,
        val observedPackages: Set<String>,
        val effectivePackages: Set<String>
    )

    private data class PolicyResult(
        val success: Boolean,
        val applicable: Boolean,
        val changed: Boolean,
        val message: String
    )

    private data class ConfigProbe(
        val snapshot: TclProtectionProtocol.ConfigSnapshot?,
        val providerReachable: Boolean,
        val malformed: Boolean
    )

    private data class AppBootProbe(
        val snapshot: TclProtectionProtocol.AppBootPolicySnapshot?,
        val providerReachable: Boolean,
        val malformed: Boolean
    )

    private companion object {
        val START_APP_OPS = listOf(
            AppOpRequestClassifier.AUTO_START,
            AppOpRequestClassifier.ASSOCIATION_START
        )
        val CONFIG_SPECS = listOf(
            TclProtectionProtocol.TGUARD_MEMORY_MANAGER,
            TclProtectionProtocol.BACKGROUND_PROCESS,
            TclProtectionProtocol.STANDBY_PROCESS
        )
        val EARLY_R75_ENFORCEABLE_CONFIG_MODULES = setOf(
            TclProtectionProtocol.BACKGROUND_PROCESS.module,
            TclProtectionProtocol.STANDBY_PROCESS.module
        )
        const val KNOWN_V189_TGUARD_VERSION = "1.01.09"
    }
}
