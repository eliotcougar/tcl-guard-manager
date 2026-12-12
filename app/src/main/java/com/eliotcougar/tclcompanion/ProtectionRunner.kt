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
    ): ProtectionReport = fullCycle(config, shell, repair = true)

    fun verify(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport = fullCycle(config, shell, repair = false)

    private fun fullCycle(
        config: ProtectionConfig,
        shell: (String) -> ShellResult,
        repair: Boolean
    ): ProtectionReport {
        val details = mutableListOf<String>()
        val failures = mutableListOf<String>()
        val packages = resolveInstalledPackages(config, failures)
        val capabilities = detectCapabilities(shell)

        details += "Detected OEM architecture: ${capabilities.label}"
        val guard = if (repair) {
            ensureOemProtection(packages, capabilities, shell)
        } else {
            verifyOemProtection(packages, capabilities)
        }
        details += guard.message
        if (!guard.success) failures += guard.message
        val appBoot = if (repair) {
            ensureAppBootPolicy(packages, capabilities, shell)
        } else {
            verifyAppBootPolicy(packages, capabilities)
        }
        details += appBoot.message
        if (appBoot.applicable && !appBoot.success) failures += appBoot.message

        // A disabled app can hide its receivers and VPN service. Restore it
        // before asking PackageManager which components are available.
        if (capabilities.appStateController) {
            checkPackageStates(packages, repair, shell, details, failures)
        }
        val permissions = packages.associateWith {
            checkStartPermissions(it, capabilities, repair, shell, details, failures)
        }
        val exemptions = checkBatteryExemptions(packages, repair, shell, details, failures)
        val selectedVpn = checkAlwaysOnVpn(config, repair, shell, details, failures)
        val processes = shell("ps -A").takeIf { it.exitCode == 0 }
            ?.let { GuardProtocol.runningPackages(it.output) }.orEmpty()
        // Build the table from the same final reads that determined success.
        val statuses = packages.sorted().map { name ->
            val start = permissions.getValue(name)
            AppProtectionStatus(
                packageName = name,
                running = state(name in processes),
                killWhitelist = if (guard.applicable) state(name in guard.effectivePackages)
                    else ProtectionState.NOT_APPLICABLE,
                bootPermission = start.boot,
                associationPermission = start.association,
                batteryExemption = state(name in exemptions),
                alwaysOnVpn = if (name == selectedVpn) ProtectionState.ACTIVE
                    else ProtectionState.NOT_APPLICABLE
            )
        }
        prependManagedPackages(packages, details)
        val issueCount = failures.distinct().size
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = issueCount == 0,
            guardAvailable = guard.available,
            guardChanged = guard.changed || appBoot.changed,
            summary = when {
                issueCount == 0 && repair -> "All available protections verified (${capabilities.label})"
                issueCount == 0 -> "All available protections are active (${capabilities.label})"
                repair -> "Protection applied with $issueCount issue(s)"
                else -> "Verification found $issueCount issue(s)"
            },
            details = (details + failures).distinct(),
            issues = failures.distinct(),
            fullVerification = true,
            observedGuardPackages = guard.observedPackages,
            appStatuses = statuses,
            oemArchitecture = capabilities.label
        )
    }

    fun monitorGuard(
        config: ProtectionConfig,
        shell: (String) -> ShellResult
    ): ProtectionReport = monitorGuard(config, emptyMap(), shell)

    fun monitorGuard(
        config: ProtectionConfig,
        directReads: Map<String, TclProtectionProtocol.PolicySnapshot>,
        shell: (String) -> ShellResult
    ): ProtectionReport {
        val failures = mutableListOf<String>()
        val details = mutableListOf<String>()
        val installedPackages = resolveInstalledPackages(config, failures)
        val capabilities = detectCapabilities(shell, monitoring = true, directReads = directReads)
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
        if (capabilities.appStateController) {
            checkPackageStates(installedPackages, true, shell, details, failures)
        }
        return ProtectionReport(
            connectionState = ConnectionState.CONNECTED,
            complete = failures.isEmpty(),
            guardAvailable = guardResult.available,
            guardChanged = guardResult.changed || appBootResult.changed,
            summary = if (failures.isEmpty()) {
                guardResult.message
            } else {
                "OEM protection monitoring failed"
            },
            details = (details + failures).distinct(),
            issues = failures.distinct(),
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
        shell: (String) -> ShellResult,
        monitoring: Boolean = false,
        directReads: Map<String, TclProtectionProtocol.PolicySnapshot> = emptyMap()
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
        // These facts last only for the current pass. Next time a provider
        // that was starting up or replaced gets a fresh chance to respond.
        val missingAuthorities = mutableSetOf<String>()
        CONFIG_SPECS.forEach { spec ->
            val probe = probePolicy(missingAuthorities, shell, spec::queryCommand) { authority, result ->
                if (result == null) {
                    directReads[spec.uri(authority)] as? TclProtectionProtocol.ConfigSnapshot
                } else {
                    TclProtectionProtocol.parseConfig(spec, authority, result.output)
                }
            }
            configProviderReachable =
                configProviderReachable || probe.providerReachable
            if (probe.snapshot != null) {
                detectedConfigSnapshots += probe.snapshot
            } else if (probe.malformed) {
                malformedModules += spec.module
            }
        }
        val appBootProbe = probePolicy(
            missingAuthorities, shell, TclProtectionProtocol::appBootPolicyQueryCommand
        ) { authority, result ->
            if (result == null) {
                directReads["content://$authority/AppBootPolicy"] as? TclProtectionProtocol.AppBootPolicySnapshot
            } else {
                TclProtectionProtocol.parseAppBootPolicy(authority, result.output)
            }
        }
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
        // The light monitor needs only the one operation that distinguishes
        // early R75. Full checks can reuse the manager's own probe results.
        val hybridCandidate = tguardMajorVersion == 1 && backgroundProcess
        val knownV189 = tguardVersionName?.startsWith(KNOWN_V189_TGUARD_VERSION) == true
        val operations = when {
            !tguardInstalled && !legacyLooksPresent -> emptyList()
            !monitoring -> START_APP_OPS
            hybridCandidate && !knownV189 -> listOf(AppOpRequestClassifier.AUTO_START)
            else -> emptyList()
        }
        val namedAppOps = operations.associateWith { operation ->
            shell("appops get $companionPackage $operation")
        }.filterValues { !TclProtectionProtocol.isUnknownAppOp(it.output) }
        val earlyR75 = hybridCandidate &&
            (knownV189 || AppOpRequestClassifier.AUTO_START !in namedAppOps)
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
            namedAppOps = namedAppOps,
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

    private fun <T> probePolicy(
        missingAuthorities: MutableSet<String>,
        shell: (String) -> ShellResult,
        command: (String) -> String,
        read: (String, ShellResult?) -> T?
    ): PolicyProbe<T> {
        var reachable = false
        var malformed = false
        for (authority in TclProtectionProtocol.CONFIG_AUTHORITIES) {
            // A successful direct check includes read-back after any write.
            // Only fall back to shell for an unverified module or authority.
            read(authority, null)?.let { return PolicyProbe(it, true, false) }
            if (authority in missingAuthorities) continue
            val result = shell(command(authority))
            if (!isUsableConfigQuery(result)) {
                if ("config_content=" !in result.output &&
                    result.output.contains("Could not find provider", ignoreCase = true)
                ) {
                    missingAuthorities += authority
                }
                continue
            }
            reachable = true
            read(authority, result)?.let { return PolicyProbe(it, true, false) }
            if ("config_content=" in result.output) malformed = true
        }
        return PolicyProbe(null, reachable, malformed)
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
                message = "TCL config is unreadable (${capabilities.malformedConfigModules.joinToString()})",
                observedPackages = emptySet(),
                effectivePackages = emptySet()
            )
        } else if (capabilities.configSnapshots.isNotEmpty()) {
            results += synchronized(TclProtectionProtocol.writeLock) {
                ensureConfigProtection(packages, capabilities, shell)
            }
        }
        if (capabilities.legacyPackages.isNotEmpty()) {
            results += ensureLegacyWhitelist(
                packages,
                capabilities.legacyPackages,
                shell
            )
        } else if (capabilities.unreadableLegacyWhitelist) {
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
        } else if (capabilities.unreadableLegacyWhitelist) {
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
        val failed = results.filterNot { it.success }
        val effective = packages.filterTo(linkedSetOf()) { packageName ->
            applicableResults.all { packageName in it.effectivePackages }
        }
        return GuardResult(
            success = failed.isEmpty(),
            available = results.any { it.available },
            changed = results.any { it.changed },
            applicable = applicableResults.isNotEmpty(),
            message = failed.ifEmpty { results }.joinToString(". ") { it.message },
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
        if (current.containsAll(packages)) {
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
        // Discovery and persistent-policy repairs can take several seconds.
        // A cloud refresh in that window must not lose newly added entries.
        val fresh = shell(GuardProtocol.DUMP_COMMAND)
        val latest = GuardProtocol.parseKillWhitelist(fresh.output)
        if (fresh.exitCode != 0 || latest.isEmpty()) {
            return GuardResult(
                success = false, available = false, changed = false, applicable = true,
                message = "TCL Guard whitelist could not be reread safely",
                observedPackages = current, effectivePackages = emptySet()
            )
        }
        val updated = GuardProtocol.mergeWhitelist(latest, packages)
        if (latest == updated) {
            return GuardResult(
                success = true, available = true, changed = false, applicable = true,
                message = "TCL Guard whitelist verified (${latest.size} entries)",
                observedPackages = latest, effectivePackages = latest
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
                observedPackages = latest,
                effectivePackages = latest
            )
        }
        val verification = shell(GuardProtocol.DUMP_COMMAND)
        val verified = if (verification.exitCode == 0) {
            GuardProtocol.parseKillWhitelist(verification.output)
        } else {
            emptySet()
        }
        val missing = updated - verified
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
            observedPackages = latest,
            effectivePackages = verified
        )
    }

    private fun updatePolicy(
        snapshot: TclProtectionProtocol.PolicySnapshot,
        original: ShellResult,
        shell: (String) -> ShellResult
    ): String? {
        var result = shell(TclProtectionProtocol.updateCommand(snapshot))
        // Android 11's content tool can reject JSON colons before calling the
        // provider, then exit with code 0. Retry only that parser error and
        // only if the previously validated single row has not changed.
        if (result.output.lineSequence().any {
                it.startsWith("[ERROR] Binding not well formed: config_content:s:")
            }
        ) {
            if (shell(snapshot.queryCommand) != original) return "provider row changed during update"
            result = shell(TclProtectionProtocol.updateCommand(snapshot, escapeColons = true))
        }
        // Some versions print nothing on success. Both callers must read back
        // the row even when the tool reports one row updated.
        return if (result.exitCode == 0 &&
            (result.output.isBlank() || TclProtectionProtocol.isContentUpdateSuccessful(result.output))
        ) null else brief(result.output)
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
            val packagesToPersist = if (original.spec == TclProtectionProtocol.TGUARD_MEMORY_MANAGER) {
                packages + capabilities.legacyPackages
            } else packages
            if (packagesToPersist.all { original.isProtected(it) }) {
                verifiedSnapshots += original
                return@forEach
            }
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
            if (!snapshot.protect(packagesToPersist)) {
                verifiedSnapshots += snapshot
                return@forEach
            }
            val error = updatePolicy(snapshot, latestResult, shell)
            if (error != null) {
                errors += "${snapshot.spec.label} update failed: $error"
                return@forEach
            }
            val verification = shell(snapshot.queryCommand)
            val verified = TclProtectionProtocol.parseConfig(
                snapshot.spec,
                snapshot.authority,
                verification.output
            )
            if (!isUsableConfigQuery(verification) || verified == null ||
                (!capabilities.blacklistOnlyConfigProtection &&
                    !verified.protectedPackages().containsAll(snapshot.protectedPackages()))
            ) {
                errors += "${snapshot.spec.label} could not be verified"
            } else {
                changed = true
                verifiedSnapshots += verified
            }
        }

        if (errors.isNotEmpty()) {
            return GuardResult(
                success = false,
                available = true,
                changed = changed,
                applicable = true,
                message = errors.joinToString(". "),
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
                message = "TCL AppBootPolicy is unreadable"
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

        if (detected.arePackagesProtected(packages) == true) {
            return verifyAppBootPolicy(packages, capabilities)
        }
        return synchronized(TclProtectionProtocol.writeLock) {
            repairAppBootPolicy(detected, packages, shell)
        }
    }

    private fun repairAppBootPolicy(
        detected: TclProtectionProtocol.AppBootPolicySnapshot,
        packages: Set<String>,
        shell: (String) -> ShellResult
    ): PolicyResult {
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
            val error = updatePolicy(latest, latestResult, shell)
            if (error != null) {
                return PolicyResult(
                    success = false,
                    applicable = true,
                    changed = false,
                    message = "TCL AppBootPolicy update failed: $error"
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
        val protected = verified?.arePackagesProtected(packages) == true && verified.retainsPolicy(latest)
        return PolicyResult(
            success = protected,
            applicable = true,
            changed = changed && protected,
            message = when {
                protected && changed ->
                    "TCL AppBootPolicy startup and foreground protection restored"
                protected ->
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

    private data class StartPermissions(
        val boot: ProtectionState = ProtectionState.NOT_APPLICABLE,
        val association: ProtectionState = ProtectionState.NOT_APPLICABLE
    )

    private fun checkStartPermissions(
        name: String,
        capabilities: OemCapabilities,
        repair: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ): StartPermissions {
        return when (capabilities.startPermissionMode) {
            StartPermissionMode.NONE -> StartPermissions()
            StartPermissionMode.TCL_BOOT_RECEIVERS ->
                StartPermissions(boot = checkBootReceivers(name, repair, shell, details, failures))
            StartPermissionMode.TVWEISHI_NUMERIC -> {
                val operation = TclProtectionProtocol.LEGACY_AUTO_LAUNCH_OP
                fun isAllowed(): Boolean {
                    val result = shell("appops get $name $operation")
                    return result.exitCode == 0 && TclProtectionProtocol.isAnyAppOpAllowed(result.output)
                }
                var active = isAllowed()
                if (repair && !active) {
                    val update = shell("appops set $name $operation allow")
                    active = isAllowed()
                    if (update.exitCode != 0) failures += "Auto-launch update failed for $name"
                }
                if (active) details += "Legacy TV Safety Guard auto-launch verified for $name"
                else failures += "Legacy TV Safety Guard auto-launch is not active for $name"
                StartPermissions(boot = state(active))
            }
            StartPermissionMode.TCL_NAMED -> {
                fun check(operation: String): ProtectionState {
                    val probe = capabilities.namedAppOps[operation]
                        ?: return ProtectionState.NOT_APPLICABLE
                    val command = "appops get $name $operation"
                    val before = if (name == companionPackage) probe else shell(command)
                    val mode = if (before.exitCode == 0) {
                        GuardProtocol.appOpMode(before.output, operation)
                    } else null
                    if (mode.equals("allow", ignoreCase = true)) return ProtectionState.ACTIVE
                    if (mode == null && !isAppOpRequested(name, operation)) {
                        return ProtectionState.NOT_APPLICABLE
                    }
                    if (repair) {
                        val update = shell("appops set $name $operation allow")
                        val after = shell(command)
                        if (update.exitCode != 0) {
                            failures += "$operation update failed for $name: ${brief(update.output)}"
                        }
                        if (after.exitCode == 0 && GuardProtocol.isAppOpAllowed(after.output, operation)) {
                            return ProtectionState.ACTIVE
                        }
                    }
                    failures += "$operation is not active for $name"
                    return ProtectionState.INACTIVE
                }
                StartPermissions(
                    boot = check(AppOpRequestClassifier.AUTO_START),
                    association = check(AppOpRequestClassifier.ASSOCIATION_START)
                )
            }
        }
    }

    private fun checkBootReceivers(
        name: String,
        repair: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ): ProtectionState {
        val all = bootReceiverComponents(name, true)
        if (all == null) {
            failures += "BOOT_COMPLETED receiver discovery failed for $name"
            return ProtectionState.INACTIVE
        }
        if (all.isEmpty()) return ProtectionState.NOT_APPLICABLE
        var enabled = bootReceiverComponents(name, false)
        if (repair && enabled != null && !enabled.containsAll(all)) {
            for (component in all - enabled) {
                val command = BootReceiverProtocol.enableCommand(name, component)
                if (command == null) {
                    failures += "Unsafe boot receiver name rejected for $name"
                    continue
                }
                val update = shell(command)
                if (update.exitCode != 0) {
                    failures += "Boot receiver enable failed for $component: ${brief(update.output)}"
                }
            }
            enabled = bootReceiverComponents(name, false)
        }
        val active = enabled?.containsAll(all) == true
        if (active) details += "BOOT_COMPLETED receivers verified for $name (${all.size})"
        else failures += "BOOT_COMPLETED receivers could not be verified for $name"
        return state(active)
    }

    private fun checkPackageStates(
        packages: Set<String>,
        repair: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ) {
        fun disabledPackages(): Set<String>? {
            val result = shell("pm list packages -d --user 0")
            return if (result.exitCode == 0) GuardProtocol.listedPackages(result.output) else null
        }
        val before = disabledPackages()
        if (before == null) {
            failures += "AppStateController package state could not be read"
            return
        }
        val disabled = packages.intersect(before)
        // Explicitly enabling an already-enabled app can kill its process.
        if (repair && disabled.isNotEmpty()) {
            for (name in disabled) {
                val update = shell("pm enable --user 0 $name")
                if (update.exitCode != 0) {
                    failures += "AppStateController enable request failed for $name: ${brief(update.output)}"
                }
            }
        }
        val after = if (repair && disabled.isNotEmpty()) disabledPackages() else before
        if (after == null) {
            failures += "AppStateController package state could not be verified"
            return
        }
        for (name in packages) {
            if (name in after) failures += "AppStateController package is disabled: $name"
            else details += "AppStateController package state verified for $name"
        }
    }

    private fun checkBatteryExemptions(
        packages: Set<String>,
        repair: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ): Set<String> {
        fun read(): Set<String> {
            val result = shell("dumpsys deviceidle whitelist")
            return if (result.exitCode == 0) GuardProtocol.idleExemptions(result.output) else emptySet()
        }
        val before = read()
        val missing = packages - before
        if (repair && missing.isNotEmpty()) {
            for (name in missing) {
                val update = shell("dumpsys deviceidle whitelist +$name")
                if (update.exitCode != 0) {
                    failures += "Battery exemption update failed for $name: ${brief(update.output)}"
                }
            }
        }
        val after = if (repair && missing.isNotEmpty()) read() else before
        for (name in packages) {
            if (name in after) details += "Battery exemption verified for $name"
            else failures += "Battery exemption not verified for $name"
        }
        return after
    }

    private fun checkAlwaysOnVpn(
        config: ProtectionConfig,
        repair: Boolean,
        shell: (String) -> ShellResult,
        details: MutableList<String>,
        failures: MutableList<String>
    ): String? {
        val appKey = "always_on_vpn_app"
        val lockdownKey = "always_on_vpn_lockdown"
        fun read(key: String): String? = shell("settings get secure $key")
            .takeIf { it.exitCode == 0 }?.output?.trim()
        var selected = read(appKey)
        if (!config.manageAlwaysOnVpn) {
            details += "Always-on VPN is not managed"
            return selected
        }
        val vpn = config.alwaysOnVpnPackage
        if (vpn != null && (!GuardProtocol.isValidPackageName(vpn) || !isVpnApp(vpn))) {
            failures += "Selected package is not an installed VPN app: $vpn"
            return selected
        }
        val expected = if (vpn != null && config.vpnLockdown) "1" else "0"
        fun appMatches(value: String?): Boolean =
            if (vpn == null) value != null && GuardProtocol.isSettingEmpty(value) else value == vpn
        var lockdown = read(lockdownKey)
        if (repair && !appMatches(selected)) {
            val command = if (vpn == null) "settings delete secure $appKey"
                else "settings put secure $appKey $vpn"
            val update = shell(command)
            selected = read(appKey)
            if (update.exitCode != 0 || !appMatches(selected)) {
                failures += "Always-on VPN selection could not be verified"
                return selected
            }
            // The platform may reset lockdown when changing providers.
            lockdown = read(lockdownKey)
        }
        if (repair && lockdown != expected) {
            val update = shell("settings put secure $lockdownKey $expected")
            lockdown = read(lockdownKey)
            if (update.exitCode != 0) failures += "Always-on VPN lockdown update failed"
        }
        if (appMatches(selected) && lockdown == expected) {
            details += if (vpn == null) "Always-on VPN is cleared"
                else "Always-on VPN verified for $vpn (lockdown $expected)"
        } else {
            failures += "Always-on VPN does not match the selected configuration"
        }
        return selected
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
        val namedAppOps: Map<String, ShellResult>,
        val appStateController: Boolean,
        val tguardMajorVersion: Int? = null,
        val configProviderInstalled: Boolean = false,
        val configProviderReachable: Boolean = false,
        val oemDetected: Boolean
    ) {
        val unreadableLegacyWhitelist: Boolean
            get() = legacyDump != null && (configSnapshots.isEmpty() ||
                legacyDump.output.lineSequence().any { it.trimStart().startsWith("KillWhiteList:") })
    }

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

    private data class PolicyProbe<T>(
        val snapshot: T?,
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
