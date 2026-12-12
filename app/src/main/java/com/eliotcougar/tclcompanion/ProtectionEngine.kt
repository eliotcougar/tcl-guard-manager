package com.eliotcougar.tclcompanion

import android.content.Context

class ProtectionEngine(context: Context) {
    private val direct = DirectTclConfigProtection(context)
    private val catalog = AppCatalog(context)
    private val localAdb = LocalAdbClient(context)
    private val runner = ProtectionRunner(
        companionPackage = context.packageName,
        isInstalled = catalog::isInstalled,
        isVpnApp = catalog::isVpnApp,
        isAppOpRequested = catalog::isAppOpRequested,
        packageVersionName = catalog::versionName,
        bootReceiverComponents = catalog::bootReceiverComponents
    )

    fun apply(
        config: ProtectionConfig,
        interactive: Boolean
    ): ProtectionReport {
        val repaired = (interactive || !EarlyProtectionBurst.isBootBurstActive(config)) &&
            direct.apply(config).changed
        return localAdb.execute(interactive) { shell ->
            runner.apply(config, shell)
        }.withDirectRepair(repaired)
    }

    fun verify(config: ProtectionConfig, interactive: Boolean): ProtectionReport =
        localAdb.execute(interactive) { shell ->
            runner.verify(config, shell)
        }

    fun monitorGuard(config: ProtectionConfig): ProtectionReport {
        val result = direct.apply(config)
        return localAdb.execute(interactive = false) { shell ->
            runner.monitorGuard(config, result.verifiedPolicies(), shell)
        }.withDirectRepair(result.changed)
    }

    private fun ProtectionReport.withDirectRepair(repaired: Boolean): ProtectionReport =
        if (repaired && !guardChanged) copy(guardChanged = true) else this
}
