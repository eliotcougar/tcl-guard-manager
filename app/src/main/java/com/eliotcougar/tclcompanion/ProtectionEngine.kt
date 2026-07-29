package com.eliotcougar.tclcompanion

import android.content.Context

class ProtectionEngine(private val context: Context) {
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
        EarlyProtectionBurst.start(
            context = context,
            config = config,
            synchronousFirstAttempt = true
        )
        return localAdb.execute(interactive) { shell ->
            runner.apply(config, shell)
        }
    }

    fun verify(config: ProtectionConfig, interactive: Boolean): ProtectionReport =
        localAdb.execute(interactive) { shell ->
            runner.verify(config, shell)
        }

    fun monitorGuard(config: ProtectionConfig): ProtectionReport {
        DirectTclConfigProtection(context).apply(config)
        return localAdb.execute(interactive = false) { shell ->
            runner.monitorGuard(config, shell)
        }
    }
}
