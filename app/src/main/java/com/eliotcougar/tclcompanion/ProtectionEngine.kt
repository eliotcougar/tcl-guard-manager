package com.eliotcougar.tclcompanion

import android.content.Context

class ProtectionEngine(context: Context) {
    private val catalog = AppCatalog(context)
    private val localAdb = LocalAdbClient(context)
    private val runner = ProtectionRunner(
        companionPackage = context.packageName,
        isInstalled = catalog::isInstalled,
        isVpnApp = catalog::isVpnApp,
        isAppOpRequested = catalog::isAppOpRequested,
        packageVersionName = catalog::versionName
    )

    fun apply(config: ProtectionConfig, interactive: Boolean): ProtectionReport =
        localAdb.execute(interactive) { shell ->
            runner.apply(config, shell)
        }

    fun verify(config: ProtectionConfig, interactive: Boolean): ProtectionReport =
        localAdb.execute(interactive) { shell ->
            runner.verify(config, shell)
        }

    fun monitorGuard(config: ProtectionConfig): ProtectionReport =
        localAdb.execute(interactive = false) { shell ->
            runner.monitorGuard(config, shell)
        }
}
