package com.eliotcougar.tclcompanion

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build

class AppCatalog(private val context: Context) {
    private val packageManager = context.packageManager

    fun installedApps(): List<AppEntry> {
        val applications = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(
                PackageManager.ApplicationInfoFlags.of(
                    PackageManager.MATCH_DISABLED_COMPONENTS.toLong()
                )
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledApplications(PackageManager.MATCH_DISABLED_COMPONENTS)
        }
        return applications.asSequence()
            .filter {
                it.enabled &&
                    it.packageName != context.packageName &&
                    it.packageName != LEGACY_COMPANION_PACKAGE
            }
            .map(::toEntry)
            .sortedWith(
                compareBy<AppEntry>(
                    { it.systemApp },
                    { it.label.lowercase() },
                    { it.packageName }
                )
            )
            .toList()
    }

    private fun vpnApplications(packageName: String? = null): Sequence<ApplicationInfo> {
        val intent = Intent(VpnService.SERVICE_INTERFACE).setPackage(packageName)
        val services = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.queryIntentServices(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentServices(intent, PackageManager.MATCH_ALL)
        }
        return services.asSequence()
            .filter { it.serviceInfo?.permission == Manifest.permission.BIND_VPN_SERVICE }
            .mapNotNull { it.serviceInfo?.applicationInfo }
    }

    fun vpnApps(): List<AppEntry> =
        vpnApplications()
            .distinctBy { it.packageName }
            .map(::toEntry)
            .sortedWith(compareBy<AppEntry>({ it.label.lowercase() }, { it.packageName }))
            .toList()

    fun isInstalled(packageName: String): Boolean =
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(packageName, 0)
            }
        }.isSuccess

    fun isVpnApp(packageName: String): Boolean =
        vpnApplications(packageName).any { it.packageName == packageName }

    fun isAppOpRequested(packageName: String, operation: String): Boolean {
        val packageInfo = packageInfo(packageName) ?: return false
        val requestedPermissions = packageInfo.requestedPermissions.orEmpty().toSet()
        val hasExportedStartableComponent =
            packageInfo.receivers.orEmpty().any { it.enabled && it.exported } ||
                packageInfo.services.orEmpty().any { it.enabled && it.exported }
        return AppOpRequestClassifier.isRequested(
            operation = operation,
            requestedPermissions = requestedPermissions,
            hasExportedStartableComponent = hasExportedStartableComponent
        )
    }

    fun bootReceiverComponents(
        packageName: String,
        includeDisabled: Boolean
    ): Set<String>? {
        if (!GuardProtocol.isValidPackageName(packageName)) return null
        val flags = if (includeDisabled) {
            PackageManager.MATCH_DISABLED_COMPONENTS
        } else {
            0
        }
        return runCatching {
            val intent = Intent(BootReceiverProtocol.ACTION_BOOT_COMPLETED)
                .setPackage(packageName)
            val receivers = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.queryBroadcastReceivers(
                    intent,
                    PackageManager.ResolveInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.queryBroadcastReceivers(intent, flags)
            }
            receivers.mapNotNullTo(linkedSetOf()) { resolveInfo ->
                resolveInfo.activityInfo?.let { receiver ->
                    ComponentName(
                        receiver.packageName,
                        receiver.name
                    ).flattenToShortString()
                }?.takeIf {
                    BootReceiverProtocol.isValidComponent(packageName, it)
                }
            }
        }.getOrNull()
    }

    fun labelFor(packageName: String): String =
        runCatching {
            val applicationInfo = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(packageName, 0)
            }
            packageManager.getApplicationLabel(applicationInfo).toString()
        }.getOrNull().orEmpty().ifBlank { packageName }

    fun versionName(packageName: String): String? =
        packageInfo(packageName, flags = 0)?.versionName?.takeIf(String::isNotBlank)

    private fun packageInfo(
        packageName: String,
        flags: Int = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_SERVICES or
            PackageManager.MATCH_DISABLED_COMPONENTS
    ): PackageInfo? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, flags)
            }
        }.getOrNull()
    }

    private fun toEntry(info: ApplicationInfo) = AppEntry(
        packageName = info.packageName,
        label = packageManager.getApplicationLabel(info).toString().ifBlank { info.packageName },
        systemApp = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
    )
}
