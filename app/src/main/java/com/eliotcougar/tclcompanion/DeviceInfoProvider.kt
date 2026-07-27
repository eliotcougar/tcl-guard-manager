package com.eliotcougar.tclcompanion

import android.content.Context
import android.content.pm.PackageInfo
import android.os.Build

internal data class DeviceInfo(
    val tvModel: String,
    val androidVersion: String,
    val protectionPackages: String
)

internal class DeviceInfoProvider(private val context: Context) {
    fun read(): DeviceInfo = DeviceInfo(
        tvModel = DeviceInfoFormatter.tvModel(
            manufacturer = Build.MANUFACTURER,
            model = Build.MODEL
        ),
        androidVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
        protectionPackages = PROTECTION_PACKAGES.mapNotNull { (label, packageName) ->
            packageInfo(packageName)?.let { "$label ${formatVersion(it)}" }
        }.joinToString("\n").ifBlank { "None detected" }
    )

    private fun packageInfo(packageName: String): PackageInfo? =
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                context.packageManager.getPackageInfo(
                    packageName,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(packageName, 0)
            }
        }.getOrNull()

    private fun formatVersion(info: PackageInfo): String {
        val name = info.versionName?.takeIf(String::isNotBlank) ?: "unknown"
        val code = if (Build.VERSION.SDK_INT >= 28) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
        return "$name (code $code)"
    }

    private companion object {
        val PROTECTION_PACKAGES = listOf(
            "TGuard" to TclProtectionProtocol.TGUARD_PACKAGE,
            "TV Safety Guard" to TclProtectionProtocol.TVWEISHI_PACKAGE,
            "AppStateController" to TclProtectionProtocol.APP_STATE_CONTROLLER_PACKAGE
        )
    }
}

internal object DeviceInfoFormatter {
    fun tvModel(manufacturer: String?, model: String?): String {
        val cleanManufacturer = manufacturer.cleanDeviceValue()
        val cleanModel = model.cleanDeviceValue()
        return when {
            cleanManufacturer.isEmpty() && cleanModel.isEmpty() -> "Unknown"
            cleanManufacturer.isEmpty() -> cleanModel
            cleanModel.isEmpty() -> cleanManufacturer
            cleanModel.startsWith(cleanManufacturer, ignoreCase = true) -> cleanModel
            else -> "$cleanManufacturer $cleanModel"
        }
    }

    private fun String?.cleanDeviceValue(): String =
        orEmpty()
            .trim()
            .takeUnless { it.equals("unknown", ignoreCase = true) }
            .orEmpty()
}
