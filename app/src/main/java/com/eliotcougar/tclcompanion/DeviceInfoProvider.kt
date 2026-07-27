package com.eliotcougar.tclcompanion

import android.content.Context
import android.content.pm.PackageInfo
import android.os.Build

internal data class DeviceInfo(
    val tvModel: String,
    val androidVersion: String,
    val guardVersion: String
)

internal class DeviceInfoProvider(private val context: Context) {
    fun read(): DeviceInfo = DeviceInfo(
        tvModel = DeviceInfoFormatter.tvModel(
            manufacturer = Build.MANUFACTURER,
            model = Build.MODEL
        ),
        androidVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
        guardVersion = guardPackageInfo()?.let(::formatGuardVersion) ?: "Not installed"
    )

    private fun guardPackageInfo(): PackageInfo? =
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                context.packageManager.getPackageInfo(
                    GUARD_PACKAGE,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(GUARD_PACKAGE, 0)
            }
        }.getOrNull()

    private fun formatGuardVersion(info: PackageInfo): String {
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
        const val GUARD_PACKAGE = "com.tcl.guard"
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
