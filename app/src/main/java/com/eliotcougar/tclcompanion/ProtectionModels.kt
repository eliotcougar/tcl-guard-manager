package com.eliotcougar.tclcompanion

internal const val LEGACY_COMPANION_PACKAGE = "com.v2ray.ang.tclcompanion"

data class ProtectionConfig(
    val additionalPackages: Set<String>,
    val manageAlwaysOnVpn: Boolean,
    val alwaysOnVpnPackage: String?,
    val vpnLockdown: Boolean
) {
    fun managedPackages(companionPackage: String): LinkedHashSet<String> =
        linkedSetOf(companionPackage).apply {
            addAll(additionalPackages.sorted())
            if (manageAlwaysOnVpn) {
                alwaysOnVpnPackage?.let(::add)
            }
        }
}

enum class ConnectionState {
    CONNECTED,
    USB_DEBUGGING_DISABLED,
    AUTHORIZATION_REQUIRED,
    ADB_UNAVAILABLE
}

enum class ProtectionState {
    ACTIVE,
    INACTIVE,
    NOT_APPLICABLE
}

data class AppProtectionStatus(
    val packageName: String,
    val running: ProtectionState,
    val killWhitelist: ProtectionState,
    val bootPermission: ProtectionState,
    val associationPermission: ProtectionState,
    val batteryExemption: ProtectionState,
    val alwaysOnVpn: ProtectionState
)

data class ProtectionReport(
    val connectionState: ConnectionState,
    val complete: Boolean,
    val guardAvailable: Boolean,
    val guardChanged: Boolean,
    val summary: String,
    val details: List<String>,
    val fullVerification: Boolean = false,
    val observedGuardPackages: Set<String> = emptySet(),
    val appStatuses: List<AppProtectionStatus> = emptyList(),
    val oemArchitecture: String = "Not detected",
    val issues: List<String> = emptyList()
) {
    companion object {
        fun connectionFailure(state: ConnectionState, message: String) = ProtectionReport(
            connectionState = state,
            complete = false,
            guardAvailable = false,
            guardChanged = false,
            summary = message,
            details = listOf(message)
        )
    }
}

data class AppEntry(
    val packageName: String,
    val label: String,
    val systemApp: Boolean
) {
    val displayName: String
        get() = buildString {
            append(label)
            if (systemApp) append(" (system)")
            append('\n')
            append(packageName)
        }
}
