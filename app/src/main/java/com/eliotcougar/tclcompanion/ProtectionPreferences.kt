package com.eliotcougar.tclcompanion

import android.content.Context

class ProtectionPreferences(context: Context) {
    private val storageContext =
        context.createDeviceProtectedStorageContext() ?: context
    private val preferences =
        storageContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)

    var startAtBootEnabled: Boolean
        get() = preferences.getBoolean(KEY_START_AT_BOOT, false)
        set(value) {
            preferences.edit().putBoolean(KEY_START_AT_BOOT, value).apply()
        }

    var monitoringEnabled: Boolean
        get() = preferences.getBoolean(KEY_MONITORING_ENABLED, false)
        set(value) {
            preferences.edit().putBoolean(KEY_MONITORING_ENABLED, value).apply()
        }

    var setupComplete: Boolean
        get() = preferences.getBoolean(KEY_SETUP_COMPLETE, false)
        set(value) {
            preferences.edit().putBoolean(KEY_SETUP_COMPLETE, value).apply()
        }

    var backgroundAuthorizationPaused: Boolean
        get() = preferences.getBoolean(KEY_BACKGROUND_AUTHORIZATION_PAUSED, false)
        set(value) {
            preferences.edit()
                .putBoolean(KEY_BACKGROUND_AUTHORIZATION_PAUSED, value)
                .apply()
        }

    var additionalPackages: Set<String>
        get() = preferences.getStringSet(KEY_PACKAGES, emptySet()).orEmpty().toSet()
        set(value) {
            preferences.edit().putStringSet(KEY_PACKAGES, value.toSet()).apply()
        }

    var manageAlwaysOnVpn: Boolean
        get() = preferences.getBoolean(KEY_MANAGE_VPN, false)
        set(value) {
            preferences.edit().putBoolean(KEY_MANAGE_VPN, value).apply()
        }

    var alwaysOnVpnPackage: String?
        get() = preferences.getString(KEY_VPN_PACKAGE, null)
        set(value) {
            preferences.edit().apply {
                if (value == null) remove(KEY_VPN_PACKAGE) else putString(KEY_VPN_PACKAGE, value)
            }.apply()
        }

    var vpnLockdown: Boolean
        get() = preferences.getBoolean(KEY_VPN_LOCKDOWN, false)
        set(value) {
            preferences.edit().putBoolean(KEY_VPN_LOCKDOWN, value).apply()
        }

    val config: ProtectionConfig
        get() = ProtectionConfig(
            additionalPackages = additionalPackages,
            manageAlwaysOnVpn = manageAlwaysOnVpn,
            alwaysOnVpnPackage = alwaysOnVpnPackage,
            vpnLockdown = vpnLockdown
        )

    var lastSummary: String
        get() = preferences.getString(KEY_LAST_SUMMARY, "Not checked yet").orEmpty()
        private set(value) {
            preferences.edit().putString(KEY_LAST_SUMMARY, value).apply()
        }

    var lastDetails: String
        get() = preferences.getString(KEY_LAST_DETAILS, "").orEmpty()
        private set(value) {
            preferences.edit().putString(KEY_LAST_DETAILS, value).apply()
        }

    var lastCheckEpochMillis: Long
        get() = preferences.getLong(KEY_LAST_CHECK, 0L)
        private set(value) {
            preferences.edit().putLong(KEY_LAST_CHECK, value).apply()
        }

    var lastOemArchitecture: String
        get() = preferences.getString(KEY_OEM_ARCHITECTURE, "Not detected").orEmpty()
        private set(value) {
            preferences.edit().putString(KEY_OEM_ARCHITECTURE, value).apply()
        }

    var lastFullVerificationDetails: String
        get() = preferences.getString(KEY_LAST_FULL_DETAILS, "").orEmpty()
        private set(value) {
            preferences.edit().putString(KEY_LAST_FULL_DETAILS, value).apply()
        }

    var lastFullVerificationEpochMillis: Long
        get() = preferences.getLong(KEY_LAST_FULL_CHECK, 0L)
        private set(value) {
            preferences.edit().putLong(KEY_LAST_FULL_CHECK, value).apply()
        }

    val lastFullVerificationAppStatuses: List<AppProtectionStatus>
        get() = AppStatusCodec.decode(
            preferences.getString(KEY_LAST_FULL_APP_STATUSES, "").orEmpty()
        )

    var guardRestorationCount: Int
        get() = preferences.getInt(KEY_GUARD_RESTORATIONS, 0)
        private set(value) {
            preferences.edit().putInt(KEY_GUARD_RESTORATIONS, value).apply()
        }

    val oemProtectedPackages: Set<String>
        get() = preferences.getStringSet(KEY_OEM_PROTECTED_PACKAGES, emptySet())
            .orEmpty()
            .toSet()

    private val managedPackageHistory: Set<String>
        get() = preferences.getStringSet(KEY_MANAGED_PACKAGE_HISTORY, emptySet())
            .orEmpty()
            .toSet()

    fun saveReport(
        report: ProtectionReport,
        currentManagedPackages: Set<String>
    ) {
        val checkedAt = System.currentTimeMillis()
        val editor = preferences.edit()
            .putString(KEY_LAST_SUMMARY, report.summary)
            .putString(KEY_LAST_DETAILS, report.details.joinToString("\n"))
            .putString(KEY_OEM_ARCHITECTURE, report.oemArchitecture)
            .putLong(KEY_LAST_CHECK, checkedAt)
        val classification = GuardEntryClassifier.update(
            existingOemPackages = oemProtectedPackages,
            previousManagedPackages = managedPackageHistory,
            currentManagedPackages = currentManagedPackages,
            observedGuardPackages = report.observedGuardPackages,
            excludedPackages = LEGACY_COMPANION_PACKAGES
        )
        editor.putStringSet(
            KEY_MANAGED_PACKAGE_HISTORY,
            classification.managedPackageHistory
        )
        editor.putStringSet(
            KEY_OEM_PROTECTED_PACKAGES,
            classification.oemProtectedPackages
        )
        if (report.fullVerification) {
            editor
                .putString(KEY_LAST_FULL_DETAILS, report.details.joinToString("\n"))
                .putLong(KEY_LAST_FULL_CHECK, checkedAt)
                .putString(
                    KEY_LAST_FULL_APP_STATUSES,
                    AppStatusCodec.encode(report.appStatuses)
                )
        }
        if (report.guardChanged) {
            val current = guardRestorationCount
            editor.putInt(
                KEY_GUARD_RESTORATIONS,
                if (current == Int.MAX_VALUE) current else current + 1
            )
        }
        editor.apply()
    }

    private companion object {
        const val FILE_NAME = "protection"
        const val KEY_START_AT_BOOT = "start_at_boot"
        const val KEY_MONITORING_ENABLED = "monitoring_enabled"
        const val KEY_SETUP_COMPLETE = "setup_complete"
        const val KEY_BACKGROUND_AUTHORIZATION_PAUSED =
            "background_authorization_paused"
        const val KEY_PACKAGES = "additional_packages"
        const val KEY_MANAGE_VPN = "manage_vpn"
        const val KEY_VPN_PACKAGE = "vpn_package"
        const val KEY_VPN_LOCKDOWN = "vpn_lockdown"
        const val KEY_LAST_SUMMARY = "last_summary"
        const val KEY_LAST_DETAILS = "last_details"
        const val KEY_LAST_CHECK = "last_check"
        const val KEY_OEM_ARCHITECTURE = "oem_architecture"
        const val KEY_LAST_FULL_DETAILS = "last_full_details"
        const val KEY_LAST_FULL_CHECK = "last_full_check"
        const val KEY_LAST_FULL_APP_STATUSES = "last_full_app_statuses"
        const val KEY_GUARD_RESTORATIONS = "guard_restorations"
        const val KEY_OEM_PROTECTED_PACKAGES = "oem_protected_packages"
        const val KEY_MANAGED_PACKAGE_HISTORY = "managed_package_history"

        val LEGACY_COMPANION_PACKAGES = setOf(
            LEGACY_COMPANION_PACKAGE
        )
    }
}
