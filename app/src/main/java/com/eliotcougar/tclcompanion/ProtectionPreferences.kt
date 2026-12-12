package com.eliotcougar.tclcompanion

import android.content.Context
import android.content.SharedPreferences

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

    val manageAlwaysOnVpn: Boolean
        get() = preferences.getBoolean(KEY_MANAGE_VPN, false)

    val alwaysOnVpnPackage: String?
        get() = preferences.getString(KEY_VPN_PACKAGE, null)

    fun selectVpn(manage: Boolean, packageName: String?) {
        // The background worker must never see an intermediate "clear VPN"
        // selection while the picker is saving a new provider.
        synchronized(configLock) {
            preferences.edit()
                .putBoolean(KEY_MANAGE_VPN, manage)
                .putString(KEY_VPN_PACKAGE, packageName)
                .putBoolean(KEY_VPN_LOCKDOWN, packageName != null && vpnLockdown)
                .apply()
        }
    }

    var vpnLockdown: Boolean
        get() = preferences.getBoolean(KEY_VPN_LOCKDOWN, false)
        set(value) {
            preferences.edit().putBoolean(KEY_VPN_LOCKDOWN, value).apply()
        }

    val config: ProtectionConfig
        get() = synchronized(configLock) {
            ProtectionConfig(
                additionalPackages = additionalPackages,
                manageAlwaysOnVpn = manageAlwaysOnVpn,
                alwaysOnVpnPackage = alwaysOnVpnPackage,
                vpnLockdown = vpnLockdown
            )
        }

    val lastSummary: String
        get() = preferences.getString(KEY_LAST_SUMMARY, "Not checked yet").orEmpty()

    val lastIssues: String
        get() = preferences.getString(KEY_LAST_ISSUES, "").orEmpty()

    val lastCheckEpochMillis: Long
        get() = preferences.getLong(KEY_LAST_CHECK, 0L)

    val lastOemArchitecture: String
        get() = preferences.getString(KEY_OEM_ARCHITECTURE, "Not detected").orEmpty()

    val lastFullVerificationEpochMillis: Long
        get() = preferences.getLong(KEY_LAST_FULL_CHECK, 0L)

    fun observeReports(onChange: () -> Unit): () -> Unit {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == KEY_LAST_CHECK) onChange()
        }
        preferences.registerOnSharedPreferenceChangeListener(listener)
        // SharedPreferences holds weak references. The returned unsubscribe
        // callback keeps the listener alive only while the screen is visible.
        return { preferences.unregisterOnSharedPreferenceChangeListener(listener) }
    }

    val lastFullVerificationAppStatuses: List<AppProtectionStatus>
        get() = AppStatusCodec.decode(
            preferences.getString(KEY_LAST_FULL_APP_STATUSES, "").orEmpty()
        )

    val guardRestorationCount: Int
        get() = preferences.getInt(KEY_GUARD_RESTORATIONS, 0)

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
    ) = synchronized(reportLock) {
        val checkedAt = System.currentTimeMillis()
        val editor = preferences.edit()
            .putString(KEY_LAST_SUMMARY, report.summary)
            .putString(KEY_LAST_ISSUES, report.issues.take(3).joinToString("\n") { it.take(240) })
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
        val reportLock = Any()
        val configLock = Any()
        const val KEY_LAST_ISSUES = "last_issues"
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
        const val KEY_LAST_CHECK = "last_check"
        const val KEY_OEM_ARCHITECTURE = "oem_architecture"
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
