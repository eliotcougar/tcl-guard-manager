package com.eliotcougar.tclcompanion

import android.app.Application

class TclGuardManagerApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val preferences = ProtectionPreferences(this)
        if (!preferences.setupComplete) return

        // The exact R51MT02 firmware exposes its direct-boot ConfigProvider
        // without a caller permission. Protect the configured packages before
        // any receiver or service does slower loopback-ADB work, then repeat
        // during TGuard's first kill window.
        EarlyProtectionBurst.start(
            context = this,
            config = preferences.config,
            synchronousFirstAttempt = true
        )
    }
}
