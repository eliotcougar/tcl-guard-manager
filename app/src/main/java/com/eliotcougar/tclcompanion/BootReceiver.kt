package com.eliotcougar.tclcompanion

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null) return
        val action = intent?.action ?: return
        if (action !in SUPPORTED_ACTIONS) return
        val preferences = ProtectionPreferences(context)
        val event = when (action) {
            Intent.ACTION_LOCKED_BOOT_COMPLETED ->
                BootEvent.LOCKED_BOOT_COMPLETED
            Intent.ACTION_BOOT_COMPLETED ->
                BootEvent.BOOT_COMPLETED
            else -> BootEvent.PACKAGE_REPLACED
        }
        val decision = BootStartPolicy.decide(
            event = event,
            setupComplete = preferences.setupComplete,
            startEarlyAtBoot = preferences.startAtBootEnabled,
            monitorContinuously = preferences.monitoringEnabled,
            authorizationPaused = preferences.backgroundAuthorizationPaused
        )
        if (!decision.shouldStart) return
        // Keep the early provider attempt ahead of service startup on opted-in
        // TVs. A cold activity launch or an ignored broadcast must be passive.
        if (preferences.startAtBootEnabled && event != BootEvent.PACKAGE_REPLACED) {
            EarlyProtectionBurst.startAtBoot(context, preferences.config)
        }
        ProtectionService.start(
            context = context,
            runOnce = decision.runOnce
        )
    }

    private companion object {
        val SUPPORTED_ACTIONS = setOf(
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED
        )
    }
}
