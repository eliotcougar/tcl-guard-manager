package com.tcl.guard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class GuardBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null) return
        val action = intent?.action ?: return
        if (action !in supportedActions) return
        if (action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
            action == Intent.ACTION_BOOT_COMPLETED
        ) {
            // The real Guard service rebuilds process-local policy from its
            // configuration. Reset here to exercise the companion's boot race.
            FakeGuardStore.reset(context)
        }
        TGuardServiceStarter.start(context)
    }

    private companion object {
        val supportedActions = setOf(
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED
        )
    }
}
