package com.tcl.guard

import android.content.Context
import android.content.Intent
import android.os.Build
import com.tcl.guard.memorymanager.TGuardService

object TGuardServiceStarter {
    fun start(context: Context) {
        val intent = Intent(context, TGuardService::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }
}
