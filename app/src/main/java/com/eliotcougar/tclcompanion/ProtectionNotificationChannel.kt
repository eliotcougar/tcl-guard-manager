package com.eliotcougar.tclcompanion

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build

internal object ProtectionNotificationChannel {
    const val ID = "tcl_background_protection"

    fun ensureCreated(context: Context) {
        if (Build.VERSION.SDK_INT < 26) return

        val channel = NotificationChannel(
            ID,
            context.getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Keeps user-selected apps protected on TCL TVs"
            setShowBadge(false)
        }
        context.getSystemService(NotificationManager::class.java)
            .createNotificationChannel(channel)
    }
}
