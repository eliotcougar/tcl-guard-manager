package com.tcl.guard.memorymanager

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.tcl.guard.FakeGuardStore
import com.tcl.guard.GuardFixtureActivity
import com.tcl.guard.R
import java.io.FileDescriptor
import java.io.PrintWriter

class TGuardService : Service() {
    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        startInForeground(buildNotification())
        FakeGuardStore.read(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int =
        START_STICKY

    override fun onBind(intent: Intent?): IBinder? = null

    override fun dump(fd: FileDescriptor, writer: PrintWriter, args: Array<out String>) {
        when (args.firstOrNull()) {
            "mKillWhiteList" -> updateWhitelist(writer, args.getOrNull(1))
            "reset" -> {
                FakeGuardStore.reset(this)
                writer.println("Fake Guard whitelist reset")
            }
        }
        writer.println("StrategyConfig:")
        FakeGuardStore.read(this).forEach { packageName ->
            writer.println("  KillWhiteList:          $packageName")
        }
    }

    private fun updateWhitelist(writer: PrintWriter, encoded: String?) {
        val packages = encoded.orEmpty()
            .split(',')
            .filter(String::isNotBlank)
        if (packages.isEmpty() || packages.any { !it.matches(PACKAGE_NAME) }) {
            writer.println("Rejected invalid mKillWhiteList value")
            return
        }
        FakeGuardStore.write(this, packages)
        writer.println("Updated mKillWhiteList (${packages.size} entries)")
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_MIN
        ).apply {
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, GuardFixtureActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.drawable.ic_fixture)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun startInForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private companion object {
        val PACKAGE_NAME = Regex("""[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+""")
        const val CHANNEL_ID = "fake_tcl_guard"
        const val NOTIFICATION_ID = 2001
    }
}
