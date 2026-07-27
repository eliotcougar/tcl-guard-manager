package com.eliotcougar.tclcompanion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class ProtectionService : Service() {
    private val executor = Executors.newSingleThreadScheduledExecutor()
    private lateinit var preferences: ProtectionPreferences
    private var scheduledRun: ScheduledFuture<*>? = null
    private var connectionFailureCount = 0
    private var guardFailureCount = 0
    private var fullCycleRequired = true
    private var runOnce = false

    @Volatile
    private var destroyed = false

    override fun onCreate() {
        super.onCreate()
        preferences = ProtectionPreferences(this)
        createNotificationChannel()
        startInForeground(buildNotification(preferences.lastSummary))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val requestedRunOnce = intent?.getBooleanExtra(EXTRA_RUN_ONCE, false) == true
        runOnce = requestedRunOnce && !preferences.monitoringEnabled
        if (!preferences.setupComplete ||
            (!preferences.monitoringEnabled && !runOnce) ||
            preferences.backgroundAuthorizationPaused
        ) {
            stopSelf()
            return START_NOT_STICKY
        }
        schedule(delayMillis = 0)
        return if (preferences.monitoringEnabled) START_STICKY else START_NOT_STICKY
    }

    override fun onDestroy() {
        destroyed = true
        synchronized(scheduleLock) {
            scheduledRun?.cancel(false)
            scheduledRun = null
        }
        executor.shutdownNow()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun schedule(delayMillis: Long) {
        if (destroyed) return
        synchronized(scheduleLock) {
            scheduledRun?.cancel(false)
            scheduledRun = executor.schedule(
                ::runProtectionCycle,
                delayMillis,
                TimeUnit.MILLISECONDS
            )
        }
    }

    private fun runProtectionCycle() {
        if (destroyed || (!preferences.monitoringEnabled && !runOnce)) {
            stopSelf()
            return
        }
        val engine = ProtectionEngine(this)
        val wasFullCycle = fullCycleRequired
        val report = if (wasFullCycle) {
            engine.apply(config = preferences.config, interactive = false)
                .also {
                    if (it.connectionState == ConnectionState.CONNECTED) {
                        fullCycleRequired = false
                    }
                }
        } else {
            engine.monitorGuard(config = preferences.config)
        }
        preferences.saveReport(
            report = report,
            currentManagedPackages = preferences.config.managedPackages(packageName)
        )
        updateNotification(report.summary)

        // An unauthorized connection creates a system RSA dialog. Do not keep
        // creating dialogs in the background; the user can resume with the
        // explicit Apply action in MainActivity.
        if (report.connectionState == ConnectionState.AUTHORIZATION_REQUIRED) {
            preferences.backgroundAuthorizationPaused = true
            stopSelf()
            return
        }

        if (runOnce &&
            report.connectionState == ConnectionState.CONNECTED &&
            report.guardAvailable
        ) {
            stopSelf()
            return
        }

        val nextDelay = when {
            report.connectionState != ConnectionState.CONNECTED -> {
                connectionFailureCount = (connectionFailureCount + 1).coerceAtMost(5)
                guardFailureCount = 0
                CONNECTION_RETRY_DELAYS_MS[connectionFailureCount - 1]
            }
            !report.guardAvailable -> {
                connectionFailureCount = 0
                guardFailureCount = (guardFailureCount + 1).coerceAtMost(5)
                GUARD_RETRY_DELAYS_MS[guardFailureCount - 1]
            }
            else -> {
                connectionFailureCount = 0
                guardFailureCount = 0
                MONITOR_INTERVAL_MS
            }
        }
        schedule(nextDelay)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Keeps user-selected apps protected on TCL TVs"
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(summary: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(summary.ifBlank { getString(R.string.notification_waiting) })
            .setStyle(
                Notification.BigTextStyle().bigText(
                    summary.ifBlank { getString(R.string.notification_waiting) }
                )
            )
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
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

    private fun updateNotification(summary: String) {
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION_ID, buildNotification(summary))
    }

    companion object {
        private const val CHANNEL_ID = "tcl_background_protection"
        private const val NOTIFICATION_ID = 1001
        private const val MONITOR_INTERVAL_MS = 15_000L
        private const val EXTRA_RUN_ONCE = "run_once"
        private val CONNECTION_RETRY_DELAYS_MS =
            longArrayOf(15_000L, 30_000L, 60_000L, 120_000L, 300_000L)
        private val GUARD_RETRY_DELAYS_MS =
            longArrayOf(2_000L, 5_000L, 10_000L, 30_000L, 60_000L)

        private val scheduleLock = Any()

        fun start(
            context: Context,
            authorizationConfirmed: Boolean = false,
            runOnce: Boolean = false
        ) {
            val preferences = ProtectionPreferences(context)
            if (authorizationConfirmed) {
                preferences.backgroundAuthorizationPaused = false
            }
            if ((!preferences.monitoringEnabled && !runOnce) ||
                !preferences.setupComplete
            ) {
                return
            }
            if (preferences.backgroundAuthorizationPaused) return
            val intent = Intent(context, ProtectionService::class.java)
                .putExtra(EXTRA_RUN_ONCE, runOnce)
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, ProtectionService::class.java))
        }
    }
}
