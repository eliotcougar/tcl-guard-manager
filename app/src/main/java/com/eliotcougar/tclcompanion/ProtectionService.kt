package com.eliotcougar.tclcompanion

import android.app.Notification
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
        // MainActivity creates the channel before setup can arm this service. Keep this
        // boot-critical path free of synchronous system-service work before promotion.
        startInForeground(buildNotification("", includeOpenIntent = false))
        preferences = ProtectionPreferences(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Reassert foreground state for every explicit start request, including duplicate
        // LOCKED_BOOT_COMPLETED/BOOT_COMPLETED deliveries on vendor Android builds.
        startInForeground(buildNotification(preferences.lastSummary))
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

    private fun buildNotification(
        summary: String,
        includeOpenIntent: Boolean = true
    ): Notification {
        val content = summary.ifBlank { getString(R.string.notification_waiting) }
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, ProtectionNotificationChannel.ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        builder
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(content)
            .setStyle(Notification.BigTextStyle().bigText(content))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)

        if (includeOpenIntent) {
            builder.setContentIntent(
                PendingIntent.getActivity(
                    this,
                    0,
                    Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
        }
        return builder.build()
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
        startInForeground(buildNotification(summary))
    }

    companion object {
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
