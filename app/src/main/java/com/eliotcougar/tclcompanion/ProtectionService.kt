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
    private val scheduleLock = Any()
    private val engine by lazy { ProtectionEngine(this) }
    private var notificationSummary: String? = null
    private var cycles = ProtectionCyclePolicy()
    @Volatile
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
        val summary = preferences.lastSummary
        startInForeground(buildNotification(summary))
        notificationSummary = summary
        val requestedRunOnce = intent?.getBooleanExtra(EXTRA_RUN_ONCE, false) == true
        runOnce = requestedRunOnce && preferences.startAtBootEnabled && !preferences.monitoringEnabled
        if (!preferences.setupComplete ||
            (!preferences.monitoringEnabled && !runOnce) ||
            preferences.backgroundAuthorizationPaused
        ) {
            stopSelf()
            return START_NOT_STICKY
        }
        synchronized(scheduleLock) {
            if (intent?.hasExtra(EXTRA_APPLY_VERIFIED) == true) {
                // A manual Apply already performed the full check. Supersede
                // any older worker, including an earlier backoff or failure.
                val verified = intent.getBooleanExtra(EXTRA_APPLY_VERIFIED, false)
                cycles = ProtectionCyclePolicy(verifiedByApply = verified)
                schedule(ProtectionCyclePolicy.MONITOR_INTERVAL_MS)
            } else if (scheduledRun == null) {
                // Duplicate boot broadcasts and activity opens must not
                // restart a running cycle or reset its retry timer.
                schedule(delayMillis = 0)
            }
        }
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

    // Called under scheduleLock. The policy identity also identifies the
    // generation of work that is allowed to publish and schedule a follow-up.
    private fun schedule(delayMillis: Long) {
        if (destroyed) return
        val policy = cycles
        scheduledRun?.cancel(false)
        scheduledRun = executor.schedule(
            { runProtectionCycle(policy) }, delayMillis, TimeUnit.MILLISECONDS
        )
    }

    private fun runProtectionCycle(policy: ProtectionCyclePolicy) {
        if (destroyed) return
        if (preferences.backgroundAuthorizationPaused ||
            (!preferences.monitoringEnabled && !(runOnce && preferences.startAtBootEnabled))
        ) {
            stopSelf()
            return
        }
        val config = preferences.config
        val report = if (policy.fullCycleRequired) {
            engine.apply(config = config, interactive = false)
        } else {
            engine.monitorGuard(config = config)
        }
        synchronized(scheduleLock) {
            if (destroyed || policy !== cycles) return
            if (config != preferences.config) {
                schedule(0)
                return
            }
            preferences.saveReport(
                report = report,
                currentManagedPackages = config.managedPackages(packageName)
            )
            if (notificationSummary != report.summary) {
                startInForeground(buildNotification(report.summary))
                notificationSummary = report.summary
            }
            val nextDelay = policy.nextDelayMillis(report, runOnce)
            if (nextDelay == null) {
                scheduledRun = null
                stopSelf()
            } else schedule(nextDelay)
        }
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

    companion object {
        private const val NOTIFICATION_ID = 1001
        private const val EXTRA_RUN_ONCE = "run_once"

        private const val EXTRA_APPLY_VERIFIED = "apply_verified"

        fun start(
            context: Context,
            runOnce: Boolean = false,
            appliedSuccessfully: Boolean? = null
        ) {
            val preferences = ProtectionPreferences(context)
            if ((!preferences.monitoringEnabled && !(runOnce && preferences.startAtBootEnabled)) ||
                !preferences.setupComplete
            ) {
                return
            }
            if (preferences.backgroundAuthorizationPaused) return
            val intent = Intent(context, ProtectionService::class.java)
                .putExtra(EXTRA_RUN_ONCE, runOnce)
            if (appliedSuccessfully != null) intent.putExtra(EXTRA_APPLY_VERIFIED, appliedSuccessfully)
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
