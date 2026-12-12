package com.eliotcougar.tclcompanion

/** Owned by the service's single worker thread. A null delay stops the service. */
internal class ProtectionCyclePolicy(verifiedByApply: Boolean = false) {
    var fullCycleRequired = !verifiedByApply
        private set
    private var retryCount = 0
    private var waitingForGuard = false

    fun nextDelayMillis(report: ProtectionReport, runOnce: Boolean): Long? {
        if (report.connectionState == ConnectionState.AUTHORIZATION_REQUIRED) return null

        val connected = report.connectionState == ConnectionState.CONNECTED
        val guardReady = connected && report.guardAvailable
        if (guardReady && report.complete && report.fullVerification) {
            fullCycleRequired = false
            if (runOnce) return null
        }
        if (guardReady && !fullCycleRequired) {
            retryCount = 0
            return MONITOR_INTERVAL_MS
        }

        // An available shell can precede the Guard endpoint, package manager,
        // or VPN service. Retry the full apply until every step has verified.
        val awaitingEndpoint = connected && !report.guardAvailable
        if (waitingForGuard != awaitingEndpoint) {
            waitingForGuard = awaitingEndpoint
            retryCount = 0
        }
        val delays = if (waitingForGuard) GUARD_RETRY_DELAYS_MS else FULL_RETRY_DELAYS_MS
        val delay = delays[retryCount]
        retryCount = (retryCount + 1).coerceAtMost(delays.lastIndex)
        return delay
    }

    companion object {
        const val MONITOR_INTERVAL_MS = 15_000L
        private val FULL_RETRY_DELAYS_MS = longArrayOf(15_000L, 30_000L, 60_000L, 120_000L, 300_000L)
        private val GUARD_RETRY_DELAYS_MS = longArrayOf(2_000L, 5_000L, 10_000L, 30_000L, 60_000L)
    }
}
