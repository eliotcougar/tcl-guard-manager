package com.eliotcougar.tclcompanion

internal enum class BootEvent {
    LOCKED_BOOT_COMPLETED,
    BOOT_COMPLETED,
    PACKAGE_REPLACED
}

internal data class BootStartDecision(
    val shouldStart: Boolean,
    val runOnce: Boolean
)

internal object BootStartPolicy {
    fun decide(
        event: BootEvent,
        setupComplete: Boolean,
        startEarlyAtBoot: Boolean,
        monitorContinuously: Boolean,
        authorizationPaused: Boolean = false
    ): BootStartDecision {
        if (!setupComplete || authorizationPaused) {
            return BootStartDecision(shouldStart = false, runOnce = false)
        }
        val shouldStart = when (event) {
            BootEvent.LOCKED_BOOT_COMPLETED -> startEarlyAtBoot
            BootEvent.BOOT_COMPLETED ->
                startEarlyAtBoot || monitorContinuously
            BootEvent.PACKAGE_REPLACED -> monitorContinuously
        }
        return BootStartDecision(
            shouldStart = shouldStart,
            runOnce = shouldStart && !monitorContinuously
        )
    }
}
