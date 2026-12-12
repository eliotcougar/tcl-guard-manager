package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Test

class BootStartPolicyTest {
    @Test
    fun freshInstallNeverStartsBackgroundWork() {
        assertEquals(
            BootStartDecision(shouldStart = false, runOnce = false),
            BootStartPolicy.decide(
                event = BootEvent.LOCKED_BOOT_COMPLETED,
                setupComplete = false,
                startEarlyAtBoot = true,
                monitorContinuously = true
            )
        )
    }

    @Test
    fun optedOutAndAuthorizationPausedBootEventsDoNoWork() {
        val stopped = BootStartDecision(shouldStart = false, runOnce = false)
        BootEvent.entries.forEach { event ->
            assertEquals(stopped, decision(event, startEarly = false, monitor = false))
            assertEquals(stopped, BootStartPolicy.decide(
                event = event,
                setupComplete = true,
                startEarlyAtBoot = true,
                monitorContinuously = true,
                authorizationPaused = true
            ))
        }
    }

    @Test
    fun earlyBootOnlyRunsOnceAtLockedBoot() {
        assertEquals(
            BootStartDecision(shouldStart = true, runOnce = true),
            decision(
                event = BootEvent.LOCKED_BOOT_COMPLETED,
                startEarly = true,
                monitor = false
            )
        )
    }

    @Test
    fun monitorOnlyWaitsForNormalBootAndKeepsRunning() {
        assertEquals(
            BootStartDecision(shouldStart = false, runOnce = false),
            decision(
                event = BootEvent.LOCKED_BOOT_COMPLETED,
                startEarly = false,
                monitor = true
            )
        )
        assertEquals(
            BootStartDecision(shouldStart = true, runOnce = false),
            decision(
                event = BootEvent.BOOT_COMPLETED,
                startEarly = false,
                monitor = true
            )
        )
    }

    @Test
    fun combinedModeStartsEarlyAndKeepsMonitoring() {
        assertEquals(
            BootStartDecision(shouldStart = true, runOnce = false),
            decision(
                event = BootEvent.LOCKED_BOOT_COMPLETED,
                startEarly = true,
                monitor = true
            )
        )
    }

    private fun decision(
        event: BootEvent,
        startEarly: Boolean,
        monitor: Boolean
    ): BootStartDecision = BootStartPolicy.decide(
        event = event,
        setupComplete = true,
        startEarlyAtBoot = startEarly,
        monitorContinuously = monitor
    )
}
