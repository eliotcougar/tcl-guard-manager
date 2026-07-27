package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Test

class GuardEntryClassifierTest {
    @Test
    fun recordsOnlyEntriesNotManagedByThisApp() {
        val result = GuardEntryClassifier.update(
            existingOemPackages = emptySet(),
            previousManagedPackages = emptySet(),
            currentManagedPackages = setOf(COMPANION, VPN),
            observedGuardPackages = setOf(OEM, COMPANION, VPN, LEGACY),
            excludedPackages = setOf(LEGACY)
        )

        assertEquals(setOf(OEM), result.oemProtectedPackages)
        assertEquals(setOf(COMPANION, VPN, LEGACY), result.managedPackageHistory)
    }

    @Test
    fun deselectedUserAppsNeverBecomeOemAndNewVendorEntriesAreAdded() {
        val result = GuardEntryClassifier.update(
            existingOemPackages = setOf(OEM),
            previousManagedPackages = setOf(COMPANION, VPN),
            currentManagedPackages = setOf(COMPANION),
            observedGuardPackages = setOf(OEM, VPN, NEW_OEM),
            excludedPackages = emptySet()
        )

        assertEquals(setOf(OEM, NEW_OEM), result.oemProtectedPackages)
        assertEquals(setOf(COMPANION, VPN), result.managedPackageHistory)
    }

    private companion object {
        const val COMPANION = "com.eliotcougar.tclcompanion"
        const val VPN = "com.v2ray.ang"
        const val OEM = "com.tcl.tvinput"
        const val NEW_OEM = "com.tcl.newservice"
        const val LEGACY = "com.v2ray.ang.tclcompanion"
    }
}
