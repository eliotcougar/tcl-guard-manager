package com.eliotcougar.tclcompanion

internal data class GuardEntryClassification(
    val oemProtectedPackages: Set<String>,
    val managedPackageHistory: Set<String>
)

internal object GuardEntryClassifier {
    fun update(
        existingOemPackages: Set<String>,
        previousManagedPackages: Set<String>,
        currentManagedPackages: Set<String>,
        observedGuardPackages: Set<String>,
        excludedPackages: Set<String>
    ): GuardEntryClassification {
        val updatedHistory =
            previousManagedPackages + currentManagedPackages + excludedPackages
        val newlyObservedOemPackages =
            observedGuardPackages - updatedHistory
        return GuardEntryClassification(
            oemProtectedPackages = existingOemPackages + newlyObservedOemPackages,
            managedPackageHistory = updatedHistory
        )
    }
}
