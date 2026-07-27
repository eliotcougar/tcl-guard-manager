package com.eliotcougar.tclcompanion

internal object AppOpRequestClassifier {
    const val AUTO_START = "APP_AUTO_START"
    const val ASSOCIATION_START = "APP_ASSOC_START"

    fun isRequested(
        operation: String,
        requestedPermissions: Collection<String>,
        hasExportedStartableComponent: Boolean
    ): Boolean = when (operation) {
        AUTO_START ->
            android.Manifest.permission.RECEIVE_BOOT_COMPLETED in requestedPermissions
        ASSOCIATION_START -> hasExportedStartableComponent
        else -> false
    }
}
