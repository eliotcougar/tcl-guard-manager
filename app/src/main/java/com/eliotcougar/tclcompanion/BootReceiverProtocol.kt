package com.eliotcougar.tclcompanion

internal object BootReceiverProtocol {
    const val ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"

    fun isValidComponent(packageName: String, componentName: String): Boolean {
        if (!GuardProtocol.isValidPackageName(packageName)) return false
        return Regex(
            "^${Regex.escape(packageName)}/\\.?[A-Za-z_][A-Za-z0-9_.$]*$"
        ).matches(componentName)
    }

    fun enableCommand(packageName: String, componentName: String): String? =
        componentName.takeIf { isValidComponent(packageName, it) }
            ?.let {
                // Preserve the literal dollar sign in nested classes.
                val component = if ('$' in it) "'$it'" else it
                "pm enable --user 0 $component"
            }
}
