package com.eliotcougar.tclcompanion

internal object GuardProtocol {
    const val SERVICE = "com.tcl.guard/.memorymanager.TGuardService"
    const val DUMP_COMMAND = "dumpsys activity service $SERVICE"

    private val packageNamePattern = Regex("""[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+""")

    fun isValidPackageName(packageName: String): Boolean =
        packageName.matches(packageNamePattern)

    fun parseKillWhitelist(output: String): LinkedHashSet<String> =
        output.lineSequence().mapNotNull { line ->
            val trimmed = line.trim()
            if (!trimmed.startsWith("KillWhiteList:")) return@mapNotNull null
            trimmed.substringAfter(':').trim().takeIf(::isValidPackageName)
        }.toCollection(linkedSetOf())

    fun mergeWhitelist(
        current: Collection<String>,
        requested: Collection<String>
    ): LinkedHashSet<String> = linkedSetOf<String>().apply {
        addAll(current.filter(::isValidPackageName))
        addAll(requested.filter(::isValidPackageName))
    }

    fun setWhitelistCommand(packages: Collection<String>): String =
        "$DUMP_COMMAND mKillWhiteList ${packages.joinToString(",")}"

    fun isAppOpAllowed(output: String, operation: String): Boolean =
        output.lineSequence().any { line ->
            line.contains(operation, ignoreCase = true) &&
                Regex("""\ballow\b""", RegexOption.IGNORE_CASE).containsMatchIn(line)
        }

    fun hasAppOp(output: String, operation: String): Boolean =
        output.lineSequence().any { line ->
            line.contains(operation, ignoreCase = true)
        }

    fun containsPackage(output: String, packageName: String): Boolean {
        val pattern = Regex("""(?:^|[,\s\[])${Regex.escape(packageName)}(?:$|[,\s\]])""")
        return output.lineSequence().any(pattern::containsMatchIn)
    }

    fun isProcessRunning(output: String, packageName: String): Boolean =
        output.lineSequence().any { line ->
            val processName = line.trim()
                .split(Regex("""\s+"""))
                .lastOrNull()
                .orEmpty()
            processName == packageName || processName.startsWith("$packageName:")
        }

    fun isSettingValue(output: String, expected: String): Boolean =
        output.trim() == expected

    fun isSettingEmpty(output: String): Boolean =
        output.trim().let { it.isEmpty() || it == "null" }
}
