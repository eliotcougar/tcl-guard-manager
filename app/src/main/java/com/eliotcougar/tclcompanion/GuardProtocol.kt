package com.eliotcougar.tclcompanion

internal object GuardProtocol {
    const val SERVICE = "com.tcl.guard/.memorymanager.TGuardService"
    const val DUMP_COMMAND = "dumpsys activity service $SERVICE"

    private val packageNamePattern = Regex("""[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+""")

    fun isValidPackageName(packageName: String): Boolean =
        packageName.matches(packageNamePattern)

    // The set command replaces the entire live list. Even a single
    // unreadable entry makes the rest of that dump unsafe to merge.
    fun parseKillWhitelist(output: String): LinkedHashSet<String> {
        val packages = linkedSetOf<String>()
        for (line in output.lineSequence()) {
            val entry = line.trim()
            if (!entry.startsWith("KillWhiteList:")) continue
            val packageName = entry.substringAfter(':').trim()
            if (!isValidPackageName(packageName)) return linkedSetOf()
            packages += packageName
        }
        return packages
    }

    fun mergeWhitelist(
        current: Collection<String>,
        requested: Collection<String>
    ): LinkedHashSet<String> = linkedSetOf<String>().apply {
        addAll(current.filter(::isValidPackageName))
        addAll(requested.filter(::isValidPackageName))
    }

    fun setWhitelistCommand(packages: Collection<String>): String =
        "$DUMP_COMMAND mKillWhiteList ${packages.joinToString(",")}"

    private val appOpRecord = Regex(
        """(?:^|\s)([a-zA-Z0-9_]+):\s*([a-zA-Z_]+)(?=[;\s]|$)"""
    )

    fun appOpMode(output: String, operation: String): String? =
        appOpRecord.findAll(output).firstOrNull {
            it.groupValues[1].equals(operation, ignoreCase = true)
        }?.groupValues?.get(2)

    fun isAppOpAllowed(output: String, operation: String): Boolean =
        appOpMode(output, operation).equals("allow", ignoreCase = true)

    // The except-idle list alone is not a full device-idle exemption.
    fun idleExemptions(output: String): Set<String> = buildSet {
        for (line in output.lineSequence()) {
            val fields = line.trim().removeSurrounding("[", "]").split(',')
            when (fields.first()) {
                "system-excidle" -> continue
                "system", "user" -> fields.getOrNull(1)?.trim()?.let(::add)
                else -> fields.map(String::trim).filterTo(this, ::isValidPackageName)
            }
        }
    }

    fun listedPackages(output: String): Set<String>? {
        val packages = mutableSetOf<String>()
        for (line in output.lineSequence().map(String::trim).filter(String::isNotEmpty)) {
            if (!line.startsWith("package:")) return null
            val name = line.removePrefix("package:")
            if (name.isEmpty() || name.any(Char::isWhitespace)) return null
            packages += name
        }
        return packages
    }

    fun runningPackages(output: String): Set<String> = buildSet {
        for (line in output.lineSequence()) {
            val trimmed = line.trimEnd()
            val start = trimmed.indexOfLast(Char::isWhitespace) + 1
            val name = trimmed.substring(start).substringBefore(':')
            if (name.isNotEmpty()) add(name)
        }
    }

    fun isSettingValue(output: String, expected: String): Boolean =
        output.trim() == expected

    fun isSettingEmpty(output: String): Boolean =
        output.trim().let { it.isEmpty() || it == "null" }
}
