package com.eliotcougar.tclcompanion

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

internal object TclProtectionProtocol {
    const val TGUARD_PACKAGE = "com.tcl.guard"
    const val TVWEISHI_PACKAGE = "com.tcl.tvweishi"
    const val APP_STATE_CONTROLLER_PACKAGE = "com.tcl.appstatecontroller"
    const val CONFIG_PROVIDER_PACKAGE = "com.tcl.providers.config"
    const val LEGACY_CONFIG_AUTHORITY = "com.tcl.config.ConfigProvider"
    const val MODERN_CONFIG_AUTHORITY = "com.tcl.providers.config"
    const val LEGACY_AUTO_LAUNCH_OP = "28"

    // Direct boot retries and ADB read/merge/write must not race each other.
    val writeLock = Any()

    val CONFIG_AUTHORITIES = listOf(
        LEGACY_CONFIG_AUTHORITY,
        MODERN_CONFIG_AUTHORITY
    )

    val TGUARD_MEMORY_MANAGER = ConfigSpec(
        module = "TGuardMemoryManager",
        label = "TGuard persistent kill whitelist",
        ignoreKey = "KillWhiteList",
        blockedKeys = emptySet()
    )

    val BACKGROUND_PROCESS = ConfigSpec(
        module = "BackgroundProcess",
        label = "TCL BackgroundProcess policy",
        ignoreKey = "backgroundProcessIgnoreList",
        blockedKeys = setOf(
            "backgroundProcessBlackList",
            "backgroundProcesKillList"
        )
    )

    val STANDBY_PROCESS = ConfigSpec(
        module = "StandbyProcess",
        label = "TCL StandbyProcess policy",
        ignoreKey = null,
        blockedKeys = setOf(
            "standbyProcessBlackList",
            "standbyWakeLockBlackList"
        )
    )

    data class ConfigSpec(
        val module: String,
        val label: String,
        val ignoreKey: String?,
        val blockedKeys: Set<String>
    ) {
        val uri: String
            get() = uri(MODERN_CONFIG_AUTHORITY)

        val queryCommand: String
            get() = queryCommand(MODERN_CONFIG_AUTHORITY)

        fun uri(authority: String): String = "content://$authority/$module"

        fun queryCommand(authority: String): String =
            "content query --uri ${uri(authority)} " +
                "--projection project_id:config_content"
    }

    interface PolicySnapshot {
        val uri: String
        val queryCommand: String
        fun encoded(): String
    }

    data class ConfigSnapshot(
        val spec: ConfigSpec,
        val authority: String,
        val json: JSONArray
    ) : PolicySnapshot {
        override val uri: String
            get() = spec.uri(authority)

        override val queryCommand: String
            get() = spec.queryCommand(authority)

        fun protectedPackages(): LinkedHashSet<String> =
            spec.ignoreKey?.let(::valuesFor).orEmpty().toCollection(linkedSetOf())

        fun isProtected(
            packageName: String,
            requirePositiveProtection: Boolean = true
        ): Boolean {
            val positivelyProtected =
                !requirePositiveProtection ||
                    spec.ignoreKey == null ||
                    valuesArray(spec.ignoreKey, false)?.let { contains(it, packageName) } == true
            val blocked = spec.blockedKeys.any { key ->
                valuesArray(key, false)?.let { contains(it, packageName) } == true
            }
            return positivelyProtected && !blocked
        }

        fun protect(packages: Set<String>): Boolean {
            var changed = false
            spec.ignoreKey?.let { key ->
                val values = valuesArray(key, create = true) ?: return@let
                packages.forEach { packageName ->
                    if (!contains(values, packageName)) {
                        values.put(packageName)
                        changed = true
                    }
                }
            }
            spec.blockedKeys.forEach { key ->
                val values = valuesArray(key, create = false) ?: return@forEach
                for (index in values.length() - 1 downTo 0) {
                    if (values.optString(index) in packages) {
                        values.remove(index)
                        changed = true
                    }
                }
            }
            return changed
        }

        override fun encoded(): String = json.toString()

        private fun valuesFor(key: String): Set<String> {
            val values = valuesArray(key, create = false) ?: return emptySet()
            return buildSet {
                for (index in 0 until values.length()) {
                    values.optString(index)
                        .takeIf(GuardProtocol::isValidPackageName)
                        ?.let(::add)
                }
            }
        }

        private fun valuesArray(key: String, create: Boolean): JSONArray? {
            for (index in 0 until json.length()) {
                val entry = json.optJSONObject(index) ?: continue
                if (entry.optString("name") == key) {
                    return entry.optJSONArray("value")
                }
            }
            if (!create) return null
            val values = JSONArray()
            json.put(
                JSONObject()
                    .put("name", key)
                    .put("value", values)
            )
            return values
        }

        private fun contains(array: JSONArray, value: String): Boolean {
            for (index in 0 until array.length()) {
                if (array.optString(index) == value) return true
            }
            return false
        }
    }

    enum class ForegroundPolicyMode {
        WHITELIST,
        BLACKLIST
    }

    data class AppBootPolicySnapshot(
        val authority: String,
        val json: JSONArray
    ) : PolicySnapshot {
        override val uri: String
            get() = "content://$authority/AppBootPolicy"

        override val queryCommand: String
            get() = appBootPolicyQueryCommand(authority)

        val foregroundPolicyMode: ForegroundPolicyMode?
            get() {
                val root = json.optJSONObject(0) ?: return null
                val hasWhitelist = root.has(FOREGROUND_WHITELIST)
                val hasBlacklist = root.has(FOREGROUND_BLACKLIST)
                return when {
                    hasWhitelist && !hasBlacklist ->
                        ForegroundPolicyMode.WHITELIST
                    hasBlacklist && !hasWhitelist ->
                        ForegroundPolicyMode.BLACKLIST
                    else -> null
                }
            }

        fun isCompanionProtected(packageName: String): Boolean? {
            return arePackagesProtected(setOf(packageName))
        }

        fun arePackagesProtected(packageNames: Set<String>): Boolean? {
            val root = json.optJSONObject(0) ?: return null
            val foregroundProtected = when (foregroundPolicyMode) {
                ForegroundPolicyMode.WHITELIST ->
                    packageNames(root, FOREGROUND_WHITELIST).containsAll(packageNames)
                ForegroundPolicyMode.BLACKLIST -> {
                    val blocked = packageNames(root, FOREGROUND_BLACKLIST)
                    packageNames.none { it in blocked }
                }
                null -> return null
            }
            return foregroundProtected && (!root.has(PROCESS_WHITELIST) ||
                packageNames(root, PROCESS_WHITELIST).containsAll(packageNames))
        }

        fun retainsPolicy(expected: AppBootPolicySnapshot): Boolean {
            if (foregroundPolicyMode != expected.foregroundPolicyMode) return false
            val before = expected.json.optJSONObject(0) ?: return false
            val after = json.optJSONObject(0) ?: return false
            return POLICY_KEYS.all { key ->
                !before.has(key) || (after.has(key) &&
                    packageNames(after, key).containsAll(packageNames(before, key)))
            }
        }

        fun protectCompanion(packageName: String): Boolean {
            return protectPackages(setOf(packageName))
        }

        fun protectPackages(packageNames: Set<String>): Boolean {
            val root = json.optJSONObject(0) ?: return false
            var changed = false
            when (foregroundPolicyMode) {
                ForegroundPolicyMode.WHITELIST -> {
                    packageNames.forEach { packageName ->
                        changed = addPackage(
                            root,
                            FOREGROUND_WHITELIST,
                            packageName
                        ) || changed
                    }
                }
                ForegroundPolicyMode.BLACKLIST -> {
                    packageNames.forEach { packageName ->
                        changed = removePackage(
                            root,
                            FOREGROUND_BLACKLIST,
                            packageName
                        ) || changed
                    }
                }
                null -> Unit
            }
            if (foregroundPolicyMode != null && root.has(PROCESS_WHITELIST)) {
                packageNames.forEach { packageName ->
                    changed = addPackage(
                        root,
                        PROCESS_WHITELIST,
                        packageName
                    ) || changed
                }
            }
            return changed
        }

        fun advanceDynamicVersion(): Boolean {
            val root = json.optJSONObject(0) ?: return false
            fun integer(key: String): Int? {
                val value = (root.opt(key) as? Number)?.toDouble() ?: return null
                return value.toInt().takeIf { it >= 0 && it.toDouble() == value }
            }
            val version = integer("version") ?: return false
            val subVersion = integer("subVersion") ?: return false
            if (subVersion > MAX_APP_BOOT_SUB_VERSION) return false
            if (subVersion < MAX_APP_BOOT_SUB_VERSION) {
                root.put("subVersion", subVersion + 1)
            } else {
                if (version == Int.MAX_VALUE) return false
                root.put("version", version + 1)
                root.put("subVersion", 0)
            }
            return true
        }

        override fun encoded(): String = json.toString()

        private fun packageNames(root: JSONObject, key: String): Set<String> {
            val values = root.optJSONObject(key)
                ?.optJSONArray(PACKAGE_NAMES)
                ?: return emptySet()
            return buildSet {
                for (index in 0 until values.length()) {
                    values.optString(index)
                        .takeIf(GuardProtocol::isValidPackageName)
                        ?.let(::add)
                }
            }
        }

        private fun addPackage(
            root: JSONObject,
            key: String,
            packageName: String
        ): Boolean {
            val policy = root.optJSONObject(key) ?: return false
            val values = policy.optJSONArray(PACKAGE_NAMES) ?: return false
            for (index in 0 until values.length()) {
                if (values.optString(index) == packageName) return false
            }
            values.put(packageName)
            return true
        }

        private fun removePackage(
            root: JSONObject,
            key: String,
            packageName: String
        ): Boolean {
            val values = root.optJSONObject(key)
                ?.optJSONArray(PACKAGE_NAMES)
                ?: return false
            var changed = false
            for (index in values.length() - 1 downTo 0) {
                if (values.optString(index) == packageName) {
                    values.remove(index)
                    changed = true
                }
            }
            return changed
        }
    }

    fun parseConfig(spec: ConfigSpec, output: String): ConfigSnapshot? =
        parseConfig(spec, MODERN_CONFIG_AUTHORITY, output)

    fun parseConfig(
        spec: ConfigSpec,
        authority: String,
        output: String
    ): ConfigSnapshot? {
        val content = extractConfigContent(output) ?: return null
        return parseConfigContent(spec, authority, content)
    }

    fun parseConfigContent(
        spec: ConfigSpec,
        authority: String,
        content: String
    ): ConfigSnapshot? {
        val json = parsePolicyArray(content) ?: return null
        val seen = mutableSetOf<String>()
        for (index in 0 until json.length()) {
            val entry = json.optJSONObject(index) ?: return null
            val name = entry.opt("name") as? String ?: return null
            if (name != spec.ignoreKey && name !in spec.blockedKeys) continue
            if (!seen.add(name) || !entry.hasStringList("value")) return null
        }
        // Some firmware supplies just one blacklist. Unknown-only data must
        // never count as confirmation that the requested packages are safe.
        if (seen.isEmpty()) return null
        return ConfigSnapshot(spec, authority, json)
    }

    fun appBootPolicyQueryCommand(authority: String): String =
        "content query --uri content://$authority/AppBootPolicy " +
            "--projection project_id:config_content"

    fun parseAppBootPolicy(
        authority: String,
        output: String
    ): AppBootPolicySnapshot? {
        val content = extractConfigContent(output) ?: return null
        return parseAppBootPolicyContent(authority, content)
    }

    fun parseAppBootPolicyContent(
        authority: String,
        content: String
    ): AppBootPolicySnapshot? {
        val json = parsePolicyArray(content) ?: return null
        if (json.length() != 1) return null
        val root = json.optJSONObject(0) ?: return null
        if (root.has(FOREGROUND_WHITELIST) && root.has(FOREGROUND_BLACKLIST)) return null
        for (key in POLICY_KEYS) {
            if (root.has(key) && root.optJSONObject(key)?.hasStringList(PACKAGE_NAMES) != true) {
                return null
            }
        }
        return AppBootPolicySnapshot(authority, json)
    }

    private fun parsePolicyArray(content: String): JSONArray? = runCatching {
        val parser = JSONTokener(content)
        val json = parser.nextValue() as? JSONArray ?: return null
        json.takeIf { parser.nextClean() == '\u0000' }
    }.getOrNull()

    private fun JSONObject.hasStringList(key: String): Boolean {
        val values = optJSONArray(key) ?: return false
        return (0 until values.length()).all { index ->
            (values.opt(index) as? String)?.isNotBlank() == true
        }
    }

    fun updateCommand(snapshot: PolicySnapshot, escapeColons: Boolean = false): String {
        val content = snapshot.encoded()
        val value = if (escapeColons) content.replace(":", "\\:") else content
        return "content update --uri ${snapshot.uri} --bind config_content:s:${shellQuote(value)}"
    }

    fun isContentUpdateSuccessful(output: String): Boolean =
        Regex("""Updated\s+1\s+row(?:\(s\)|s)?\.?""", RegexOption.IGNORE_CASE)
            .matches(output.trim())

    private val allowedMode = Regex("""^[^:\r\n]+:\s*allow(?:[;\s]|$)""", RegexOption.IGNORE_CASE)

    fun isAnyAppOpAllowed(output: String): Boolean =
        output.lineSequence().any { allowedMode.containsMatchIn(it) }

    fun isUnknownAppOp(output: String): Boolean =
        UNKNOWN_APP_OP_PATTERNS.any { pattern ->
            output.contains(pattern, ignoreCase = true)
        }

    private fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"

    private fun extractConfigContent(output: String): String? {
        val marker = "config_content="
        // TCL updates by module URI. There is no way to target just the
        // first project when that URI returns multiple rows.
        val row = output.lineSequence().filter { it.isNotBlank() }.singleOrNull()
            ?: return null
        return row.substringAfter(marker, "").trim()
            .takeIf { it.startsWith("[") && it.endsWith("]") }
    }

    private const val FOREGROUND_WHITELIST =
        "serviceStartForegroundWhiteList"
    private const val FOREGROUND_BLACKLIST =
        "serviceStartForegroundBlackList"
    private const val PROCESS_WHITELIST = "procWhiteList"
    private val POLICY_KEYS = listOf(FOREGROUND_WHITELIST, FOREGROUND_BLACKLIST, PROCESS_WHITELIST)
    private const val PACKAGE_NAMES = "packageName"
    private const val MAX_APP_BOOT_SUB_VERSION = 0x1ff
    private val UNKNOWN_APP_OP_PATTERNS = listOf(
        "Unknown operation string",
        "Unknown operation:",
        "Unknown app-op",
        "Unknown app op"
    )
}
