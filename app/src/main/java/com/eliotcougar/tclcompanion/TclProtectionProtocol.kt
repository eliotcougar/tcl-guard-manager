package com.eliotcougar.tclcompanion

import org.json.JSONArray
import org.json.JSONObject

internal object TclProtectionProtocol {
    const val TGUARD_PACKAGE = "com.tcl.guard"
    const val TVWEISHI_PACKAGE = "com.tcl.tvweishi"
    const val APP_STATE_CONTROLLER_PACKAGE = "com.tcl.appstatecontroller"
    const val CONFIG_PROVIDER_PACKAGE = "com.tcl.providers.config"
    const val LEGACY_AUTO_LAUNCH_OP = "28"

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
            get() = "content://com.tcl.providers.config/$module"

        val queryCommand: String
            get() = "content query --uri $uri --projection project_id:config_content"
    }

    data class ConfigSnapshot(
        val spec: ConfigSpec,
        val json: JSONArray
    ) {
        fun protectedPackages(): LinkedHashSet<String> =
            spec.ignoreKey?.let(::valuesFor).orEmpty().toCollection(linkedSetOf())

        fun isProtected(packageName: String): Boolean {
            val positivelyProtected =
                spec.ignoreKey == null || packageName in valuesFor(spec.ignoreKey)
            val blocked = spec.blockedKeys.any { packageName in valuesFor(it) }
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

        fun encoded(): String = json.toString()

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

    fun parseConfig(spec: ConfigSpec, output: String): ConfigSnapshot? {
        val marker = "config_content="
        val content = output.lineSequence()
            .map { it.trim() }
            .firstOrNull { marker in it }
            ?.substringAfter(marker)
            ?.trim()
            ?.takeIf { it.startsWith("[") && it.endsWith("]") }
            ?: return null
        return runCatching {
            ConfigSnapshot(spec, JSONArray(content))
        }.getOrNull()
    }

    fun updateCommand(snapshot: ConfigSnapshot): String =
        "content update --uri ${snapshot.spec.uri} --bind " +
            "config_content:s:${shellQuote(snapshot.encoded())}"

    fun isContentUpdateSuccessful(output: String): Boolean =
        Regex("""Updated\s+[1-9]\d*\s+row""", RegexOption.IGNORE_CASE)
            .containsMatchIn(output)

    fun isAnyAppOpAllowed(output: String): Boolean =
        output.lineSequence().any { line ->
            Regex("""(?:^|:|\s)allow(?:\s|$)""", RegexOption.IGNORE_CASE)
                .containsMatchIn(line)
        }

    private fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
