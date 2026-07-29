package com.eliotcougar.tclcompanion

import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal class DirectTclConfigProtection(
    context: Context
) {
    private val resolver = context.contentResolver
    private val companionPackage = context.packageName

    fun apply(config: ProtectionConfig): Result {
        val startedAt = SystemClock.elapsedRealtime()
        val packages = config.managedPackages(companionPackage)
        val configPolicies = CONFIG_SPECS.associate { spec ->
            spec.module to protectConfig(spec, packages)
        }
        val appBoot = protectAppBootPolicy(packages)
        val result = Result(
            configPolicies = configPolicies,
            appBoot = appBoot,
            elapsedMillis = SystemClock.elapsedRealtime() - startedAt
        )
        Log.i(TAG, result.logMessage())
        return result
    }

    private fun protectConfig(
        spec: TclProtectionProtocol.ConfigSpec,
        packages: Set<String>
    ): ModuleResult {
        for (authority in TclProtectionProtocol.CONFIG_AUTHORITIES) {
            val snapshot = queryConfig(spec, authority) ?: continue
            val changed = snapshot.protect(packages)
            if (changed) {
                val rows = update(snapshot.uri, snapshot.encoded())
                if (rows <= 0) {
                    return ModuleResult.failed(
                        authority,
                        "provider update changed $rows rows"
                    )
                }
            }
            val verified = queryConfig(snapshot.spec, authority)
            val missing = packages.filterNot { verified?.isProtected(it) == true }
            return if (missing.isEmpty()) {
                ModuleResult.applied(authority, changed)
            } else {
                ModuleResult.failed(
                    authority,
                    "missing ${missing.joinToString()}"
                )
            }
        }
        return ModuleResult.unavailable()
    }

    private fun protectAppBootPolicy(packages: Set<String>): ModuleResult {
        for (authority in TclProtectionProtocol.CONFIG_AUTHORITIES) {
            val snapshot = queryAppBootPolicy(authority) ?: continue
            if (snapshot.foregroundPolicyMode == null) {
                return ModuleResult.unavailable(
                    authority,
                    "no foreground-service policy"
                )
            }
            val changed = snapshot.protectPackages(packages)
            if (changed) {
                val versionAdvanced = snapshot.advanceDynamicVersion()
                val rows = update(snapshot.uri, snapshot.encoded())
                if (rows <= 0) {
                    return ModuleResult.failed(
                        authority,
                        "provider update changed $rows rows"
                    )
                }
                if (!versionAdvanced) {
                    Log.w(
                        TAG,
                        "AppBootPolicy changed without numeric version/subVersion; " +
                            "the provider row is protected but this firmware may not " +
                            "reload it immediately"
                    )
                }
            }
            val verified = queryAppBootPolicy(authority)
            return if (
                verified?.arePackagesProtected(packages) == true
            ) {
                ModuleResult.applied(authority, changed)
            } else {
                ModuleResult.failed(authority, "verification failed")
            }
        }
        return ModuleResult.unavailable()
    }

    private fun queryConfig(
        spec: TclProtectionProtocol.ConfigSpec,
        authority: String
    ): TclProtectionProtocol.ConfigSnapshot? =
        queryContent(spec.uri(authority))?.let { content ->
            TclProtectionProtocol.parseConfigContent(spec, authority, content)
        }

    private fun queryAppBootPolicy(
        authority: String
    ): TclProtectionProtocol.AppBootPolicySnapshot? {
        val uri = "content://$authority/AppBootPolicy"
        return queryContent(uri)?.let { content ->
            TclProtectionProtocol.parseAppBootPolicyContent(authority, content)
        }
    }

    private fun queryContent(uriText: String): String? {
        val uri = Uri.parse(uriText)
        return runCatching {
            resolver.query(
                uri,
                CONFIG_PROJECTION,
                null,
                null,
                null
            )?.use { cursor ->
                val contentColumn = cursor.getColumnIndex("config_content")
                if (contentColumn < 0 || !cursor.moveToFirst()) {
                    null
                } else {
                    cursor.getString(contentColumn)
                }
            }
        }.onFailure { error ->
            Log.d(TAG, "Direct query unavailable for $uriText: ${error.message}")
        }.getOrNull()
    }

    private fun update(uriText: String, content: String): Int =
        runCatching {
            resolver.update(
                Uri.parse(uriText),
                ContentValues().apply {
                    put("config_content", content)
                },
                null,
                null
            )
        }.onFailure { error ->
            Log.w(TAG, "Direct update failed for $uriText", error)
        }.getOrDefault(0)

    data class Result(
        val configPolicies: Map<String, ModuleResult>,
        val appBoot: ModuleResult,
        val elapsedMillis: Long
    ) {
        fun logMessage(): String {
            val configs = configPolicies.entries.joinToString("; ") {
                "${it.key}=${it.value.description}"
            }
            return "Direct protection completed in ${elapsedMillis}ms: " +
                "$configs; AppBootPolicy=${appBoot.description}"
        }
    }

    data class ModuleResult(
        val available: Boolean,
        val success: Boolean,
        val changed: Boolean,
        val authority: String?,
        val description: String
    ) {
        companion object {
            fun applied(authority: String, changed: Boolean) = ModuleResult(
                available = true,
                success = true,
                changed = changed,
                authority = authority,
                description = if (changed) {
                    "restored through $authority"
                } else {
                    "verified through $authority"
                }
            )

            fun failed(authority: String, reason: String) = ModuleResult(
                available = true,
                success = false,
                changed = false,
                authority = authority,
                description = "$authority failed: $reason"
            )

            fun unavailable(
                authority: String? = null,
                reason: String = "provider unavailable"
            ) = ModuleResult(
                available = false,
                success = false,
                changed = false,
                authority = authority,
                description = reason
            )
        }
    }

    private companion object {
        const val TAG = "TclDirectProtection"
        val CONFIG_PROJECTION = arrayOf("project_id", "config_content")
        val CONFIG_SPECS = listOf(
            TclProtectionProtocol.TGUARD_MEMORY_MANAGER,
            TclProtectionProtocol.BACKGROUND_PROCESS,
            TclProtectionProtocol.STANDBY_PROCESS
        )
    }
}

internal object EarlyProtectionBurst {
    private val executor = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "tcl-direct-protection")
    }
    private val lock = Any()
    private var lastBurstStartedAt = 0L
    private var lastConfig: ProtectionConfig? = null

    fun start(
        context: Context,
        config: ProtectionConfig,
        synchronousFirstAttempt: Boolean
    ) {
        val now = SystemClock.elapsedRealtime()
        synchronized(lock) {
            if (
                config == lastConfig &&
                now - lastBurstStartedAt < BURST_COALESCE_MS
            ) {
                return
            }
            lastBurstStartedAt = now
            lastConfig = config
        }
        val applicationContext = context.applicationContext ?: context
        val direct = DirectTclConfigProtection(applicationContext)
        if (synchronousFirstAttempt) {
            direct.apply(config)
        }
        RETRY_DELAYS_MS.forEach { delay ->
            executor.schedule(
                { direct.apply(config) },
                delay,
                TimeUnit.MILLISECONDS
            )
        }
    }

    private const val BURST_COALESCE_MS = 3_000L
    private val RETRY_DELAYS_MS =
        longArrayOf(75L, 175L, 350L, 650L, 1_050L, 1_650L, 2_250L)
}
