package com.eliotcougar.tclcompanion

import android.content.Context
import android.provider.Settings
import dadb.AdbAuthException
import dadb.AdbConnectException
import dadb.AdbKeyPair
import dadb.AdbTimeoutException
import dadb.Dadb
import java.net.InetSocketAddress
import java.net.Socket

internal data class ShellResult(val output: String, val exitCode: Int)

internal class LocalAdbClient(private val context: Context) {
    fun execute(
        interactive: Boolean,
        operation: ((String) -> ShellResult) -> ProtectionReport
    ): ProtectionReport {
        if (!isUsbDebuggingEnabled()) {
            return ProtectionReport.connectionFailure(
                ConnectionState.USB_DEBUGGING_DISABLED,
                "USB debugging is disabled"
            )
        }

        return synchronized(adbOperationLock) {
            var connectionEstablished = false
            try {
                val timeout = if (interactive) INTERACTIVE_TIMEOUT_MS else BACKGROUND_TIMEOUT_MS
                val adb = cachedAdb ?: run {
                    if (!isAdbTcpReachable()) {
                        return@synchronized ProtectionReport.connectionFailure(
                            ConnectionState.ADB_UNAVAILABLE,
                            "Local ADB is unavailable on 127.0.0.1:5555"
                        )
                    }
                    Dadb.create(
                        ADB_HOST,
                        ADB_PORT,
                        loadOrCreateKeyPair(),
                        connectTimeout = CONNECT_TIMEOUT_MS,
                        socketTimeout = timeout
                    ).also { cachedAdb = it }
                }
                connectionEstablished = true
                operation { command ->
                    val response = adb.shell(command)
                    ShellResult(response.allOutput.trim(), response.exitCode)
                }
            } catch (_: AdbAuthException) {
                invalidateCachedAdb()
                ProtectionReport.connectionFailure(
                    ConnectionState.AUTHORIZATION_REQUIRED,
                    "Approve this app's USB debugging key, then apply again"
                )
            } catch (_: AdbTimeoutException) {
                invalidateCachedAdb()
                if (connectionEstablished) {
                    ProtectionReport.connectionFailure(
                        ConnectionState.ADB_UNAVAILABLE,
                        "A local ADB shell command timed out"
                    )
                } else {
                    ProtectionReport.connectionFailure(
                        ConnectionState.AUTHORIZATION_REQUIRED,
                        "Approve this app's USB debugging key, then apply again"
                    )
                }
            } catch (_: AdbConnectException) {
                invalidateCachedAdb()
                if (connectionEstablished) {
                    ProtectionReport.connectionFailure(
                        ConnectionState.ADB_UNAVAILABLE,
                        "The active local ADB connection was lost"
                    )
                } else {
                    ProtectionReport.connectionFailure(
                        ConnectionState.AUTHORIZATION_REQUIRED,
                        "Approve this app's USB debugging key, then apply again"
                    )
                }
            } catch (error: Throwable) {
                invalidateCachedAdb()
                ProtectionReport.connectionFailure(
                    if (connectionEstablished) {
                        ConnectionState.ADB_UNAVAILABLE
                    } else {
                        ConnectionState.AUTHORIZATION_REQUIRED
                    },
                    if (connectionEstablished) {
                        "Local ADB failed: ${error.message ?: error.javaClass.simpleName}"
                    } else {
                        "Approve this app's USB debugging key, then apply again"
                    }
                )
            }
        }
    }

    private fun isUsbDebuggingEnabled(): Boolean =
        runCatching {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
        }.getOrDefault(false)

    private fun isAdbTcpReachable(): Boolean =
        runCatching {
            Socket().use { socket ->
                socket.connect(
                    InetSocketAddress(ADB_HOST, ADB_PORT),
                    TCP_PREFLIGHT_TIMEOUT_MS
                )
            }
            true
        }.getOrDefault(false)

    private fun loadOrCreateKeyPair(): AdbKeyPair {
        cachedKeyPair?.let { return it }
        return synchronized(keyPairLock) {
            cachedKeyPair?.let { return@synchronized it }
            val storageContext = context.createDeviceProtectedStorageContext() ?: context
            val keyDirectory = storageContext.filesDir.resolve("adb")
            if (!keyDirectory.exists()) {
                check(keyDirectory.mkdirs()) { "Could not create ADB key directory" }
            }
            val privateKey = keyDirectory.resolve("companion-adb-key")
            val publicKey = keyDirectory.resolve("companion-adb-key.pub")
            if (!privateKey.exists() || !publicKey.exists()) {
                AdbKeyPair.generate(privateKey, publicKey)
            }
            AdbKeyPair.read(privateKey, publicKey).also { cachedKeyPair = it }
        }
    }

    private fun invalidateCachedAdb() {
        runCatching { cachedAdb?.close() }
        cachedAdb = null
    }

    private companion object {
        const val ADB_HOST = "127.0.0.1"
        const val ADB_PORT = 5555
        const val TCP_PREFLIGHT_TIMEOUT_MS = 500
        const val CONNECT_TIMEOUT_MS = 2_000
        const val BACKGROUND_TIMEOUT_MS = 5_000
        const val INTERACTIVE_TIMEOUT_MS = 60_000

        val keyPairLock = Any()
        val adbOperationLock = Any()

        @Volatile
        var cachedKeyPair: AdbKeyPair? = null

        @Volatile
        var cachedAdb: Dadb? = null
    }
}
