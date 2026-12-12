package com.eliotcougar.tclcompanion

import android.content.Context
import android.provider.Settings
import dadb.AdbAuthException
import dadb.AdbConnectException
import dadb.AdbKeyPair
import dadb.AdbTimeoutException
import dadb.Dadb
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

internal data class ShellResult(val output: String, val exitCode: Int)

private const val AUTHORIZATION_MESSAGE =
    "Approve this app's USB debugging key, then use Apply now"

internal fun adbFailureReport(error: Exception, duringHandshake: Boolean): ProtectionReport {
    // Android can leave a refused RSA prompt pending until the handshake
    // times out. Dadb wraps that timeout in AdbConnectException.
    val needsAuthorization = error is AdbAuthException || (duringHandshake && when (error) {
        is AdbConnectException -> error.cause !is ConnectException
        is AdbTimeoutException, is SocketTimeoutException -> true
        else -> false
    })
    if (needsAuthorization) {
        return ProtectionReport.connectionFailure(
            ConnectionState.AUTHORIZATION_REQUIRED, AUTHORIZATION_MESSAGE
        )
    }
    val message = when (error) {
        is AdbTimeoutException, is SocketTimeoutException -> "A local ADB shell command timed out"
        is AdbConnectException -> "The local ADB connection is unavailable"
        else -> "Local ADB failed: ${error.message ?: error.javaClass.simpleName}"
    }
    return ProtectionReport.connectionFailure(ConnectionState.ADB_UNAVAILABLE, message)
}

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
            val preferences = ProtectionPreferences(context)
            // Recheck after waiting for any interactive operation ahead of us.
            if (!interactive && preferences.backgroundAuthorizationPaused) {
                return@synchronized ProtectionReport.connectionFailure(
                    ConnectionState.AUTHORIZATION_REQUIRED, AUTHORIZATION_MESSAGE
                )
            }
            var duringHandshake = false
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
                // Dadb.create() is lazy. Reading the negotiated features forces
                // authentication even on a cached client that must reconnect.
                duringHandshake = true
                adb.supportsFeature("shell_v2")
                duringHandshake = false
                operation { command ->
                    val response = adb.shell(command)
                    ShellResult(response.allOutput.trim(), response.exitCode)
                }
            } catch (error: Exception) {
                invalidateCachedAdb()
                val report = adbFailureReport(error, duringHandshake)
                if (report.connectionState == ConnectionState.AUTHORIZATION_REQUIRED) {
                    preferences.backgroundAuthorizationPaused = true
                }
                report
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
