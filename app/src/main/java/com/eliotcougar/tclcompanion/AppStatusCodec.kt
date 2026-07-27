package com.eliotcougar.tclcompanion

internal object AppStatusCodec {
    fun encode(statuses: List<AppProtectionStatus>): String =
        statuses.joinToString("\n") { status ->
            listOf(
                status.packageName,
                status.running.name,
                status.killWhitelist.name,
                status.bootPermission.name,
                status.associationPermission.name,
                status.batteryExemption.name,
                status.alwaysOnVpn.name
            ).joinToString("\t")
        }

    fun decode(value: String): List<AppProtectionStatus> =
        value.lineSequence().mapNotNull { line ->
            val fields = line.split('\t')
            if (fields.size !in setOf(FIELD_COUNT, LEGACY_FIELD_COUNT) ||
                !GuardProtocol.isValidPackageName(fields[0])
            ) {
                return@mapNotNull null
            }
            runCatching {
                val legacyOffset = if (fields.size == LEGACY_FIELD_COUNT) 0 else 1
                AppProtectionStatus(
                    packageName = fields[0],
                    running = if (fields.size == LEGACY_FIELD_COUNT) {
                        ProtectionState.INACTIVE
                    } else {
                        ProtectionState.valueOf(fields[1])
                    },
                    killWhitelist = ProtectionState.valueOf(fields[1 + legacyOffset]),
                    bootPermission = ProtectionState.valueOf(fields[2 + legacyOffset]),
                    associationPermission =
                        ProtectionState.valueOf(fields[3 + legacyOffset]),
                    batteryExemption = ProtectionState.valueOf(fields[4 + legacyOffset]),
                    alwaysOnVpn = ProtectionState.valueOf(fields[5 + legacyOffset])
                )
            }.getOrNull()
        }.toList()

    private const val FIELD_COUNT = 7
    private const val LEGACY_FIELD_COUNT = 6
}
