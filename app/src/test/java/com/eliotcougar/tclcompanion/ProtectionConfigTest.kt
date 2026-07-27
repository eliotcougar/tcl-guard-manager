package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Test

class ProtectionConfigTest {
    @Test
    fun companionAndVpnAreAlwaysIncludedInManagedPackages() {
        val config = ProtectionConfig(
            additionalPackages = setOf("com.example.player"),
            manageAlwaysOnVpn = true,
            alwaysOnVpnPackage = "com.v2ray.ang",
            vpnLockdown = false
        )

        assertEquals(
            linkedSetOf(
                "com.eliotcougar.tclcompanion",
                "com.example.player",
                "com.v2ray.ang"
            ),
            config.managedPackages("com.eliotcougar.tclcompanion")
        )
    }

    @Test
    fun unmanagedVpnIsNotAdded() {
        val config = ProtectionConfig(
            additionalPackages = emptySet(),
            manageAlwaysOnVpn = false,
            alwaysOnVpnPackage = "com.v2ray.ang",
            vpnLockdown = false
        )

        assertEquals(
            linkedSetOf("com.eliotcougar.tclcompanion"),
            config.managedPackages("com.eliotcougar.tclcompanion")
        )
    }
}
