package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootReceiverProtocolTest {
    @Test
    fun acceptsSafeShortAndFullyQualifiedReceiverComponents() {
        assertTrue(
            BootReceiverProtocol.isValidComponent(
                PACKAGE,
                "$PACKAGE/.BootReceiver"
            )
        )
        assertTrue(
            BootReceiverProtocol.isValidComponent(
                PACKAGE,
                "$PACKAGE/com.example.vpn.StartReceiver"
            )
        )
        assertEquals(
            "pm enable --user 0 $PACKAGE/.BootReceiver",
            BootReceiverProtocol.enableCommand(
                PACKAGE,
                "$PACKAGE/.BootReceiver"
            )
        )
    }

    @Test
    fun quotesNestedClassesSoTheShellPreservesTheirNames() {
        val component = "$PACKAGE/.Startup\$Receiver"
        assertEquals("pm enable --user 0 '$component'", BootReceiverProtocol.enableCommand(PACKAGE, component))
    }

    @Test
    fun rejectsComponentsThatCouldEscapeTheShellCommand() {
        assertFalse(
            BootReceiverProtocol.isValidComponent(
                PACKAGE,
                "$PACKAGE/.BootReceiver;reboot"
            )
        )
        assertFalse(
            BootReceiverProtocol.isValidComponent(
                PACKAGE,
                "com.other/.BootReceiver"
            )
        )
        assertNull(
            BootReceiverProtocol.enableCommand(
                PACKAGE,
                "$PACKAGE/.BootReceiver && reboot"
            )
        )
    }

    private companion object {
        const val PACKAGE = "com.example.vpn"
    }
}
