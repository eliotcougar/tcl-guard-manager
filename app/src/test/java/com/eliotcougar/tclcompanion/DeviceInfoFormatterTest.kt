package com.eliotcougar.tclcompanion

import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceInfoFormatterTest {
    @Test
    fun combinesManufacturerAndModel() {
        assertEquals(
            "TCL 55C745",
            DeviceInfoFormatter.tvModel("TCL", "55C745")
        )
    }

    @Test
    fun doesNotRepeatManufacturerAlreadyInModel() {
        assertEquals(
            "TCL 55C745",
            DeviceInfoFormatter.tvModel("TCL", "TCL 55C745")
        )
    }

    @Test
    fun handlesMissingBuildProperties() {
        assertEquals("Unknown", DeviceInfoFormatter.tvModel(" ", null))
        assertEquals("55C745", DeviceInfoFormatter.tvModel(null, "55C745"))
        assertEquals(
            "AOSP TV on x86",
            DeviceInfoFormatter.tvModel("unknown", "AOSP TV on x86")
        )
    }
}
