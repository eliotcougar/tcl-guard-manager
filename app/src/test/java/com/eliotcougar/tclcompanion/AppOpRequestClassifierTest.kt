package com.eliotcougar.tclcompanion

import android.Manifest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppOpRequestClassifierTest {
    @Test
    fun bootStartRequiresBootCompletedPermission() {
        assertTrue(
            AppOpRequestClassifier.isRequested(
                AppOpRequestClassifier.AUTO_START,
                listOf(Manifest.permission.RECEIVE_BOOT_COMPLETED),
                false
            )
        )
        assertFalse(
            AppOpRequestClassifier.isRequested(
                AppOpRequestClassifier.AUTO_START,
                emptyList(),
                true
            )
        )
    }

    @Test
    fun associationStartRequiresExportedReceiverOrService() {
        assertTrue(
            AppOpRequestClassifier.isRequested(
                AppOpRequestClassifier.ASSOCIATION_START,
                emptyList(),
                true
            )
        )
        assertFalse(
            AppOpRequestClassifier.isRequested(
                AppOpRequestClassifier.ASSOCIATION_START,
                emptyList(),
                false
            )
        )
    }
}
