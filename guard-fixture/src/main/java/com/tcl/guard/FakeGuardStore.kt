package com.tcl.guard

import android.content.Context

object FakeGuardStore {
    private const val FILE_NAME = "fake_guard"
    private const val KEY_WHITELIST = "kill_whitelist"
    private val lock = Any()

    val baseline = linkedSetOf(
        "com.tcl.tvinput",
        "com.google.android.katniss",
        "com.tcl.guard"
    )

    fun read(context: Context): LinkedHashSet<String> = synchronized(lock) {
        val encoded = preferences(context).getString(KEY_WHITELIST, null)
        if (encoded == null) {
            baseline.toCollection(linkedSetOf()).also { write(context, it) }
        } else {
            encoded.split(',')
                .filter(String::isNotBlank)
                .toCollection(linkedSetOf())
        }
    }

    fun write(context: Context, packages: Collection<String>) = synchronized(lock) {
        preferences(context)
            .edit()
            .putString(KEY_WHITELIST, packages.joinToString(","))
            .commit()
    }

    fun reset(context: Context) {
        write(context, baseline)
    }

    private fun preferences(context: Context) =
        (context.createDeviceProtectedStorageContext() ?: context)
            .getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)
}
