package com.tcl.guard

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class GuardFixtureActivity : Activity() {
    private lateinit var whitelistText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        TGuardServiceStarter.start(this)
        setContentView(buildContent())
        refresh()
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun buildContent() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(64), dp(48), dp(64), dp(48))

        addView(label("Fake TCL Guard", 32f, Typeface.BOLD))
        addView(
            label(
                "Emulator-only fixture for com.tcl.guard/.memorymanager.TGuardService",
                18f,
                Typeface.NORMAL,
                secondary = true
            ),
            matchWidth(top = 12, bottom = 32)
        )
        whitelistText = label("", 18f, Typeface.NORMAL)
        addView(whitelistText, matchWidth(bottom = 24))
        addView(
            Button(this@GuardFixtureActivity).apply {
                setText(R.string.reset_whitelist)
                textSize = 18f
                isAllCaps = false
                isFocusable = true
                minHeight = dp(64)
                setOnClickListener {
                    FakeGuardStore.reset(this@GuardFixtureActivity)
                    refresh()
                }
            },
            matchWidth()
        )
        addView(
            label(
                "Resetting simulates Guard recreating its process-local list. TCL Guard Manager " +
                    "should add itself and the selected apps again within 15 seconds.",
                17f,
                Typeface.NORMAL,
                secondary = true
            ),
            matchWidth(top = 24)
        )
    }

    private fun refresh() {
        if (!::whitelistText.isInitialized) return
        whitelistText.text = buildString {
            append("Current KillWhiteList:\n")
            FakeGuardStore.read(this@GuardFixtureActivity).forEach {
                append("• ")
                append(it)
                append('\n')
            }
        }.trimEnd()
    }

    private fun label(
        value: String,
        size: Float,
        style: Int,
        secondary: Boolean = false
    ) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(Color.parseColor(if (secondary) "#AEB9C4" else "#F4F7FA"))
        setTypeface(typeface, style)
        setLineSpacing(0f, 1.15f)
    }

    private fun matchWidth(top: Int = 0, bottom: Int = 0) =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(top)
            bottomMargin = dp(bottom)
        }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
