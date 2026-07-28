package com.eliotcougar.tclcompanion

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

class MainActivity : Activity() {
    private val activityScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private lateinit var preferences: ProtectionPreferences
    private lateinit var deviceText: TextView
    private lateinit var statusText: TextView
    private lateinit var verificationTimestampText: TextView
    private lateinit var statusTableContainer: LinearLayout
    private lateinit var lockdownSwitch: Switch
    private lateinit var bootSwitch: Switch
    private lateinit var monitoringSwitch: Switch
    private lateinit var applyButton: Button
    private lateinit var verifyButton: Button
    private var visibleStatusRefreshJob: Job? = null
    private var operationInProgress = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProtectionNotificationChannel.ensureCreated(this)
        preferences = ProtectionPreferences(this)
        setContentView(buildContent())
        requestNotificationPermission()
        if (preferences.monitoringEnabled && preferences.setupComplete) {
            ProtectionService.start(this)
        }
        refreshState()
    }

    override fun onResume() {
        super.onResume()
        refreshState()
    }

    override fun onStart() {
        super.onStart()
        visibleStatusRefreshJob?.cancel()
        visibleStatusRefreshJob = activityScope.launch {
            while (isActive) {
                delay(VISIBLE_STATUS_REFRESH_MS)
                if (!operationInProgress) {
                    refreshStatusSummary()
                }
            }
        }
    }

    override fun onStop() {
        visibleStatusRefreshJob?.cancel()
        visibleStatusRefreshJob = null
        super.onStop()
    }

    override fun onDestroy() {
        activityScope.cancel()
        super.onDestroy()
    }

    private fun buildContent(): View {
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(48), dp(32), dp(48), dp(48))
        }

        content.addView(
            text(getString(R.string.app_name), 32f, Typeface.BOLD)
                .withMargins(bottom = 24)
        )

        deviceText = text("", 17f, Typeface.NORMAL).apply {
            setPadding(dp(20), dp(16), dp(20), dp(16))
            background = roundedBackground("#1A222A", 12)
        }
        content.addView(
            deviceText,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).withMargins(bottom = 20)
        )

        bootSwitch = Switch(this).apply {
            setText(R.string.start_at_boot_switch)
            textSize = 18f
            isChecked = preferences.startAtBootEnabled
            isFocusable = true
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundResource(R.drawable.tv_focus_panel_background)
            setOnCheckedChangeListener { _, enabled ->
                if (preferences.startAtBootEnabled != enabled) {
                    preferences.startAtBootEnabled = enabled
                    refreshState()
                }
            }
        }
        content.addView(bootSwitch, matchWidth().withMargins(bottom = 10))

        monitoringSwitch = Switch(this).apply {
            setText(R.string.monitoring_switch)
            textSize = 18f
            isChecked = preferences.monitoringEnabled
            isFocusable = true
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundResource(R.drawable.tv_focus_panel_background)
            setOnCheckedChangeListener { _, enabled ->
                if (preferences.monitoringEnabled == enabled) {
                    return@setOnCheckedChangeListener
                }
                preferences.monitoringEnabled = enabled
                if (enabled) {
                    if (preferences.setupComplete) {
                        ProtectionService.start(this@MainActivity)
                    }
                } else {
                    ProtectionService.stop(this@MainActivity)
                }
                refreshState()
            }
        }
        content.addView(monitoringSwitch, matchWidth().withMargins(bottom = 10))

        content.addView(
            actionButton("Choose protected apps") { showAppPicker() },
            matchWidth().withMargins(bottom = 10)
        )

        content.addView(
            actionButton("Choose always-on VPN") { showVpnPicker() },
            matchWidth().withMargins(bottom = 10)
        )

        lockdownSwitch = Switch(this).apply {
            setText(R.string.lockdown_switch)
            textSize = 18f
            isFocusable = true
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundResource(R.drawable.tv_focus_panel_background)
            setOnCheckedChangeListener { _, enabled ->
                if (isEnabled && preferences.vpnLockdown != enabled) {
                    preferences.vpnLockdown = enabled
                }
            }
        }
        content.addView(lockdownSwitch, matchWidth().withMargins(bottom = 10))

        buildOemPermissionButton()?.let { button ->
            content.addView(button, matchWidth().withMargins(bottom = 10))
        }

        verifyButton = actionButton(getString(R.string.verify_now)) { verifyNow() }
        content.addView(verifyButton, matchWidth().withMargins(bottom = 10))

        applyButton = actionButton(getString(R.string.apply_now)) { applyNow() }
        content.addView(applyButton, matchWidth().withMargins(bottom = 12))
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(16), dp(18), dp(16))
            background = roundedBackground("#1A222A", 12)
        }
        statusText = text("", 16f, Typeface.NORMAL)
        statusCard.addView(statusText, matchWidth())
        verificationTimestampText = text("", 14f, Typeface.BOLD, secondary = true)
        statusCard.addView(
            verificationTimestampText,
            matchWidth().withMargins(top = 14, bottom = 6)
        )
        statusTableContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        statusCard.addView(statusTableContainer, matchWidth())
        statusCard.addView(
            buildTableLegend(),
            matchWidth().withMargins(top = 8)
        )
        content.addView(
            statusCard,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).withMargins(top = 8, bottom = 28)
        )

        content.addView(sectionTitle("First-time setup"))
        content.addView(
            text(
                "1. Enable Developer options and USB debugging on the TV.\n" +
                    "2. Select apps and a VPN above.\n" +
                    "3. Choose “Apply now”, then approve the RSA debugging prompt.",
                16f,
                Typeface.NORMAL,
                secondary = true
            ),
            matchWidth().withMargins(top = 6, bottom = 16)
        )
        content.addView(
            text(
                "The manager always protects itself. OEM policy updates preserve unrelated entries and refuse malformed input. " +
                    "A third-party receiver cannot be guaranteed to run before TCL system services, so persistent settings and continuous repair provide the durable protection.",
                15f,
                Typeface.NORMAL,
                secondary = true
            ),
            matchWidth()
        )

        return ScrollView(this).apply {
            isFillViewport = true
            addView(
                content,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }
    }

    private fun refreshState() {
        bootSwitch.isChecked = preferences.startAtBootEnabled
        monitoringSwitch.isChecked = preferences.monitoringEnabled
        lockdownSwitch.isEnabled =
            preferences.manageAlwaysOnVpn && preferences.alwaysOnVpnPackage != null
        lockdownSwitch.isChecked = preferences.vpnLockdown && lockdownSwitch.isEnabled

        val deviceInfo = DeviceInfoProvider(this).read()
        deviceText.text = buildString {
            append("TV model: ")
            append(deviceInfo.tvModel)
            append("\nSystem: ")
            append(deviceInfo.androidVersion)
            append("\nTCL protection packages: ")
            append(deviceInfo.protectionPackages)
        }
        val fullCheckedAt = formatTimestamp(preferences.lastFullVerificationEpochMillis)
        refreshStatusSummary()
        verificationTimestampText.text =
            getString(R.string.last_full_verification, fullCheckedAt)
        renderStatusTable(preferences.lastFullVerificationAppStatuses)
    }

    private fun refreshStatusSummary() {
        val checkedAt = formatTimestamp(preferences.lastCheckEpochMillis)
        val bootState = if (preferences.startAtBootEnabled) {
            if (preferences.setupComplete) {
                "Enabled for direct boot"
            } else {
                "Enabled; use Apply now once to arm it"
            }
        } else {
            "Disabled"
        }
        val monitorState = when {
            !preferences.monitoringEnabled -> "Disabled"
            !preferences.setupComplete -> "Enabled; use Apply now once to arm it"
            preferences.backgroundAuthorizationPaused ->
                "Paused until local ADB is authorized again"
            else -> "Enabled; checking OEM protection every 15 seconds"
        }
        statusText.text = buildString {
            append("Latest local ADB cycle: ")
            append(preferences.lastSummary)
            append("\nOEM architecture: ")
            append(preferences.lastOemArchitecture)
            append("\nStart early at boot: ")
            append(bootState)
            append("\n15-second monitor: ")
            append(monitorState)
            append("\nLatest cycle: ")
            append(checkedAt)
            append("\nOEM protection repairs: ")
            append(preferences.guardRestorationCount)
            append("\nExisting OEM-protected entries: ")
            append(preferences.oemProtectedPackages.size)
        }
    }

    private fun renderStatusTable(statuses: List<AppProtectionStatus>) {
        statusTableContainer.removeAllViews()
        if (statuses.isEmpty()) {
            statusTableContainer.addView(
                text(
                    "Use “Verify current status” or “Apply now”.",
                    15f,
                    Typeface.NORMAL,
                    secondary = true
                ),
                matchWidth()
            )
            return
        }

        statusTableContainer.addView(buildStatusHeader(), matchWidth())
        val catalog = AppCatalog(this)
        statuses.forEach { status ->
            statusTableContainer.addView(
                buildStatusRow(status, catalog.labelFor(status.packageName)),
                matchWidth()
            )
        }
    }

    private fun buildStatusHeader(): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(28)
            addView(
                text("APP", 12f, Typeface.BOLD, secondary = true).apply {
                    setPadding(dp(4), 0, 0, 0)
                },
                LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
            addHeaderIcon(R.drawable.ic_table_running, "Process running")
            addHeaderIcon(R.drawable.ic_table_guard, "OEM process protection")
            addHeaderIcon(R.drawable.ic_table_boot, "Boot permission")
            addHeaderIcon(R.drawable.ic_table_association, "Association permission")
            addHeaderIcon(R.drawable.ic_table_battery, "Battery exemption")
            addHeaderIcon(R.drawable.ic_table_vpn, "Selected as always-on VPN")
        }

    private fun LinearLayout.addHeaderIcon(resource: Int, description: String) {
        addView(
            ImageView(this@MainActivity).apply {
                setImageResource(resource)
                contentDescription = description
                scaleType = ImageView.ScaleType.CENTER
                setPadding(dp(11), dp(5), dp(11), dp(5))
            },
            LinearLayout.LayoutParams(dp(STATUS_COLUMN_DP), dp(28))
        )
    }

    private fun buildStatusRow(status: AppProtectionStatus, label: String): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(46)
            isFocusable = true
            descendantFocusability = ViewGroup.FOCUS_BLOCK_DESCENDANTS
            setBackgroundResource(R.drawable.tv_focus_panel_background)
            contentDescription = buildStatusDescription(status, label)

            addView(
                LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(4), dp(3), dp(8), dp(3))
                    addView(
                        text(label, 15f, Typeface.NORMAL).apply {
                            maxLines = 1
                            ellipsize = android.text.TextUtils.TruncateAt.END
                        },
                        matchWidth()
                    )
                    addView(
                        text(status.packageName, 12f, Typeface.NORMAL, secondary = true).apply {
                            maxLines = 1
                            ellipsize = android.text.TextUtils.TruncateAt.END
                        },
                        matchWidth()
                    )
                },
                LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
            addStatusCell(status.running, blankWhenInactive = true)
            addStatusCell(status.killWhitelist)
            addStatusCell(status.bootPermission)
            addStatusCell(status.associationPermission)
            addStatusCell(status.batteryExemption)
            addStatusCell(status.alwaysOnVpn, blankWhenNotApplicable = true)
        }

    private fun LinearLayout.addStatusCell(
        state: ProtectionState,
        blankWhenNotApplicable: Boolean = false,
        blankWhenInactive: Boolean = false
    ): ImageView {
        val icon = ImageView(this@MainActivity).apply {
            scaleType = ImageView.ScaleType.CENTER
            setPadding(dp(11), dp(9), dp(11), dp(9))
            configureStatusIcon(
                state = state,
                blankWhenNotApplicable = blankWhenNotApplicable,
                blankWhenInactive = blankWhenInactive
            )
        }
        addView(
            icon,
            LinearLayout.LayoutParams(dp(STATUS_COLUMN_DP), dp(42))
        )
        return icon
    }

    private fun ImageView.configureStatusIcon(
        state: ProtectionState,
        blankWhenNotApplicable: Boolean,
        blankWhenInactive: Boolean
    ) {
        contentDescription = when (state) {
            ProtectionState.ACTIVE -> "Active"
            ProtectionState.INACTIVE -> "Missing"
            ProtectionState.NOT_APPLICABLE -> "Not requested by app"
        }
        val blank =
            (state == ProtectionState.NOT_APPLICABLE && blankWhenNotApplicable) ||
                (state == ProtectionState.INACTIVE && blankWhenInactive)
        visibility = if (blank) View.INVISIBLE else View.VISIBLE
        if (!blank) {
            setImageResource(
                when (state) {
                    ProtectionState.ACTIVE -> R.drawable.ic_status_active
                    ProtectionState.INACTIVE -> R.drawable.ic_status_inactive
                    ProtectionState.NOT_APPLICABLE -> R.drawable.ic_status_neutral
                }
            )
        }
    }

    private fun buildTableLegend(): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(
                LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addLegendItem(R.drawable.ic_table_running, "Running")
                    addLegendItem(R.drawable.ic_table_guard, "OEM protection")
                    addLegendItem(R.drawable.ic_table_boot, "Boot")
                    addLegendItem(R.drawable.ic_table_association, "Association")
                    addLegendItem(R.drawable.ic_table_battery, "Battery")
                    addLegendItem(R.drawable.ic_table_vpn, "Always-on VPN")
                },
                matchWidth()
            )
            addView(
                LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addStateLegendItem(R.drawable.ic_status_active, "Active")
                    addStateLegendItem(
                        R.drawable.ic_status_neutral,
                        "Not requested by app"
                    )
                    addStateLegendItem(R.drawable.ic_status_inactive, "Missing")
                },
                matchWidth().withMargins(top = 3)
            )
        }

    private fun LinearLayout.addLegendItem(resource: Int, label: String) {
        addView(
            ImageView(this@MainActivity).apply {
                setImageResource(resource)
                contentDescription = null
                setPadding(0, dp(2), dp(4), dp(2))
            },
            LinearLayout.LayoutParams(dp(20), dp(20))
        )
        addView(
            text(label, 12f, Typeface.NORMAL, secondary = true),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                marginEnd = dp(14)
            }
        )
    }

    private fun LinearLayout.addStateLegendItem(resource: Int, label: String) {
        addLegendItem(resource, label)
    }

    private fun buildStatusDescription(
        status: AppProtectionStatus,
        label: String
    ): String = buildString {
        append(label)
        append(", ")
        append(status.packageName)
        append(". Running: ")
        append(if (status.running == ProtectionState.ACTIVE) "yes" else "no")
        append(". OEM process protection: ")
        append(stateDescription(status.killWhitelist))
        append(". Boot: ")
        append(stateDescription(status.bootPermission))
        append(". Association: ")
        append(stateDescription(status.associationPermission))
        append(". Battery: ")
        append(stateDescription(status.batteryExemption))
        append(". Always-on VPN: ")
        append(if (status.alwaysOnVpn == ProtectionState.ACTIVE) "selected" else "not selected")
    }

    private fun stateDescription(state: ProtectionState): String = when (state) {
        ProtectionState.ACTIVE -> "active"
        ProtectionState.INACTIVE -> "missing"
        ProtectionState.NOT_APPLICABLE -> "not requested"
    }

    private fun formatTimestamp(epochMillis: Long): String =
        epochMillis.takeIf { it > 0 }?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM)
                .format(Date(it))
        } ?: "never"

    private fun createSelectionList(
        items: List<AppSelectionItem>,
        singleChoice: Boolean,
        selected: (Int) -> Boolean
    ): Pair<ListView, AppSelectionAdapter> {
        val adapter = AppSelectionAdapter(
            context = this,
            items = items,
            singleChoice = singleChoice,
            isSelected = selected
        )
        val listView = ListView(this).apply {
            id = View.generateViewId()
            choiceMode = if (singleChoice) {
                ListView.CHOICE_MODE_SINGLE
            } else {
                ListView.CHOICE_MODE_MULTIPLE
            }
            this.adapter = adapter
            dividerHeight = dp(6)
            selector = getDrawable(R.drawable.tv_list_selector)
            setDrawSelectorOnTop(true)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            clipToPadding = false
            isFocusable = true
        }
        return listView to adapter
    }

    private fun prepareSelectionDialog(
        dialog: AlertDialog,
        listView: ListView,
        initiallySelected: Int
    ) {
        dialog.setOnShowListener {
            val saveButton = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            val cancelButton = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            styleDialogButton(saveButton)
            styleDialogButton(cancelButton)
            listView.nextFocusLeftId = cancelButton.id
            listView.nextFocusRightId = saveButton.id
            cancelButton.nextFocusRightId = saveButton.id
            saveButton.nextFocusLeftId = cancelButton.id
            cancelButton.nextFocusUpId = listView.id
            saveButton.nextFocusUpId = listView.id
            listView.setOnKeyListener { _, keyCode, event ->
                if (event.action != KeyEvent.ACTION_DOWN) {
                    return@setOnKeyListener false
                }
                when (keyCode) {
                    KeyEvent.KEYCODE_DPAD_LEFT -> cancelButton.requestFocus()
                    KeyEvent.KEYCODE_DPAD_RIGHT -> saveButton.requestFocus()
                    else -> false
                }
            }
            if (initiallySelected >= 0) {
                listView.setSelection(initiallySelected)
            }
            listView.requestFocus()
        }
        dialog.show()
    }

    private fun styleDialogButton(button: Button?) {
        button ?: return
        button.backgroundTintList = null
        button.setBackgroundResource(R.drawable.tv_button_background)
        button.setTextColor(getColorStateList(R.color.tv_button_text))
        button.isAllCaps = false
        button.minHeight = dp(48)
        button.setPadding(dp(18), 0, dp(18), 0)
    }

    private fun buildOemPermissionButton(): Button? {
        val intent = OEM_PERMISSION_ACTIONS
            .asSequence()
            .map {
                Intent(it).setPackage(TclProtectionProtocol.TGUARD_PACKAGE)
            }
            .firstOrNull { packageManager.resolveActivity(it, 0) != null }
            ?: return null
        return actionButton("Open TCL permission manager") {
            runCatching { startActivity(intent) }
                .onFailure {
                    Toast.makeText(
                        this,
                        "TCL permission manager could not be opened",
                        Toast.LENGTH_SHORT
                    ).show()
                }
        }
    }

    private fun addInitialChecks(listView: ListView, selected: BooleanArray) {
        selected.indices.filter { selected[it] }.forEach {
            listView.setItemChecked(it, true)
        }
    }

    private fun applyNow() {
        if (!::applyButton.isInitialized || !applyButton.isEnabled) return
        val config = preferences.config
        operationInProgress = true
        applyButton.isEnabled = false
        verifyButton.isEnabled = false
        applyButton.setText(R.string.connecting)
        statusText.setText(R.string.connecting_to_adb)
        activityScope.launch {
            val report = withContext(Dispatchers.IO) {
                ProtectionEngine(this@MainActivity).apply(
                    config = config,
                    interactive = true
                )
            }
            preferences.saveReport(
                report = report,
                currentManagedPackages = config.managedPackages(packageName)
            )
            if (report.connectionState == ConnectionState.CONNECTED) {
                preferences.setupComplete = true
                if (preferences.monitoringEnabled) {
                    ProtectionService.start(
                        this@MainActivity,
                        authorizationConfirmed = true
                    )
                }
            } else if (report.connectionState == ConnectionState.AUTHORIZATION_REQUIRED) {
                preferences.backgroundAuthorizationPaused = true
                ProtectionService.stop(this@MainActivity)
            }
            applyButton.setText(R.string.apply_now)
            applyButton.isEnabled = true
            verifyButton.isEnabled = true
            operationInProgress = false
            refreshState()
        }
    }

    private fun verifyNow() {
        if (!::verifyButton.isInitialized || !verifyButton.isEnabled) return
        val config = preferences.config
        operationInProgress = true
        applyButton.isEnabled = false
        verifyButton.isEnabled = false
        verifyButton.setText(R.string.verifying)
        statusText.setText(R.string.connecting_to_adb)
        activityScope.launch {
            val report = withContext(Dispatchers.IO) {
                ProtectionEngine(this@MainActivity).verify(
                    config = config,
                    interactive = true
                )
            }
            preferences.saveReport(
                report = report,
                currentManagedPackages = config.managedPackages(packageName)
            )
            if (report.connectionState == ConnectionState.CONNECTED) {
                preferences.backgroundAuthorizationPaused = false
            } else if (report.connectionState == ConnectionState.AUTHORIZATION_REQUIRED) {
                preferences.backgroundAuthorizationPaused = true
                ProtectionService.stop(this@MainActivity)
            }
            verifyButton.setText(R.string.verify_now)
            verifyButton.isEnabled = true
            applyButton.isEnabled = true
            operationInProgress = false
            refreshState()
        }
    }

    private fun showAppPicker() {
        activityScope.launch {
            val current = preferences.additionalPackages
            val oemProtected = preferences.oemProtectedPackages
            val entries = withContext(Dispatchers.IO) {
                val installed = AppCatalog(this@MainActivity).installedApps()
                val protectedPackages = current + oemProtected
                val missing = protectedPackages
                    .filterNot { selected -> installed.any { it.packageName == selected } }
                    .map { AppEntry(it, "$it (not installed)", systemApp = false) }
                (installed + missing)
                    .distinctBy(AppEntry::packageName)
                    .withIndex()
                    .sortedWith(
                        compareBy<IndexedValue<AppEntry>>(
                            {
                                if (it.value.packageName in protectedPackages) 0 else 1
                            },
                            { it.index }
                        )
                    )
                    .map(IndexedValue<AppEntry>::value)
            }
            val checked = BooleanArray(entries.size) {
                entries[it].packageName in current ||
                    entries[it].packageName in oemProtected
            }
            val items = entries.map {
                AppSelectionItem.from(
                    entry = it,
                    locked = it.packageName in oemProtected
                )
            }
            val (listView, adapter) = createSelectionList(
                items = items,
                singleChoice = false,
                selected = { checked[it] }
            )
            addInitialChecks(listView, checked)
            listView.setOnItemClickListener { _, _, index, _ ->
                if (items[index].locked) {
                    checked[index] = true
                    listView.setItemChecked(index, true)
                    adapter.notifyDataSetChanged()
                    return@setOnItemClickListener
                }
                checked[index] = listView.isItemChecked(index)
                adapter.notifyDataSetChanged()
            }
            val dialog = AlertDialog.Builder(this@MainActivity)
                .setTitle("Protected apps")
                .setView(listView)
                .setPositiveButton("Save") { _, _ ->
                    preferences.additionalPackages = entries.indices
                        .filter { checked[it] && !items[it].locked }
                        .mapTo(linkedSetOf()) { entries[it].packageName }
                    refreshState()
                }
                .setNegativeButton("Cancel", null)
                .create()
            prepareSelectionDialog(
                dialog = dialog,
                listView = listView,
                initiallySelected = 0
            )
        }
    }

    private fun showVpnPicker() {
        activityScope.launch {
            val vpnApps = withContext(Dispatchers.IO) {
                AppCatalog(this@MainActivity).vpnApps()
            }
            val items = buildList {
                add(
                    AppSelectionItem(
                        title = "Leave current Android setting unchanged",
                        subtitle = "Do not change the TV's secure VPN setting",
                        fallbackIconResource = android.R.drawable.ic_menu_revert
                    )
                )
                add(
                    AppSelectionItem(
                        title = "Clear always-on VPN",
                        subtitle = "Disable Android's always-on VPN setting",
                        fallbackIconResource = android.R.drawable.ic_menu_close_clear_cancel
                    )
                )
                addAll(vpnApps.map(AppSelectionItem::from))
            }
            var selected = when {
                !preferences.manageAlwaysOnVpn -> 0
                preferences.alwaysOnVpnPackage == null -> 1
                else -> vpnApps.indexOfFirst {
                    it.packageName == preferences.alwaysOnVpnPackage
                }.takeIf { it >= 0 }?.plus(2) ?: 0
            }
            val (listView, adapter) = createSelectionList(
                items = items,
                singleChoice = true,
                selected = { it == selected }
            )
            listView.setItemChecked(selected, true)
            listView.setOnItemClickListener { _, _, index, _ ->
                selected = index
                listView.clearChoices()
                listView.setItemChecked(index, true)
                adapter.notifyDataSetChanged()
            }
            val dialog = AlertDialog.Builder(this@MainActivity)
                .setTitle("Always-on VPN")
                .setView(listView)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save") { _, _ ->
                    when (selected) {
                        0 -> {
                            preferences.manageAlwaysOnVpn = false
                            preferences.alwaysOnVpnPackage = null
                            preferences.vpnLockdown = false
                        }
                        1 -> {
                            preferences.manageAlwaysOnVpn = true
                            preferences.alwaysOnVpnPackage = null
                            preferences.vpnLockdown = false
                        }
                        else -> {
                            val vpn = vpnApps.getOrNull(selected - 2)
                                ?: return@setPositiveButton
                            preferences.manageAlwaysOnVpn = true
                            preferences.alwaysOnVpnPackage = vpn.packageName
                        }
                    }
                    refreshState()
                }
                .create()
            prepareSelectionDialog(dialog, listView, selected)
        }
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
        }
    }

    private fun sectionTitle(value: String): TextView =
        text(value, 22f, Typeface.BOLD)

    private fun actionButton(label: String, action: () -> Unit): Button =
        Button(this).apply {
            text = label
            textSize = 18f
            isAllCaps = false
            isFocusable = true
            minHeight = dp(62)
            backgroundTintList = null
            setBackgroundResource(R.drawable.tv_button_background)
            setTextColor(getColorStateList(R.color.tv_button_text))
            stateListAnimator = null
            setOnClickListener { action() }
        }

    private fun text(
        value: String,
        size: Float,
        style: Int,
        secondary: Boolean = false
    ): TextView = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(Color.parseColor(if (secondary) "#AAB8B5" else "#F1F5F4"))
        setTypeface(typeface, style)
        setLineSpacing(0f, 1.15f)
    }

    private fun roundedBackground(color: String, radiusDp: Int) =
        GradientDrawable().apply {
            setColor(Color.parseColor(color))
            cornerRadius = dp(radiusDp).toFloat()
        }

    private fun matchWidth() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    )

    private fun <T : View> T.withMargins(
        top: Int = 0,
        bottom: Int = 0
    ): T = apply {
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).withMargins(top = top, bottom = bottom)
    }

    private fun LinearLayout.LayoutParams.withMargins(
        top: Int = 0,
        bottom: Int = 0
    ): LinearLayout.LayoutParams = apply {
        topMargin = dp(top)
        bottomMargin = dp(bottom)
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private companion object {
        val OEM_PERMISSION_ACTIONS = listOf(
            "com.tcl.guard.action.PermissionShield",
            "com.tcl.guard.action.PermissionManager"
        )
        const val STATUS_COLUMN_DP = 42
        const val VISIBLE_STATUS_REFRESH_MS = 1_000L
    }
}
