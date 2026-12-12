package com.eliotcougar.tclcompanion

import android.content.Context
import android.graphics.drawable.Drawable
import android.util.LruCache
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckedTextView

internal data class AppSelectionItem(
    val title: String,
    val subtitle: String,
    val packageName: String? = null,
    val fallbackIconResource: Int = android.R.drawable.sym_def_app_icon,
    val locked: Boolean = false
) {
    val displayText: String
        get() = if (subtitle.isBlank()) title else "$title\n$subtitle"

    companion object {
        fun from(
            entry: AppEntry,
            locked: Boolean = false
        ): AppSelectionItem = AppSelectionItem(
            title = buildString {
                append(entry.label)
                if (entry.systemApp) append(" (system)")
                if (locked) append(" — OEM protected")
            },
            subtitle = entry.packageName,
            packageName = entry.packageName,
            locked = locked
        )
    }
}

internal class AppSelectionAdapter(
    private val context: Context,
    private val items: List<AppSelectionItem>,
    private val singleChoice: Boolean,
    private val isSelected: (Int) -> Boolean
) : BaseAdapter() {
    private val inflater = LayoutInflater.from(context)
    private val iconCache = LruCache<String, Drawable>(32)

    override fun getCount(): Int = items.size

    override fun getItem(position: Int): AppSelectionItem = items[position]

    override fun getItemId(position: Int): Long = position.toLong()

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val row = (convertView ?: inflater.inflate(
            R.layout.app_selection_row,
            parent,
            false
        )) as CheckedTextView
        val item = getItem(position)
        row.text = item.displayText
        row.contentDescription = row.text
        row.isChecked = isSelected(position)
        row.isActivated = row.isChecked
        row.isEnabled = !item.locked
        if (convertView == null) row.checkMarkDrawable = choiceIndicator()
        row.setCompoundDrawablesRelative(iconFor(item), null, null, null)
        return row
    }

    private fun choiceIndicator(): Drawable? {
        val attribute = if (singleChoice) {
            android.R.attr.listChoiceIndicatorSingle
        } else {
            android.R.attr.listChoiceIndicatorMultiple
        }
        val attributes = context.obtainStyledAttributes(intArrayOf(attribute))
        return try {
            attributes.getDrawable(0)?.constantState
                ?.newDrawable(context.resources)
                ?.mutate()
        } finally {
            attributes.recycle()
        }
    }

    private fun iconFor(item: AppSelectionItem): Drawable? {
        val cacheKey = item.packageName ?: "resource:${item.fallbackIconResource}"
        return iconCache.get(cacheKey) ?: run {
            val drawable = item.packageName?.let { packageName ->
                runCatching {
                    context.packageManager.getApplicationIcon(packageName)
                }.getOrNull()
            } ?: context.getDrawable(item.fallbackIconResource)
            drawable?.constantState?.newDrawable(context.resources)?.mutate()?.apply {
                val size = (48 * context.resources.displayMetrics.density).toInt()
                setBounds(0, 0, size, size)
                iconCache.put(cacheKey, this)
            }
        }
    }
}
