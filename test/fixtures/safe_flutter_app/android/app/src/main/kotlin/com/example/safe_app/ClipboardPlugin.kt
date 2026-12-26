package com.example.safe_app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context

/// Copies a value and marks it sensitive, so the clipboard entry is not
/// indexed and other apps cannot read it from the history.
class ClipboardPlugin(private val context: Context) {
    fun copy(value: String) {
        val clip = ClipData.newPlainText("value", value)
        clip.description.extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(clip)
    }
}
