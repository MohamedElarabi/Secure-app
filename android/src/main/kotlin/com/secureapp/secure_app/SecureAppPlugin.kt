package com.secureapp.secure_app

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.Settings
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File

/**
 * The Android half of the guard library.
 *
 * Method channel `secure_app/guard`: isAvailable, integritySignals,
 * setSecureScreen, isScreenCaptured. Event channels
 * `secure_app/guard/screenshots`: one event per screenshot the MediaStore
 * observer sees, and `secure_app/guard/obscured`: true when another app's
 * window is drawn over ours (tapjacking), false when it is gone.
 */
class SecureAppPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, EventChannel.StreamHandler, ActivityAware {
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private var eventSink: EventChannel.EventSink? = null
    private var obscuredChannel: EventChannel? = null
    private var obscuredSink: EventChannel.EventSink? = null
    private var originalCallback: Window.Callback? = null
    private var obscuredNow = false
    private var clearRunnable: Runnable? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var context: Context? = null
    private var activity: Activity? = null
    private var observer: ContentObserver? = null

    companion object {
        private const val METHOD_CHANNEL = "secure_app/guard"
        private const val EVENT_CHANNEL = "secure_app/guard/screenshots"
        private const val OBSCURED_CHANNEL = "secure_app/guard/obscured"

        /**
         * The obscured flag belongs to one motion event. The cover clears on
         * the next touch that is not obscured; this is the fallback for a user
         * who stops touching the screen with the overlay gone, so the app
         * cannot stay covered forever.
         */
        private const val OBSCURED_CLEAR_MS = 4000L

        /** Root binaries and Magisk paths, the same list the Dart side uses. */
        private val SU_PATHS = listOf(
            "/system/app/Superuser.apk",
            "/system/app/SuperSU.apk",
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/sbin/.magisk",
            "/data/adb/magisk",
            "/data/adb/modules",
        )

        private val ROOT_PACKAGES = listOf(
            "com.topjohnwu.magisk",
            "com.noshufou.android.su",
            "com.koushikdutta.superuser",
            "eu.chainfire.supersu",
            "com.thirdparty.superuser",
            "com.yellowes.su",
        )
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        methodChannel = MethodChannel(binding.binaryMessenger, METHOD_CHANNEL).also {
            it.setMethodCallHandler(this)
        }
        eventChannel = EventChannel(binding.binaryMessenger, EVENT_CHANNEL).also {
            it.setStreamHandler(this)
        }
        obscuredChannel = EventChannel(binding.binaryMessenger, OBSCURED_CHANNEL).also {
            it.setStreamHandler(obscuredStreamHandler)
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
        obscuredChannel?.setStreamHandler(null)
        methodChannel = null
        eventChannel = null
        obscuredChannel = null
        obscuredSink = null
        context = null
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        installObscuredWatch(binding.activity)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity?.let { removeObscuredWatch(it) }
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
        installObscuredWatch(binding.activity)
    }

    override fun onDetachedFromActivity() {
        activity?.let { removeObscuredWatch(it) }
        activity = null
    }

    /**
     * Tapjacking: another app drawing over ours and harvesting the taps.
     *
     * Two things happen here. The framework itself drops obscured touches for
     * the Flutter view, because setFilterTouchesWhenObscured(true) is on, so the
     * app never sees them. And the window callback reports the flag to Dart before
     * that drop, so the widget layer can cover the screen and say why.
     */
    private fun installObscuredWatch(activity: Activity) {
        if (originalCallback != null) return
        val window = activity.window ?: return
        val original = window.callback ?: return
        originalCallback = original
        window.callback = object : Window.Callback by original {
            override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                val flags = event.flags
                val obscured =
                    (flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0 ||
                        (flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
                reportObscured(obscured)
                return original.dispatchTouchEvent(event)
            }
        }
        findFlutterView(activity)?.setFilterTouchesWhenObscured(true)
    }

    private fun removeObscuredWatch(activity: Activity) {
        val original = originalCallback
        if (original != null) {
            try {
                activity.window?.callback = original
            } catch (_: Exception) {
                // A window that is already gone cannot take its callback back.
            }
            originalCallback = null
        }
        findFlutterView(activity)?.setFilterTouchesWhenObscured(false)
        clearRunnable?.let { mainHandler.removeCallbacks(it) }
        clearRunnable = null
        obscuredNow = false
    }

    private fun findFlutterView(activity: Activity): View? {
        val content = activity.findViewById<ViewGroup>(android.R.id.content) ?: return null
        if (content.childCount == 0) return null
        return content.getChildAt(0)
    }

    private fun reportObscured(obscured: Boolean) {
        mainHandler.post {
            clearRunnable?.let { mainHandler.removeCallbacks(it) }
            if (!obscured) {
                setObscured(false)
                return@post
            }
            setObscured(true)
            val runnable = Runnable { setObscured(false) }
            clearRunnable = runnable
            mainHandler.postDelayed(runnable, OBSCURED_CLEAR_MS)
        }
    }

    private fun setObscured(value: Boolean) {
        if (obscuredNow == value) return
        obscuredNow = value
        obscuredSink?.success(value)
    }

    private val obscuredStreamHandler = object : EventChannel.StreamHandler {
        override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
            obscuredSink = events
            events?.success(obscuredNow)
        }

        override fun onCancel(arguments: Any?) {
            obscuredSink = null
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        // A check that cannot answer must not take the host app down. Every
        // branch below already degrades on its own; this is the backstop, and
        // the Dart side turns the error into an unavailable source.
        val answer: Any? = try {
            when (call.method) {
                "isAvailable" -> true
                "integritySignals" -> integritySignals()
                "setSecureScreen" -> {
                    setSecureScreen(call.argument<Boolean>("enabled") ?: false)
                    null
                }
                "isScreenCaptured" -> null // No supported API on Android.
                "vpnActive" -> vpnActive()
                else -> {
                    result.notImplemented()
                    return
                }
            }
        } catch (error: Throwable) {
            result.error("unavailable", error.message ?: error.javaClass.simpleName, null)
            return
        }
        result.success(answer)
    }

    /// True when the network the app is using is a VPN transport. Null when the
    /// platform cannot say, which the Dart side reports as unavailable.
    private fun vpnActive(): Boolean? {
        val manager = context?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        // activeNetwork and getNetworkCapabilities arrived in API 23. On an
        // older device the honest answer is "cannot say", not a crash.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return null
        }
        return try {
            val network = manager.activeNetwork ?: return false
            val capabilities = manager.getNetworkCapabilities(network) ?: return null
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (error: SecurityException) {
            // ACCESS_NETWORK_STATE is declared in this plugin's manifest, but a
            // device can still refuse the call. Null means "the platform cannot
            // say", which the Dart side reports as an unavailable source, never
            // as "no VPN".
            null
        } catch (error: Throwable) {
            null
        }
    }

    private fun integritySignals(): List<Map<String, String>> {
        val signals = mutableListOf<Map<String, String>>()
        for (path in SU_PATHS) {
            val exists = try {
                File(path).exists()
            } catch (error: SecurityException) {
                false
            }
            if (exists) {
                signals.add(mapOf("name" to "su-path", "source" to "android", "detail" to path))
            }
        }
        val tags = Build.TAGS ?: ""
        if (tags.contains("test-keys")) {
            signals.add(mapOf("name" to "test-keys", "source" to "android", "detail" to tags))
        }
        if (isPackageInstalled(ROOT_PACKAGES)) {
            signals.add(mapOf("name" to "root-manager-package", "source" to "android", "detail" to ROOT_PACKAGES.joinToString()))
        }
        val fingerprint = Build.FINGERPRINT ?: ""
        if (fingerprint.contains("generic") || fingerprint.contains("emulator")) {
            signals.add(mapOf("name" to "emulator-fingerprint", "source" to "android", "detail" to fingerprint))
        }
        signals.addAll(developerSettingsSignals())
        return signals
    }

    /**
     * Developer options and USB debugging, from the settings that hold them.
     *
     * These are findings, not a compromise: they are on for a large number of
     * ordinary phones, so the policy decides what they mean. Both are reported
     * separately because USB debugging is the meaningful one: it is what lets
     * a cable or an already-installed tool talk to the running app.
     */
    private fun developerSettingsSignals(): List<Map<String, String>> {
        val resolver = context?.contentResolver ?: return emptyList()
        val signals = mutableListOf<Map<String, String>>()
        if (globalFlagOn(resolver, Settings.Global.ADB_ENABLED)) {
            signals.add(
                mapOf(
                    "name" to "usb-debugging",
                    "source" to "android",
                    "detail" to "Settings.Global.ADB_ENABLED is 1: USB debugging is on",
                ),
            )
        }
        if (globalFlagOn(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)) {
            signals.add(
                mapOf(
                    "name" to "developer-options",
                    "source" to "android",
                    "detail" to "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1: developer options are on",
                ),
            )
        }
        return signals
    }

    /** A Settings.Global flag, read without throwing when the key is missing. */
    private fun globalFlagOn(resolver: ContentResolver, key: String): Boolean {
        return try {
            Settings.Global.getInt(resolver, key, 0) == 1
        } catch (error: Exception) {
            // A device that will not answer is reported as "not on" here and the
            // rest of the integrity check still runs.
            false
        }
    }

    private fun isPackageInstalled(packages: List<String>): Boolean {
        val manager = context?.packageManager ?: return false
        for (name in packages) {
            try {
                manager.getPackageInfo(name, 0)
                return true
            } catch (error: Exception) {
                // Not installed: keep looking.
            }
        }
        return false
    }

    private fun setSecureScreen(enabled: Boolean) {
        val target = activity ?: return
        target.runOnUiThread {
            try {
                if (enabled) {
                    target.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    target.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            } catch (error: Exception) {
                // A window that is already gone cannot take the flag. Throwing
                // here would crash the app from a UI thread runnable.
            }
        }
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
        val resolver = context?.contentResolver ?: return
        val created = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                if (uri == null) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                    uri.toString().contains("images") &&
                    !uri.toString().contains("thumbnails")
                ) {
                    try {
                        eventSink?.success(mapOf("type" to "screenshot", "detail" to uri.toString()))
                    } catch (error: Exception) {
                        // The sink can be gone between the check and the call.
                    }
                }
            }
        }
        observer = created
        try {
            resolver.registerContentObserver(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, true, created)
        } catch (error: Exception) {
            // A device that will not let the observer register leaves the
            // stream silent, which is what "no screenshot events" looks like.
            observer = null
        }
    }

    override fun onCancel(arguments: Any?) {
        val resolver = context?.contentResolver
        val current = observer
        if (resolver != null && current != null) {
            try {
                resolver.unregisterContentObserver(current)
            } catch (error: Exception) {
                // Already gone: nothing to release.
            }
        }
        observer = null
        eventSink = null
    }
}
