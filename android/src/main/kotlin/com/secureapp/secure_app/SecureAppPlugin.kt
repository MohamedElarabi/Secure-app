package com.secureapp.secure_app

import android.app.Activity
import android.content.Context
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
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
 * setSecureScreen, isScreenCaptured. Event channel
 * `secure_app/guard/screenshots`: one event per screenshot the MediaStore
 * observer sees.
 */
class SecureAppPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, EventChannel.StreamHandler, ActivityAware {
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private var eventSink: EventChannel.EventSink? = null
    private var context: Context? = null
    private var activity: Activity? = null
    private var observer: ContentObserver? = null

    companion object {
        private const val METHOD_CHANNEL = "secure_app/guard"
        private const val EVENT_CHANNEL = "secure_app/guard/screenshots"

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
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
        methodChannel = null
        eventChannel = null
        context = null
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivity() {
        activity = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isAvailable" -> result.success(true)
            "integritySignals" -> result.success(integritySignals())
            "setSecureScreen" -> {
                val enabled = call.argument<Boolean>("enabled") ?: false
                setSecureScreen(enabled)
                result.success(null)
            }
            "isScreenCaptured" -> result.success(null) // No supported API on Android.
            "vpnActive" -> result.success(vpnActive())
            else -> result.notImplemented()
        }
    }

    /// True when the network the app is using is a VPN transport. Null when the
    /// platform cannot say, which the Dart side reports as unavailable.
    private fun vpnActive(): Boolean? {
        val manager = context?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        val network = manager.activeNetwork ?: return false
        val capabilities = manager.getNetworkCapabilities(network) ?: return null
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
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
        return signals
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
            if (enabled) {
                target.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                target.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
        val resolver = context?.contentResolver ?: return
        observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                if (uri == null) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                    uri.toString().contains("images") &&
                    !uri.toString().contains("thumbnails")
                ) {
                    eventSink?.success(mapOf("type" to "screenshot", "detail" to uri.toString()))
                }
            }
        }
        resolver.registerContentObserver(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, true, observer!!)
    }

    override fun onCancel(arguments: Any?) {
        val resolver = context?.contentResolver
        val current = observer
        if (resolver != null && current != null) {
            resolver.unregisterContentObserver(current)
        }
        observer = null
        eventSink = null
    }
}
