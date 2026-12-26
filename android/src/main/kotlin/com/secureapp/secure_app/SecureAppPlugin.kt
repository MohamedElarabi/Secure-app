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
