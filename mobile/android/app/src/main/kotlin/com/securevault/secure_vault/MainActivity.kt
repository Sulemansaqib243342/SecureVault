package com.securevault.secure_vault

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.provider.Telephony
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import kotlin.concurrent.thread

// WHY FlutterFragmentActivity: Required by local_auth plugin for BiometricPrompt.
// Regular FlutterActivity causes a crash when invoking fingerprint/face authentication.
class MainActivity : FlutterFragmentActivity() {
    private val PERMISSIONS_CHANNEL = "com.securevault.app/permissions"
    private val WIFI_CHANNEL = "com.securevault.app/wifi"
    private val SMS_EVENT_CHANNEL = "com.securevault.app/sms_events"

    private lateinit var permissionAuditor: PermissionAuditor
    private lateinit var wifiSecurityScanner: WifiSecurityScanner
    private var smsReceiver: BroadcastReceiver? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        permissionAuditor = PermissionAuditor(applicationContext)
        wifiSecurityScanner = WifiSecurityScanner(applicationContext)

        // WHY FLAG_SECURE: Prevents screenshots, video screen capture,
        // and blanks out the app screen preview in Android's recent apps switcher.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, PERMISSIONS_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getInstalledAppsWithPermissions" -> {
                        val weights = call.argument<Map<String, Any?>>("weights")
                        thread {
                            try {
                                val apps = permissionAuditor.getInstalledApps(weights)
                                runOnUiThread {
                                    result.success(apps)
                                }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.error("AUDIT_FAILED", e.message, null)
                                }
                            }
                        }
                    }
                    "isFlagSecureActive" -> {
                        val flags = window?.attributes?.flags ?: 0
                        val active = (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
                        result.success(active)
                    }
                    "openAppDetails" -> {
                        val packageName = call.argument<String>("packageName")
                        if (packageName != null) {
                            val success = permissionAuditor.openAppDetails(packageName)
                            result.success(success)
                        } else {
                            result.error("INVALID_ARG", "Package name is required", null)
                        }
                    }
                    "openAutofillSettings" -> {
                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                val intent = Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                    data = android.net.Uri.parse("package:$packageName")
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                startActivity(intent)
                                result.success(true)
                            } else {
                                result.success(false)
                            }
                        } catch (e: Exception) {
                            try {
                                val intent = Intent(android.provider.Settings.ACTION_SETTINGS).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                startActivity(intent)
                                result.success(true)
                            } catch (_: Exception) {
                                result.success(false)
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, WIFI_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getActiveWifiDetails" -> {
                        thread {
                            try {
                                val details = wifiSecurityScanner.getActiveWifiDetails()
                                runOnUiThread {
                                    result.success(details)
                                }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.error("WIFI_DETAILS_FAILED", e.message, null)
                                }
                            }
                        }
                    }
                    "getNearbyWifiScan" -> {
                        thread {
                            try {
                                val scans = wifiSecurityScanner.getNearbyScanResults()
                                runOnUiThread {
                                    result.success(scans)
                                }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.error("WIFI_SCAN_FAILED", e.message, null)
                                }
                            }
                        }
                    }
                    "openSystemSettings" -> {
                        val type = call.argument<String>("type") ?: "wifi"
                        val action = when (type) {
                            "vpn" -> android.provider.Settings.ACTION_VPN_SETTINGS
                            "private_dns", "wifi" -> android.provider.Settings.ACTION_WIRELESS_SETTINGS
                            "location" -> android.provider.Settings.ACTION_LOCATION_SOURCE_SETTINGS
                            else -> android.provider.Settings.ACTION_SETTINGS
                        }
                        try {
                            val intent = android.content.Intent(action).apply {
                                addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(intent)
                            result.success(true)
                        } catch (_: Exception) {
                            try {
                                startActivity(android.content.Intent(android.provider.Settings.ACTION_SETTINGS).apply {
                                    addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                                })
                                result.success(true)
                            } catch (e: Exception) {
                                result.error("SETTINGS_OPEN_FAILED", e.message, null)
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, SMS_EVENT_CHANNEL)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    unregisterSmsReceiver()
                    smsReceiver = object : BroadcastReceiver() {
                        override fun onReceive(ctx: Context?, intent: Intent?) {
                            if (intent?.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
                            val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
                            val body = messages.joinToString(" ") { it.messageBody ?: "" }.trim()
                            if (body.isNotEmpty()) {
                                events?.success(body)
                            }
                        }
                    }
                    val filter = IntentFilter(Telephony.Sms.Intents.SMS_RECEIVED_ACTION)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        registerReceiver(smsReceiver, filter, RECEIVER_EXPORTED)
                    } else {
                        registerReceiver(smsReceiver, filter)
                    }
                }

                override fun onCancel(arguments: Any?) {
                    unregisterSmsReceiver()
                }
            })
    }

    private fun unregisterSmsReceiver() {
        smsReceiver?.let {
            try {
                unregisterReceiver(it)
            } catch (_: Exception) {}
        }
        smsReceiver = null
    }

    override fun onDestroy() {
        unregisterSmsReceiver()
        super.onDestroy()
    }
}
