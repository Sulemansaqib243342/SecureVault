package com.securevault.secure_vault

import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import kotlin.concurrent.thread

// WHY FlutterFragmentActivity: Required by local_auth plugin for BiometricPrompt.
// Regular FlutterActivity causes a crash when invoking fingerprint/face authentication.
class MainActivity : FlutterFragmentActivity() {
    private val PERMISSIONS_CHANNEL = "com.securevault.app/permissions"
    private val WIFI_CHANNEL = "com.securevault.app/wifi"
    private lateinit var permissionAuditor: PermissionAuditor
    private lateinit var wifiSecurityScanner: WifiSecurityScanner

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        permissionAuditor = PermissionAuditor(applicationContext)
        wifiSecurityScanner = WifiSecurityScanner(applicationContext)

        // WHY FLAG_SECURE: Prevents screenshots, video screen capture,
        // and blanks out the app screen preview in Android's recent apps switcher.
        // Critical defense for a password vault and cybersecurity suite.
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
                        // Run package scanning on background thread so UI doesn't stutter
                        thread {
                            try {
                                val apps = permissionAuditor.getInstalledApps()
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
                            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                                val intent = android.content.Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                    data = android.net.Uri.parse("package:$packageName")
                                    addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                startActivity(intent)
                                result.success(true)
                            } else {
                                result.success(false)
                            }
                        } catch (e: Exception) {
                            try {
                                val intent = android.content.Intent(android.provider.Settings.ACTION_SETTINGS).apply {
                                    addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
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
                    else -> result.notImplemented()
                }
            }
    }
}
