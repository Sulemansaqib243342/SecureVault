package com.securevault.secure_vault

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.provider.Telephony
import android.view.WindowManager
import androidx.core.content.FileProvider
import java.io.File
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
    private val FILES_CHANNEL = "com.securevault.app/files"
    private val SMS_EVENT_CHANNEL = "com.securevault.app/sms_events"

    private val REQ_CREATE_BACKUP = 9101
    private val REQ_OPEN_BACKUP = 9102

    private var pendingFileResult: MethodChannel.Result? = null
    private var pendingExportContent: String? = null

    private lateinit var permissionAuditor: PermissionAuditor
    private lateinit var wifiSecurityScanner: WifiSecurityScanner
    private var smsReceiver: BroadcastReceiver? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        permissionAuditor = PermissionAuditor(applicationContext)
        wifiSecurityScanner = WifiSecurityScanner(applicationContext)

        // TEMP: FLAG_SECURE temporarily disabled for UI screenshot review.
        // Re-enable before final release / viva!
        // window.setFlags(
        //     WindowManager.LayoutParams.FLAG_SECURE,
        //     WindowManager.LayoutParams.FLAG_SECURE
        // )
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

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, FILES_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "saveBackupFile" -> {
                        val filename = call.argument<String>("filename") ?: "securevault-backup.json"
                        val content = call.argument<String>("content") ?: ""
                        if (pendingFileResult != null) {
                            result.error("BUSY", "Another file operation is in progress", null)
                            return@setMethodCallHandler
                        }
                        pendingFileResult = result
                        pendingExportContent = content
                        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "application/json"
                            putExtra(Intent.EXTRA_TITLE, filename)
                        }
                        @Suppress("DEPRECATION")
                        startActivityForResult(intent, REQ_CREATE_BACKUP)
                    }
                    "pickBackupFile" -> {
                        if (pendingFileResult != null) {
                            result.error("BUSY", "Another file operation is in progress", null)
                            return@setMethodCallHandler
                        }
                        pendingFileResult = result
                        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                        @Suppress("DEPRECATION")
                        startActivityForResult(intent, REQ_OPEN_BACKUP)
                    }
                    "installApk" -> {
                        val filePath = call.argument<String>("filePath")
                        if (filePath.isNullOrBlank()) {
                            result.error("INVALID_PATH", "APK path is required", null)
                            return@setMethodCallHandler
                        }
                        val apkFile = File(filePath)
                        if (!apkFile.exists()) {
                            result.error("FILE_NOT_FOUND", "Downloaded APK file not found", null)
                            return@setMethodCallHandler
                        }
                        // WHY: Android 8+ requires user consent per app before launching
                        // the Package Installer for downloaded APK updates.
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                            !packageManager.canRequestPackageInstalls()
                        ) {
                            val permIntent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:$packageName")
                            ).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(permIntent)
                            result.success("PERMISSION_REQUIRED")
                            return@setMethodCallHandler
                        }
                        try {
                            val contentUri = FileProvider.getUriForFile(
                                this,
                                "$packageName.fileprovider",
                                apkFile
                            )
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(contentUri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(installIntent)
                            result.success("STARTED")
                        } catch (e: Exception) {
                            result.error("INSTALL_FAILED", e.message, null)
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

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val pending = pendingFileResult ?: return
        if (requestCode != REQ_CREATE_BACKUP && requestCode != REQ_OPEN_BACKUP) return

        pendingFileResult = null
        val contentToWrite = pendingExportContent
        pendingExportContent = null

        if (resultCode != RESULT_OK || data?.data == null) {
            pending.success(if (requestCode == REQ_CREATE_BACKUP) false else null)
            return
        }

        val uri = data.data!!
        thread {
            try {
                if (requestCode == REQ_CREATE_BACKUP) {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write((contentToWrite ?: "").toByteArray(Charsets.UTF_8))
                    }
                    runOnUiThread { pending.success(true) }
                } else {
                    val text = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use {
                        it.readText()
                    }
                    runOnUiThread { pending.success(text) }
                }
            } catch (e: Exception) {
                runOnUiThread { pending.error("FILE_IO_FAILED", e.message, null) }
            }
        }
    }

    override fun onDestroy() {
        unregisterSmsReceiver()
        super.onDestroy()
    }
}
