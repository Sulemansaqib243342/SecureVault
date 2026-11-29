package com.securevault.secure_vault

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.view.accessibility.AccessibilityManager
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * PermissionAuditor — Native Android PackageManager & OS Signal Extractor
 *
 * Extracts real granted vs. requested permissions, signing certificate SHA-256,
 * install source, AppOps overlay/install-packages status, Accessibility,
 * Notification Listener, Device Admin, launcher visibility, targetSdk, and install age.
 * Risk scoring is performed in Dart (PermissionRiskScorer) with configurable weights
 * and the remote TrustedApp registry (packageName + certSha256).
 */
class PermissionAuditor(private val context: Context) {

    private val dangerousPermissionMap = mapOf(
        "android.permission.ACCESS_FINE_LOCATION" to "Can access precise location",
        "android.permission.ACCESS_COARSE_LOCATION" to "Can access approximate location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Can access background location",
        "android.permission.CAMERA" to "Can use camera",
        "android.permission.RECORD_AUDIO" to "Can use microphone",
        "android.permission.READ_CONTACTS" to "Can read contacts",
        "android.permission.WRITE_CONTACTS" to "Can modify contacts",
        "android.permission.READ_SMS" to "Can read SMS",
        "android.permission.RECEIVE_SMS" to "Can receive SMS",
        "android.permission.SEND_SMS" to "Can send SMS",
        "android.permission.READ_CALL_LOG" to "Can read call logs",
        "android.permission.WRITE_CALL_LOG" to "Can modify call logs",
        "android.permission.READ_PHONE_STATE" to "Can read phone state",
        "android.permission.CALL_PHONE" to "Can place calls",
        "android.permission.READ_EXTERNAL_STORAGE" to "Can read storage",
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Can write storage",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Can access all files",
        "android.permission.READ_MEDIA_IMAGES" to "Can read photos",
        "android.permission.READ_MEDIA_VIDEO" to "Can read videos",
        "android.permission.READ_MEDIA_AUDIO" to "Can read audio files",
        "android.permission.BODY_SENSORS" to "Can read body sensors",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Can draw over other apps",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Can install packages"
    )

    fun getInstalledApps(@Suppress("UNUSED_PARAMETER") weights: Map<String, Any?>? = null): List<Map<String, Any?>> {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
        }

        val installedPackages: List<PackageInfo> = try {
            pm.getInstalledPackages(flags)
        } catch (e: Exception) {
            emptyList()
        }

        val enabledAccessibilityPkgs = getEnabledAccessibilityPackages()
        val enabledNotifListeners = getEnabledNotificationListeners()
        val activeAdminPkgs = getActiveDeviceAdminPackages()
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager

        val resultList = mutableListOf<Map<String, Any?>>()

        for (pkg in installedPackages) {
            if (pkg.packageName == context.packageName) continue

            val appInfo = pkg.applicationInfo ?: continue
            val isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0

            val appName = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (e: Exception) {
                pkg.packageName
            }

            val versionName = pkg.versionName ?: "1.0"
            val requested = pkg.requestedPermissions ?: emptyArray()
            val reqFlags = pkg.requestedPermissionsFlags ?: IntArray(0)

            val capabilityLabels = mutableListOf<String>()
            val grantedPerms = mutableListOf<String>()
            val requestedOnlyPerms = mutableListOf<String>()

            for (i in requested.indices) {
                val perm = requested[i]
                val isGranted = i < reqFlags.size && (reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                val label = dangerousPermissionMap[perm]
                if (label != null) {
                    if (!capabilityLabels.contains(label)) {
                        capabilityLabels.add(label)
                    }
                    if (isGranted) {
                        grantedPerms.add(perm)
                    } else {
                        requestedOnlyPerms.add(perm)
                    }
                }
            }

            val overlayGranted = checkAppOpGranted(appOps, "android:system_alert_window", appInfo.uid, pkg.packageName)
            val installPackagesGranted = checkAppOpGranted(appOps, "android:request_install_packages", appInfo.uid, pkg.packageName)

            val installer = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(pkg.packageName).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(pkg.packageName)
                }
            } catch (_: Exception) { null }

            val certSha256 = getSigningCertSha256(pkg)
            val hasLauncherActivity = pm.getLaunchIntentForPackage(pkg.packageName) != null

            val iconBase64 = try {
                drawableToBase64(pm.getApplicationIcon(appInfo))
            } catch (_: Exception) { "" }

            resultList.add(
                mapOf(
                    "appName" to appName,
                    "packageName" to pkg.packageName,
                    "versionName" to versionName,
                    "isSystemApp" to isSystemApp,
                    "installerPackage" to (installer ?: ""),
                    "certSha256" to certSha256,
                    "capabilities" to capabilityLabels,
                    "grantedPermissions" to grantedPerms,
                    "requestedOnlyPermissions" to requestedOnlyPerms,
                    "overlayGranted" to overlayGranted,
                    "installPackagesGranted" to installPackagesGranted,
                    "accessibilityEnabled" to enabledAccessibilityPkgs.contains(pkg.packageName),
                    "notificationListenerEnabled" to enabledNotifListeners.contains(pkg.packageName),
                    "deviceAdminEnabled" to activeAdminPkgs.contains(pkg.packageName),
                    "hasLauncherActivity" to hasLauncherActivity,
                    "targetSdkVersion" to appInfo.targetSdkVersion,
                    "firstInstallTimeMs" to pkg.firstInstallTime,
                    "iconBase64" to iconBase64
                )
            )
        }

        return resultList
    }

    private fun checkAppOpGranted(appOps: AppOpsManager?, opStr: String, uid: Int, pkgName: String): Boolean {
        if (appOps == null) return false
        return try {
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(opStr, uid, pkgName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(opStr, uid, pkgName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Exception) {
            false
        }
    }

    private fun getEnabledAccessibilityPackages(): Set<String> {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return emptySet()
            am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun getEnabledNotificationListeners(): Set<String> {
        return try {
            val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
                ?: return emptySet()
            flat.split(":")
                .mapNotNull { it.substringBefore("/", "").takeIf { pkg -> pkg.isNotEmpty() } }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun getActiveDeviceAdminPackages(): Set<String> {
        return try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                ?: return emptySet()
            dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun getSigningCertSha256(pkg: PackageInfo): String {
        return try {
            val sigBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pkg.signingInfo ?: return ""
                val signers = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
                signers?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures?.firstOrNull()?.toByteArray()
            }
            if (sigBytes == null) return ""
            val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
            digest.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    fun openAppDetails(packageName: String): Boolean {
        return try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun drawableToBase64(drawable: Drawable): String {
        val bitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
            drawable.bitmap
        } else {
            val width = if (drawable.intrinsicWidth > 0) drawable.intrinsicWidth else 96
            val height = if (drawable.intrinsicHeight > 0) drawable.intrinsicHeight else 96
            val bmp = Bitmap.createBitmap(width.coerceAtMost(96), height.coerceAtMost(96), Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            bmp
        }

        val scaled = Bitmap.createScaledBitmap(bitmap, 64, 64, true)
        val stream = ByteArrayOutputStream()
        scaled.compress(Bitmap.CompressFormat.PNG, 85, stream)
        return Base64.encodeToString(stream.toByteArray(), Base64.NO_WRAP)
    }
}
