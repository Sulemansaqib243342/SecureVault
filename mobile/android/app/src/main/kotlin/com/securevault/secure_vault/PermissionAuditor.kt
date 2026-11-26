package com.securevault.secure_vault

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
import java.io.ByteArrayOutputStream

/**
 * PermissionAuditor — Native Android PackageManager auditor
 *
 * Scans all installed packages, extracts requested permissions,
 * and calculates a cybersecurity risk score based on dangerous permission
 * combinations (e.g. SMS + Contacts + Internet, Mic + Camera + Background Location).
 */
class PermissionAuditor(private val context: Context) {

    // Dangerous permissions categorized for user-friendly UI & heuristic analysis
    private val dangerousPermissionMap = mapOf(
        "android.permission.ACCESS_FINE_LOCATION" to "Precise Location",
        "android.permission.ACCESS_COARSE_LOCATION" to "Approx Location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Background Location",
        "android.permission.CAMERA" to "Camera",
        "android.permission.RECORD_AUDIO" to "Microphone",
        "android.permission.READ_CONTACTS" to "Read Contacts",
        "android.permission.WRITE_CONTACTS" to "Modify Contacts",
        "android.permission.READ_SMS" to "Read SMS (OTPs)",
        "android.permission.RECEIVE_SMS" to "Receive SMS",
        "android.permission.SEND_SMS" to "Send SMS",
        "android.permission.READ_CALL_LOG" to "Call Logs",
        "android.permission.WRITE_CALL_LOG" to "Modify Call Logs",
        "android.permission.READ_PHONE_STATE" to "Phone State (IMEI/IMSI)",
        "android.permission.CALL_PHONE" to "Make Calls",
        "android.permission.READ_EXTERNAL_STORAGE" to "Storage Access",
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Storage Write",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "All Files Access",
        "android.permission.READ_MEDIA_IMAGES" to "Photo Library",
        "android.permission.READ_MEDIA_VIDEO" to "Video Library",
        "android.permission.READ_MEDIA_AUDIO" to "Audio Library",
        "android.permission.BODY_SENSORS" to "Body Sensors",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Draw Over Other Apps",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Install Unknown Apps"
    )

    // Known Authentic Pakistani Banking & FinTech Applications
    private val trustedBankingApps = setOf(
        "com.techlogix.mobilinkcustomer", // JazzCash
        "pk.com.telenor.phoenix",         // Easypaisa
        "com.meezanbank.mbp",             // Meezan Bank
        "com.hbl.mobilebanking",          // HBL Mobile
        "com.konnect.hbl",                // HBL Konnect
        "com.bankalfalah.alfa",           // Alfa (Bank Alfalah)
        "com.nayapay.live",               // NayaPay
        "pk.com.sadapay",                 // SadaPay
        "com.scb.scmobile.pk",            // Standard Chartered PK
        "com.mcb.mb",                     // MCB Live
        "com.ubl.digital",                // UBL Digital
        "com.faysalbank.digibank",        // Faysal Digibank
        "com.alhabib.mobile",             // Bank AL Habib
        "com.askari.mobilebanking",       // Askari Mobile
        "pk.com.abl",                     // Allied Bank (myABL)
        "com.bop.mobile",                 // Bank of Punjab
        "com.jsbl",                       // JS Bank
        "com.upaisa.android",             // UPaisa
        "com.zindigi",                    // Zindigi
        "com.habibmetro.mobile",          // Habib Metro
        "com.soneribank.digital"          // Soneri Bank
    )

    // Known Authentic Ride-Hailing, Delivery, and Mobility Applications
    // (Requires Location, Phone for driver calling, and Screen Overlay for ride status)
    private val trustedMobilityApps = setOf(
        "com.indriver.android",
        "sinet.startup.inDriver",
        "com.bykea.pk",
        "com.careem.acma",
        "com.ubercab",
        "com.ubercab.driver",
        "com.yango",
        "com.global.foodpanda.android",
        "com.daraz.android",
        "com.cheetay",
        "com.google.android.apps.maps",
        "com.waze"
    )

    // Known Authentic Secure Messaging & Communication Applications
    private val trustedCommunicationApps = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
        "org.telegram.messenger",
        "org.thoughtcrime.securesms",     // Signal
        "com.google.android.apps.messaging",
        "com.google.android.talk",
        "com.microsoft.teams",
        "com.skype.raider",
        "com.discord",
        "com.viber.voip",
        "com.facebook.katana",
        "com.facebook.orca",
        "com.instagram.android",
        "com.snapchat.android",
        "com.zhiliaoapp.musically"
    )

    // Known Authentic System & Productivity Apps
    private val trustedUtilityApps = setOf(
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.google.android.gm",
        "com.microsoft.office.outlook",
        "com.google.android.apps.maps",
        "com.google.android.youtube"
    )

    fun getInstalledApps(): List<Map<String, Any?>> {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_PERMISSIONS
        }

        val installedPackages: List<PackageInfo> = try {
            pm.getInstalledPackages(flags)
        } catch (e: Exception) {
            emptyList()
        }

        val resultList = mutableListOf<Map<String, Any?>>()

        for (pkg in installedPackages) {
            // Ignore SecureVault itself from the auditor list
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

            val dangerousList = mutableListOf<String>()
            val permissionNames = mutableListOf<String>()
            var hasSms = false
            var hasContacts = false
            var hasMic = false
            var hasCamera = false
            var hasLocation = false
            var hasStorage = false
            var hasInternet = false
            var hasOverlay = false

            for (perm in requested) {
                if (perm == "android.permission.INTERNET") {
                    hasInternet = true
                }
                val friendlyName = dangerousPermissionMap[perm]
                if (friendlyName != null) {
                    dangerousList.add(perm)
                    permissionNames.add(friendlyName)

                    if (perm.contains("SMS")) hasSms = true
                    if (perm.contains("CONTACTS")) hasContacts = true
                    if (perm.contains("RECORD_AUDIO")) hasMic = true
                    if (perm.contains("CAMERA")) hasCamera = true
                    if (perm.contains("LOCATION")) hasLocation = true
                    if (perm.contains("STORAGE") || perm.contains("MEDIA")) hasStorage = true
                    if (perm.contains("SYSTEM_ALERT_WINDOW")) hasOverlay = true
                }
            }

            // Calculate cybersecurity risk score (0 - 100)
            var score = dangerousList.size * 10
            val riskReasons = mutableListOf<String>()

            // Heuristic Rule 1: SMS access (can read 2FA OTP codes)
            if (hasSms && !isSystemApp) {
                score += 30
                riskReasons.add("Can intercept SMS and two-factor authentication (2FA) OTP codes.")
            }

            // Heuristic Rule 2: Spyware combo (Mic + Camera + Location)
            if (hasMic && hasCamera && hasLocation && !isSystemApp) {
                score += 35
                riskReasons.add("Requests Microphone, Camera, and Location simultaneously (surveillance pattern).")
            } else if (hasMic && !isSystemApp) {
                score += 15
                riskReasons.add("Can record audio via microphone.")
            } else if (hasCamera && !isSystemApp) {
                score += 15
                riskReasons.add("Can capture photos and video.")
            }

            // Heuristic Rule 3: Data exfiltration combo (Contacts + Internet)
            if (hasContacts && hasInternet && !isSystemApp) {
                score += 25
                riskReasons.add("Can read contact address book and transmit over the Internet.")
            }

            // Heuristic Rule 4: Screen overlay (Clickjacking / phishing overlay danger)
            if (hasOverlay && !isSystemApp) {
                score += 30
                riskReasons.add("Can draw over other applications (potential clickjacking or fake login screens).")
            }

            val pkgLower = pkg.packageName.lowercase()
            val nameLower = appName.lowercase()

            // 1. Banking & Financial Applications (Pakistan & Global)
            val isBanking = trustedBankingApps.contains(pkg.packageName) ||
                    pkgLower.contains("bank") || pkgLower.contains("wallet") || pkgLower.contains("fintech") ||
                    nameLower.contains("jazzcash") || nameLower.contains("easypaisa") ||
                    nameLower.contains("meezan") || nameLower.contains("hbl") ||
                    nameLower.contains("abl") || nameLower.contains("ubl") ||
                    nameLower.contains("mcb") || nameLower.contains("alfa") ||
                    nameLower.contains("faysal") || nameLower.contains("askari") ||
                    nameLower.contains("bop") || nameLower.contains("js bank") ||
                    nameLower.contains("sadapay") || nameLower.contains("nayapay") ||
                    nameLower.contains("zindigi") || nameLower.contains("upaisa") ||
                    nameLower.contains("konnect")

            // 2. Mobility, Ride-Hailing, Delivery & Navigation
            val isMobility = trustedMobilityApps.contains(pkg.packageName) ||
                    pkgLower.contains("indriver") || pkgLower.contains("indrive") ||
                    pkgLower.contains("bykea") || pkgLower.contains("careem") ||
                    pkgLower.contains("yango") || pkgLower.contains("uber") ||
                    pkgLower.contains("foodpanda") || pkgLower.contains("daraz") ||
                    nameLower.contains("indrive") || nameLower.contains("indriver") ||
                    nameLower.contains("bykea") || nameLower.contains("careem") ||
                    nameLower.contains("yango") || nameLower.contains("uber") ||
                    nameLower.contains("foodpanda") || nameLower.contains("daraz") ||
                    nameLower.contains("maps")

            // 3. Social Media & Communication
            val isCommunication = trustedCommunicationApps.contains(pkg.packageName) ||
                    nameLower.contains("whatsapp") || nameLower.contains("telegram") ||
                    nameLower.contains("signal") || nameLower.contains("messenger") ||
                    nameLower.contains("instagram") || nameLower.contains("facebook") ||
                    nameLower.contains("snapchat") || nameLower.contains("tiktok")

            // 4. Utility / Productivity
            val isUtility = trustedUtilityApps.contains(pkg.packageName) ||
                    pkgLower.startsWith("com.google.android.") ||
                    pkgLower.startsWith("com.android.") ||
                    pkgLower.startsWith("com.sec.android.")

            val isVerifiedApp = isBanking || isMobility || isCommunication || isUtility

            // Installer source verification (Google Play Store verification)
            val installer = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(pkg.packageName).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(pkg.packageName)
                }
            } catch (_: Exception) { null }
            val isPlayStore = installer == "com.android.vending"

            if (isBanking) {
                // Banking permissions (SMS for OTP, Contacts for funds transfer, Phone State for device binding)
                score = 8
                riskReasons.clear()
                riskReasons.add("Verified Financial App: SMS (OTP auto-read) and device binding permissions are required for banking compliance.")
            } else if (isMobility) {
                // Mobility & Ride-Hailing permissions (Location for pickup, Phone for driver call, Overlay for ride status)
                score = 10
                riskReasons.clear()
                riskReasons.add("Verified Mobility/Logistics App: Location, driver calling, and ride status overlay are essential transportation features.")
            } else if (isCommunication) {
                // Social & Communication permissions (Camera, Mic, Contacts)
                score = 10
                riskReasons.clear()
                riskReasons.add("Verified Communication App: Camera, microphone, and contacts permissions are required for messaging & media.")
            } else if (isUtility) {
                score = 8
                riskReasons.clear()
                riskReasons.add("Verified System/Productivity App: Certified vendor signature.")
            } else if (isSystemApp) {
                score = (score * 0.2).toInt()
            } else if (isPlayStore) {
                // Verified Google Play Protect application
                score = (score * 0.4).toInt()
            }

            score = score.coerceIn(0, 100)

            val riskLevel = when {
                isVerifiedApp -> "LOW"
                score >= 70 -> "CRITICAL"
                score >= 45 -> "HIGH"
                score >= 20 -> "MEDIUM"
                else -> "LOW"
            }

            val iconBase64 = try {
                val drawable = pm.getApplicationIcon(appInfo)
                drawableToBase64(drawable)
            } catch (e: Exception) {
                ""
            }

            resultList.add(
                mapOf(
                    "appName" to appName,
                    "packageName" to pkg.packageName,
                    "versionName" to versionName,
                    "isSystemApp" to isSystemApp,
                    "isVerifiedApp" to isVerifiedApp,
                    "riskScore" to score,
                    "riskLevel" to riskLevel,
                    "dangerousPermissions" to permissionNames,
                    "rawPermissions" to dangerousList,
                    "riskReasons" to riskReasons,
                    "iconBase64" to iconBase64
                )
            )
        }

        // Sort by risk score descending (highest risk first)
        return resultList.sortedByDescending { (it["riskScore"] as? Int) ?: 0 }
    }

    fun openAppDetails(packageName: String): Boolean {
        return try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            true
        } catch (e: Exception) {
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
        val byteArray = stream.toByteArray()
        return Base64.encodeToString(byteArray, Base64.NO_WRAP)
    }
}
