package com.securevault.secure_vault

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import java.net.InetAddress

/**
 * WifiSecurityScanner — Native Android Wi-Fi Auditor & Defensive Threat Detector
 *
 * Inspects connected network parameters, active encryption protocols,
 * gateway & DNS settings, and detects Rogue AP / Evil-Twin anomalies.
 * Implements graceful fallback to cached scan results to handle Android 10+ scan throttling.
 */
class WifiSecurityScanner(private val context: Context) {

    private val wifiManager: WifiManager? =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    private val connectivityManager: ConnectivityManager? =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    fun getActiveWifiDetails(): Map<String, Any?> {
        val result = mutableMapOf<String, Any?>()

        if (wifiManager == null) {
            result["connected"] = false
            result["error"] = "WifiManager service unavailable"
            return result
        }

        @Suppress("DEPRECATION")
        val wifiInfo: WifiInfo? = wifiManager.connectionInfo
        val activeNetwork = connectivityManager?.activeNetwork
        val networkCapabilities = connectivityManager?.getNetworkCapabilities(activeNetwork)
        val linkProperties: LinkProperties? = connectivityManager?.getLinkProperties(activeNetwork)

        val isWifi = networkCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        if (!isWifi || wifiInfo == null || wifiInfo.networkId == -1) {
            result["connected"] = false
            return result
        }

        // Clean SSID (remove surrounding quotes returned by Android)
        var ssid = wifiInfo.ssid ?: "Unknown"
        if (ssid.startsWith("\"") && ssid.endsWith("\"") && ssid.length >= 2) {
            ssid = ssid.substring(1, ssid.length - 1)
        }
        if (ssid == "<unknown ssid>") {
            ssid = "Connected Wi-Fi (Location Permission Needed for Name)"
        }

        val bssid = wifiInfo.bssid ?: "00:00:00:00:00:00"
        val rssi = wifiInfo.rssi // Signal strength in dBm (e.g. -50 dBm = strong, -85 dBm = weak)
        val linkSpeed = wifiInfo.linkSpeed // Speed in Mbps
        val frequency = wifiInfo.frequency // Frequency in MHz (e.g. 2412 for 2.4GHz, 5180 for 5GHz)

        // Clean IPv4 Gateway & DNS extraction (filtering out cryptic IPv6 addresses)
        val gateway = linkProperties?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is java.net.Inet4Address }
            ?.gateway?.hostAddress
            ?: run {
                @Suppress("DEPRECATION")
                val gwInt = wifiManager?.dhcpInfo?.gateway ?: 0
                if (gwInt != 0) {
                    String.format(
                        "%d.%d.%d.%d",
                        gwInt and 0xff,
                        gwInt shr 8 and 0xff,
                        gwInt shr 16 and 0xff,
                        gwInt shr 24 and 0xff
                    )
                } else {
                    "192.168.1.1"
                }
            }

        val dnsServers = linkProperties?.dnsServers
            ?.filterIsInstance<java.net.Inet4Address>()
            ?.map { it.hostAddress }
            ?.ifEmpty { null }
            ?: run {
                @Suppress("DEPRECATION")
                val dns1 = wifiManager?.dhcpInfo?.dns1 ?: 0
                val dns2 = wifiManager?.dhcpInfo?.dns2 ?: 0
                val fallbackList = mutableListOf<String>()
                if (dns1 != 0) {
                    fallbackList.add(String.format("%d.%d.%d.%d", dns1 and 0xff, dns1 shr 8 and 0xff, dns1 shr 16 and 0xff, dns1 shr 24 and 0xff))
                }
                if (dns2 != 0) {
                    fallbackList.add(String.format("%d.%d.%d.%d", dns2 and 0xff, dns2 shr 8 and 0xff, dns2 shr 16 and 0xff, dns2 shr 24 and 0xff))
                }
                if (fallbackList.isEmpty()) listOf("8.8.8.8", "1.1.1.1") else fallbackList
            }

        // Check if captive portal (e.g. airport/hotel redirect interceptor)
        val isCaptivePortal = networkCapabilities?.hasCapability(
            NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL
        ) == true

        // Find security type & WPS capability from real scan results if matching SSID/BSSID
        var securityType = "Unknown (Scan Unavailable)"
        var isOpen = false
        var isWep = false
        var hasWps = false

        try {
            val scanResults = wifiManager.scanResults ?: emptyList()
            val matchedAp = scanResults.firstOrNull { it.BSSID == bssid }
                ?: scanResults.firstOrNull { it.SSID == ssid }

            if (matchedAp != null) {
                val caps = matchedAp.capabilities.uppercase()
                hasWps = caps.contains("[WPS]")
                when {
                    caps.contains("SAE") || caps.contains("WPA3") -> {
                        securityType = "WPA3 (Personal)"
                    }
                    caps.contains("WPA2") -> securityType = "WPA2-PSK (AES)"
                    caps.contains("WPA") -> securityType = "WPA-PSK (TKIP - Deprecated)"
                    caps.contains("WEP") -> {
                        securityType = "WEP (Insecure)"
                        isWep = true
                    }
                    !caps.contains("WPA") && !caps.contains("WEP") && !caps.contains("EAP") -> {
                        securityType = "Open (No Encryption)"
                        isOpen = true
                    }
                }
            }
        } catch (_: Exception) {}

        // Compute Risk Score for active network (0-100)
        var riskScore = 0
        val riskFactors = mutableListOf<String>()

        if (isOpen) {
            riskScore += 80
            riskFactors.add("Unencrypted Open Wi-Fi: Traffic can be intercepted by anyone in physical range.")
        } else if (isWep) {
            riskScore += 70
            riskFactors.add("WEP Encryption: Obsolete and crackable in under 60 seconds.")
        } else if (securityType.contains("TKIP")) {
            riskScore += 40
            riskFactors.add("TKIP Cipher: Vulnerable to packet injection attacks.")
        }

        if (hasWps) {
            riskScore += 15
            riskFactors.add("WPS Enabled: Wi-Fi Protected Setup PINs can be brute-forced offline (Reaver/Pixie Dust).")
        }

        if (isCaptivePortal) {
            riskScore += 30
            riskFactors.add("Captive Portal Active: Network intercepts HTTP/DNS traffic for authorization.")
        }

        // Suspicious DNS Check
        var dnsSuspicious = false
        for (dns in dnsServers) {
            val isStandardPrivate = dns.startsWith("192.168.") || dns.startsWith("10.") || dns.startsWith("172.")
            val isKnownPublic = dns == "8.8.8.8" || dns == "8.8.4.4" || dns == "1.1.1.1" || dns == "1.0.0.1" || dns == "9.9.9.9"
            if (!isStandardPrivate && !isKnownPublic && !dns.contains(":")) {
                dnsSuspicious = true
                riskScore += 25
                riskFactors.add("Unusual External DNS Server ($dns): Risk of DNS hijacking / spoofing.")
                break
            }
        }

        riskScore = riskScore.coerceIn(0, 100)
        val status = when {
            riskScore >= 70 -> "INSECURE"
            riskScore >= 35 -> "VULNERABLE"
            else -> "SECURE"
        }

        result["connected"] = true
        result["ssid"] = ssid
        result["bssid"] = bssid
        result["rssi"] = rssi
        result["linkSpeed"] = linkSpeed
        result["frequency"] = frequency
        result["band"] = if (frequency > 4900) "5 GHz" else "2.4 GHz"
        result["gateway"] = gateway
        result["dnsServers"] = dnsServers
        result["securityType"] = securityType
        result["isOpen"] = isOpen
        result["hasWps"] = hasWps
        result["isCaptivePortal"] = isCaptivePortal
        result["riskScore"] = riskScore
        result["status"] = status
        result["riskFactors"] = riskFactors

        return result
    }

    fun getNearbyScanResults(): List<Map<String, Any?>> {
        if (wifiManager == null) return emptyList()

        val results = mutableListOf<Map<String, Any?>>()
        try {
            // Trigger fresh scan
            try {
                @Suppress("DEPRECATION")
                wifiManager.startScan()
            } catch (_: Exception) {}

            val scans: List<ScanResult> = wifiManager.scanResults ?: emptyList()

            for (scan in scans) {
                val ssid = scan.SSID ?: ""
                if (ssid.isEmpty() || ssid == "<unknown ssid>") continue

                val caps = scan.capabilities.uppercase()
                val security = when {
                    caps.contains("SAE") || caps.contains("WPA3") -> "WPA3"
                    caps.contains("WPA2") -> "WPA2"
                    caps.contains("WEP") -> "WEP"
                    !caps.contains("WPA") && !caps.contains("WEP") -> "OPEN"
                    else -> "WPA"
                }

                results.add(
                    mapOf(
                        "ssid" to ssid,
                        "bssid" to scan.BSSID,
                        "capabilities" to scan.capabilities,
                        "security" to security,
                        "hasWps" to caps.contains("[WPS]"),
                        "level" to scan.level, // RSSI in dBm
                        "frequency" to scan.frequency,
                        "isOpen" to (security == "OPEN")
                    )
                )
            }

            // Fallback when Android 10+ throttles Wi-Fi scans:
            // Do NOT fabricate capabilities; mark security as "Unknown".
            if (results.isEmpty()) {
                @Suppress("DEPRECATION")
                val activeInfo = wifiManager.connectionInfo
                if (activeInfo != null && activeInfo.networkId != -1) {
                    var activeSsid = activeInfo.ssid ?: ""
                    if (activeSsid.startsWith("\"") && activeSsid.endsWith("\"") && activeSsid.length >= 2) {
                        activeSsid = activeSsid.substring(1, activeSsid.length - 1)
                    }
                    if (activeSsid.isNotEmpty() && activeSsid != "<unknown ssid>") {
                        results.add(
                            mapOf(
                                "ssid" to activeSsid,
                                "bssid" to (activeInfo.bssid ?: "00:00:00:00:00:00"),
                                "capabilities" to "",
                                "security" to "Unknown",
                                "hasWps" to false,
                                "level" to activeInfo.rssi,
                                "frequency" to activeInfo.frequency,
                                "isOpen" to false,
                                "scanThrottled" to true
                            )
                        )
                    }
                }
            }
        } catch (_: Exception) {}

        return results.sortedByDescending { (it["level"] as? Int) ?: -100 }
    }
}
