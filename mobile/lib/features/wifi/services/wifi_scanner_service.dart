// ============================================
// WifiScannerService — Native Android Wi-Fi Bridge
// Connects to Kotlin WifiSecurityScanner via MethodChannel.
// ============================================

import 'package:flutter/services.dart';
import '../models/wifi_network_info.dart';

class WifiScannerService {
  static const MethodChannel _channel =
      MethodChannel('com.securevault.app/wifi');

  /// Queries the active connected Wi-Fi connection and security parameters
  Future<ActiveWifiNetwork> getActiveWifi() async {
    try {
      final Map<dynamic, dynamic>? result =
          await _channel.invokeMethod<Map<dynamic, dynamic>>('getActiveWifiDetails');

      if (result == null || result['connected'] != true) {
        return _getDisconnectedWifi();
      }

      return ActiveWifiNetwork.fromMap(result);
    } catch (_) {
      return _getDisconnectedWifi();
    }
  }

  /// Scans nearby access points (safe against Android 10+ throttling)
  Future<List<NearbyWifiNetwork>> getNearbyNetworks() async {
    try {
      final List<dynamic>? result =
          await _channel.invokeMethod<List<dynamic>>('getNearbyWifiScan');

      if (result == null || result.isEmpty) {
        return [];
      }

      return result
          .whereType<Map<dynamic, dynamic>>()
          .map((map) => NearbyWifiNetwork.fromMap(map))
          .toList();
    } catch (_) {
      return [];
    }
  }

  /// Opens Android system settings for VPN, Private DNS/Wi-Fi, or Location.
  Future<void> openSystemSettings(String type) async {
    try {
      await _channel.invokeMethod('openSystemSettings', {'type': type});
    } catch (_) {}
  }

  ActiveWifiNetwork _getDisconnectedWifi() {
    return const ActiveWifiNetwork(
      connected: false,
      ssid: 'Disconnected',
      bssid: '00:00:00:00:00:00',
      rssi: -100,
      linkSpeed: 0,
      frequency: 0,
      band: 'None',
      gateway: 'None',
      dnsServers: [],
      securityType: 'None',
      isOpen: false,
      isCaptivePortal: false,
      riskScore: 0,
      status: WifiSecurityStatus.secure,
      riskFactors: [],
    );
  }
}
