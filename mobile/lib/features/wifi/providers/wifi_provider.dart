// ============================================
// WifiProvider — State management for Wi-Fi Security Scanner
// Coordinates active connection auditing and nearby AP threat detection.
// ============================================

import 'package:flutter/foundation.dart';
import 'package:permission_handler/permission_handler.dart';
import '../models/wifi_network_info.dart';
import '../services/wifi_scanner_service.dart';

class WifiProvider extends ChangeNotifier {
  final WifiScannerService _service;

  WifiProvider({WifiScannerService? service})
      : _service = service ?? WifiScannerService();

  ActiveWifiNetwork? _activeWifi;
  List<NearbyWifiNetwork> _nearbyNetworks = [];
  bool _isScanning = false;
  String? _error;

  ActiveWifiNetwork? get activeWifi => _activeWifi;
  List<NearbyWifiNetwork> get nearbyNetworks => _nearbyNetworks;
  bool get isScanning => _isScanning;
  String? get error => _error;

  /// Runs defensive Wi-Fi security audit
  Future<void> scan() async {
    _isScanning = true;
    _error = null;
    notifyListeners();

    try {
      // Request Location permission required by Android OS for Wi-Fi AP scanning
      try {
        await Permission.location.request();
      } catch (_) {}

      final active = await _service.getActiveWifi();
      final nearby = await _service.getNearbyNetworks();

      _activeWifi = active;
      _nearbyNetworks = nearby;
    } catch (e) {
      _error = 'Wi-Fi scan failed: ${e.toString()}';
    } finally {
      _isScanning = false;
      notifyListeners();
    }
  }
}
