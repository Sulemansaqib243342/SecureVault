// ============================================
// WifiProvider — State management for Wi-Fi Security Scanner
// Coordinates active connection auditing and nearby AP threat detection.
// ============================================

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:permission_handler/permission_handler.dart';
import '../models/wifi_network_info.dart';
import '../services/wifi_scanner_service.dart';

class WifiProvider extends ChangeNotifier {
  final WifiScannerService _service;
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );

  WifiProvider({WifiScannerService? service})
      : _service = service ?? WifiScannerService() {
    _loadCachedWifi();
  }

  ActiveWifiNetwork? _activeWifi;
  List<NearbyWifiNetwork> _nearbyNetworks = [];
  bool _isScanning = false;
  String? _error;

  ActiveWifiNetwork? get activeWifi => _activeWifi;
  List<NearbyWifiNetwork> get nearbyNetworks => _nearbyNetworks;
  bool get isScanning => _isScanning;
  String? get error => _error;

  Future<void> _loadCachedWifi() async {
    try {
      final cachedActive = await _storage.read(key: 'cached_active_wifi');
      if (cachedActive != null && cachedActive.isNotEmpty && _activeWifi == null) {
        _activeWifi = ActiveWifiNetwork.fromMap(jsonDecode(cachedActive));
      }
      final cachedNearby = await _storage.read(key: 'cached_nearby_wifi');
      if (cachedNearby != null && cachedNearby.isNotEmpty && _nearbyNetworks.isEmpty) {
        final List<dynamic> list = jsonDecode(cachedNearby);
        _nearbyNetworks = list.map((n) => NearbyWifiNetwork.fromMap(n as Map<String, dynamic>)).toList();
      }
      notifyListeners();
    } catch (_) {}
  }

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

      try {
        await _storage.write(key: 'cached_active_wifi', value: jsonEncode(active.toMap()));
        await _storage.write(key: 'cached_nearby_wifi', value: jsonEncode(nearby.map((n) => n.toMap()).toList()));
      } catch (_) {}
    } catch (e) {
      _error = 'Wi-Fi scan failed: ${e.toString()}';
    } finally {
      _isScanning = false;
      notifyListeners();
    }
  }
}
