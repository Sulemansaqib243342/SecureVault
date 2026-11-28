// ============================================
// WifiProvider — State management for Wi-Fi Security Scanner
// Coordinates active connection auditing, Evil-Twin detection,
// Gateway/DNS change detection, TLS sanity check, and coarse telemetry.
// ============================================

import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:permission_handler/permission_handler.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/wifi_network_info.dart';
import '../services/wifi_scanner_service.dart';

class WifiProvider extends ChangeNotifier {
  final WifiScannerService _service;
  final ThreatReporterService _telemetryReporter;
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );

  WifiProvider({
    WifiScannerService? service,
    ThreatReporterService? telemetryReporter,
  })  : _service = service ?? WifiScannerService(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService() {
    _loadCachedWifi();
  }

  ActiveWifiNetwork? _activeWifi;
  List<NearbyWifiNetwork> _nearbyNetworks = [];
  bool _isScanning = false;
  String? _error;
  bool _locationPermissionDenied = false;
  bool _scanThrottled = false;
  EvilTwinResult _evilTwinResult = const EvilTwinResult(detected: false);
  bool _tlsAnomalyDetected = false;
  String? _tlsWarning;
  bool _gatewayOrDnsChanged = false;
  String? _gatewayChangeWarning;

  ActiveWifiNetwork? get activeWifi => _activeWifi;
  List<NearbyWifiNetwork> get nearbyNetworks => _nearbyNetworks;
  bool get isScanning => _isScanning;
  String? get error => _error;
  bool get locationPermissionDenied => _locationPermissionDenied;
  bool get scanThrottled => _scanThrottled;
  EvilTwinResult get evilTwinResult => _evilTwinResult;
  bool get tlsAnomalyDetected => _tlsAnomalyDetected;
  String? get tlsWarning => _tlsWarning;
  bool get gatewayOrDnsChanged => _gatewayOrDnsChanged;
  String? get gatewayChangeWarning => _gatewayChangeWarning;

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
        _evilTwinResult = WifiEvilTwinDetector.detect(_nearbyNetworks);
      }
      notifyListeners();
    } catch (_) {}
  }

  /// Checks whether gateway or DNS changed for a known network (keyed by SHA-256 of SSID)
  Future<void> _checkGatewayAndDnsChange(ActiveWifiNetwork active) async {
    _gatewayOrDnsChanged = false;
    _gatewayChangeWarning = null;
    if (!active.connected || active.ssid.isEmpty) return;

    final ssidHash = crypto.sha256.convert(utf8.encode(active.ssid)).toString();
    final key = 'wifi_net_profile_$ssidHash';
    final currentProfile = jsonEncode({
      'gateway': active.gateway,
      'dns': active.dnsServers,
    });

    try {
      final previous = await _storage.read(key: key);
      if (previous != null && previous != currentProfile) {
        _gatewayOrDnsChanged = true;
        _gatewayChangeWarning =
            'Gateway or DNS servers changed since your last connection to this network (possible ARP/DHCP spoofing).';
      }
      await _storage.write(key: key, value: currentProfile);
    } catch (_) {}
  }

  /// Performs a standard TLS handshake check against well-known hosts WITHOUT
  /// disabling certificate verification. Flags interception/proxy anomalies.
  Future<void> _checkHttpsCertificates() async {
    _tlsAnomalyDetected = false;
    _tlsWarning = null;

    const hosts = ['www.google.com', 'cloudflare.com'];
    for (final host in hosts) {
      try {
        final socket = await SecureSocket.connect(
          host,
          443,
          timeout: const Duration(seconds: 4),
        );
        final cert = socket.peerCertificate;
        await socket.close();
        if (cert == null) {
          _tlsAnomalyDetected = true;
          _tlsWarning = 'Missing TLS certificate when connecting to $host.';
          return;
        }
      } on HandshakeException catch (e) {
        _tlsAnomalyDetected = true;
        _tlsWarning = 'TLS certificate verification failed for $host (${e.message}). Possible HTTPS interception.';
        return;
      } on TlsException catch (e) {
        _tlsAnomalyDetected = true;
        _tlsWarning = 'TLS anomaly detected for $host (${e.message}).';
        return;
      } catch (_) {
        // Offline / timeout is not a certificate interception indicator
      }
    }
  }

  /// Runs defensive Wi-Fi security audit
  Future<void> scan() async {
    _isScanning = true;
    _error = null;
    _locationPermissionDenied = false;
    _scanThrottled = false;
    notifyListeners();

    try {
      try {
        final permStatus = await Permission.location.request();
        _locationPermissionDenied = permStatus.isDenied || permStatus.isPermanentlyDenied;
      } catch (_) {}

      final active = await _service.getActiveWifi();
      final nearby = await _service.getNearbyNetworks();

      _activeWifi = active;
      _nearbyNetworks = nearby;
      _scanThrottled = nearby.any((n) => n.scanThrottled);
      _evilTwinResult = WifiEvilTwinDetector.detect(nearby);

      await _checkGatewayAndDnsChange(active);
      if (active.connected) {
        await _checkHttpsCertificates();
      }

      // Opt-in coarse telemetry (never sends SSID or BSSID)
      if (active.connected && active.status != WifiSecurityStatus.secure) {
        _telemetryReporter.reportThreat(
          threatCategory: 'WEAK_WIFI',
          riskLevel: active.status == WifiSecurityStatus.insecure ? 'CRITICAL' : 'HIGH',
          details: 'Weak or vulnerable Wi-Fi configuration detected (${active.securityType})',
          metadata: {
            'security': active.securityType,
            'risk': active.isOpen ? 'Open_Unencrypted' : 'Weak_Protocol_Or_DNS',
          },
        );
      }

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
