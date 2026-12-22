// ============================================
// WifiProvider — State management for Wi-Fi Security Scanner
// Coordinates active connection auditing, TOFU network pinning,
// security downgrade alerts, DNS integrity (DoH vs system), HTTPS canary,
// suspicious SSID detection, Trust Score, and local hashed history.
// ============================================

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:crypto/crypto.dart' as crypto;
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:permission_handler/permission_handler.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/wifi_network_info.dart';
import '../services/wifi_scanner_service.dart';
import '../services/wifi_security_analyzer.dart';

class WifiHistoryEntry {
  final String ssidHashPrefix;
  final String band;
  final String securityType;
  final int trustScore;
  final String lastSeenIso;

  const WifiHistoryEntry({
    required this.ssidHashPrefix,
    required this.band,
    required this.securityType,
    required this.trustScore,
    required this.lastSeenIso,
  });

  factory WifiHistoryEntry.fromMap(Map<String, dynamic> m) => WifiHistoryEntry(
        ssidHashPrefix: m['ssidHashPrefix']?.toString() ?? 'unknown',
        band: m['band']?.toString() ?? 'Unknown',
        securityType: m['securityType']?.toString() ?? 'Unknown',
        trustScore: (m['trustScore'] as num?)?.toInt() ?? 50,
        lastSeenIso: m['lastSeenIso']?.toString() ?? '',
      );

  Map<String, dynamic> toMap() => {
        'ssidHashPrefix': ssidHashPrefix,
        'band': band,
        'securityType': securityType,
        'trustScore': trustScore,
        'lastSeenIso': lastSeenIso,
      };
}

class WifiProvider extends ChangeNotifier {
  final WifiScannerService _service;
  final ThreatReporterService _telemetryReporter;
  final FlutterSecureStorage _storage;

  WifiProvider({
    WifiScannerService? service,
    ThreatReporterService? telemetryReporter,
    FlutterSecureStorage? storage,
  })  : _service = service ?? WifiScannerService(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService(),
        _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(
                encryptedSharedPreferences: true,
                resetOnError: true,
              ),
            ) {
    _loadCachedWifi();
    _loadSuspiciousSsidBrands();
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

  // Phase 4 state
  PinCheckResult _pinCheckResult = const PinCheckResult(isPinned: false);
  DowngradeResult _downgradeResult = const DowngradeResult(downgraded: false);
  DnsIntegrityResult _dnsIntegrityResult = const DnsIntegrityResult(
    checked: false,
    mismatchDetected: false,
    summary: 'Not yet checked',
  );
  bool _httpsCanaryFailed = false;
  String? _httpsCanaryWarning;
  List<SuspiciousSsidMatch> _suspiciousSsids = [];
  WifiTrustScoreResult? _trustScoreResult;
  List<WifiHistoryEntry> _history = [];
  List<String> _knownBrandSsids = [];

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

  PinCheckResult get pinCheckResult => _pinCheckResult;
  DowngradeResult get downgradeResult => _downgradeResult;
  DnsIntegrityResult get dnsIntegrityResult => _dnsIntegrityResult;
  bool get httpsCanaryFailed => _httpsCanaryFailed;
  String? get httpsCanaryWarning => _httpsCanaryWarning;
  List<SuspiciousSsidMatch> get suspiciousSsids => _suspiciousSsids;
  WifiTrustScoreResult? get trustScoreResult => _trustScoreResult;
  List<WifiHistoryEntry> get history => _history;

  Future<void> _loadSuspiciousSsidBrands() async {
    try {
      final raw = await rootBundle.loadString('assets/config/suspicious_ssids.json');
      final decoded = jsonDecode(raw) as Map<String, dynamic>;
      _knownBrandSsids =
          (decoded['trusted_brands_and_venues'] as List<dynamic>? ?? [])
              .map((e) => e.toString())
              .toList();
    } catch (_) {}
  }

  Future<void> _loadCachedWifi() async {
    try {
      final cachedActive = await _storage.read(key: 'cached_active_wifi');
      if (cachedActive != null && cachedActive.isNotEmpty && _activeWifi == null) {
        _activeWifi = ActiveWifiNetwork.fromMap(jsonDecode(cachedActive));
      }
      final cachedNearby = await _storage.read(key: 'cached_nearby_wifi');
      if (cachedNearby != null && cachedNearby.isNotEmpty && _nearbyNetworks.isEmpty) {
        final List<dynamic> list = jsonDecode(cachedNearby);
        _nearbyNetworks = list
            .map((n) => NearbyWifiNetwork.fromMap(n as Map<String, dynamic>))
            .toList();
        _evilTwinResult = WifiEvilTwinDetector.detect(_nearbyNetworks);
      }
      if (_activeWifi != null) {
        _recomputeTrustScore();
      }
      final cachedHist = await _storage.read(key: 'wifi_scan_history');
      if (cachedHist != null && cachedHist.isNotEmpty) {
        final List<dynamic> list = jsonDecode(cachedHist);
        _history = list
            .whereType<Map<String, dynamic>>()
            .map(WifiHistoryEntry.fromMap)
            .toList();
      }
      notifyListeners();
    } catch (_) {}
  }

  /// Returns a persistent per-device random salt so stored SSID hashes cannot be
  /// rainbow-tabled if storage is ever inspected.
  Future<String> _getOrCreateSsidSalt() async {
    try {
      final existing = await _storage.read(key: 'wifi_ssid_salt');
      if (existing != null && existing.isNotEmpty) return existing;
      final rng = Random.secure();
      final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
      final salt = base64UrlEncode(bytes);
      await _storage.write(key: 'wifi_ssid_salt', value: salt);
      return salt;
    } catch (_) {
      return 'fallback-local-salt';
    }
  }

  Future<String> _saltedSsidHash(String ssid) async {
    final salt = await _getOrCreateSsidSalt();
    return crypto.sha256.convert(utf8.encode('$salt:$ssid')).toString();
  }

  /// Marks the currently connected network as "Mine" (TOFU pinning).
  Future<void> pinCurrentNetwork() async {
    final active = _activeWifi;
    if (active == null || !active.connected || active.ssid.isEmpty) return;
    final ssidHash = await _saltedSsidHash(active.ssid);
    final key = 'wifi_pinned_$ssidHash';
    final payload = jsonEncode({
      'bssids': [active.bssid.toUpperCase()],
      'minSecurity': active.securityType,
    });
    await _storage.write(key: key, value: payload);
    _pinCheckResult = const PinCheckResult(isPinned: true);
    _recomputeTrustScore();
    notifyListeners();
  }

  /// Adds the current BSSID to an already-pinned network (for mesh/extenders).
  Future<void> addCurrentBssidToPinned() async {
    final active = _activeWifi;
    if (active == null || !active.connected || active.ssid.isEmpty) return;
    final ssidHash = await _saltedSsidHash(active.ssid);
    final key = 'wifi_pinned_$ssidHash';
    final raw = await _storage.read(key: key);
    if (raw == null) {
      await pinCurrentNetwork();
      return;
    }
    final data = jsonDecode(raw) as Map<String, dynamic>;
    final bssids = (data['bssids'] as List<dynamic>? ?? [])
        .map((e) => e.toString().toUpperCase())
        .toSet();
    bssids.add(active.bssid.toUpperCase());
    await _storage.write(
      key: key,
      value: jsonEncode({
        'bssids': bssids.toList(),
        'minSecurity': data['minSecurity'] ?? active.securityType,
      }),
    );
    _pinCheckResult = const PinCheckResult(isPinned: true);
    _recomputeTrustScore();
    notifyListeners();
  }

  Future<void> unpinCurrentNetwork() async {
    final active = _activeWifi;
    if (active == null || active.ssid.isEmpty) return;
    final ssidHash = await _saltedSsidHash(active.ssid);
    await _storage.delete(key: 'wifi_pinned_$ssidHash');
    _pinCheckResult = const PinCheckResult(isPinned: false);
    _recomputeTrustScore();
    notifyListeners();
  }

  Future<void> _checkPinnedAndDowngrade(ActiveWifiNetwork active) async {
    _pinCheckResult = const PinCheckResult(isPinned: false);
    _downgradeResult = const DowngradeResult(downgraded: false);
    if (!active.connected || active.ssid.isEmpty) return;

    final ssidHash = await _saltedSsidHash(active.ssid);

    // 1. TOFU Pinned network check
    try {
      final rawPin = await _storage.read(key: 'wifi_pinned_$ssidHash');
      if (rawPin != null) {
        final data = jsonDecode(rawPin) as Map<String, dynamic>;
        final bssids = (data['bssids'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList();
        final minSec = data['minSecurity'] as String?;
        _pinCheckResult = WifiSecurityAnalyzer.checkTrustedPin(
          pinnedBssids: bssids,
          pinnedMinSecurity: minSec,
          currentBssid: active.bssid,
          currentSecurity: active.securityType,
        );
      }
    } catch (_) {}

    // 2. Last-seen security downgrade check
    try {
      final secKey = 'wifi_last_sec_$ssidHash';
      final prevSec = await _storage.read(key: secKey);
      _downgradeResult = WifiSecurityAnalyzer.detectSecurityDowngrade(
        previousSecurity: prevSec,
        currentSecurity: active.securityType,
      );
      if (WifiSecurityAnalyzer.securityRank(active.securityType) >= 0) {
        await _storage.write(key: secKey, value: active.securityType);
      }
    } catch (_) {}
  }

  Future<void> _checkGatewayAndDnsChange(ActiveWifiNetwork active) async {
    _gatewayOrDnsChanged = false;
    _gatewayChangeWarning = null;
    if (!active.connected || active.ssid.isEmpty) return;

    final ssidHash = await _saltedSsidHash(active.ssid);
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
            'Indication (not proof): Gateway or DNS servers changed since your last connection to this network.';
      }
      await _storage.write(key: key, value: currentProfile);
    } catch (_) {}
  }

  /// Compares system DNS resolver against Cloudflare DoH for `cloudflare.com`
  /// with /16 CDN tolerance so geo-distributed answers do not trigger false alarms.
  Future<void> _checkDnsIntegrity() async {
    try {
      final sysAddrs = await InternetAddress.lookup('cloudflare.com')
          .timeout(const Duration(seconds: 4));
      final sysIps = sysAddrs
          .where((a) => a.type == InternetAddressType.IPv4)
          .map((a) => a.address)
          .toList();

      final dohDio = Dio(BaseOptions(
        connectTimeout: const Duration(seconds: 4),
        receiveTimeout: const Duration(seconds: 4),
      ));
      final resp = await dohDio.get(
        'https://cloudflare-dns.com/dns-query',
        queryParameters: {'name': 'cloudflare.com', 'type': 'A'},
        options: Options(headers: {'Accept': 'application/dns-json'}),
      );
      final answers = (resp.data is Map ? resp.data['Answer'] : null) as List<dynamic>? ?? [];
      final dohIps = answers
          .whereType<Map>()
          .where((a) => a['type'] == 1 && a['data'] != null)
          .map((a) => a['data'].toString())
          .toList();

      _dnsIntegrityResult = WifiSecurityAnalyzer.evaluateDnsIntegrity(
        systemIps: sysIps,
        dohIps: dohIps,
      );
    } catch (_) {
      _dnsIntegrityResult = const DnsIntegrityResult(
        checked: false,
        mismatchDetected: false,
        summary: 'DNS integrity check unavailable (offline or DoH unreachable).',
      );
    }
  }

  /// Fetches deterministic HTTPS canary from our own backend to detect content
  /// modification or unexpected redirects.
  Future<void> _checkHttpsCanary() async {
    _httpsCanaryFailed = false;
    _httpsCanaryWarning = null;
    try {
      final resp = await ApiClient.instance.client.get(ApiEndpoints.wifiCanary);
      if (resp.statusCode != 200 || resp.data is! Map) {
        _httpsCanaryFailed = true;
        _httpsCanaryWarning = 'HTTPS canary returned unexpected response (${resp.statusCode}).';
        return;
      }
      final data = resp.data as Map;
      final canary = data['canary']?.toString() ?? '';
      final reportedHash = data['sha256']?.toString() ?? '';
      final expectedHash = crypto.sha256.convert(utf8.encode(canary)).toString();
      if (canary != 'securevault-canary-v1' || reportedHash != expectedHash) {
        _httpsCanaryFailed = true;
        _httpsCanaryWarning = 'HTTPS canary content mismatch (possible proxy modification).';
      }
    } catch (_) {
      // Offline / unreachable backend is not treated as an interception attack
    }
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
      } catch (_) {}
    }
  }

  void _recomputeTrustScore() {
    final active = _activeWifi;
    if (active == null || !active.connected) {
      _trustScoreResult = null;
      return;
    }
    _trustScoreResult = WifiSecurityAnalyzer.computeTrustScore(
      securityType: active.securityType,
      isOpen: active.isOpen,
      hasWps: active.hasWps,
      isCaptivePortal: active.isCaptivePortal,
      evilTwinDetected: _evilTwinResult.detected,
      pinMismatch: _pinCheckResult.unknownBssidDetected || _pinCheckResult.weakerSecurityDetected,
      securityDowngraded: _downgradeResult.downgraded,
      gatewayOrDnsChanged: _gatewayOrDnsChanged,
      dnsMismatch: _dnsIntegrityResult.mismatchDetected,
      tlsAnomaly: _tlsAnomalyDetected,
      httpsCanaryFailed: _httpsCanaryFailed,
      vpnActive: active.isVpnActive,
      privateDnsActive: active.isPrivateDnsActive,
    );
  }

  Future<void> _recordHistory(ActiveWifiNetwork active) async {
    if (!active.connected || active.ssid.isEmpty || _trustScoreResult == null) return;
    try {
      final hash = await _saltedSsidHash(active.ssid);
      final prefix = 'Net-${hash.substring(0, 8)}';
      final entry = WifiHistoryEntry(
        ssidHashPrefix: prefix,
        band: active.band,
        securityType: active.securityType,
        trustScore: _trustScoreResult!.trustScore,
        lastSeenIso: DateTime.now().toUtc().toIso8601String(),
      );
      _history.removeWhere((h) => h.ssidHashPrefix == prefix);
      _history.insert(0, entry);
      if (_history.length > 20) _history = _history.sublist(0, 20);
      await _storage.write(
        key: 'wifi_scan_history',
        value: jsonEncode(_history.map((e) => e.toMap()).toList()),
      );
    } catch (_) {}
  }

  Future<void> openSystemSettings(String type) => _service.openSystemSettings(type);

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

      _suspiciousSsids = nearby
          .map((n) => WifiSecurityAnalyzer.detectSuspiciousSsid(n.ssid, _knownBrandSsids))
          .whereType<SuspiciousSsidMatch>()
          .toList();

      await _checkPinnedAndDowngrade(active);
      await _checkGatewayAndDnsChange(active);
      if (active.connected) {
        await Future.wait([
          _checkHttpsCertificates(),
          _checkDnsIntegrity(),
          _checkHttpsCanary(),
        ]);
      }

      _recomputeTrustScore();
      await _recordHistory(active);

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
        await _storage.write(
          key: 'cached_nearby_wifi',
          value: jsonEncode(nearby.map((n) => n.toMap()).toList()),
        );
      } catch (_) {}
    } catch (e) {
      _error = 'Wi-Fi scan failed: ${e.toString()}';
    } finally {
      _isScanning = false;
      notifyListeners();
    }
  }
}
