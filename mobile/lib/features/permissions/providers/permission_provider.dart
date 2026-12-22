// ============================================
// PermissionProvider — State management for App Permission Auditor
// Fetches audited apps from native Android, calculates risk metrics,
// and provides reactive search and filtering capabilities.
// ============================================

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/app_permission_info.dart';
import '../services/permission_auditor_service.dart';

class PermissionProvider extends ChangeNotifier {
  final PermissionAuditorService _service;
  final ThreatReporterService _telemetryReporter;
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );

  PermissionProvider({
    PermissionAuditorService? service,
    ThreatReporterService? telemetryReporter,
  })  : _service = service ?? PermissionAuditorService(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService() {
    _loadCachedApps();
  }

  List<AppPermissionInfo> _apps = [];
  Map<String, String> _userPinnedCerts = {};
  bool _isLoading = false;
  String? _error;
  String _searchQuery = '';
  String _selectedFilter = 'ALL'; // ALL, CRITICAL_HIGH, MEDIUM, LOW, SYSTEM

  Future<void> _loadCachedApps() async {
    try {
      final pinsJson = await _storage.read(key: 'sv_trusted_app_pins');
      if (pinsJson != null && pinsJson.isNotEmpty) {
        final decoded = jsonDecode(pinsJson) as Map<String, dynamic>;
        _userPinnedCerts = decoded.map((k, v) => MapEntry(k, v.toString()));
      }
      final cachedJson = await _storage.read(key: 'cached_audited_apps');
      if (cachedJson != null && cachedJson.isNotEmpty && _apps.isEmpty) {
        final List<dynamic> list = jsonDecode(cachedJson);
        _apps = list.map((item) => AppPermissionInfo.fromMap(item as Map<String, dynamic>)).toList();
        notifyListeners();
      }
    } catch (_) {}
  }

  /// Pins packageName -> certSha256 locally as user-trusted; alerts if cert changes later
  Future<void> markAppTrusted(AppPermissionInfo app) async {
    if (app.certSha256.isEmpty) return;
    _userPinnedCerts[app.packageName] = app.certSha256;
    await _storage.write(
      key: 'sv_trusted_app_pins',
      value: jsonEncode(_userPinnedCerts),
    );
    await scanApps();
  }

  Future<void> unmarkAppTrusted(String packageName) async {
    _userPinnedCerts.remove(packageName);
    await _storage.write(
      key: 'sv_trusted_app_pins',
      value: jsonEncode(_userPinnedCerts),
    );
    await scanApps();
  }

  List<AppPermissionInfo> get apps => _apps;
  bool get isLoading => _isLoading;
  String? get error => _error;
  String get searchQuery => _searchQuery;
  String get selectedFilter => _selectedFilter;

  // ── Metrics ──
  int get totalCount => _apps.length;
  int get criticalCount =>
      _apps.where((a) => a.riskLevel == AppRiskLevel.critical).length;
  int get highCount =>
      _apps.where((a) => a.riskLevel == AppRiskLevel.high).length;
  int get mediumCount =>
      _apps.where((a) => a.riskLevel == AppRiskLevel.medium).length;
  int get lowCount =>
      _apps.where((a) => a.riskLevel == AppRiskLevel.low).length;
  int get systemCount => _apps.where((a) => a.isSystemApp).length;

  /// Overall Permission Hygiene Score (0-100)
  int get hygieneScore {
    if (_apps.isEmpty) return 100;
    final penalty = (criticalCount * 25) + (highCount * 12) + (mediumCount * 4);
    return (100 - penalty).clamp(0, 100);
  }

  /// Filtered apps based on search query and active risk tab
  List<AppPermissionInfo> get filteredApps {
    return _apps.where((app) {
      // Search matching
      final matchesSearch = _searchQuery.isEmpty ||
          app.appName.toLowerCase().contains(_searchQuery.toLowerCase()) ||
          app.packageName.toLowerCase().contains(_searchQuery.toLowerCase());

      if (!matchesSearch) return false;

      // Filter category matching
      switch (_selectedFilter) {
        case 'CRITICAL_HIGH':
          return app.riskLevel == AppRiskLevel.critical ||
              app.riskLevel == AppRiskLevel.high;
        case 'MEDIUM':
          return app.riskLevel == AppRiskLevel.medium;
        case 'LOW':
          return app.riskLevel == AppRiskLevel.low;
        case 'SYSTEM':
          return app.isSystemApp;
        case 'ALL':
        default:
          return true;
      }
    }).toList();
  }

  /// Trigger a full scan of installed apps via Android PackageManager
  Future<void> scanApps() async {
    _isLoading = true;
    _error = null;
    notifyListeners();

    try {
      final results = await _service.getAuditedApps(
        userPinnedCerts: _userPinnedCerts,
      );
      _apps = results;
      // Opt-in coarse telemetry: send only counts/severity, never package names
      if (criticalCount > 0 || highCount > 0) {
        _telemetryReporter.reportThreat(
          threatCategory: 'RISKY_APP',
          riskLevel: criticalCount > 0 ? 'CRITICAL' : 'HIGH',
          details:
              'Permission audit found $criticalCount critical and $highCount high-risk apps.',
          metadata: {
            'category': 'Permission_Audit',
            'count': '${criticalCount + highCount}',
          },
        );
      }
      try {
        await _storage.write(
          key: 'cached_audited_apps',
          value: jsonEncode(_apps.map((a) => a.toMap()).toList()),
        );
      } catch (_) {}
    } catch (e) {
      _error = 'Failed to audit apps: ${e.toString()}';
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  void setSearchQuery(String query) {
    _searchQuery = query;
    notifyListeners();
  }

  void setFilter(String filter) {
    _selectedFilter = filter;
    notifyListeners();
  }

  Future<bool> openAppDetails(String packageName) {
    return _service.openAppDetails(packageName);
  }
}
