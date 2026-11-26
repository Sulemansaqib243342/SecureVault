// ============================================
// PermissionProvider — State management for App Permission Auditor
// Fetches audited apps from native Android, calculates risk metrics,
// and provides reactive search and filtering capabilities.
// ============================================

import 'package:flutter/foundation.dart';
import '../models/app_permission_info.dart';
import '../services/permission_auditor_service.dart';

class PermissionProvider extends ChangeNotifier {
  final PermissionAuditorService _service;

  PermissionProvider({PermissionAuditorService? service})
      : _service = service ?? PermissionAuditorService();

  List<AppPermissionInfo> _apps = [];
  bool _isLoading = false;
  String? _error;
  String _searchQuery = '';
  String _selectedFilter = 'ALL'; // ALL, CRITICAL_HIGH, MEDIUM, LOW, SYSTEM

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
      final results = await _service.getAuditedApps();
      _apps = results;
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
