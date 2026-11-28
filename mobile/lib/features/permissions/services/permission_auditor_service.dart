// ============================================
// PermissionAuditorService — Bridge to Native Android Platform Channel
// Loads documented risk weights from assets/config/permission_weights.json
// and invokes Kotlin PackageManager auditor.
// ============================================

import 'dart:convert';
import 'package:flutter/services.dart';
import '../models/app_permission_info.dart';

class PermissionAuditorService {
  static const MethodChannel _channel =
      MethodChannel('com.securevault.app/permissions');

  Future<Map<String, dynamic>> _loadWeights() async {
    try {
      final raw = await rootBundle.loadString('assets/config/permission_weights.json');
      return jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      return const {
        'perDangerousPermission': 10,
        'smsAccess': 30,
        'spywareCombo': 35,
        'micOrCamera': 15,
        'contactsInternet': 25,
        'overlay': 30,
        'systemAppMultiplier': 0.2,
        'playStoreMultiplier': 0.4,
      };
    }
  }

  /// Fetches all installed apps and their audited permissions from Android PackageManager
  Future<List<AppPermissionInfo>> getAuditedApps() async {
    try {
      final weights = await _loadWeights();
      final List<dynamic>? result = await _channel.invokeMethod<List<dynamic>>(
        'getInstalledAppsWithPermissions',
        {'weights': weights},
      );

      if (result == null || result.isEmpty) {
        return [];
      }

      return result
          .whereType<Map<dynamic, dynamic>>()
          .map((map) => AppPermissionInfo.fromMap(map))
          .toList();
    } catch (_) {
      return [];
    }
  }

  /// Queries real FLAG_SECURE window state from MainActivity
  Future<bool> isFlagSecureActive() async {
    try {
      final bool? active = await _channel.invokeMethod<bool>('isFlagSecureActive');
      return active ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Opens the system App Details settings page for the target package
  Future<bool> openAppDetails(String packageName) async {
    try {
      final bool? success = await _channel.invokeMethod<bool>(
        'openAppDetails',
        {'packageName': packageName},
      );
      return success ?? false;
    } catch (_) {
      return false;
    }
  }
}
