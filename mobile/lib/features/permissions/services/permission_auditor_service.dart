// ============================================
// PermissionAuditorService — Bridge to Native Android Platform Channel
// Invokes Kotlin PackageManager auditor and handles setting navigation.
// ============================================

import 'package:flutter/services.dart';
import '../models/app_permission_info.dart';

class PermissionAuditorService {
  static const MethodChannel _channel =
      MethodChannel('com.securevault.app/permissions');

  /// Fetches all installed apps and their audited permissions from Android PackageManager
  Future<List<AppPermissionInfo>> getAuditedApps() async {
    try {
      final List<dynamic>? result =
          await _channel.invokeMethod<List<dynamic>>('getInstalledAppsWithPermissions');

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
