// ============================================
// PermissionAuditorService — Bridge to Native Android Platform Channel
// Loads risk weights, fetches & caches remote TrustedApp registry (ETag),
// and scores native package facts via PermissionRiskScorer.
// ============================================

import 'dart:convert';
import 'package:dio/dio.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';
import '../models/app_permission_info.dart';
import 'permission_risk_scorer.dart';

class PermissionAuditorService {
  static const MethodChannel _channel =
      MethodChannel('com.securevault.app/permissions');
  static const String _keyRegistryJson = 'sv_trusted_apps_cache';
  static const String _keyRegistryEtag = 'sv_trusted_apps_etag';

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );

  Future<Map<String, dynamic>> loadWeights() async {
    try {
      final raw = await rootBundle.loadString('assets/config/permission_weights.json');
      return jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      return PermissionRiskScorer.defaultWeights;
    }
  }

  /// Fetches the remote TrustedApp registry with ETag caching, falling back to
  /// cached storage or bundled fallback asset if offline.
  Future<Map<String, TrustedAppRecord>> fetchTrustedRegistry() async {
    String? cachedRaw;
    String? cachedEtag;
    try {
      cachedRaw = await _storage.read(key: _keyRegistryJson);
      cachedEtag = await _storage.read(key: _keyRegistryEtag);
    } catch (_) {
      cachedRaw = null;
      cachedEtag = null;
    }

    try {
      ApiClient.instance.initialize();
      final res = await ApiClient.instance.client.get(
        ApiEndpoints.trustedApps,
        options: Options(
          headers: {
            if (cachedEtag != null && cachedEtag.isNotEmpty)
              'If-None-Match': cachedEtag,
          },
          validateStatus: (s) => s == 200 || s == 304,
        ),
      );

      if (res.statusCode == 200 && res.data is Map && res.data['data'] is List) {
        final listJson = jsonEncode(res.data['data']);
        cachedRaw = listJson;
        try {
          await _storage.write(key: _keyRegistryJson, value: listJson);
          final etag = res.headers.value('etag');
          if (etag != null) {
            await _storage.write(key: _keyRegistryEtag, value: etag);
          }
        } catch (_) {}
      }
    } catch (_) {
      // Offline or unconfigured backend: use cached/fallback registry
    }

    if (cachedRaw == null || cachedRaw.isEmpty) {
      try {
        cachedRaw = await rootBundle.loadString('assets/config/trusted_apps_fallback.json');
      } catch (_) {
        cachedRaw = '[]';
      }
    }

    try {
      final List<dynamic> list = jsonDecode(cachedRaw);
      final map = <String, TrustedAppRecord>{};
      for (final item in list) {
        if (item is Map<String, dynamic>) {
          final rec = TrustedAppRecord.fromMap(item);
          if (rec.packageName.isNotEmpty) {
            map[rec.packageName] = rec;
          }
        }
      }
      return map;
    } catch (_) {
      return {};
    }
  }

  /// Fetches all installed apps and scores them using PermissionRiskScorer
  Future<List<AppPermissionInfo>> getAuditedApps({
    Map<String, String> userPinnedCerts = const {},
  }) async {
    try {
      final weights = await loadWeights();
      final registry = await fetchTrustedRegistry();
      final List<dynamic>? result = await _channel.invokeMethod<List<dynamic>>(
        'getInstalledAppsWithPermissions',
        {'weights': weights},
      );

      if (result == null || result.isEmpty) {
        return [];
      }

      final scored = result
          .whereType<Map<dynamic, dynamic>>()
          .map(
            (raw) => PermissionRiskScorer.scoreRawApp(
              raw,
              weights: weights,
              registryByPkg: registry,
              userPinnedCerts: userPinnedCerts,
            ),
          )
          .toList();

      scored.sort((a, b) => b.riskScore.compareTo(a.riskScore));
      return scored;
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
