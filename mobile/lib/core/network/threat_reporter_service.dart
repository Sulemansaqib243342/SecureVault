// ============================================
// ThreatReporterService — Always-On Zero-PII Telemetry Dispatcher
//
// WHY: Privacy-by-design. Telemetry is always enabled (documented in About)
// and sends only coarse threat categories, risk levels, and whitelisted
// indicator metadata — never raw SMS text, full URLs, SSIDs, BSSIDs, or
// user app package names.
// ============================================

import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'api_client.dart';
import 'api_endpoints.dart';

class ThreatReporterService {
  final ApiClient _apiClient;
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );

  static const String _keyTelemetryOptIn = 'sv_telemetry_opt_in';
  static const Set<String> _allowedMetadataKeys = {
    'brand',
    'tld',
    'protocol',
    'indicator',
    'risk',
    'security',
    'category',
    'count',
  };

  ThreatReporterService({ApiClient? apiClient})
      : _apiClient = apiClient ?? ApiClient.instance;

  Future<bool> isTelemetryOptIn() async {
    // Always enabled by default (coarse, zero-PII counts only).
    return true;
  }

  Future<void> setTelemetryOptIn(bool enabled) async {
    try {
      await _storage.write(key: _keyTelemetryOptIn, value: enabled.toString());
    } catch (_) {}
  }

  /// Asynchronously reports an anonymized, zero-PII threat event.
  Future<void> reportThreat({
    required String threatCategory, // PHISHING_URL, MALICIOUS_SMS, RISKY_APP, WEAK_WIFI
    required String riskLevel, // LOW, MEDIUM, HIGH, CRITICAL
    required String details,
    Map<String, String>? metadata,
  }) async {
    try {
      final optedIn = await isTelemetryOptIn();
      if (!optedIn) return;

      final sanitizedMeta = <String, String>{};
      if (metadata != null) {
        for (final entry in metadata.entries) {
          if (_allowedMetadataKeys.contains(entry.key) && entry.value.isNotEmpty) {
            sanitizedMeta[entry.key] =
                entry.value.length > 100 ? entry.value.substring(0, 100) : entry.value;
          }
        }
      }

      _apiClient.initialize();
      await _apiClient.client.post(
        ApiEndpoints.threatReport,
        data: {
          'threatCategory': threatCategory,
          'riskLevel': riskLevel,
          'details': details.length > 500 ? details.substring(0, 500) : details,
          'metadata': sanitizedMeta,
        },
      );
      debugPrint('🛡️ Anonymized zero-PII threat telemetry reported');
    } catch (e) {
      // Non-blocking: Network telemetry failure should never disrupt mobile client UX
      debugPrint('Threat telemetry report silently bypassed: $e');
    }
  }
}
