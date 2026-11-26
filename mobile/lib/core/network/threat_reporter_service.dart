// ============================================
// ThreatReporterService — Anonymized Telemetry Dispatcher
// Sends detected threat events to the Node.js backend
// for aggregate administrative monitoring (Zero-PII).
// ============================================

import 'package:flutter/foundation.dart';
import 'api_client.dart';
import 'api_endpoints.dart';

class ThreatReporterService {
  final ApiClient _apiClient;

  ThreatReporterService({ApiClient? apiClient})
      : _apiClient = apiClient ?? ApiClient.instance;

  /// Asynchronously reports an anonymized threat event
  Future<void> reportThreat({
    required String threatCategory, // PHISHING_URL, MALICIOUS_SMS, RISKY_APP, WEAK_WIFI
    required String riskLevel, // LOW, MEDIUM, HIGH, CRITICAL
    required String details,
    Map<String, String>? metadata,
  }) async {
    try {
      _apiClient.initialize();
      await _apiClient.client.post(
        ApiEndpoints.threatReport,
        data: {
          'threatCategory': threatCategory,
          'riskLevel': riskLevel,
          'details': details,
          'metadata': metadata ?? {},
        },
      );
      debugPrint('🛡️ Anonymized threat telemetry reported to SOC backend');
    } catch (e) {
      // Non-blocking: Network telemetry failure should never disrupt mobile client UX
      debugPrint('Threat telemetry report silently bypassed: $e');
    }
  }
}
