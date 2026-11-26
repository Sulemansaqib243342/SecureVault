// ============================================
// PhishingProvider — State management for Phishing & SMS Detector
// Orchestrates heuristic analysis, manages scan history and demo payloads.
// ============================================

import 'package:flutter/foundation.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/phishing_analysis_result.dart';
import '../services/phishing_detector_service.dart';

class PhishingProvider extends ChangeNotifier {
  final PhishingDetectorService _service;
  final ThreatReporterService _telemetryReporter;

  PhishingProvider({
    PhishingDetectorService? service,
    ThreatReporterService? telemetryReporter,
  })  : _service = service ?? PhishingDetectorService(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService();

  PhishingAnalysisResult? _result;
  bool _isAnalyzing = false;
  String _inputText = '';

  PhishingAnalysisResult? get result => _result;
  bool get isAnalyzing => _isAnalyzing;
  String get inputText => _inputText;

  // Preset demo cases for quick examiner testing
  static const Map<String, String> demoCases = {
    'JazzCash Smishing SMS':
        'URGENT: Your JazzCash account has been suspended due to pending CNIC biometric verification. Verify immediately at http://jazzcash-biometric-verify.xyz/login to prevent account deactivation.',
    'Meezan Bank Phishing Link':
        'http://meezan-bank-secure-portal.top/login.php?redirect=user_auth',
    'IP-based Phishing Portal':
        'http://192.168.1.250/easypaisa-login/auth.html',
    'Safe Meezan Bank URL':
        'https://meezanbank.com/internet-banking',
    'Safe Google Login':
        'https://accounts.google.com/signin',
  };

  void setInputText(String text) {
    _inputText = text;
    notifyListeners();
  }

  Future<void> analyze(String text) async {
    _inputText = text;
    _isAnalyzing = true;
    notifyListeners();

    // Small delay to provide satisfying reactive UI feedback
    await Future.delayed(const Duration(milliseconds: 300));

    try {
      _result = _service.analyze(text);

      // Asynchronously dispatch anonymized telemetry if dangerous threat detected
      if (_result != null && _result!.riskLevel == PhishingRiskLevel.dangerous) {
        _telemetryReporter.reportThreat(
          threatCategory: _result!.isUrl ? 'PHISHING_URL' : 'MALICIOUS_SMS',
          riskLevel: 'CRITICAL',
          details: 'Threat detected: ${text.length > 100 ? text.substring(0, 100) : text}',
          metadata: {
            if (_result!.impersonatedBrand != null)
              'brand': _result!.impersonatedBrand!,
            'riskScore': _result!.riskScore.toString(),
          },
        );
      }
    } finally {
      _isAnalyzing = false;
      notifyListeners();
    }
  }

  void loadSample(String text) {
    _inputText = text;
    analyze(text);
  }

  void clear() {
    _inputText = '';
    _result = null;
    _isAnalyzing = false;
    notifyListeners();
  }
}
