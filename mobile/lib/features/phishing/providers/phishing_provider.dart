// ============================================
// PhishingProvider — State management for Phishing & SMS Detector
// Orchestrates heuristic analysis, OpenPhish local blocklist, opt-in
// on-device SMS scanning, and privacy-preserving coarse telemetry.
// ============================================

import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:permission_handler/permission_handler.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/phishing_analysis_result.dart';
import '../services/phishing_blocklist_service.dart';
import '../services/phishing_detector_service.dart';

class PhishingProvider extends ChangeNotifier {
  final PhishingDetectorService _service;
  final ThreatReporterService _telemetryReporter;
  final PhishingBlocklistService _blocklist;

  static const EventChannel _smsChannel = EventChannel('com.securevault.app/sms_events');

  PhishingProvider({
    PhishingDetectorService? service,
    ThreatReporterService? telemetryReporter,
    PhishingBlocklistService? blocklist,
  })  : _service = service ?? PhishingDetectorService(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService(),
        _blocklist = blocklist ?? PhishingBlocklistService.instance {
    _blocklist.ensureLoaded().then((_) => notifyListeners());
  }

  PhishingAnalysisResult? _result;
  bool _isAnalyzing = false;
  String _inputText = '';
  bool _smsScanEnabled = false;
  int _recentDangerousCount = 0;
  int _totalScansCount = 0;
  StreamSubscription? _smsSub;

  PhishingAnalysisResult? get result => _result;
  bool get isAnalyzing => _isAnalyzing;
  String get inputText => _inputText;
  bool get smsScanEnabled => _smsScanEnabled;
  bool get isBlocklistLoaded => _blocklist.isLoaded;
  int get recentDangerousCount => _recentDangerousCount;
  int get totalScansCount => _totalScansCount;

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

  /// Enables or disables optional on-device incoming SMS scanning (RECEIVE_SMS).
  Future<bool> setSmsScanEnabled(bool enabled) async {
    if (enabled) {
      final status = await Permission.sms.request();
      if (!status.isGranted) {
        _smsScanEnabled = false;
        notifyListeners();
        return false;
      }
      _smsScanEnabled = true;
      _smsSub?.cancel();
      _smsSub = _smsChannel.receiveBroadcastStream().listen((event) {
        if (event is String && event.trim().isNotEmpty) {
          analyze(event);
        }
      }, onError: (_) {});
      notifyListeners();
      return true;
    } else {
      await _smsSub?.cancel();
      _smsSub = null;
      _smsScanEnabled = false;
      notifyListeners();
      return true;
    }
  }

  Future<void> analyze(String text) async {
    _inputText = text;
    _isAnalyzing = true;
    notifyListeners();

    await _blocklist.ensureLoaded();
    await Future.delayed(const Duration(milliseconds: 250));

    try {
      _result = _service.analyze(text);
      _totalScansCount++;

      // WHY: Send ONLY coarse, non-identifying indicators when user opted in.
      // Never transmit raw SMS body or full URLs.
      if (_result != null && _result!.riskLevel == PhishingRiskLevel.dangerous) {
        _recentDangerousCount++;
        final triggeredTitle = _result!.indicators
            .where((i) => i.isTriggered)
            .map((i) => i.title)
            .take(2)
            .join(', ');

        String? tld;
        String? protocol;
        if (_result!.extractedUrls.isNotEmpty) {
          final uri = Uri.tryParse(_result!.extractedUrls.first);
          if (uri != null) {
            protocol = uri.scheme;
            final parts = uri.host.split('.');
            if (parts.length >= 2) tld = parts.last;
          }
        }

        _telemetryReporter.reportThreat(
          threatCategory: _result!.isUrl ? 'PHISHING_URL' : 'MALICIOUS_SMS',
          riskLevel: 'CRITICAL',
          details:
              'Coarse ${_result!.isUrl ? "URL" : "SMS"} threat indicator triggered (${_result!.riskLevel.name})',
          metadata: {
            if (_result!.impersonatedBrand != null)
              'brand': _result!.impersonatedBrand!,
            'tld': ?tld,
            'protocol': ?protocol,
            if (triggeredTitle.isNotEmpty) 'indicator': triggeredTitle,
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

  @override
  void dispose() {
    _smsSub?.cancel();
    super.dispose();
  }
}
