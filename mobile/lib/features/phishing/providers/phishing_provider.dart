// ============================================
// PhishingProvider — State management for Phishing & SMS Detector
// Orchestrates layered detection: heuristic rules -> on-device ML ->
// optional cloud Deep Scan, plus opt-in SMS scanning & coarse telemetry.
// ============================================

import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:permission_handler/permission_handler.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../models/phishing_analysis_result.dart';
import '../services/ml_classifier.dart';
import '../services/phishing_blocklist_service.dart';
import '../services/phishing_detector_service.dart';

class PhishingProvider extends ChangeNotifier {
  final PhishingDetectorService _service;
  final MlClassifier _mlClassifier;
  final ThreatReporterService _telemetryReporter;
  final PhishingBlocklistService _blocklist;
  final FlutterSecureStorage _storage;

  static const EventChannel _smsChannel = EventChannel('com.securevault.app/sms_events');
  static const String _consentKey = 'deep_scan_consent_granted';

  PhishingProvider({
    PhishingDetectorService? service,
    MlClassifier? mlClassifier,
    ThreatReporterService? telemetryReporter,
    PhishingBlocklistService? blocklist,
    FlutterSecureStorage? storage,
  })  : _service = service ?? PhishingDetectorService(),
        _mlClassifier = mlClassifier ?? MlClassifier(),
        _telemetryReporter = telemetryReporter ?? ThreatReporterService(),
        _blocklist = blocklist ?? PhishingBlocklistService.instance,
        _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(
                encryptedSharedPreferences: true,
                resetOnError: true,
              ),
            ) {
    _ensureAssetsLoaded().then((_) => notifyListeners());
  }

  bool _assetsLoaded = false;

  Future<void> _ensureAssetsLoaded() async {
    if (_assetsLoaded) return;
    await Future.wait([
      _blocklist.ensureLoaded(),
      _service.loadPatterns(),
      _mlClassifier.loadFromAsset(),
    ]);
    _assetsLoaded = true;
  }

  PhishingAnalysisResult? _result;
  bool _isAnalyzing = false;
  bool _isDeepScanning = false;
  String? _deepScanError;
  String _inputText = '';
  bool _smsScanEnabled = false;
  int _recentDangerousCount = 0;
  int _totalScansCount = 0;
  StreamSubscription? _smsSub;

  PhishingAnalysisResult? get result => _result;
  bool get isAnalyzing => _isAnalyzing;
  bool get isDeepScanning => _isDeepScanning;
  String? get deepScanError => _deepScanError;
  String get inputText => _inputText;
  bool get smsScanEnabled => _smsScanEnabled;
  bool get isBlocklistLoaded => _blocklist.isLoaded;
  int get recentDangerousCount => _recentDangerousCount;
  int get totalScansCount => _totalScansCount;

  static const Map<String, String> demoCases = {
    'JazzCash Smishing SMS':
        'URGENT: Your JazzCash account has been suspended due to pending CNIC biometric verification. Verify immediately at http://jazzcash-biometric-verify.xyz/login to prevent account deactivation.',
    'Roman Urdu OTP Scam':
        'Apka JazzCash account block hone wala hai, foran apna OTP 482910 aur CNIC bhejen ya http://jazzcash-help-pk.xyz/verify kholen.',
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

  /// Redacts sensitive digit sequences (CNIC, card/account numbers, phone numbers,
  /// and OTP/PIN codes) before optional cloud Deep Scan transmission.
  /// WHY: Even when the user consents to cloud analysis, raw personal identifiers
  /// and one-time codes must never leave the device.
  static String redactSensitiveDigits(String text) {
    var redacted = text;
    // Pakistani CNIC: 12345-1234567-1 or 13 consecutive digits
    redacted = redacted.replaceAll(RegExp(r'\b\d{5}-?\d{7}-?\d\b'), '[REDACTED_CNIC]');
    // Long card / bank account numbers (12-19 digits)
    redacted = redacted.replaceAll(RegExp(r'\b\d{12,19}\b'), '[REDACTED_NUMBER]');
    // Pakistani mobile numbers (+923xx, 923xx, 03xx)
    redacted = redacted.replaceAll(
      RegExp(r'(?:\+?92|0)3\d{2}[-\s]?\d{7}\b'),
      '[REDACTED_PHONE]',
    );
    // Remaining 4-8 digit codes (OTP / PIN)
    redacted = redacted.replaceAll(RegExp(r'\b\d{4,8}\b'), '[REDACTED_CODE]');
    return redacted;
  }

  Future<bool> hasDeepScanConsent() async {
    try {
      final value = await _storage.read(key: _consentKey);
      return value == 'true';
    } catch (_) {
      return false;
    }
  }

  Future<void> setDeepScanConsent(bool granted) async {
    try {
      await _storage.write(key: _consentKey, value: granted ? 'true' : 'false');
    } catch (_) {}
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

  Future<void> analyze(String text, {bool isDemoSample = false}) async {
    _inputText = text;
    _isAnalyzing = true;
    _deepScanError = null;
    notifyListeners();

    await _ensureAssetsLoaded();

    try {
      final rulesResult = _service.analyze(text);
      final mlPred = _mlClassifier.predict(
        text,
        extractedUrls: rulesResult.extractedUrls,
      );
      _result = MlClassifier.combineRulesAndMl(rulesResult, mlPred);
      _totalScansCount++;

      // WHY: Send ONLY coarse, non-identifying indicators when user opted in.
      // Never transmit raw SMS body or full URLs.
      if (_result != null && _result!.riskLevel == PhishingRiskLevel.dangerous) {
        if (!isDemoSample) {
          _recentDangerousCount++;
        }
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

  /// Sends a digit-redacted message + URLs to `POST /api/v1/analyze` for
  /// redirect expansion, Safe Browsing, RDAP domain age, and optional LLM review.
  Future<void> deepScanWithCloud() async {
    final current = _result;
    if (current == null || _inputText.trim().isEmpty) return;

    _isDeepScanning = true;
    _deepScanError = null;
    notifyListeners();

    try {
      final redactedText = redactSensitiveDigits(_inputText);
      final resp = await ApiClient.instance.client.post(
        ApiEndpoints.analyze,
        data: {
          'text': redactedText,
          'urls': current.extractedUrls,
        },
      );

      final data = resp.data is Map<String, dynamic>
          ? resp.data as Map<String, dynamic>
          : <String, dynamic>{};
      final payload = data['data'] is Map<String, dynamic>
          ? data['data'] as Map<String, dynamic>
          : data;

      final cloudVerdict = payload['verdict']?.toString();
      final cloudScore = (payload['riskScore'] is num)
          ? (payload['riskScore'] as num).toInt()
          : current.riskScore;
      final cloudReasons = (payload['reasons'] is List)
          ? (payload['reasons'] as List).map((e) => e.toString()).toList()
          : <String>[];

      final newIndicators = List<ThreatIndicator>.from(current.indicators);
      for (final r in cloudReasons) {
        newIndicators.add(
          ThreatIndicator(
            title: 'Cloud Deep Scan Signal',
            description: r,
            severity: cloudVerdict == 'dangerous'
                ? IndicatorSeverity.high
                : IndicatorSeverity.medium,
            isTriggered: true,
            source: 'cloud',
          ),
        );
      }

      // WHY: Cloud/LLM output must never downgrade a deterministic rules-based
      // dangerous verdict (protects against prompt-injection or API misses).
      var mergedLevel = current.riskLevel;
      if (cloudVerdict == 'dangerous') {
        mergedLevel = PhishingRiskLevel.dangerous;
      } else if (cloudVerdict == 'suspicious' &&
          current.riskLevel != PhishingRiskLevel.dangerous) {
        mergedLevel = PhishingRiskLevel.suspicious;
      }

      final mergedScore = cloudScore > current.riskScore
          ? cloudScore.clamp(0, 100)
          : current.riskScore;

      final mergedWhy = <String>{
        ...current.whyReasons,
        ...cloudReasons,
      }.toList();

      _result = PhishingAnalysisResult(
        input: current.input,
        isUrl: current.isUrl,
        extractedUrls: current.extractedUrls,
        riskScore: mergedScore,
        confidence: (current.confidence + 0.1).clamp(0.0, 0.99),
        riskLevel: mergedLevel,
        indicators: newIndicators,
        detectedKeywords: current.detectedKeywords,
        whyReasons: mergedWhy,
        impersonatedBrand: current.impersonatedBrand,
        mlProbability: current.mlProbability,
        recommendations: current.recommendations,
      );
    } catch (e) {
      _deepScanError = 'Cloud Deep Scan unavailable: ${e.toString()}';
    } finally {
      _isDeepScanning = false;
      notifyListeners();
    }
  }

  void loadSample(String text) {
    _inputText = text;
    analyze(text, isDemoSample: true);
  }

  void clear() {
    _inputText = '';
    _result = null;
    _isAnalyzing = false;
    _isDeepScanning = false;
    _deepScanError = null;
    notifyListeners();
  }

  @override
  void dispose() {
    _smsSub?.cancel();
    super.dispose();
  }
}
