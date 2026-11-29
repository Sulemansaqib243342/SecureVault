import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/phishing/models/phishing_analysis_result.dart';
import 'package:secure_vault/features/phishing/providers/phishing_provider.dart';
import 'package:secure_vault/features/phishing/services/ml_classifier.dart';
import 'package:secure_vault/features/phishing/services/phishing_blocklist_service.dart';
import 'package:secure_vault/features/phishing/services/phishing_detector_service.dart';
import 'package:secure_vault/features/wifi/models/wifi_network_info.dart';

void main() {
  group('Phishing & Smishing Detector Heuristics', () {
    late PhishingDetectorService service;
    late PhishingBlocklistService blocklist;

    setUp(() {
      blocklist = PhishingBlocklistService.instance;
      blocklist.seedForTest(['https://evil-phish-demo.example/login']);
      service = PhishingDetectorService(blocklist: blocklist);
    });

    test('Flags brand impersonation with suspicious TLD as Dangerous', () {
      final result = service.analyze('http://jazzcash-verify-account.xyz/login');

      expect(result.riskLevel, PhishingRiskLevel.dangerous);
      expect(result.impersonatedBrand, 'JazzCash');
      expect(result.riskScore, greaterThanOrEqualTo(65));
      expect(
        result.indicators.any((i) => i.title.contains('Brand Impersonation')),
        isTrue,
      );
      expect(
        result.indicators.any((i) => i.title.contains('High-Risk / Free TLD')),
        isTrue,
      );
    });

    test('Detects typosquatting via Levenshtein <= 2 and homoglyph normalization (true positives)', () {
      final typo1 = service.analyze('https://meezanbnk.com/login');
      expect(typo1.impersonatedBrand, 'Meezan Bank');
      expect(typo1.indicators.any((i) => i.title.contains('Brand Impersonation')), isTrue);

      final typo2 = service.analyze('https://paypa1.com/signin');
      expect(typo2.impersonatedBrand, 'PayPal');
      expect(typo2.indicators.any((i) => i.title.contains('Brand Impersonation')), isTrue);
    });

    test('Does NOT flag legitimate brand-owned or substring-coincidence domains (false positive check)', () {
      final gUser = service.analyze('https://lh3.googleusercontent.com/a/avatar');
      expect(gUser.riskLevel, PhishingRiskLevel.lowRisk);
      expect(gUser.impersonatedBrand, isNull);

      final msOnline = service.analyze('https://login.microsoftonline.com/common/oauth2');
      expect(msOnline.riskLevel, PhishingRiskLevel.lowRisk);
      expect(msOnline.impersonatedBrand, isNull);

      final bbc = service.analyze('https://www.bbc.com/news');
      expect(bbc.riskLevel, PhishingRiskLevel.lowRisk);
      expect(bbc.impersonatedBrand, isNull);

      final pineapple = service.analyze('https://pineapple.com/recipes');
      expect(pineapple.riskLevel, PhishingRiskLevel.lowRisk);
      expect(pineapple.impersonatedBrand, isNull);
    });

    test('Flags URL shorteners and very long URLs', () {
      final shortener = service.analyze('https://bit.ly/3xYz123');
      expect(shortener.indicators.any((i) => i.title.contains('URL Shortener')), isTrue);

      final longUrl = 'https://example.com/${'a' * 110}';
      final longRes = service.analyze(longUrl);
      expect(longRes.indicators.any((i) => i.title.contains('Excessively Long URL')), isTrue);
    });

    test('Matches locally cached OpenPhish blocklist', () {
      final res = service.analyze('https://evil-phish-demo.example/login');
      expect(res.riskLevel, PhishingRiskLevel.dangerous);
      expect(res.indicators.any((i) => i.title.contains('OpenPhish Blocklist')), isTrue);
    });

    test('Flags direct IP address hostname as High Risk', () {
      final result = service.analyze('http://192.168.1.100/easypaisa/auth');

      expect(
        result.indicators.any((i) => i.title.contains('Direct IP Address Hostname')),
        isTrue,
      );
      expect(result.riskScore, greaterThanOrEqualTo(45));
    });

    test('Detects Smishing urgency keywords in text message', () {
      const sms =
          'URGENT: Your account has been suspended due to pending CNIC verification. Verify immediately or be blocked.';
      final result = service.analyze(sms);

      expect(result.detectedKeywords.length, greaterThanOrEqualTo(2));
      expect(result.detectedKeywords, contains('cnic'));
      expect(result.detectedKeywords, contains('verify immediately'));
      expect(result.riskScore, greaterThanOrEqualTo(35));
    });

    test('Validates authentic legitimate bank URL as Low Risk', () {
      final result = service.analyze('https://meezanbank.com/internet-banking');

      expect(result.riskLevel, PhishingRiskLevel.lowRisk);
      expect(result.riskScore, lessThan(30));
      expect(result.impersonatedBrand, isNull);
    });

    test('Detects Roman Urdu OTP scam without URL as Suspicious or Dangerous', () {
      final result = service.analyze(
        'Apka JazzCash account block ho gaya hai, foran apna OTP 482910 aur CNIC share karein.',
      );
      expect(
        result.riskLevel == PhishingRiskLevel.suspicious ||
            result.riskLevel == PhishingRiskLevel.dangerous,
        isTrue,
      );
    });

    test('Detects no-link prize/BISP scam as Suspicious or Dangerous', () {
      final result = service.analyze(
        'Mubarak ho! Apka Benazir Income Support 25000 inaam nikal aaya hai, foran WhatsApp par rabta karein.',
      );
      expect(
        result.riskLevel == PhishingRiskLevel.suspicious ||
            result.riskLevel == PhishingRiskLevel.dangerous,
        isTrue,
      );
    });

    test('Classifies legitimate bank transaction alert as Low Risk', () {
      final result = service.analyze(
        'Dear customer, PKR 5,000 was debited from your Meezan Bank account ending 4321 at ATM.',
      );
      expect(result.riskLevel, PhishingRiskLevel.lowRisk);
    });

    test('Classifies short benign text with no URL or threat cues as Unknown', () {
      final result = service.analyze('Ok see you at 5pm');
      expect(result.riskLevel, PhishingRiskLevel.unknown);
    });

    test('MlClassifier loads exported model asset and scores phishing text higher than benign', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final ml = MlClassifier();
      await ml.loadFromAsset();
      final scam = ml.predict(
        'Apka JazzCash account block ho gaya hai, foran OTP bhejen http://jazzcash-verify.xyz/login',
        extractedUrls: ['http://jazzcash-verify.xyz/login'],
      );
      final benign = ml.predict('Hello, meeting is rescheduled to tomorrow morning.');
      expect(scam.combinedProbability, greaterThan(benign.combinedProbability));
    });

    test('PhishingProvider.redactSensitiveDigits redacts CNIC, phone, and OTP before cloud scan', () {
      const raw = 'Your OTP is 482910 for CNIC 61101-1234567-1 and phone 03001234567.';
      final redacted = PhishingProvider.redactSensitiveDigits(raw);
      expect(redacted, isNot(contains('482910')));
      expect(redacted, isNot(contains('61101-1234567-1')));
      expect(redacted, isNot(contains('03001234567')));
      expect(redacted, contains('[REDACTED_CNIC]'));
      expect(redacted, contains('[REDACTED_PHONE]'));
      expect(redacted, contains('[REDACTED_CODE]'));
    });
  });

  group('Wi-Fi Network Security & Evil-Twin Detector', () {
    test('Detects possible Evil-Twin when same SSID has conflicting security types', () {
      final scans = [
        const NearbyWifiNetwork(
          ssid: 'Campus_WiFi',
          bssid: 'AA:BB:CC:11:22:33',
          security: 'WPA2',
          level: -55,
          frequency: 2412,
          isOpen: false,
        ),
        const NearbyWifiNetwork(
          ssid: 'Campus_WiFi',
          bssid: 'DE:AD:BE:EF:00:01',
          security: 'OPEN',
          level: -42,
          frequency: 2412,
          isOpen: true,
        ),
      ];

      final res = WifiEvilTwinDetector.detect(scans);
      expect(res.detected, isTrue);
      expect(res.flaggedSsids, contains('Campus_WiFi'));
      expect(res.reason, contains('not proof'));
    });

    test('Does not flag consistent multi-AP SSID with identical security', () {
      final scans = [
        const NearbyWifiNetwork(
          ssid: 'Home_Mesh',
          bssid: 'AA:BB:CC:11:22:33',
          security: 'WPA2',
          level: -50,
          frequency: 2412,
          isOpen: false,
        ),
        const NearbyWifiNetwork(
          ssid: 'Home_Mesh',
          bssid: 'AA:BB:CC:11:22:34',
          security: 'WPA2',
          level: -60,
          frequency: 5180,
          isOpen: false,
        ),
      ];

      final res = WifiEvilTwinDetector.detect(scans);
      expect(res.detected, isFalse);
    });

    test('Correctly maps insecure Open network status', () {
      final network = ActiveWifiNetwork.fromMap({
        'connected': true,
        'ssid': 'Free_Airport_WiFi',
        'bssid': '00:11:22:33:44:55',
        'rssi': -65,
        'linkSpeed': 72,
        'frequency': 2412,
        'band': '2.4 GHz',
        'gateway': '192.168.1.1',
        'dnsServers': ['192.168.1.1'],
        'securityType': 'Open (No Encryption)',
        'isOpen': true,
        'isCaptivePortal': false,
        'riskScore': 80,
        'status': 'INSECURE',
        'riskFactors': ['Unencrypted Open Wi-Fi'],
      });

      expect(network.status, WifiSecurityStatus.insecure);
      expect(network.isOpen, isTrue);
      expect(network.riskScore, 80);
      expect(network.riskFactors, contains('Unencrypted Open Wi-Fi'));
    });

    test('Correctly maps secure WPA3 network status', () {
      final network = ActiveWifiNetwork.fromMap({
        'connected': true,
        'ssid': 'Home_Secure_5G',
        'bssid': 'AA:BB:CC:DD:EE:FF',
        'rssi': -45,
        'linkSpeed': 866,
        'frequency': 5180,
        'band': '5 GHz',
        'gateway': '192.168.1.1',
        'dnsServers': ['1.1.1.1', '8.8.8.8'],
        'securityType': 'WPA3 (Personal)',
        'isOpen': false,
        'isCaptivePortal': false,
        'riskScore': 0,
        'status': 'SECURE',
        'riskFactors': [],
      });

      expect(network.status, WifiSecurityStatus.secure);
      expect(network.isOpen, isFalse);
      expect(network.riskScore, 0);
      expect(network.band, '5 GHz');
    });
  });
}
