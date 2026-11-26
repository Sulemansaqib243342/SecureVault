import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/phishing/models/phishing_analysis_result.dart';
import 'package:secure_vault/features/phishing/services/phishing_detector_service.dart';
import 'package:secure_vault/features/wifi/models/wifi_network_info.dart';

void main() {
  group('Phishing & Smishing Detector Heuristics', () {
    late PhishingDetectorService service;

    setUp(() {
      service = PhishingDetectorService();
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
      expect(result.detectedKeywords, contains('urgent'));
      expect(result.detectedKeywords, contains('suspended'));
      expect(result.riskScore, greaterThanOrEqualTo(35));
    });

    test('Validates authentic legitimate bank URL as Safe', () {
      final result = service.analyze('https://meezanbank.com/internet-banking');

      expect(result.riskLevel, PhishingRiskLevel.safe);
      expect(result.riskScore, lessThan(30));
      expect(result.impersonatedBrand, isNull);
    });
  });

  group('Wi-Fi Network Security Model', () {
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
