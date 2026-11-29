import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/wifi/services/wifi_security_analyzer.dart';

void main() {
  group('Phase 4 — WifiSecurityAnalyzer Pure Unit Tests', () {
    test('Trusted-BSSID pinning detects unknown BSSID and weaker security', () {
      final ok = WifiSecurityAnalyzer.checkTrustedPin(
        pinnedBssids: ['AA:BB:CC:11:22:33'],
        pinnedMinSecurity: 'WPA2-PSK (AES)',
        currentBssid: 'aa:bb:cc:11:22:33',
        currentSecurity: 'WPA2-PSK (AES)',
      );
      expect(ok.isPinned, isTrue);
      expect(ok.unknownBssidDetected, isFalse);
      expect(ok.weakerSecurityDetected, isFalse);

      final rogueBssid = WifiSecurityAnalyzer.checkTrustedPin(
        pinnedBssids: ['AA:BB:CC:11:22:33'],
        pinnedMinSecurity: 'WPA2-PSK (AES)',
        currentBssid: 'DE:AD:BE:EF:00:01',
        currentSecurity: 'WPA2-PSK (AES)',
      );
      expect(rogueBssid.unknownBssidDetected, isTrue);
      expect(rogueBssid.warning, contains('not proof'));

      final weaker = WifiSecurityAnalyzer.checkTrustedPin(
        pinnedBssids: ['AA:BB:CC:11:22:33'],
        pinnedMinSecurity: 'WPA2-PSK (AES)',
        currentBssid: 'AA:BB:CC:11:22:33',
        currentSecurity: 'Open (No Encryption)',
      );
      expect(weaker.weakerSecurityDetected, isTrue);
    });

    test('Security downgrade detection flags WPA2 -> Open and ignores Unknown', () {
      final down = WifiSecurityAnalyzer.detectSecurityDowngrade(
        previousSecurity: 'WPA2-PSK (AES)',
        currentSecurity: 'Open (No Encryption)',
      );
      expect(down.downgraded, isTrue);
      expect(down.warning, contains('not proof'));

      final throttled = WifiSecurityAnalyzer.detectSecurityDowngrade(
        previousSecurity: 'WPA2-PSK (AES)',
        currentSecurity: 'Unknown (Not available on this device)',
      );
      expect(throttled.downgraded, isFalse);
    });

    test('Suspicious SSID detection flags brand imitation and ignores exact match', () {
      const brands = ['PTCL-BB', 'Nayatel', 'Starbucks'];

      final exact = WifiSecurityAnalyzer.detectSuspiciousSsid('PTCL-BB', brands);
      expect(exact, isNull);

      final homoglyph = WifiSecurityAnalyzer.detectSuspiciousSsid('PTCL-8B', brands);
      expect(homoglyph, isNotNull);
      expect(homoglyph!.imitatedBrand, 'PTCL-BB');

      final typo = WifiSecurityAnalyzer.detectSuspiciousSsid('Nayatell', brands);
      expect(typo, isNotNull);
      expect(typo!.imitatedBrand, 'Nayatel');
    });

    test('DNS integrity tolerance allows /16 CDN geo-variance and flags private IP hijack', () {
      final cdnVariance = WifiSecurityAnalyzer.evaluateDnsIntegrity(
        systemIps: ['104.16.132.229'],
        dohIps: ['104.16.133.229'],
      );
      expect(cdnVariance.checked, isTrue);
      expect(cdnVariance.mismatchDetected, isFalse);

      final privateHijack = WifiSecurityAnalyzer.evaluateDnsIntegrity(
        systemIps: ['192.168.1.1'],
        dohIps: ['104.16.132.229'],
      );
      expect(privateHijack.mismatchDetected, isTrue);

      final totallyDifferent = WifiSecurityAnalyzer.evaluateDnsIntegrity(
        systemIps: ['198.51.100.10'],
        dohIps: ['104.16.132.229'],
      );
      expect(totallyDifferent.mismatchDetected, isTrue);
    });

    test('Trust-score aggregation rewards WPA3+VPN+DoT and penalizes Open+EvilTwin+TLS', () {
      final strong = WifiSecurityAnalyzer.computeTrustScore(
        securityType: 'WPA3 (Personal)',
        isOpen: false,
        hasWps: false,
        isCaptivePortal: false,
        evilTwinDetected: false,
        pinMismatch: false,
        securityDowngraded: false,
        gatewayOrDnsChanged: false,
        dnsMismatch: false,
        tlsAnomaly: false,
        httpsCanaryFailed: false,
        vpnActive: true,
        privateDnsActive: true,
      );
      expect(strong.trustScore, 100);
      expect(strong.advice, contains('OK for banking'));

      final risky = WifiSecurityAnalyzer.computeTrustScore(
        securityType: 'Open (No Encryption)',
        isOpen: true,
        hasWps: false,
        isCaptivePortal: true,
        evilTwinDetected: true,
        pinMismatch: false,
        securityDowngraded: false,
        gatewayOrDnsChanged: false,
        dnsMismatch: false,
        tlsAnomaly: true,
        httpsCanaryFailed: false,
        vpnActive: false,
        privateDnsActive: false,
      );
      expect(risky.trustScore, lessThan(25));
      expect(risky.advice, contains('Avoid banking'));
    });
  });
}
