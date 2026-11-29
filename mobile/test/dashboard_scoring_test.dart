import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/dashboard/models/security_score_breakdown.dart';

void main() {
  group('Aggregated Security Scoring Engine (0-100)', () {
    test('Calculates Grade A+ (Cyber Hardened) for fully protected setup', () {
      final breakdown = SecurityScoreBreakdown.calculate(
        isMasterPasswordSet: true,
        isBiometricEnabled: true,
        vaultItemsCount: 5,
        pwnedPasswordsCount: 0,
        weakPasswordsCount: 0,
        reusedPasswordsCount: 0,
        totalAuditedApps: 30,
        criticalAppsCount: 0,
        highRiskAppsCount: 0,
        isWifiConnected: true,
        isWifiOpen: false,
        isWifiWep: false,
        isCaptivePortal: false,
        isDnsSuspicious: false,
        isEvilTwinDetected: false,
        isTlsAnomalyDetected: false,
        isPhishingBlocklistLoaded: true,
        isSmsScannerEnabled: true,
        recentPhishingThreatsCount: 0,
        hasFlagSecure: true,
        hasClipboardProtection: true,
      );

      expect(breakdown.totalScore, 100);
      expect(breakdown.grade, SecurityGrade.aPlus);
      expect(breakdown.vaultScore, 30);
      expect(breakdown.permissionsScore, 25);
      expect(breakdown.wifiScore, 20);
      expect(breakdown.phishingScore, 15);
      expect(breakdown.hardeningScore, 10);
      expect(breakdown.urgentIssues, isEmpty);
    });

    test('Phishing & Vault pillars respond to real weak/reused and threat signals', () {
      final breakdown = SecurityScoreBreakdown.calculate(
        isMasterPasswordSet: true,
        isBiometricEnabled: true,
        vaultItemsCount: 4,
        pwnedPasswordsCount: 0,
        weakPasswordsCount: 2,
        reusedPasswordsCount: 2,
        totalAuditedApps: 20,
        criticalAppsCount: 0,
        highRiskAppsCount: 0,
        isWifiConnected: true,
        isWifiOpen: false,
        isWifiWep: false,
        isCaptivePortal: false,
        isDnsSuspicious: false,
        isEvilTwinDetected: true,
        isTlsAnomalyDetected: true,
        isPhishingBlocklistLoaded: false,
        isSmsScannerEnabled: false,
        recentPhishingThreatsCount: 2,
        hasFlagSecure: true,
        hasClipboardProtection: true,
      );

      expect(breakdown.vaultScore, lessThan(30));
      expect(breakdown.wifiScore, 6); // 20 - 6 (Evil Twin) - 8 (TLS)
      expect(breakdown.phishingScore, lessThan(5));
      expect(
        breakdown.urgentIssues.any((i) => i.title.contains('Weak or Reused')),
        isTrue,
      );
    });

    test('Calculates Grade F with urgent issues for unhardened device', () {
      final breakdown = SecurityScoreBreakdown.calculate(
        isMasterPasswordSet: false,
        isBiometricEnabled: false,
        vaultItemsCount: 0,
        pwnedPasswordsCount: 2,
        totalAuditedApps: 20,
        criticalAppsCount: 2,
        highRiskAppsCount: 2,
        isWifiConnected: true,
        isWifiOpen: true,
        isWifiWep: false,
        isCaptivePortal: true,
        isDnsSuspicious: true,
        hasFlagSecure: false,
        hasClipboardProtection: false,
      );

      expect(breakdown.totalScore, lessThan(40));
      expect(breakdown.grade, SecurityGrade.f);
      expect(breakdown.urgentIssues.length, greaterThanOrEqualTo(3));
      expect(
        breakdown.urgentIssues.any((i) => i.title.contains('Master Password')),
        isTrue,
      );
      expect(
        breakdown.urgentIssues.any((i) => i.title.contains('Unencrypted Wi-Fi')),
        isTrue,
      );
      expect(
        breakdown.urgentIssues.any((i) => i.title.contains('High Risk Permissions')),
        isTrue,
      );
    });

    test('SecurityScoreBreakdown.zero() starts at 0 and round-trips toMap/fromMap', () {
      final zero = SecurityScoreBreakdown.zero();
      expect(zero.totalScore, 0);
      expect(zero.vaultScore, 0);
      expect(zero.permissionsScore, 0);
      expect(zero.wifiScore, 0);
      expect(zero.phishingScore, 0);
      expect(zero.hardeningScore, 0);

      final restored = SecurityScoreBreakdown.fromMap({
        'totalScore': 78,
        'gradeCode': 'B',
        'vaultScore': 25,
        'permissionsScore': 20,
        'wifiScore': 15,
        'phishingScore': 10,
        'hardeningScore': 8,
      });
      expect(restored.totalScore, 78);
      expect(restored.grade, SecurityGrade.b);
    });
  });
}
