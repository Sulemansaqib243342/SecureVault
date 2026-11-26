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
        totalAuditedApps: 30,
        criticalAppsCount: 0,
        highRiskAppsCount: 0,
        isWifiConnected: true,
        isWifiOpen: false,
        isWifiWep: false,
        isCaptivePortal: false,
        isDnsSuspicious: false,
        hasFlagSecure: true,
        hasClipboardProtection: true,
      );

      expect(breakdown.totalScore, greaterThanOrEqualTo(90));
      expect(breakdown.grade, SecurityGrade.aPlus);
      expect(breakdown.vaultScore, 30);
      expect(breakdown.permissionsScore, 25);
      expect(breakdown.wifiScore, 20);
      expect(breakdown.hardeningScore, 10);
      expect(breakdown.urgentIssues, isEmpty);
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

      expect(breakdown.totalScore, lessThan(50));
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
  });
}
