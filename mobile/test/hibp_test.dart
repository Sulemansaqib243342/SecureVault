import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/breach/services/hibp_service.dart';
import 'package:secure_vault/features/permissions/models/app_permission_info.dart';

void main() {
  group('HaveIBeenPwned k-Anonymity SHA-1 Hash Logic', () {
    test('Correctly computes SHA-1 and 5-char prefix for standard password', () {
      const password = 'password';
      final bytes = utf8.encode(password);
      final hash = sha1.convert(bytes).toString().toUpperCase();

      expect(hash, '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
      expect(hash.substring(0, 5), '5BAA6');
      expect(hash.substring(5), '1E4C9B93F3F0682250B6CF8331B7EE68FD8');
    });

    test('BreachCheckResult data model initializes properly', () {
      const result = BreachCheckResult(
        isPwned: true,
        breachCount: 3861493,
        sha1Prefix: '5BAA6',
        sha1Suffix: '1E4C9B93F3F0682250B6CF8331B7EE68FD8',
      );

      expect(result.isPwned, isTrue);
      expect(result.breachCount, 3861493);
      expect(result.sha1Prefix, '5BAA6');
      expect(result.sha1Suffix.length, 35);
    });
  });

  group('Permission Auditor Model & Risk Level Calculation', () {
    test('Correctly categorizes Critical risk app with SMS + Overlay', () {
      final app = AppPermissionInfo.fromMap({
        'appName': 'Flashlight Malware',
        'packageName': 'com.flash.malware',
        'versionName': '1.0',
        'isSystemApp': false,
        'riskScore': 80,
        'riskLevel': 'CRITICAL',
        'dangerousPermissions': ['Read SMS (OTPs)', 'Draw Over Other Apps'],
        'rawPermissions': ['android.permission.READ_SMS'],
        'riskReasons': ['Can intercept SMS and two-factor authentication (2FA) OTP codes.'],
      });

      expect(app.riskLevel, AppRiskLevel.critical);
      expect(app.riskScore, 80);
      expect(app.isSystemApp, isFalse);
      expect(app.dangerousPermissions.length, 2);
    });

    test('Correctly categorizes Safe app with 0 dangerous permissions', () {
      final app = AppPermissionInfo.fromMap({
        'appName': 'Simple Calculator',
        'packageName': 'com.calc.simple',
        'versionName': '1.0',
        'isSystemApp': false,
        'riskScore': 0,
        'riskLevel': 'LOW',
        'dangerousPermissions': [],
        'rawPermissions': [],
        'riskReasons': [],
      });

      expect(app.riskLevel, AppRiskLevel.low);
      expect(app.riskScore, 0);
      expect(app.dangerousPermissions, isEmpty);
    });
  });
}
