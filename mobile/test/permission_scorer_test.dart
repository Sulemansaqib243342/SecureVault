import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/features/permissions/models/app_permission_info.dart';
import 'package:secure_vault/features/permissions/services/permission_risk_scorer.dart';

void main() {
  final nowMs = DateTime(2026, 11, 29).millisecondsSinceEpoch;
  final oldInstallMs = nowMs - const Duration(days: 60).inMilliseconds;
  final recentInstallMs = nowMs - const Duration(days: 2).inMilliseconds;

  group('PermissionRiskScorer (Granted vs Requested + Red Flags + Trust Signals)', () {
    test('Play-installed AI app with camera + mic + storage is LOW/MEDIUM, NOT CRITICAL', () {
      final result = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'ChatGPT',
          'packageName': 'com.openai.chatgpt',
          'isSystemApp': false,
          'installerPackage': 'com.android.vending',
          'certSha256': 'a' * 64,
          'capabilities': ['Can use camera', 'Can use microphone', 'Can read audio files'],
          'grantedPermissions': [
            'android.permission.CAMERA',
            'android.permission.RECORD_AUDIO',
            'android.permission.READ_MEDIA_AUDIO',
          ],
          'requestedOnlyPermissions': [],
          'overlayGranted': false,
          'installPackagesGranted': false,
          'accessibilityEnabled': false,
          'notificationListenerEnabled': false,
          'deviceAdminEnabled': false,
          'hasLauncherActivity': true,
          'targetSdkVersion': 34,
          'firstInstallTimeMs': oldInstallMs,
        },
        nowMs: nowMs,
      );

      expect(result.riskLevel, isNot(AppRiskLevel.critical));
      expect(result.riskLevel, AppRiskLevel.low);
      expect(result.trustSignals, isNotEmpty);
    });

    test('Requested-but-ungranted permissions contribute far less than granted ones', () {
      final ungranted = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'DeniedApp',
          'packageName': 'com.example.denied',
          'installerPackage': 'com.android.vending',
          'capabilities': ['Can read SMS', 'Can use camera', 'Can use microphone', 'Can read contacts'],
          'grantedPermissions': [],
          'requestedOnlyPermissions': [
            'android.permission.READ_SMS',
            'android.permission.CAMERA',
            'android.permission.RECORD_AUDIO',
            'android.permission.READ_CONTACTS',
          ],
          'firstInstallTimeMs': oldInstallMs,
        },
        nowMs: nowMs,
      );

      expect(ungranted.riskLevel, AppRiskLevel.low);
      expect(ungranted.riskScore, lessThan(20));
    });

    test('Sideloaded flashlight with SMS + Contacts + Overlay granted is CRITICAL', () {
      final result = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'Flashlight Pro',
          'packageName': 'com.flashlight.suspicious',
          'installerPackage': '',
          'capabilities': ['Can read SMS', 'Can read contacts', 'Can draw over other apps'],
          'grantedPermissions': [
            'android.permission.READ_SMS',
            'android.permission.READ_CONTACTS',
            'android.permission.SYSTEM_ALERT_WINDOW',
          ],
          'overlayGranted': true,
          'firstInstallTimeMs': recentInstallMs,
        },
        nowMs: nowMs,
      );

      expect(result.riskLevel, AppRiskLevel.critical);
      expect(result.riskScore, greaterThanOrEqualTo(70));
      expect(result.riskReasons.any((r) => r.contains('Sideloaded')), isTrue);
    });

    test('Accessibility-service-enabled sideloaded app is HIGH or CRITICAL', () {
      final result = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'AutoHelper',
          'packageName': 'com.helper.sideloaded',
          'installerPackage': '',
          'capabilities': ['Can read contacts'],
          'grantedPermissions': ['android.permission.READ_CONTACTS'],
          'accessibilityEnabled': true,
          'firstInstallTimeMs': recentInstallMs,
        },
        nowMs: nowMs,
      );

      expect(
        result.riskLevel == AppRiskLevel.high || result.riskLevel == AppRiskLevel.critical,
        isTrue,
      );
      expect(result.riskReasons.any((r) => r.contains('Accessibility')), isTrue);
    });

    test('Cert-changed locally trusted app triggers CRITICAL alert', () {
      final result = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'My Bank',
          'packageName': 'com.bank.app',
          'installerPackage': 'com.android.vending',
          'certSha256': 'b' * 64,
          'capabilities': [],
          'grantedPermissions': [],
        },
        userPinnedCerts: {'com.bank.app': 'a' * 64},
        nowMs: nowMs,
      );

      expect(result.certChanged, isTrue);
      expect(result.riskLevel, AppRiskLevel.critical);
      expect(result.riskReasons.first, contains('Signing certificate changed'));
    });

    test('Remote TrustedApp registry reduces risk only when BOTH packageName and certSha256 match', () {
      final registry = {
        'com.vendor.app': TrustedAppRecord(
          packageName: 'com.vendor.app',
          certSha256: ['c' * 64],
          displayName: 'Vendor App',
          category: 'banking',
        ),
      };

      final matched = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'Vendor App',
          'packageName': 'com.vendor.app',
          'installerPackage': '',
          'certSha256': 'c' * 64,
          'grantedPermissions': ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'],
        },
        registryByPkg: registry,
        nowMs: nowMs,
      );

      expect(matched.isVerifiedApp, isTrue);
      expect(matched.riskLevel, AppRiskLevel.low);

      final mismatched = PermissionRiskScorer.scoreRawApp(
        {
          'appName': 'Vendor App',
          'packageName': 'com.vendor.app',
          'installerPackage': '',
          'certSha256': 'd' * 64,
          'grantedPermissions': ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'],
        },
        registryByPkg: registry,
        nowMs: nowMs,
      );

      expect(mismatched.isVerifiedApp, isFalse);
      expect(mismatched.riskScore, greaterThan(matched.riskScore));
    });
  });
}
