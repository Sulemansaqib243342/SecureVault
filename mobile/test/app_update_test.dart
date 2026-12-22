import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/core/services/app_update_service.dart';

void main() {
  group('AppUpdateService.isVersionNewer', () {
    test('detects newer minor and patch versions', () {
      expect(AppUpdateService.isVersionNewer('2.0.1', '2.0.0'), isTrue);
      expect(AppUpdateService.isVersionNewer('v2.1.0', '2.0.0'), isTrue);
      expect(AppUpdateService.isVersionNewer('v2.10.0', '2.2.0'), isTrue);
      expect(AppUpdateService.isVersionNewer('3.0.0', '2.9.9'), isTrue);
    });

    test('ignores build metadata and returns false when equal or older', () {
      expect(AppUpdateService.isVersionNewer('v2.0.0', '2.0.0'), isFalse);
      expect(AppUpdateService.isVersionNewer('2.0.0+5', '2.0.0'), isFalse);
      expect(AppUpdateService.isVersionNewer('1.9.9', '2.0.0'), isFalse);
      expect(AppUpdateService.isVersionNewer('2.0.0', '2.1.0'), isFalse);
    });
  });

  group('AppUpdateService.isTrustedDownloadUrl', () {
    test('allows only HTTPS official GitHub release hosts', () {
      expect(
        AppUpdateService.isTrustedDownloadUrl(
          'https://github.com/Sulemansaqib243342/SecureVault/releases/download/v2.0.0/app-release.apk',
        ),
        isTrue,
      );
      expect(
        AppUpdateService.isTrustedDownloadUrl(
          'https://objects.githubusercontent.com/some-asset.apk',
        ),
        isTrue,
      );
      expect(
        AppUpdateService.isTrustedDownloadUrl(
          'http://github.com/Sulemansaqib243342/SecureVault/releases/download/v2.0.0/app-release.apk',
        ),
        isFalse,
      );
      expect(
        AppUpdateService.isTrustedDownloadUrl('https://evil.example.com/app.apk'),
        isFalse,
      );
    });
  });
}
