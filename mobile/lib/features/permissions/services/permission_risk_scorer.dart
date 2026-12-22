// ============================================
// PermissionRiskScorer — Pure Dart Explainable App Risk Scoring Engine
//
// WHY:
// 1. Separates neutral "capabilities" from behavioral/structural "risk".
// 2. Scores GRANTED permissions at 1.0x and requested-but-denied at 0.2x.
// 3. Evaluates real red-flag signals (sideloading, Accessibility, Notification
//    Listener, Device Admin, AppOps Overlay, hidden launcher, old targetSdk).
// 4. Applies trust-signal discounts (trusted store, system app, remote
//    TrustedApp registry matched by packageName + certSha256, user pin).
// 5. Raises a CRITICAL alert if a user-pinned app's signing certificate changed.
// ============================================

import '../models/app_permission_info.dart';

class TrustedAppRecord {
  final String packageName;
  final List<String> certSha256;
  final String displayName;
  final String category;

  const TrustedAppRecord({
    required this.packageName,
    required this.certSha256,
    required this.displayName,
    required this.category,
  });

  factory TrustedAppRecord.fromMap(Map<String, dynamic> map) {
    return TrustedAppRecord(
      packageName: map['packageName'] as String? ?? '',
      certSha256: ((map['certSha256'] as List<dynamic>?) ?? [])
          .map((e) => e.toString().toLowerCase())
          .toList(),
      displayName: map['displayName'] as String? ?? '',
      category: map['category'] as String? ?? 'other',
    );
  }
}

class PermissionRiskScorer {
  PermissionRiskScorer._();

  static const Map<String, dynamic> defaultWeights = {
    'perGrantedDangerousPermission': 7,
    'requestedOnlyMultiplier': 0.2,
    'sideloadedOrUnknownInstaller': 25,
    'accessibilityServiceEnabled': 30,
    'notificationListenerEnabled': 25,
    'deviceAdminEnabled': 25,
    'installPackagesGranted': 25,
    'overlayGranted': 20,
    'hiddenNonSystemApp': 20,
    'oldTargetSdkThreshold': 29,
    'oldTargetSdkPenalty': 10,
    'recentInstallDays': 7,
    'recentInstallComboBonus': 10,
    'smsAndContactsOrNetCombo': 25,
    'trustedStoreDiscount': 25,
    'systemAppDiscount': 35,
    'registryVerifiedDiscount': 40,
    'longInstalledCleanDiscount': 10,
    'trustedInstallers': [
      'com.android.vending',
      'com.sec.android.app.samsungapps',
      'com.huawei.appmarket',
      'com.amazon.venezia',
      'com.oppo.market',
      'com.heytap.market',
      'com.xiaomi.market',
    ],
  };

  static AppPermissionInfo scoreRawApp(
    Map<dynamic, dynamic> raw, {
    Map<String, dynamic>? weights,
    Map<String, TrustedAppRecord> registryByPkg = const {},
    Map<String, String> userPinnedCerts = const {},
    int? nowMs,
  }) {
    final w = weights ?? defaultWeights;
    final currentMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;

    final appName = raw['appName'] as String? ?? 'Unknown App';
    final packageName = raw['packageName'] as String? ?? '';
    final versionName = raw['versionName'] as String? ?? '1.0';
    final isSystemApp = raw['isSystemApp'] as bool? ?? false;
    final installerPackage = (raw['installerPackage'] as String? ?? '').trim();
    final certSha256 = (raw['certSha256'] as String? ?? '').toLowerCase().trim();

    final capabilities = (raw['capabilities'] as List<dynamic>?)?.cast<String>() ??
        (raw['dangerousPermissions'] as List<dynamic>?)?.cast<String>() ??
        [];
    final grantedPerms = (raw['grantedPermissions'] as List<dynamic>?)?.cast<String>() ?? [];
    final requestedOnlyPerms =
        (raw['requestedOnlyPermissions'] as List<dynamic>?)?.cast<String>() ?? [];

    final overlayGranted = raw['overlayGranted'] as bool? ?? false;
    final installPackagesGranted = raw['installPackagesGranted'] as bool? ?? false;
    final accessibilityEnabled = raw['accessibilityEnabled'] as bool? ?? false;
    final notificationListenerEnabled = raw['notificationListenerEnabled'] as bool? ?? false;
    final deviceAdminEnabled = raw['deviceAdminEnabled'] as bool? ?? false;
    final hasLauncherActivity = raw['hasLauncherActivity'] as bool? ?? true;
    final targetSdk = (raw['targetSdkVersion'] as num?)?.toInt() ?? 34;
    final firstInstallMs = (raw['firstInstallTimeMs'] as num?)?.toInt() ?? 0;
    final iconBase64 = raw['iconBase64'] as String?;

    final trustedInstallers =
        ((w['trustedInstallers'] as List<dynamic>?) ?? defaultWeights['trustedInstallers'] as List)
            .map((e) => e.toString())
            .toSet();
    final isTrustedStore = trustedInstallers.contains(installerPackage);

    // 1. Check user-pinned certificate integrity
    final pinnedCert = userPinnedCerts[packageName]?.toLowerCase();
    final bool isUserTrusted = pinnedCert != null;
    final bool certChanged =
        pinnedCert != null && certSha256.isNotEmpty && pinnedCert != certSha256;

    // 2. Check remote TrustedApp registry (must match BOTH packageName AND certSha256)
    final regEntry = registryByPkg[packageName];
    final bool isRegistryVerified = regEntry != null &&
        certSha256.isNotEmpty &&
        regEntry.certSha256.contains(certSha256);

    final reasons = <String>[];
    final trustSignals = <String>[];

    if (certChanged) {
      return AppPermissionInfo(
        appName: appName,
        packageName: packageName,
        versionName: versionName,
        isSystemApp: isSystemApp,
        isVerifiedApp: false,
        isUserTrusted: true,
        certChanged: true,
        certSha256: certSha256,
        installerPackage: installerPackage,
        riskScore: 95,
        riskLevel: AppRiskLevel.critical,
        dangerousPermissions: capabilities,
        grantedPermissions: grantedPerms,
        requestedOnlyPermissions: requestedOnlyPerms,
        rawPermissions: [...grantedPerms, ...requestedOnlyPerms],
        riskReasons: const [
          'ALERT: Signing certificate changed since you marked this app trusted — possible repackaged or trojanized update!',
        ],
        trustSignals: const [],
        iconBase64: iconBase64,
      );
    }

    // 3. Base score from GRANTED permissions + minor weight for requested-only
    final perGranted = (w['perGrantedDangerousPermission'] as num?)?.toDouble() ?? 7;
    final reqMult = (w['requestedOnlyMultiplier'] as num?)?.toDouble() ?? 0.2;
    double score = (grantedPerms.length * perGranted) +
        (requestedOnlyPerms.length * perGranted * reqMult);

    // 4. Red-flag behavioral & structural signals
    int redFlagsCount = 0;

    if (!isSystemApp && !isTrustedStore) {
      redFlagsCount++;
      score += (w['sideloadedOrUnknownInstaller'] as num?)?.toDouble() ?? 25;
      reasons.add(installerPackage.isEmpty
          ? 'Sideloaded app (no app store installer recorded).'
          : 'Installed from untrusted source ($installerPackage).');
    }

    if (accessibilityEnabled && !isSystemApp) {
      redFlagsCount++;
      score += (w['accessibilityServiceEnabled'] as num?)?.toDouble() ?? 30;
      reasons.add('Has an active Accessibility Service (can read screen content and simulate taps).');
    }

    if (notificationListenerEnabled && !isSystemApp) {
      redFlagsCount++;
      score += (w['notificationListenerEnabled'] as num?)?.toDouble() ?? 25;
      reasons.add('Has active Notification Listener access (can read incoming OTPs and messages).');
    }

    if (deviceAdminEnabled && !isSystemApp) {
      redFlagsCount++;
      score += (w['deviceAdminEnabled'] as num?)?.toDouble() ?? 25;
      reasons.add('Active Device Administrator (can lock device or resist uninstallation).');
    }

    if (installPackagesGranted && !isSystemApp) {
      redFlagsCount++;
      score += (w['installPackagesGranted'] as num?)?.toDouble() ?? 25;
      reasons.add('Granted permission to install unknown APK packages.');
    }

    if (overlayGranted && !isSystemApp) {
      redFlagsCount++;
      score += (w['overlayGranted'] as num?)?.toDouble() ?? 20;
      reasons.add('Overlay (draw over other apps) is actively granted.');
    }

    if (!hasLauncherActivity && !isSystemApp) {
      redFlagsCount++;
      score += (w['hiddenNonSystemApp'] as num?)?.toDouble() ?? 20;
      reasons.add('Hidden app with no launcher icon.');
    }

    final oldSdkThreshold = (w['oldTargetSdkThreshold'] as num?)?.toInt() ?? 29;
    if (targetSdk < oldSdkThreshold && !isSystemApp) {
      score += (w['oldTargetSdkPenalty'] as num?)?.toDouble() ?? 10;
      reasons.add('Targets legacy Android API $targetSdk (< $oldSdkThreshold), bypassing modern permission restrictions.');
    }

    final hasSmsGranted = grantedPerms.any((p) => p.contains('SMS'));
    final hasContactsGranted = grantedPerms.any((p) => p.contains('CONTACTS'));
    if (hasSmsGranted && (hasContactsGranted || overlayGranted) && !isSystemApp) {
      redFlagsCount++;
      score += (w['smsAndContactsOrNetCombo'] as num?)?.toDouble() ?? 25;
      reasons.add('Granted SMS access combined with Contacts or Screen Overlay.');
    }

    final installAgeDays = firstInstallMs > 0
        ? (currentMs - firstInstallMs) / Duration.millisecondsPerDay
        : 999.0;
    final recentDays = (w['recentInstallDays'] as num?)?.toInt() ?? 7;
    if (!isSystemApp && installAgeDays < recentDays && (hasSmsGranted || accessibilityEnabled || overlayGranted)) {
      score += (w['recentInstallComboBonus'] as num?)?.toDouble() ?? 10;
      reasons.add('Recently installed (< $recentDays days) with sensitive permissions.');
    }

    // 5. Trust signals reduce risk instead of a binary whitelist
    if (isSystemApp) {
      score -= (w['systemAppDiscount'] as num?)?.toDouble() ?? 35;
      trustSignals.add('System / preinstalled application');
    }
    if (isTrustedStore) {
      score -= (w['trustedStoreDiscount'] as num?)?.toDouble() ?? 25;
      trustSignals.add('Installed from trusted store ($installerPackage)');
    }
    if (isRegistryVerified) {
      score -= (w['registryVerifiedDiscount'] as num?)?.toDouble() ?? 40;
      trustSignals.add('Verified in TrustedApp Registry (package + signing cert)');
    }
    if (isUserTrusted) {
      score -= 40;
      trustSignals.add('Marked trusted by you (certificate pinned)');
    }
    if (!isSystemApp && redFlagsCount == 0 && installAgeDays > 30) {
      score -= (w['longInstalledCleanDiscount'] as num?)?.toDouble() ?? 10;
      trustSignals.add('Long-installed (> 30 days) with no behavioral red flags');
    }

    final finalScore = score.round().clamp(0, 100);

    // Reserve CRITICAL for >= 70 with genuine red flags (or certChanged handled above)
    final riskLevel = switch (finalScore) {
      >= 70 when redFlagsCount > 0 => AppRiskLevel.critical,
      >= 70 => AppRiskLevel.high,
      >= 45 => AppRiskLevel.high,
      >= 20 => AppRiskLevel.medium,
      _ => AppRiskLevel.low,
    };

    return AppPermissionInfo(
      appName: appName,
      packageName: packageName,
      versionName: versionName,
      isSystemApp: isSystemApp,
      isVerifiedApp: isRegistryVerified || isUserTrusted,
      isUserTrusted: isUserTrusted,
      certChanged: false,
      certSha256: certSha256,
      installerPackage: installerPackage,
      riskScore: finalScore,
      riskLevel: riskLevel,
      dangerousPermissions: capabilities,
      grantedPermissions: grantedPerms,
      requestedOnlyPermissions: requestedOnlyPerms,
      rawPermissions: [...grantedPerms, ...requestedOnlyPerms],
      riskReasons: reasons,
      trustSignals: trustSignals,
      iconBase64: iconBase64,
    );
  }
}
