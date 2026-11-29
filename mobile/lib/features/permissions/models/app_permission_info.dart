// ============================================
// AppPermissionInfo — Model representing an audited Android application
// Separates neutral capabilities from behavioral/structural risk signals.
// ============================================

enum AppRiskLevel {
  critical,
  high,
  medium,
  low,
}

class AppPermissionInfo {
  final String appName;
  final String packageName;
  final String versionName;
  final bool isSystemApp;
  final bool isVerifiedApp;
  final bool isUserTrusted;
  final bool certChanged;
  final String certSha256;
  final String installerPackage;
  final int riskScore; // 0 - 100
  final AppRiskLevel riskLevel;
  final List<String> dangerousPermissions; // Neutral capability labels
  final List<String> grantedPermissions;
  final List<String> requestedOnlyPermissions;
  final List<String> rawPermissions;
  final List<String> riskReasons;
  final List<String> trustSignals;
  final String? iconBase64;

  const AppPermissionInfo({
    required this.appName,
    required this.packageName,
    required this.versionName,
    required this.isSystemApp,
    this.isVerifiedApp = false,
    this.isUserTrusted = false,
    this.certChanged = false,
    this.certSha256 = '',
    this.installerPackage = '',
    required this.riskScore,
    required this.riskLevel,
    required this.dangerousPermissions,
    this.grantedPermissions = const [],
    this.requestedOnlyPermissions = const [],
    required this.rawPermissions,
    required this.riskReasons,
    this.trustSignals = const [],
    this.iconBase64,
  });

  factory AppPermissionInfo.fromMap(Map<dynamic, dynamic> map) {
    final levelStr = (map['riskLevel'] as String? ?? 'LOW').toUpperCase();
    final riskLevel = switch (levelStr) {
      'CRITICAL' => AppRiskLevel.critical,
      'HIGH' => AppRiskLevel.high,
      'MEDIUM' => AppRiskLevel.medium,
      _ => AppRiskLevel.low,
    };

    return AppPermissionInfo(
      appName: map['appName'] as String? ?? 'Unknown App',
      packageName: map['packageName'] as String? ?? '',
      versionName: map['versionName'] as String? ?? '1.0',
      isSystemApp: map['isSystemApp'] as bool? ?? false,
      isVerifiedApp: map['isVerifiedApp'] as bool? ?? false,
      isUserTrusted: map['isUserTrusted'] as bool? ?? false,
      certChanged: map['certChanged'] as bool? ?? false,
      certSha256: map['certSha256'] as String? ?? '',
      installerPackage: map['installerPackage'] as String? ?? '',
      riskScore: (map['riskScore'] as num?)?.toInt() ?? 0,
      riskLevel: riskLevel,
      dangerousPermissions:
          (map['dangerousPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      grantedPermissions:
          (map['grantedPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      requestedOnlyPermissions:
          (map['requestedOnlyPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      rawPermissions:
          (map['rawPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      riskReasons:
          (map['riskReasons'] as List<dynamic>?)?.cast<String>() ?? [],
      trustSignals:
          (map['trustSignals'] as List<dynamic>?)?.cast<String>() ?? [],
      iconBase64: map['iconBase64'] as String?,
    );
  }

  Map<String, dynamic> toMap() => {
    'appName': appName,
    'packageName': packageName,
    'versionName': versionName,
    'isSystemApp': isSystemApp,
    'isVerifiedApp': isVerifiedApp,
    'isUserTrusted': isUserTrusted,
    'certChanged': certChanged,
    'certSha256': certSha256,
    'installerPackage': installerPackage,
    'riskScore': riskScore,
    'riskLevel': riskLevel.name.toUpperCase(),
    'dangerousPermissions': dangerousPermissions,
    'grantedPermissions': grantedPermissions,
    'requestedOnlyPermissions': requestedOnlyPermissions,
    'rawPermissions': rawPermissions,
    'riskReasons': riskReasons,
    'trustSignals': trustSignals,
    'iconBase64': iconBase64,
  };
}
