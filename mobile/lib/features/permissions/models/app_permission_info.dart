// ============================================
// AppPermissionInfo — Model representing an audited Android application
// Contains permission analysis, calculated risk score, and danger indicators.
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
  final int riskScore; // 0 - 100
  final AppRiskLevel riskLevel;
  final List<String> dangerousPermissions;
  final List<String> rawPermissions;
  final List<String> riskReasons;
  final String? iconBase64;

  const AppPermissionInfo({
    required this.appName,
    required this.packageName,
    required this.versionName,
    required this.isSystemApp,
    this.isVerifiedApp = false,
    required this.riskScore,
    required this.riskLevel,
    required this.dangerousPermissions,
    required this.rawPermissions,
    required this.riskReasons,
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
      riskScore: (map['riskScore'] as num?)?.toInt() ?? 0,
      riskLevel: riskLevel,
      dangerousPermissions:
          (map['dangerousPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      rawPermissions:
          (map['rawPermissions'] as List<dynamic>?)?.cast<String>() ?? [],
      riskReasons:
          (map['riskReasons'] as List<dynamic>?)?.cast<String>() ?? [],
      iconBase64: map['iconBase64'] as String?,
    );
  }

  Map<String, dynamic> toMap() => {
    'appName': appName,
    'packageName': packageName,
    'versionName': versionName,
    'isSystemApp': isSystemApp,
    'isVerifiedApp': isVerifiedApp,
    'riskScore': riskScore,
    'riskLevel': riskLevel.name.toUpperCase(),
    'dangerousPermissions': dangerousPermissions,
    'rawPermissions': rawPermissions,
    'riskReasons': riskReasons,
    'iconBase64': iconBase64,
  };
}
