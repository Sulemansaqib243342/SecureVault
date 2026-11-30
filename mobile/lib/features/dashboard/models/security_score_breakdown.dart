// ============================================
// SecurityScoreBreakdown — Comprehensive Aggregated Security Model
// Calculates weighted device security score (0-100) across 5 real-signal pillars:
// 1. Password Vault & Hygiene (30 pts)
// 2. App Permissions Hygiene (25 pts)
// 3. Wi-Fi & Network Security (20 pts)
// 4. Phishing & Threat Awareness (15 pts)
// 5. System Hardening & Auto-Lock (10 pts)
// ============================================

enum SecurityGrade {
  aPlus('A+', 'Cyber Hardened'),
  a('A', 'Protected'),
  b('B', 'Moderate Risk'),
  c('C', 'Vulnerable'),
  f('F', 'Critical Attention Required');

  final String code;
  final String label;
  const SecurityGrade(this.code, this.label);
}

enum IssueSeverity {
  critical,
  high,
  medium,
  low,
}

class SecurityIssue {
  final String title;
  final String description;
  final IssueSeverity severity;
  final String actionRoute;
  final String actionLabel;

  const SecurityIssue({
    required this.title,
    required this.description,
    required this.severity,
    required this.actionRoute,
    required this.actionLabel,
  });
}

class SecurityScoreBreakdown {
  final int totalScore; // 0 - 100
  final SecurityGrade grade;
  final int vaultScore; // max 30
  final int permissionsScore; // max 25
  final int wifiScore; // max 20
  final int phishingScore; // max 15
  final int hardeningScore; // max 10
  final List<SecurityIssue> urgentIssues;

  const SecurityScoreBreakdown({
    required this.totalScore,
    required this.grade,
    required this.vaultScore,
    required this.permissionsScore,
    required this.wifiScore,
    required this.phishingScore,
    required this.hardeningScore,
    required this.urgentIssues,
  });

  /// Initial 0-baseline before the user runs their first security audit.
  factory SecurityScoreBreakdown.zero() => const SecurityScoreBreakdown(
        totalScore: 0,
        grade: SecurityGrade.f,
        vaultScore: 0,
        permissionsScore: 0,
        wifiScore: 0,
        phishingScore: 0,
        hardeningScore: 0,
        urgentIssues: [
          SecurityIssue(
            title: 'No Security Audit Run Yet',
            description: 'Tap the refresh icon or Run Full Audit to scan your device, Wi-Fi, and vault.',
            severity: IssueSeverity.medium,
            actionRoute: '/permissions',
            actionLabel: 'Audit Now',
          ),
        ],
      );

  Map<String, dynamic> toMap() => {
        'totalScore': totalScore,
        'gradeCode': grade.code,
        'vaultScore': vaultScore,
        'permissionsScore': permissionsScore,
        'wifiScore': wifiScore,
        'phishingScore': phishingScore,
        'hardeningScore': hardeningScore,
      };

  factory SecurityScoreBreakdown.fromMap(Map<String, dynamic> m) {
    final code = m['gradeCode']?.toString() ?? 'F';
    final grade = SecurityGrade.values.firstWhere(
      (g) => g.code == code,
      orElse: () => SecurityGrade.f,
    );
    return SecurityScoreBreakdown(
      totalScore: (m['totalScore'] as num?)?.toInt() ?? 0,
      grade: grade,
      vaultScore: (m['vaultScore'] as num?)?.toInt() ?? 0,
      permissionsScore: (m['permissionsScore'] as num?)?.toInt() ?? 0,
      wifiScore: (m['wifiScore'] as num?)?.toInt() ?? 0,
      phishingScore: (m['phishingScore'] as num?)?.toInt() ?? 0,
      hardeningScore: (m['hardeningScore'] as num?)?.toInt() ?? 0,
      urgentIssues: const [],
    );
  }

  factory SecurityScoreBreakdown.calculate({
    required bool isMasterPasswordSet,
    required bool isBiometricEnabled,
    required int vaultItemsCount,
    required int pwnedPasswordsCount,
    int weakPasswordsCount = 0,
    int reusedPasswordsCount = 0,
    required int totalAuditedApps,
    required int criticalAppsCount,
    required int highRiskAppsCount,
    required bool isWifiConnected,
    required bool isWifiOpen,
    required bool isWifiWep,
    required bool isCaptivePortal,
    required bool isDnsSuspicious,
    bool isEvilTwinDetected = false,
    bool isTlsAnomalyDetected = false,
    bool isPhishingBlocklistLoaded = false,
    bool isSmsScannerEnabled = false,
    int recentPhishingThreatsCount = 0,
    required bool hasFlagSecure,
    required bool hasClipboardProtection,
  }) {
    // ── 1. Password Vault Pillar (Max 30) ──
    int vScore = 0;
    if (isMasterPasswordSet) {
      vScore += 12;
      if (isBiometricEnabled) vScore += 4;
      if (pwnedPasswordsCount == 0 &&
          reusedPasswordsCount == 0 &&
          weakPasswordsCount == 0) {
        // Locked or empty vault with no known breaches/weaknesses keeps clean hygiene points
        vScore += 14;
      } else {
        vScore += 4;
        int hygiene = 10;
        hygiene -= (pwnedPasswordsCount * 4);
        hygiene -= (reusedPasswordsCount * 2);
        hygiene -= (weakPasswordsCount * 2);
        vScore += hygiene.clamp(0, 10);
      }
    }
    vScore = vScore.clamp(0, 30);

    // ── 2. App Permissions Pillar (Max 25) ──
    int pScore = totalAuditedApps == 0 ? 15 : 25;
    pScore -= (criticalAppsCount * 8);
    pScore -= (highRiskAppsCount * 2).clamp(0, 8);
    pScore = pScore.clamp(0, 25);

    // ── 3. Wi-Fi Security Pillar (Max 20) ──
    int wScore = 20;
    if (isWifiConnected) {
      if (isWifiOpen) wScore -= 15;
      if (isWifiWep) wScore -= 12;
      if (isCaptivePortal) wScore -= 5;
      if (isDnsSuspicious) wScore -= 6;
      if (isEvilTwinDetected) wScore -= 6;
      if (isTlsAnomalyDetected) wScore -= 8;
    }
    wScore = wScore.clamp(0, 20);

    // ── 4. Phishing & Threat Awareness Pillar (Max 15) ──
    // Real signals: OpenPhish local feed (+5), active URL/SMS protection (+5),
    // and clean threat posture (+5 minus recent dangerous phishing detections).
    int phScore = 5; // Baseline on-device heuristic engine
    if (isPhishingBlocklistLoaded) phScore += 5;
    if (isSmsScannerEnabled) phScore += 3;
    if (recentPhishingThreatsCount == 0) {
      phScore += 2;
    } else {
      phScore -= (recentPhishingThreatsCount * 3).clamp(0, 8);
    }
    phScore = phScore.clamp(0, 15);

    // ── 5. System Hardening Pillar (Max 10) ──
    int hScore = 0;
    if (hasFlagSecure) hScore += 5;
    if (hasClipboardProtection) hScore += 5;
    hScore = hScore.clamp(0, 10);

    final total = (vScore + pScore + wScore + phScore + hScore).clamp(0, 100);

    final grade = switch (total) {
      >= 90 => SecurityGrade.aPlus,
      >= 78 => SecurityGrade.a,
      >= 60 => SecurityGrade.b,
      >= 40 => SecurityGrade.c,
      _ => SecurityGrade.f,
    };

    // Aggregate Actionable Issues
    final issues = <SecurityIssue>[];

    if (!isMasterPasswordSet) {
      issues.add(
        const SecurityIssue(
          title: 'Master Password Not Established',
          description: 'Set up an Argon2id-derived master key to secure your password vault.',
          severity: IssueSeverity.critical,
          actionRoute: '/vault',
          actionLabel: 'Setup Vault',
        ),
      );
    }

    if (pwnedPasswordsCount > 0) {
      issues.add(
        SecurityIssue(
          title: '$pwnedPasswordsCount Leaked Passwords Detected',
          description: 'Your saved credentials were found in known data breaches.',
          severity: IssueSeverity.critical,
          actionRoute: '/tools/breach',
          actionLabel: 'Review Leaks',
        ),
      );
    }

    if (reusedPasswordsCount > 0 || weakPasswordsCount > 0) {
      issues.add(
        SecurityIssue(
          title: 'Weak or Reused Vault Passwords',
          description: '$reusedPasswordsCount reused and $weakPasswordsCount weak password(s) found.',
          severity: IssueSeverity.high,
          actionRoute: '/tools/breach',
          actionLabel: 'Fix Passwords',
        ),
      );
    }

    if (criticalAppsCount > 0) {
      issues.add(
        SecurityIssue(
          title: '$criticalAppsCount Apps with High Risk Permissions',
          description: 'Installed apps have combinations like SMS + Contacts + Overlay.',
          severity: IssueSeverity.high,
          actionRoute: '/tools/permissions',
          actionLabel: 'Audit Apps',
        ),
      );
    }

    if (isWifiConnected && isWifiOpen) {
      issues.add(
        const SecurityIssue(
          title: 'Connected to Unencrypted Wi-Fi',
          description: 'Anyone in physical range can inspect your network traffic.',
          severity: IssueSeverity.critical,
          actionRoute: '/tools/wifi',
          actionLabel: 'Inspect Wi-Fi',
        ),
      );
    } else if (isWifiConnected &&
        (isCaptivePortal || isDnsSuspicious || isEvilTwinDetected || isTlsAnomalyDetected)) {
      issues.add(
        const SecurityIssue(
          title: 'Network Interception or DNS Warning',
          description: 'Captive portal, DNS anomaly, Evil-Twin indication, or TLS error detected.',
          severity: IssueSeverity.medium,
          actionRoute: '/tools/wifi',
          actionLabel: 'Inspect Wi-Fi',
        ),
      );
    }

    if (!isBiometricEnabled && isMasterPasswordSet) {
      issues.add(
        const SecurityIssue(
          title: 'Biometric Unlock Disabled',
          description: 'Enable opt-in fingerprint unlock in Settings for faster vault access.',
          severity: IssueSeverity.low,
          actionRoute: '/settings',
          actionLabel: 'Enable Biometrics',
        ),
      );
    }

    return SecurityScoreBreakdown(
      totalScore: total,
      grade: grade,
      vaultScore: vScore,
      permissionsScore: pScore,
      wifiScore: wScore,
      phishingScore: phScore,
      hardeningScore: hScore,
      urgentIssues: issues,
    );
  }
}
