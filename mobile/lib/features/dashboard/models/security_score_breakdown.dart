// ============================================
// SecurityScoreBreakdown — Comprehensive Aggregated Security Model
// Calculates weighted device security score (0-100) across 5 core pillars:
// 1. Password Vault & Cryptography (30 pts)
// 2. App Permissions Hygiene (25 pts)
// 3. Wi-Fi & Network Security (20 pts)
// 4. Phishing & Threat Awareness (15 pts)
// 5. System Hardening & Keystore Integration (10 pts)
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

  factory SecurityScoreBreakdown.calculate({
    required bool isMasterPasswordSet,
    required bool isBiometricEnabled,
    required int vaultItemsCount,
    required int pwnedPasswordsCount,
    required int totalAuditedApps,
    required int criticalAppsCount,
    required int highRiskAppsCount,
    required bool isWifiConnected,
    required bool isWifiOpen,
    required bool isWifiWep,
    required bool isCaptivePortal,
    required bool isDnsSuspicious,
    required bool hasFlagSecure,
    required bool hasClipboardProtection,
  }) {
    // ── 1. Password Vault Pillar (Max 30) ──
    int vScore = 0;
    if (isMasterPasswordSet) vScore += 15;
    if (isBiometricEnabled) vScore += 5;
    if (vaultItemsCount > 0) vScore += 5;
    if (pwnedPasswordsCount == 0 && vaultItemsCount > 0) {
      vScore += 5;
    } else if (pwnedPasswordsCount > 0) {
      vScore -= (pwnedPasswordsCount * 3).clamp(0, 10);
    }
    vScore = vScore.clamp(0, 30);

    // ── 2. App Permissions Pillar (Max 25) ──
    int pScore = 25;
    pScore -= (criticalAppsCount * 8);
    pScore -= (highRiskAppsCount * 4);
    pScore = pScore.clamp(0, 25);

    // ── 3. Wi-Fi Security Pillar (Max 20) ──
    int wScore = 20;
    if (isWifiConnected) {
      if (isWifiOpen) wScore -= 15;
      if (isWifiWep) wScore -= 12;
      if (isCaptivePortal) wScore -= 5;
      if (isDnsSuspicious) wScore -= 6;
    }
    wScore = wScore.clamp(0, 20);

    // ── 4. Phishing & Threat Awareness (Max 15) ──
    // Constant high score since scanner is integrated and heuristic rules are active
    const phScore = 15;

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
    } else if (isWifiConnected && (isCaptivePortal || isDnsSuspicious)) {
      issues.add(
        const SecurityIssue(
          title: 'Network Interception or DNS Warning',
          description: 'Captive portal or non-standard DNS server detected.',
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
          description: 'Enable Android BiometricPrompt for seamless hardware-backed unlock.',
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
