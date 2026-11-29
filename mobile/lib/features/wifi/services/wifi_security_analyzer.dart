// ============================================
// WifiSecurityAnalyzer — Pure-Dart Defensive Wi-Fi Analysis Helpers
//
// Provides testable, zero-platform-dependency logic for:
// - Trusted network pinning (TOFU) & extra mesh BSSIDs
// - Security downgrade detection (e.g. WPA2 -> Open)
// - Suspicious SSID brand-imitation (homoglyph + Levenshtein)
// - DNS integrity comparison with CDN geo-variance tolerance
// - Transparent Network Trust Score (0-100) & plain advice
//
// All findings are explicitly framed as INDICATIONS, NOT PROOF.
// ============================================

import 'dart:math';

class PinCheckResult {
  final bool isPinned;
  final bool unknownBssidDetected;
  final bool weakerSecurityDetected;
  final String? warning;

  const PinCheckResult({
    required this.isPinned,
    this.unknownBssidDetected = false,
    this.weakerSecurityDetected = false,
    this.warning,
  });
}

class DowngradeResult {
  final bool downgraded;
  final String? warning;

  const DowngradeResult({required this.downgraded, this.warning});
}

class DnsIntegrityResult {
  final bool checked;
  final bool mismatchDetected;
  final String summary;

  const DnsIntegrityResult({
    required this.checked,
    required this.mismatchDetected,
    required this.summary,
  });
}

class SuspiciousSsidMatch {
  final String ssid;
  final String imitatedBrand;
  final String reason;

  const SuspiciousSsidMatch({
    required this.ssid,
    required this.imitatedBrand,
    required this.reason,
  });
}

class WifiTrustScoreResult {
  final int trustScore; // 0 (worst) to 100 (best)
  final String advice;
  final List<String> factors;

  const WifiTrustScoreResult({
    required this.trustScore,
    required this.advice,
    required this.factors,
  });
}

class WifiSecurityAnalyzer {
  WifiSecurityAnalyzer._();

  /// Security strength rank (higher is stronger).
  /// Unknown returns -1 so it does not trigger false downgrade alerts when throttled.
  static int securityRank(String security) {
    final s = security.toUpperCase();
    if (s.contains('UNKNOWN') || s.contains('NONE') || s.isEmpty) return -1;
    if (s.contains('WPA3') || s.contains('SAE')) return 4;
    if (s.contains('WPA2')) return 3;
    if (s.contains('WPA')) return 2; // WPA-TKIP
    if (s.contains('WEP')) return 1;
    if (s.contains('OPEN')) return 0;
    return -1;
  }

  /// Detects if a network's security dropped compared to the last-seen level.
  static DowngradeResult detectSecurityDowngrade({
    required String? previousSecurity,
    required String currentSecurity,
  }) {
    if (previousSecurity == null || previousSecurity.isEmpty) {
      return const DowngradeResult(downgraded: false);
    }
    final prevRank = securityRank(previousSecurity);
    final currRank = securityRank(currentSecurity);
    if (prevRank < 0 || currRank < 0) {
      return const DowngradeResult(downgraded: false);
    }
    if (currRank < prevRank) {
      return DowngradeResult(
        downgraded: true,
        warning:
            'Possible Evil-Twin / downgrade indication (not proof): security dropped from $previousSecurity to $currentSecurity.',
      );
    }
    return const DowngradeResult(downgraded: false);
  }

  /// Checks a TOFU-pinned network against its known BSSID set and pinned minimum security.
  static PinCheckResult checkTrustedPin({
    required List<String> pinnedBssids,
    required String? pinnedMinSecurity,
    required String currentBssid,
    required String currentSecurity,
  }) {
    if (pinnedBssids.isEmpty) {
      return const PinCheckResult(isPinned: false);
    }
    final normalizedCurrent = currentBssid.toUpperCase().trim();
    final normalizedPinned = pinnedBssids.map((b) => b.toUpperCase().trim()).toSet();

    final unknownBssid = normalizedCurrent.isNotEmpty &&
        normalizedCurrent != '00:00:00:00:00:00' &&
        !normalizedPinned.contains(normalizedCurrent);

    final downgrade = detectSecurityDowngrade(
      previousSecurity: pinnedMinSecurity,
      currentSecurity: currentSecurity,
    );

    if (unknownBssid || downgrade.downgraded) {
      final parts = <String>[];
      if (unknownBssid) {
        parts.add(
          'Connected BSSID ($normalizedCurrent) is not in your pinned list for this network.',
        );
      }
      if (downgrade.downgraded && downgrade.warning != null) {
        parts.add(downgrade.warning!);
      }
      return PinCheckResult(
        isPinned: true,
        unknownBssidDetected: unknownBssid,
        weakerSecurityDetected: downgrade.downgraded,
        warning:
            'Possible Evil-Twin indication (not proof): ${parts.join(' ')} If this is a new mesh extender, you can add this BSSID.',
      );
    }

    return const PinCheckResult(isPinned: true);
  }

  /// Evaluates DNS integrity comparing system resolver IPs vs DoH IPs.
  ///
  /// WHY tolerance: Large CDNs return different edge IPs per resolver/POP.
  /// We only flag a mismatch if:
  /// 1. The system resolver returns a private/loopback IP for a public canary domain, OR
  /// 2. `strictCanary` is true and there is zero IP overlap, OR
  /// 3. There is zero exact IP overlap AND zero `/16` subnet overlap between system and DoH answers.
  static DnsIntegrityResult evaluateDnsIntegrity({
    required List<String> systemIps,
    required List<String> dohIps,
    bool strictCanary = false,
  }) {
    if (systemIps.isEmpty || dohIps.isEmpty) {
      return const DnsIntegrityResult(
        checked: false,
        mismatchDetected: false,
        summary: 'DNS integrity check unavailable (offline or resolver timeout).',
      );
    }

    bool isPrivateIp(String ip) {
      return ip.startsWith('10.') ||
          ip.startsWith('192.168.') ||
          ip.startsWith('127.') ||
          RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(ip);
    }

    if (systemIps.any(isPrivateIp) && !dohIps.any(isPrivateIp)) {
      return DnsIntegrityResult(
        checked: true,
        mismatchDetected: true,
        summary:
            'DNS anomaly indication (not proof): system resolver returned private IP (${systemIps.join(', ')}) for public canary.',
      );
    }

    final sysSet = systemIps.toSet();
    final dohSet = dohIps.toSet();
    if (sysSet.intersection(dohSet).isNotEmpty) {
      return const DnsIntegrityResult(
        checked: true,
        mismatchDetected: false,
        summary: 'System DNS matches DNS-over-HTTPS.',
      );
    }

    if (strictCanary) {
      return DnsIntegrityResult(
        checked: true,
        mismatchDetected: true,
        summary:
            'DNS mismatch indication (not proof): system=${systemIps.join(', ')} vs DoH=${dohIps.join(', ')}.',
      );
    }

    String? prefix16(String ip) {
      final parts = ip.split('.');
      return parts.length == 4 ? '${parts[0]}.${parts[1]}' : null;
    }

    final sysPrefixes = systemIps.map(prefix16).whereType<String>().toSet();
    final dohPrefixes = dohIps.map(prefix16).whereType<String>().toSet();
    if (sysPrefixes.intersection(dohPrefixes).isNotEmpty) {
      return const DnsIntegrityResult(
        checked: true,
        mismatchDetected: false,
        summary: 'System DNS is within the same /16 CDN range as DoH (normal geo-variance).',
      );
    }

    return DnsIntegrityResult(
      checked: true,
      mismatchDetected: true,
      summary:
          'Possible DNS divergence indication (not proof): system=${systemIps.join(', ')} vs DoH=${dohIps.join(', ')}. May reflect CDN routing or interception.',
    );
  }

  /// Normalizes common homoglyphs for SSID impersonation checks.
  static String normalizeSsid(String input) {
    return input
        .toLowerCase()
        .replaceAll('0', 'o')
        .replaceAll('1', 'l')
        .replaceAll('3', 'e')
        .replaceAll('4', 'a')
        .replaceAll('5', 's')
        .replaceAll('7', 't')
        .replaceAll('@', 'a')
        .replaceAll(RegExp(r'[^a-z0-9]'), '');
  }

  static int levenshtein(String a, String b) {
    if (a == b) return 0;
    if (a.isEmpty) return b.length;
    if (b.isEmpty) return a.length;

    final dp = List.generate(a.length + 1, (_) => List.filled(b.length + 1, 0));
    for (var i = 0; i <= a.length; i++) {
      dp[i][0] = i;
    }
    for (var j = 0; j <= b.length; j++) {
      dp[0][j] = j;
    }
    for (var i = 1; i <= a.length; i++) {
      for (var j = 1; j <= b.length; j++) {
        final cost = a[i - 1] == b[j - 1] ? 0 : 1;
        dp[i][j] = min(
          min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
          dp[i - 1][j - 1] + cost,
        );
      }
    }
    return dp[a.length][b.length];
  }

  /// Flags nearby SSIDs that look like typosquatted/homoglyph imitations of
  /// well-known ISPs, banks, or public venues. Exact matches are not flagged as typos.
  static SuspiciousSsidMatch? detectSuspiciousSsid(
    String ssid,
    List<String> knownBrands,
  ) {
    final cleanSsid = ssid.trim();
    if (cleanSsid.isEmpty || cleanSsid == 'Hidden Network') return null;
    final normSsid = normalizeSsid(cleanSsid);
    if (normSsid.length < 4) return null;

    for (final brand in knownBrands) {
      if (cleanSsid.toLowerCase() == brand.toLowerCase()) continue;
      final normBrand = normalizeSsid(brand);
      if (normBrand.length < 4) continue;

      final maxDist = normBrand.length <= 5 ? 1 : 2;
      final dist = levenshtein(normSsid, normBrand);
      if (dist > 0 && dist <= maxDist) {
        return SuspiciousSsidMatch(
          ssid: cleanSsid,
          imitatedBrand: brand,
          reason:
              'Suspicious SSID indication (not proof): "$cleanSsid" closely resembles "$brand" (edit distance $dist).',
        );
      }
      // Homoglyph-identical but different raw spelling (e.g. "PTCL-8B" vs "PTCL-BB")
      if (dist == 0 && cleanSsid.toLowerCase() != brand.toLowerCase()) {
        return SuspiciousSsidMatch(
          ssid: cleanSsid,
          imitatedBrand: brand,
          reason:
              'Suspicious SSID indication (not proof): "$cleanSsid" uses lookalike characters resembling "$brand".',
        );
      }
    }
    return null;
  }

  /// Combines active Wi-Fi + privacy posture + integrity checks into a transparent
  /// 0-100 Trust Score (100 = strongest) and plain-language advice.
  static WifiTrustScoreResult computeTrustScore({
    required String securityType,
    required bool isOpen,
    required bool hasWps,
    required bool isCaptivePortal,
    required bool evilTwinDetected,
    required bool pinMismatch,
    required bool securityDowngraded,
    required bool gatewayOrDnsChanged,
    required bool dnsMismatch,
    required bool tlsAnomaly,
    required bool httpsCanaryFailed,
    required bool vpnActive,
    required bool privateDnsActive,
  }) {
    var score = 100;
    final factors = <String>[];

    final secUpper = securityType.toUpperCase();
    if (isOpen || secUpper.contains('OPEN')) {
      score -= 45;
      factors.add('Unencrypted Open Wi-Fi (-45)');
    } else if (secUpper.contains('WEP')) {
      score -= 40;
      factors.add('Obsolete WEP encryption (-40)');
    } else if (secUpper.contains('TKIP')) {
      score -= 20;
      factors.add('Deprecated WPA-TKIP cipher (-20)');
    } else if (secUpper.contains('UNKNOWN')) {
      score -= 10;
      factors.add('Encryption unverified due to scan throttling (-10)');
    }

    if (hasWps) {
      score -= 10;
      factors.add('WPS enabled (-10)');
    }
    if (isCaptivePortal) {
      score -= 15;
      factors.add('Captive portal active (-15)');
    }
    if (evilTwinDetected) {
      score -= 25;
      factors.add('Possible Evil-Twin AP conflict (-25)');
    }
    if (pinMismatch) {
      score -= 25;
      factors.add('Pinned network BSSID/security mismatch (-25)');
    }
    if (securityDowngraded) {
      score -= 20;
      factors.add('Security downgraded vs last visit (-20)');
    }
    if (gatewayOrDnsChanged) {
      score -= 15;
      factors.add('Gateway or DNS changed vs last visit (-15)');
    }
    if (dnsMismatch) {
      score -= 15;
      factors.add('DNS-over-HTTPS divergence (-15)');
    }
    if (tlsAnomaly) {
      score -= 30;
      factors.add('TLS certificate verification anomaly (-30)');
    }
    if (httpsCanaryFailed) {
      score -= 20;
      factors.add('HTTPS canary integrity check failed (-20)');
    }

    // Defensive posture bonuses (capped so they cannot make an Evil-Twin "Safe")
    if (vpnActive) {
      score += 10;
      factors.add('Active VPN tunnel (+10)');
    }
    if (privateDnsActive) {
      score += 5;
      factors.add('Private DNS (DoT) enabled (+5)');
    }

    score = score.clamp(0, 100);

    final String advice;
    if (score >= 80) {
      advice = 'Good hygiene: OK for banking, logins, and general browsing.';
    } else if (score >= 50) {
      advice = 'Caution: OK for casual browsing; avoid sensitive banking/logins unless using a trusted VPN.';
    } else {
      advice = 'High risk: Avoid banking and password logins on this network. Enable a VPN & Private DNS or switch to mobile data.';
    }

    return WifiTrustScoreResult(
      trustScore: score,
      advice: advice,
      factors: factors,
    );
  }
}
