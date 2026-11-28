// ============================================
// PhishingDetectorService — Heuristic URL & SMS Phishing Analyzer
//
// Evaluates URLs and SMS messages using multi-layer heuristic security checks:
// 1. Registrable-domain (eTLD+1) parsing + allowlist of brand-owned domains
// 2. Homoglyph normalization + Levenshtein edit-distance (<= 2) typosquatting
// 3. OpenPhish local community blocklist check (privacy-friendly, on-device)
// 4. Direct IP address hostnames & Punycode/IDN homograph deception
// 5. High-risk TLDs, URL shorteners, very long URLs (> 100 chars)
// 6. Userinfo '@' spoofing, excessive subdomains, and smishing urgency cues
// ============================================

import 'dart:math';
import '../models/phishing_analysis_result.dart';
import 'phishing_blocklist_service.dart';

class PhishingDetectorService {
  final PhishingBlocklistService? _blocklist;

  PhishingDetectorService({PhishingBlocklistService? blocklist})
      : _blocklist = blocklist ?? PhishingBlocklistService.instance;

  static const _suspiciousTlds = {
    'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'buzz',
    'fit', 'link', 'rest', 'country', 'stream', 'kim', 'surf', 'support',
  };

  static const _urlShorteners = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc',
  };

  static const _twoPartPublicSuffixes = {
    'com.pk', 'gov.pk', 'org.pk', 'edu.pk', 'net.pk',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
    'co.in', 'com.au', 'com.br', 'co.jp',
  };

  // Official brand-owned domains (prevents false positives on subdomains like
  // usercontent.googleusercontent.com or login.microsoftonline.com)
  static const Map<String, List<String>> _legitimateDomains = {
    'JazzCash': ['jazzcash.com.pk'],
    'EasyPaisa': ['easypaisa.com.pk'],
    'Meezan Bank': ['meezanbank.com'],
    'HBL': ['hbl.com'],
    'UBL': ['ubldigital.com'],
    'Bank Alfalah': ['bankalfalah.com'],
    'Nayapay': ['nayapay.com'],
    'Sadapay': ['sadapay.com'],
    'NADRA': ['nadra.gov.pk'],
    'FBR': ['fbr.gov.pk'],
    'PayPal': ['paypal.com'],
    'Google': ['google.com', 'googleusercontent.com', 'googleapis.com', 'gstatic.com'],
    'Microsoft': ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com'],
    'Apple': ['apple.com', 'icloud.com'],
    'Netflix': ['netflix.com'],
    'Binance': ['binance.com'],
  };

  static const _urgencyKeywords = [
    'urgent', 'suspended', 'blocked', 'verify immediately', 'lottery',
    'winner', 'prize', 'bisp', 'ehsaas', 'income tax refund', 'fbr notice',
    'otp', 'warning', 'unauthorized access', 'bank verification',
    'update cnic', 'account locked', 'congratulations', 'claim now',
  ];

  static final RegExp _urlRegex = RegExp(
    r'(https?:\/\/[^\s/$.?#].[^\s]*)',
    caseSensitive: false,
  );

  static final RegExp _ipv4Regex = RegExp(
    r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$',
  );

  /// Extracts the registrable domain (eTLD+1) from a hostname.
  static String extractRegistrableDomain(String host) {
    final clean = host.toLowerCase().trim();
    final parts = clean.split('.').where((p) => p.isNotEmpty).toList();
    if (parts.length <= 2) return clean;
    final lastTwo = '${parts[parts.length - 2]}.${parts.last}';
    if (_twoPartPublicSuffixes.contains(lastTwo) && parts.length >= 3) {
      return '${parts[parts.length - 3]}.$lastTwo';
    }
    return lastTwo;
  }

  /// Normalizes common homoglyphs & leetspeak substitutions for typosquatting checks
  static String normalizeHomoglyphs(String input) {
    return input
        .toLowerCase()
        .replaceAll('0', 'o')
        .replaceAll('1', 'l')
        .replaceAll('3', 'e')
        .replaceAll('5', 's')
        .replaceAll('rn', 'm')
        .replaceAll('а', 'a') // Cyrillic a
        .replaceAll('е', 'e') // Cyrillic e
        .replaceAll('о', 'o') // Cyrillic o
        .replaceAll('р', 'p') // Cyrillic r
        .replaceAll('с', 'c') // Cyrillic s
        .replaceAll('х', 'x') // Cyrillic x
        .replaceAll('і', 'i'); // Cyrillic i
  }

  /// Standard Levenshtein edit distance
  static int levenshteinDistance(String a, String b) {
    if (a == b) return 0;
    if (a.isEmpty) return b.length;
    if (b.isEmpty) return a.length;

    final prev = List<int>.generate(b.length + 1, (j) => j);
    final curr = List<int>.filled(b.length + 1, 0);

    for (int i = 1; i <= a.length; i++) {
      curr[0] = i;
      for (int j = 1; j <= b.length; j++) {
        final cost = a[i - 1] == b[j - 1] ? 0 : 1;
        curr[j] = min(
          min(curr[j - 1] + 1, prev[j] + 1),
          prev[j - 1] + cost,
        );
      }
      for (int j = 0; j <= b.length; j++) {
        prev[j] = curr[j];
      }
    }
    return prev[b.length];
  }

  static bool _isAllowlistedHost(String host) {
    for (final domains in _legitimateDomains.values) {
      for (final legit in domains) {
        if (host == legit || host.endsWith('.$legit')) return true;
      }
    }
    return false;
  }

  PhishingAnalysisResult analyze(String rawInput) {
    final input = rawInput.trim();
    if (input.isEmpty) {
      return const PhishingAnalysisResult(
        input: '',
        isUrl: false,
        extractedUrls: [],
        riskScore: 0,
        riskLevel: PhishingRiskLevel.safe,
        indicators: [],
        detectedKeywords: [],
        recommendations: ['Enter a URL or SMS message to analyze.'],
      );
    }

    final extractedUrls = <String>[];
    for (final match in _urlRegex.allMatches(input)) {
      final u = match.group(0);
      if (u != null) extractedUrls.add(u);
    }

    final isDirectUrl = input.startsWith('http://') ||
        input.startsWith('https://') ||
        (input.contains('.') && !input.contains(' ') && input.length < 250);

    final targetUrlStr = isDirectUrl
        ? (input.startsWith('http') ? input : 'http://$input')
        : (extractedUrls.isNotEmpty ? extractedUrls.first : null);

    int score = 0;
    final indicators = <ThreatIndicator>[];
    String? matchedBrand;
    final foundKeywords = <String>[];

    // Step 1: SMS urgency / social engineering check
    final lowerInput = input.toLowerCase();
    for (final kw in _urgencyKeywords) {
      if (lowerInput.contains(kw)) {
        foundKeywords.add(kw);
      }
    }

    if (foundKeywords.isNotEmpty) {
      final isHighUrgency = foundKeywords.length >= 2;
      score += isHighUrgency ? 35 : 20;
      indicators.add(
        ThreatIndicator(
          title: 'Social Engineering Urgency Cues',
          description:
              'Detected suspicious high-pressure keywords: ${foundKeywords.take(3).join(', ')}.',
          severity: isHighUrgency ? IndicatorSeverity.high : IndicatorSeverity.medium,
          isTriggered: true,
        ),
      );
    }

    // Step 2: URL Heuristic & Blocklist Analysis
    if (targetUrlStr != null) {
      Uri? uri;
      try {
        uri = Uri.parse(targetUrlStr);
      } catch (_) {}

      if (uri != null) {
        final host = uri.host.toLowerCase();
        final scheme = uri.scheme.toLowerCase();
        final registrable = extractRegistrableDomain(host);

        // Local OpenPhish Blocklist Match
        if (_blocklist != null && _blocklist.isBlacklisted(targetUrlStr)) {
          score += 75;
          indicators.add(
            const ThreatIndicator(
              title: 'OpenPhish Blocklist Match',
              description: 'URL or host matches a confirmed phishing domain in the local OpenPhish feed.',
              severity: IndicatorSeverity.critical,
              isTriggered: true,
            ),
          );
        }

        // Check 1: Insecure HTTP Protocol
        if (scheme == 'http') {
          score += 20;
          indicators.add(
            const ThreatIndicator(
              title: 'Insecure Protocol (HTTP)',
              description: 'The connection is unencrypted. Legitimate services mandate HTTPS.',
              severity: IndicatorSeverity.medium,
              isTriggered: true,
            ),
          );
        } else {
          indicators.add(
            const ThreatIndicator(
              title: 'HTTPS Encryption Present',
              description: 'URL uses SSL/TLS encryption (Note: Many modern phishing sites also use free HTTPS).',
              severity: IndicatorSeverity.info,
              isTriggered: false,
            ),
          );
        }

        // Check 2: IP Address as Hostname
        if (_ipv4Regex.hasMatch(host)) {
          score += 45;
          indicators.add(
            ThreatIndicator(
              title: 'Direct IP Address Hostname',
              description: 'URL points directly to an IP ($host) rather than a verified domain name.',
              severity: IndicatorSeverity.critical,
              isTriggered: true,
            ),
          );
        }

        // Check 3: IDN Homograph & Punycode Deception
        if (host.startsWith('xn--') || RegExp(r'[\u0400-\u04FF]').hasMatch(host)) {
          score += 40;
          indicators.add(
            const ThreatIndicator(
              title: 'IDN Homograph Deception (Punycode)',
              description: 'Domain uses Cyrillic or non-Latin lookalike characters to spoof authentic sites.',
              severity: IndicatorSeverity.critical,
              isTriggered: true,
            ),
          );
        }

        // Check 4: Userinfo '@' Spoofing
        if (uri.userInfo.isNotEmpty || targetUrlStr.contains('@')) {
          score += 50;
          indicators.add(
            const ThreatIndicator(
              title: 'Credential / Authority Spoofing (@ trick)',
              description: 'URL contains "@" symbol to trick users into misreading the real destination server.',
              severity: IndicatorSeverity.critical,
              isTriggered: true,
            ),
          );
        }

        // Check 5: URL Shortener Domain
        if (_urlShorteners.contains(registrable) || _urlShorteners.contains(host)) {
          score += 25;
          indicators.add(
            ThreatIndicator(
              title: 'URL Shortener Obfuscation ($registrable)',
              description: 'Shortened links hide the true destination server and are frequently abused in smishing.',
              severity: IndicatorSeverity.high,
              isTriggered: true,
            ),
          );
        }

        // Check 6: Very Long URL (> 100 chars)
        if (targetUrlStr.length > 100) {
          score += 15;
          indicators.add(
            ThreatIndicator(
              title: 'Excessively Long URL (${targetUrlStr.length} chars)',
              description: 'Unusually long URLs are often used to obscure suspicious subdomains or tracking tokens.',
              severity: IndicatorSeverity.medium,
              isTriggered: true,
            ),
          );
        }

        // Check 7: Suspicious Top-Level Domain (TLD)
        final hostParts = host.split('.');
        if (hostParts.length >= 2) {
          final tld = hostParts.last;
          if (_suspiciousTlds.contains(tld)) {
            score += 35;
            indicators.add(
              ThreatIndicator(
                title: 'High-Risk / Free TLD (.$tld)',
                description: 'The .$tld domain extension has a high statistical prevalence of phishing abuse.',
                severity: IndicatorSeverity.high,
                isTriggered: true,
              ),
            );
          }
        }

        // Check 8: Registrable-domain Brand Typosquatting (Levenshtein <= 2 + Homoglyphs)
        if (!_isAllowlistedHost(host) && !_ipv4Regex.hasMatch(host)) {
          final sld = registrable.split('.').first;
          final normalizedSld = normalizeHomoglyphs(sld);

          for (final entry in _legitimateDomains.entries) {
            final brand = entry.key;
            final legits = entry.value;
            final brandClean = brand.toLowerCase().replaceAll(' ', '');

            bool isImpersonation = false;
            for (final legit in legits) {
              final legitSld = legit.split('.').first.toLowerCase();
              final dist = levenshteinDistance(normalizedSld, legitSld);
              if (dist <= 2 ||
                  normalizedSld.contains(brandClean) ||
                  normalizedSld.contains(legitSld)) {
                isImpersonation = true;
                break;
              }
            }

            if (isImpersonation) {
              matchedBrand = brand;
              score += 45;
              indicators.add(
                ThreatIndicator(
                  title: 'Brand Impersonation ($brand)',
                  description:
                      'Registrable domain "$registrable" mimics $brand but does not belong to official domains (${legits.join(", ")}).',
                  severity: IndicatorSeverity.critical,
                  isTriggered: true,
                ),
              );
              break;
            }
          }
        }

        // Check 9: Excessive Subdomains (Tunneling)
        if (hostParts.length > 3 && !_ipv4Regex.hasMatch(host)) {
          score += 20;
          indicators.add(
            ThreatIndicator(
              title: 'Excessive Subdomain Depth',
              description: 'Domain contains ${hostParts.length - 2} subdomain levels, typical in phishing hiding tactics.',
              severity: IndicatorSeverity.medium,
              isTriggered: true,
            ),
          );
        }

        // Check 10: Excessive Hyphens in domain
        final hyphenCount = '-'.allMatches(host).length;
        if (hyphenCount >= 2) {
          score += 15;
          indicators.add(
            ThreatIndicator(
              title: 'Excessive Domain Hyphens',
              description: 'Domain contains multiple hyphens ($hyphenCount) to construct convincing fake names.',
              severity: IndicatorSeverity.medium,
              isTriggered: true,
            ),
          );
        }

        // Check 11: Suspicious query redirect parameters
        final q = uri.query.toLowerCase();
        if (q.contains('redirect=') || q.contains('url=') || q.contains('return=')) {
          score += 15;
          indicators.add(
            const ThreatIndicator(
              title: 'Open Redirect Query Parameter',
              description: 'URL contains redirect parameters that may bounce user to an untrusted landing page.',
              severity: IndicatorSeverity.low,
              isTriggered: true,
            ),
          );
        }
      }
    } else if (foundKeywords.isNotEmpty) {
      score += 20;
      indicators.add(
        const ThreatIndicator(
          title: 'Suspicious Urgent Demands',
          description: 'Message creates artificial urgency without a verifiable digital signature.',
          severity: IndicatorSeverity.medium,
          isTriggered: true,
        ),
      );
    }

    score = score.clamp(0, 100);

    final riskLevel = whenScore(score);
    final recommendations = _generateRecommendations(riskLevel, matchedBrand, isDirectUrl);

    return PhishingAnalysisResult(
      input: input,
      isUrl: isDirectUrl || targetUrlStr != null,
      extractedUrls: extractedUrls,
      riskScore: score,
      riskLevel: riskLevel,
      indicators: indicators,
      detectedKeywords: foundKeywords,
      impersonatedBrand: matchedBrand,
      recommendations: recommendations,
    );
  }

  PhishingRiskLevel whenScore(int score) {
    if (score >= 65) return PhishingRiskLevel.dangerous;
    if (score >= 30) return PhishingRiskLevel.suspicious;
    return PhishingRiskLevel.safe;
  }

  List<String> _generateRecommendations(
      PhishingRiskLevel level, String? brand, bool isUrl) {
    if (level == PhishingRiskLevel.dangerous) {
      final list = <String>[
        'DO NOT click this link or enter passwords, CNIC numbers, or PINs.',
      ];
      if (brand != null) {
        list.add('This is NOT an authorized $brand portal. Access $brand only through their official mobile app or verified website.');
      }
      list.add('Block and report the sender number or email immediately.');
      return list;
    } else if (level == PhishingRiskLevel.suspicious) {
      return [
        'Exercise caution. Verify the domain carefully before providing any personal credentials.',
        'If claiming to be your bank or service provider, contact them via their official helpline directly.',
      ];
    } else {
      return [
        'No known phishing heuristics triggered.',
        'Always ensure the lock icon (SSL/TLS) is active when entering sensitive information.',
      ];
    }
  }
}
