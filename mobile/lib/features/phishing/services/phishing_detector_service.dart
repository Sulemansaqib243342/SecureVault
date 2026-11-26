// ============================================
// PhishingDetectorService — Heuristic URL & SMS Phishing Analyzer
//
// Evaluates URLs and SMS messages using multi-layer heuristic security checks:
// 1. IP address hostnames
// 2. Punycode & IDN homograph character deception
// 3. Brand typosquatting (JazzCash, EasyPaisa, Meezan Bank, HBL, PayPal, etc.)
// 4. Free / High-risk TLD analysis (.xyz, .top, .tk, etc.)
// 5. Userinfo @ trick and excessive subdomain depth
// 6. Smishing urgent keyword & social engineering extraction
// ============================================

import '../models/phishing_analysis_result.dart';

class PhishingDetectorService {
  // Common high-risk or free TLDs heavily leveraged in phishing campaigns
  static const _suspiciousTlds = {
    'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'buzz',
    'fit', 'link', 'rest', 'country', 'stream', 'kim', 'surf', 'support',
  };

  // Monitored target brands for typosquatting / impersonation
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
    'Google': ['google.com'],
    'Microsoft': ['microsoft.com', 'live.com'],
    'Apple': ['apple.com'],
    'Netflix': ['netflix.com'],
    'Binance': ['binance.com'],
  };

  // Urgent social engineering phrases commonly found in malicious SMS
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

    // Step 1: Detect whether input is a direct URL or text containing URLs
    final extractedUrls = <String>[];
    for (final match in _urlRegex.allMatches(input)) {
      final u = match.group(0);
      if (u != null) extractedUrls.add(u);
    }

    final isDirectUrl = input.startsWith('http://') ||
        input.startsWith('https://') ||
        (input.contains('.') && !input.contains(' ') && input.length < 200);

    final targetUrlStr = isDirectUrl
        ? (input.startsWith('http') ? input : 'http://$input')
        : (extractedUrls.isNotEmpty ? extractedUrls.first : null);

    int score = 0;
    final indicators = <ThreatIndicator>[];
    String? matchedBrand;
    final foundKeywords = <String>[];

    // Step 2: Check SMS text for social engineering / urgency cues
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

    // Step 3: Analyze Target URL (if present)
    if (targetUrlStr != null) {
      Uri? uri;
      try {
        uri = Uri.parse(targetUrlStr);
      } catch (_) {}

      if (uri != null) {
        final host = uri.host.toLowerCase();
        final scheme = uri.scheme.toLowerCase();

        // Check 1: Insecure HTTP Protocol
        final isHttp = scheme == 'http';
        if (isHttp) {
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

        // Check 5: Suspicious Top-Level Domain (TLD)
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

        // Check 6: Brand Typosquatting / Impersonation
        for (final entry in _legitimateDomains.entries) {
          final brand = entry.key;
          final legits = entry.value;
          final brandClean = brand.toLowerCase().replaceAll(' ', '');

          // Check if brand name appears in host
          if (host.contains(brandClean)) {
            // Is it on the legitimate domain?
            final isAuthentic = legits.any((legit) => host == legit || host.endsWith('.$legit'));
            if (!isAuthentic) {
              matchedBrand = brand;
              score += 45;
              indicators.add(
                ThreatIndicator(
                  title: 'Brand Impersonation ($brand)',
                  description: 'Domain "$host" mimics $brand but does not belong to official domains (${legits.join(", ")}).',
                  severity: IndicatorSeverity.critical,
                  isTriggered: true,
                ),
              );
              break;
            }
          }
        }

        // Check 7: Excessive Subdomains (Tunneling)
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

        // Check 8: Excessive Hyphens in domain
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

        // Check 9: Suspicious query redirect parameters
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
      // SMS with no URL but urgent demands (e.g. call back, send OTP)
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
