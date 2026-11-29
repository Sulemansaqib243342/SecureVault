// ============================================
// PhishingDetectorService — Multi-Layer URL & SMS Phishing Analyzer
//
// Evaluates URLs and SMS messages using:
// 1. Registrable-domain (eTLD+1) parsing + brand-owned domain allowlist
// 2. Length-aware Levenshtein typosquatting (<=1 for SLD<=5, <=2 for longer)
//    with token-boundary checks (prevents `bbc.com`->HBL, `pineapple`->Apple)
// 3. OpenPhish local community blocklist check (privacy-friendly)
// 4. SMS-specific features (OTP/PIN/CNIC solicitation, call/WhatsApp lures,
//    prize/BISP grants, PTA/FBR/NADRA/bank impersonation, payment requests)
// 5. Roman Urdu & Urdu pattern matching loaded from smishing_patterns.json
// 6. 4-state verdict: Dangerous / Suspicious / Low risk / Unknown (never bare "Safe")
// ============================================

import 'dart:convert';
import 'dart:math';
import 'package:flutter/services.dart';
import '../models/phishing_analysis_result.dart';
import 'phishing_blocklist_service.dart';

class PhishingDetectorService {
  final PhishingBlocklistService? _blocklist;
  Map<String, dynamic>? _patterns;

  PhishingDetectorService({
    PhishingBlocklistService? blocklist,
    Map<String, dynamic>? patterns,
  })  : _blocklist = blocklist ?? PhishingBlocklistService.instance {
    _patterns = patterns;
  }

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

  static const Map<String, dynamic> _defaultPatterns = {
    'otp_pin_cnic_solicitation': [
      'otp', 'pin', 'mpin', 'cvv', 'cnic', 'password', 'verification code',
      'code bhejein', 'otp bhejein', 'otp batayein', 'pin batayein',
      'apna cnic', 'cnic number', 'tasdeeqi code', 'تصدیقی کوڈ', 'پن کوڈ', 'شناختی کارڈ',
    ],
    'call_whatsapp_lure': [
      'call this number', 'whatsapp', 'rabta karein', 'call karein',
      'is number par', 'helpline par call', 'رابطہ کریں', 'کال کریں',
    ],
    'prize_grant_lure': [
      'bisp', 'ehsaas', 'benazir', '25000', '25,000', 'jeeto', 'inaam',
      'prize', 'lottery', 'winner', 'congratulations', 'mubarak',
      'easyload', 'free balance', 'claim now', 'مبارک', 'انعام', 'احساس',
    ],
    'authority_bank_impersonation': [
      'pta', 'fbr', 'nadra', 'sim block', 'sim band', 'account block',
      'account band', 'account suspended', 'biometric verify', 'tasdeeq',
      'verify immediately', 'unauthorized access', 'account locked',
      'fbr notice', 'income tax refund', 'اکاؤنٹ بند', 'سم بند',
    ],
    'payment_transfer_lure': [
      'send money', 'ibft', 'raast', 'bhejein', 'jama karwayein',
      'processing fee', 'fee jama', 'رقم بھیجیں',
    ],
    'roman_urdu_variants': {
      'karain': 'karein',
      'karen': 'karein',
      'bhejen': 'bhejein',
      'bhejo': 'bhejein',
      'batain': 'batayein',
      'mubarik': 'mubarak',
      'tasdiq': 'tasdeeq',
      'karwain': 'karwayein',
      'krwain': 'karwayein',
    },
  };

  static final RegExp _urlRegex = RegExp(
    r'(https?:\/\/[^\s/$.?#].[^\s]*)',
    caseSensitive: false,
  );
  static final RegExp _ipv4Regex = RegExp(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$');
  static final RegExp _pkPhoneRegex = RegExp(r'(?:\+92|0)3[0-9]{2}[-\s]?[0-9]{7}');

  Future<void> loadPatterns() async {
    if (_patterns != null) return;
    try {
      final raw = await rootBundle.loadString('assets/config/smishing_patterns.json');
      _patterns = jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      _patterns = _defaultPatterns;
    }
  }

  Map<String, dynamic> get _activePatterns => _patterns ?? _defaultPatterns;

  String _normalizeText(String raw) {
    var lower = raw.toLowerCase();
    final variants = (_activePatterns['roman_urdu_variants'] as Map<String, dynamic>?) ?? {};
    for (final entry in variants.entries) {
      lower = lower.replaceAll(RegExp('\\b${RegExp.escape(entry.key)}\\b'), entry.value.toString());
    }
    return lower;
  }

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

  static String normalizeHomoglyphs(String input) {
    return input
        .toLowerCase()
        .replaceAll('0', 'o')
        .replaceAll('1', 'l')
        .replaceAll('3', 'e')
        .replaceAll('5', 's')
        .replaceAll('rn', 'm')
        .replaceAll('а', 'a')
        .replaceAll('е', 'e')
        .replaceAll('о', 'o')
        .replaceAll('р', 'p')
        .replaceAll('с', 'c')
        .replaceAll('х', 'x')
        .replaceAll('і', 'i');
  }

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
        curr[j] = min(min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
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

  /// Checks whether [token] appears as a standalone token in hyphen/dot-split SLD
  /// (prevents `pineapple` from matching `apple`, and `hbl` from matching `bbc`).
  static bool _matchesBrandToken(String normalizedSld, String brandSld) {
    final tokens = normalizedSld.split(RegExp(r'[-_.]')).where((t) => t.isNotEmpty).toList();
    if (tokens.contains(brandSld)) return true;
    final maxDist = brandSld.length <= 5 ? 1 : 2;
    if ((normalizedSld.length - brandSld.length).abs() <= maxDist) {
      return levenshteinDistance(normalizedSld, brandSld) <= maxDist;
    }
    for (final tok in tokens) {
      if ((tok.length - brandSld.length).abs() <= maxDist &&
          levenshteinDistance(tok, brandSld) <= maxDist) {
        return true;
      }
    }
    return false;
  }

  PhishingAnalysisResult analyze(String rawInput, {String? senderId}) {
    final input = rawInput.trim();
    if (input.isEmpty) {
      return const PhishingAnalysisResult(
        input: '',
        isUrl: false,
        extractedUrls: [],
        riskScore: 0,
        confidence: 0.0,
        riskLevel: PhishingRiskLevel.unknown,
        indicators: [],
        detectedKeywords: [],
        whyReasons: ['No input provided to analyze.'],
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
    final whyReasons = <String>[];

    // Step 1: Normalized SMS & Roman Urdu / Urdu feature extraction
    final normalizedText = _normalizeText(input);
    final pat = _activePatterns;

    int categoriesHit = 0;
    void checkCategory(String key, String title, int pts, IndicatorSeverity sev) {
      final list = ((pat[key] as List<dynamic>?) ?? []).map((e) => e.toString().toLowerCase());
      final matched = <String>[];
      for (final phrase in list) {
        if (phrase.length <= 4 && RegExp(r'^[a-z0-9]+$').hasMatch(phrase)) {
          if (RegExp('\\b${RegExp.escape(phrase)}\\b').hasMatch(normalizedText)) {
            matched.add(phrase);
          }
        } else if (normalizedText.contains(phrase)) {
          matched.add(phrase);
        }
      }
      if (matched.isNotEmpty) {
        categoriesHit++;
        foundKeywords.addAll(matched);
        score += pts;
        final desc = 'Matched $title cues: ${matched.take(3).join(", ")}.';
        whyReasons.add(desc);
        indicators.add(ThreatIndicator(
          title: title,
          description: desc,
          severity: sev,
          isTriggered: true,
        ));
      }
    }

    checkCategory('otp_pin_cnic_solicitation', 'OTP / PIN / CNIC Solicitation', 35, IndicatorSeverity.critical);
    checkCategory('authority_bank_impersonation', 'Account / Authority Impersonation', 25, IndicatorSeverity.high);
    checkCategory('prize_grant_lure', 'Prize / Cash-Grant Lure', 25, IndicatorSeverity.high);
    checkCategory('call_whatsapp_lure', 'Call / WhatsApp Action Lure', 15, IndicatorSeverity.medium);
    checkCategory('payment_transfer_lure', 'Payment / Fee Transfer Request', 25, IndicatorSeverity.high);

    if (_pkPhoneRegex.hasMatch(input) && categoriesHit >= 1) {
      score += 15;
      const desc = 'Contains mobile number callback alongside urgent/scam cues.';
      whyReasons.add(desc);
      indicators.add(const ThreatIndicator(
        title: 'Mobile Number Callback Lure',
        description: desc,
        severity: IndicatorSeverity.medium,
        isTriggered: true,
      ));
    }

    if (senderId != null && senderId.trim().isNotEmpty) {
      final isNumericSender = RegExp(r'^\+?[0-9]{7,15}$').hasMatch(senderId.trim());
      if (isNumericSender && categoriesHit >= 1) {
        score += 15;
        const desc = 'Hint: Sent from a personal numeric phone number rather than an alphanumeric brand ID.';
        whyReasons.add(desc);
        indicators.add(const ThreatIndicator(
          title: 'Numeric Sender ID (Hint Only)',
          description: desc,
          severity: IndicatorSeverity.medium,
          isTriggered: true,
        ));
      }
    }

    // Step 2: URL Heuristic & OpenPhish Blocklist Analysis
    if (targetUrlStr != null) {
      final uri = Uri.tryParse(targetUrlStr);
      if (uri != null) {
        final host = uri.host.toLowerCase();
        final scheme = uri.scheme.toLowerCase();
        final registrable = extractRegistrableDomain(host);

        if (_blocklist != null && _blocklist.isBlacklisted(targetUrlStr)) {
          score += 75;
          const desc = 'URL or host matches a confirmed phishing domain in the local OpenPhish feed.';
          whyReasons.add(desc);
          indicators.add(const ThreatIndicator(
            title: 'OpenPhish Blocklist Match',
            description: desc,
            severity: IndicatorSeverity.critical,
            isTriggered: true,
          ));
        }

        if (scheme == 'http') {
          score += 20;
          const desc = 'Connection uses unencrypted HTTP instead of HTTPS.';
          whyReasons.add(desc);
          indicators.add(const ThreatIndicator(
            title: 'Insecure Protocol (HTTP)',
            description: desc,
            severity: IndicatorSeverity.medium,
            isTriggered: true,
          ));
        } else {
          indicators.add(const ThreatIndicator(
            title: 'HTTPS Encryption Present',
            description: 'Uses TLS encryption (note: phishing sites can also use free HTTPS).',
            severity: IndicatorSeverity.info,
            isTriggered: false,
          ));
        }

        if (_ipv4Regex.hasMatch(host)) {
          score += 45;
          final desc = 'URL points directly to an IP ($host) rather than a verified domain.';
          whyReasons.add(desc);
          indicators.add(ThreatIndicator(
            title: 'Direct IP Address Hostname',
            description: desc,
            severity: IndicatorSeverity.critical,
            isTriggered: true,
          ));
        }

        if (host.startsWith('xn--') || RegExp(r'[\u0400-\u04FF]').hasMatch(host)) {
          score += 40;
          const desc = 'Domain uses Punycode or non-Latin lookalike characters.';
          whyReasons.add(desc);
          indicators.add(const ThreatIndicator(
            title: 'IDN Homograph Deception (Punycode)',
            description: desc,
            severity: IndicatorSeverity.critical,
            isTriggered: true,
          ));
        }

        if (uri.userInfo.isNotEmpty || targetUrlStr.contains('@')) {
          score += 50;
          const desc = 'URL contains "@" to disguise the true destination host.';
          whyReasons.add(desc);
          indicators.add(const ThreatIndicator(
            title: 'Credential / Authority Spoofing (@ trick)',
            description: desc,
            severity: IndicatorSeverity.critical,
            isTriggered: true,
          ));
        }

        if (_urlShorteners.contains(registrable) || _urlShorteners.contains(host)) {
          score += 25;
          final desc = 'URL shortener ($registrable) hides the final destination.';
          whyReasons.add(desc);
          indicators.add(ThreatIndicator(
            title: 'URL Shortener Obfuscation ($registrable)',
            description: desc,
            severity: IndicatorSeverity.high,
            isTriggered: true,
          ));
        }

        if (targetUrlStr.length > 100) {
          score += 15;
          final desc = 'Unusually long URL (${targetUrlStr.length} chars).';
          whyReasons.add(desc);
          indicators.add(ThreatIndicator(
            title: 'Excessively Long URL (${targetUrlStr.length} chars)',
            description: desc,
            severity: IndicatorSeverity.medium,
            isTriggered: true,
          ));
        }

        final hostParts = host.split('.');
        if (hostParts.length >= 2) {
          final tld = hostParts.last;
          if (_suspiciousTlds.contains(tld)) {
            score += 35;
            final desc = 'Uses high-abuse TLD (.$tld).';
            whyReasons.add(desc);
            indicators.add(ThreatIndicator(
              title: 'High-Risk / Free TLD (.$tld)',
              description: desc,
              severity: IndicatorSeverity.high,
              isTriggered: true,
            ));
          }
        }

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
              if (_matchesBrandToken(normalizedSld, legitSld) ||
                  _matchesBrandToken(normalizedSld, brandClean)) {
                isImpersonation = true;
                break;
              }
            }

            if (isImpersonation) {
              matchedBrand = brand;
              score += 45;
              final desc = 'Registrable domain "$registrable" mimics $brand (official: ${legits.join(", ")}).';
              whyReasons.add(desc);
              indicators.add(ThreatIndicator(
                title: 'Brand Impersonation ($brand)',
                description: desc,
                severity: IndicatorSeverity.critical,
                isTriggered: true,
              ));
              break;
            }
          }
        }

        if (hostParts.length > 3 && !_ipv4Regex.hasMatch(host)) {
          score += 20;
          final desc = 'Domain has ${hostParts.length - 2} subdomain levels.';
          whyReasons.add(desc);
          indicators.add(ThreatIndicator(
            title: 'Excessive Subdomain Depth',
            description: desc,
            severity: IndicatorSeverity.medium,
            isTriggered: true,
          ));
        }

        final hyphenCount = '-'.allMatches(host).length;
        if (hyphenCount >= 2) {
          score += 15;
          final desc = 'Domain contains $hyphenCount hyphens.';
          whyReasons.add(desc);
          indicators.add(ThreatIndicator(
            title: 'Excessive Domain Hyphens',
            description: desc,
            severity: IndicatorSeverity.medium,
            isTriggered: true,
          ));
        }

        final q = uri.query.toLowerCase();
        if (q.contains('redirect=') || q.contains('url=') || q.contains('return=')) {
          score += 15;
          const desc = 'Contains open-redirect query parameter.';
          whyReasons.add(desc);
          indicators.add(const ThreatIndicator(
            title: 'Open Redirect Query Parameter',
            description: desc,
            severity: IndicatorSeverity.low,
            isTriggered: true,
          ));
        }
      }
    }

    score = score.clamp(0, 100);

    // 4-state verdict: never over-promise "Safe"
    final PhishingRiskLevel riskLevel;
    final double confidence;

    if (score >= 65) {
      riskLevel = PhishingRiskLevel.dangerous;
      confidence = (0.75 + (score - 65) / 140).clamp(0.75, 0.99);
    } else if (score >= 30) {
      riskLevel = PhishingRiskLevel.suspicious;
      confidence = (0.55 + (score - 30) / 140).clamp(0.55, 0.80);
    } else if (targetUrlStr == null && input.length < 20 && foundKeywords.isEmpty) {
      riskLevel = PhishingRiskLevel.unknown;
      confidence = 0.25;
      whyReasons.add('Text is too short and contains no URL or known cues (not enough information).');
    } else {
      riskLevel = PhishingRiskLevel.lowRisk;
      confidence = targetUrlStr != null ? 0.70 : 0.60;
      if (whyReasons.isEmpty) {
        whyReasons.add('No known phishing/smishing indicators found (not a guarantee).');
      }
    }

    final recommendations = _generateRecommendations(riskLevel, matchedBrand);

    return PhishingAnalysisResult(
      input: input,
      isUrl: isDirectUrl || targetUrlStr != null,
      extractedUrls: extractedUrls,
      riskScore: score,
      confidence: confidence,
      riskLevel: riskLevel,
      indicators: indicators,
      detectedKeywords: foundKeywords.toSet().toList(),
      whyReasons: whyReasons,
      impersonatedBrand: matchedBrand,
      recommendations: recommendations,
    );
  }

  List<String> _generateRecommendations(PhishingRiskLevel level, String? brand) {
    switch (level) {
      case PhishingRiskLevel.dangerous:
        return [
          'DO NOT click this link, reply with OTP/PIN/CNIC, or transfer money.',
          if (brand != null)
            'This is NOT an official $brand domain. Use only the official $brand app.',
          'Block and report the sender immediately.',
        ];
      case PhishingRiskLevel.suspicious:
        return [
          'Exercise caution. Verify via the official app or helpline before taking any action.',
          'Never share OTPs, PINs, or CNIC details over SMS or unverified links.',
        ];
      case PhishingRiskLevel.lowRisk:
        return [
          'No known indicators found — this is NOT a guarantee of safety.',
          'Still verify the sender and never share OTPs or PINs.',
        ];
      case PhishingRiskLevel.unknown:
        return [
          'Not enough information to classify reliably.',
          'Paste the full SMS or complete URL, or run Deep Scan with AI if needed.',
        ];
    }
  }
}
