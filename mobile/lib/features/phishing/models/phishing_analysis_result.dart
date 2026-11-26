// ============================================
// PhishingAnalysisResult — Data model for URL & SMS heuristic evaluation
// Contains risk scores, identified threat vectors, and brand impersonation alerts.
// ============================================

enum PhishingRiskLevel {
  safe,
  suspicious,
  dangerous,
}

enum IndicatorSeverity {
  critical,
  high,
  medium,
  low,
  info,
}

class ThreatIndicator {
  final String title;
  final String description;
  final IndicatorSeverity severity;
  final bool isTriggered; // True if this threat factor was detected

  const ThreatIndicator({
    required this.title,
    required this.description,
    required this.severity,
    required this.isTriggered,
  });
}

class PhishingAnalysisResult {
  final String input;
  final bool isUrl;
  final List<String> extractedUrls;
  final int riskScore; // 0 - 100
  final PhishingRiskLevel riskLevel;
  final List<ThreatIndicator> indicators;
  final List<String> detectedKeywords;
  final String? impersonatedBrand;
  final List<String> recommendations;

  const PhishingAnalysisResult({
    required this.input,
    required this.isUrl,
    required this.extractedUrls,
    required this.riskScore,
    required this.riskLevel,
    required this.indicators,
    required this.detectedKeywords,
    this.impersonatedBrand,
    required this.recommendations,
  });
}
