// ============================================
// PhishingAnalysisResult — Data model for Layered URL & SMS Evaluation
// Verdict states: dangerous, suspicious, lowRisk (not a guarantee), unknown.
// ============================================

enum PhishingRiskLevel {
  dangerous,
  suspicious,
  lowRisk,
  unknown,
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
  final bool isTriggered;
  final String source; // 'rules' | 'ml' | 'cloud'

  const ThreatIndicator({
    required this.title,
    required this.description,
    required this.severity,
    required this.isTriggered,
    this.source = 'rules',
  });
}

class PhishingAnalysisResult {
  final String input;
  final bool isUrl;
  final List<String> extractedUrls;
  final int riskScore; // 0 - 100
  final double confidence; // 0.0 - 1.0
  final PhishingRiskLevel riskLevel;
  final List<ThreatIndicator> indicators;
  final List<String> detectedKeywords;
  final List<String> whyReasons;
  final String? impersonatedBrand;
  final double? mlProbability;
  final List<String> recommendations;

  const PhishingAnalysisResult({
    required this.input,
    required this.isUrl,
    required this.extractedUrls,
    required this.riskScore,
    this.confidence = 0.5,
    required this.riskLevel,
    required this.indicators,
    required this.detectedKeywords,
    this.whyReasons = const [],
    this.impersonatedBrand,
    this.mlProbability,
    required this.recommendations,
  });
}
