// ============================================
// MlClassifier — Pure-Dart Offline TF-IDF + Logistic Regression Inference
//
// Loads weights exported by `ml/prepare_and_train.py` from
// `assets/config/ml_phishing_model.json`. Runs 100% on-device with zero network.
// ============================================

import 'dart:convert';
import 'dart:math';
import 'package:flutter/services.dart';
import '../models/phishing_analysis_result.dart';

class MlPrediction {
  final double textProbability;
  final double? urlProbability;
  final double combinedProbability;

  const MlPrediction({
    required this.textProbability,
    this.urlProbability,
    required this.combinedProbability,
  });
}

class MlClassifier {
  Map<String, dynamic>? _model;

  static const _suspiciousTlds = {
    'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'buzz',
    'fit', 'link', 'rest', 'country', 'stream', 'kim', 'surf', 'support',
  };
  static const _shorteners = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc',
  };
  static final RegExp _ipv4Re = RegExp(r'^(?:\d{1,3}\.){3}\d{1,3}$');

  bool get isLoaded => _model != null;

  Future<void> loadFromAsset([String assetPath = 'assets/config/ml_phishing_model.json']) async {
    if (_model != null) return;
    final raw = await rootBundle.loadString(assetPath);
    _model = jsonDecode(raw) as Map<String, dynamic>;
  }

  void loadFromJsonMap(Map<String, dynamic> jsonMap) {
    _model = jsonMap;
  }

  static double _sigmoid(double z) {
    if (z > 30) return 1.0;
    if (z < -30) return 0.0;
    return 1.0 / (1.0 + exp(-z));
  }

  /// Computes char_wb n-gram TF-IDF (sublinear_tf=True, L2 norm) matching scikit-learn
  double predictTextProbability(String input) {
    final textModel = _model?['text_model'] as Map<String, dynamic>?;
    if (textModel == null || input.trim().isEmpty) return 0.0;

    final int nMin = (textModel['ngram_min'] as num).toInt();
    final int nMax = (textModel['ngram_max'] as num).toInt();
    final vocab = textModel['vocab'] as Map<String, dynamic>;
    final idf = (textModel['idf'] as List<dynamic>).cast<num>();
    final coef = (textModel['coef'] as List<dynamic>).cast<num>();
    final double intercept = (textModel['intercept'] as num).toDouble();

    final words = input.toLowerCase().split(RegExp(r'\s+')).where((w) => w.isNotEmpty);
    final counts = <int, int>{};

    for (final w in words) {
      final padded = ' $w ';
      for (int n = nMin; n <= nMax; n++) {
        if (padded.length < n) continue;
        for (int i = 0; i <= padded.length - n; i++) {
          final gram = padded.substring(i, i + n);
          final idx = vocab[gram];
          if (idx is int) {
            counts[idx] = (counts[idx] ?? 0) + 1;
          }
        }
      }
    }

    if (counts.isEmpty) return _sigmoid(intercept);

    // Sublinear TF-IDF + L2 normalization
    double normSq = 0.0;
    final weights = <int, double>{};
    for (final entry in counts.entries) {
      final tf = 1.0 + log(entry.value);
      final val = tf * idf[entry.key].toDouble();
      weights[entry.key] = val;
      normSq += val * val;
    }

    final norm = sqrt(normSq);
    double z = intercept;
    if (norm > 0) {
      for (final entry in weights.entries) {
        z += (entry.value / norm) * coef[entry.key].toDouble();
      }
    }

    return _sigmoid(z);
  }

  double predictUrlProbability(String url) {
    final urlModel = _model?['url_model'] as Map<String, dynamic>?;
    if (urlModel == null || url.trim().isEmpty) return 0.0;

    final coef = (urlModel['coef'] as List<dynamic>).cast<num>();
    final double intercept = (urlModel['intercept'] as num).toDouble();

    final u = url.trim();
    final lower = u.toLowerCase();
    final uri = Uri.tryParse(lower);
    final host = uri?.host ?? '';
    final scheme = uri?.scheme ?? '';
    final digits = u.codeUnits.where((c) => c >= 48 && c <= 57).length;
    final tld = host.contains('.') ? host.split('.').last : '';

    final feats = <double>[
      min(u.length / 100.0, 2.0),
      min('.'.allMatches(host).length / 4.0, 2.0),
      min('-'.allMatches(host).length / 3.0, 2.0),
      digits / max(u.length, 1),
      u.contains('@') ? 1.0 : 0.0,
      _ipv4Re.hasMatch(host) ? 1.0 : 0.0,
      _suspiciousTlds.contains(tld) ? 1.0 : 0.0,
      scheme == 'http' ? 1.0 : 0.0,
      _shorteners.contains(host) ? 1.0 : 0.0,
    ];

    double z = intercept;
    for (int i = 0; i < feats.length && i < coef.length; i++) {
      z += feats[i] * coef[i].toDouble();
    }
    return _sigmoid(z);
  }

  MlPrediction predict(String input, {List<String> extractedUrls = const []}) {
    final textProb = predictTextProbability(input);
    double? urlProb;
    if (extractedUrls.isNotEmpty) {
      urlProb = extractedUrls.map(predictUrlProbability).reduce(max);
    }
    final combined = urlProb != null ? max(textProb, urlProb) : textProb;
    return MlPrediction(
      textProbability: textProb,
      urlProbability: urlProb,
      combinedProbability: combined,
    );
  }

  /// Combines Rules Engine result with On-Device ML prediction.
  /// INVARIANT: ML alone NEVER lowers a rules-based `dangerous` verdict.
  static PhishingAnalysisResult combineRulesAndMl(
    PhishingAnalysisResult rules,
    MlPrediction ml,
  ) {
    final mlScore = (ml.combinedProbability * 100).round();
    final combinedScore = max(rules.riskScore, (rules.riskScore * 0.6 + mlScore * 0.4).round()).clamp(0, 100);

    PhishingRiskLevel combinedLevel = rules.riskLevel;
    if (rules.riskLevel != PhishingRiskLevel.dangerous) {
      if (ml.combinedProbability >= 0.75 || combinedScore >= 65) {
        combinedLevel = PhishingRiskLevel.dangerous;
      } else if (ml.combinedProbability >= 0.45 || combinedScore >= 30) {
        if (combinedLevel == PhishingRiskLevel.lowRisk || combinedLevel == PhishingRiskLevel.unknown) {
          combinedLevel = PhishingRiskLevel.suspicious;
        }
      }
    }

    final mlTriggered = ml.combinedProbability >= 0.45;
    final indicators = [
      ...rules.indicators,
      ThreatIndicator(
        title: 'On-Device ML Classifier (${(ml.combinedProbability * 100).toStringAsFixed(0)}%)',
        description: mlTriggered
            ? 'Offline TF-IDF + Logistic Regression model flagged scam/phishing language patterns.'
            : 'Offline ML classifier found low scam probability (${(ml.combinedProbability * 100).toStringAsFixed(0)}%).',
        severity: ml.combinedProbability >= 0.70
            ? IndicatorSeverity.high
            : (mlTriggered ? IndicatorSeverity.medium : IndicatorSeverity.info),
        isTriggered: mlTriggered,
        source: 'ml',
      ),
    ];

    final why = [
      ...rules.whyReasons,
      if (mlTriggered)
        'On-device ML model scored ${(ml.combinedProbability * 100).toStringAsFixed(0)}% phishing/smishing likelihood.',
    ];

    return PhishingAnalysisResult(
      input: rules.input,
      isUrl: rules.isUrl,
      extractedUrls: rules.extractedUrls,
      riskScore: combinedScore,
      confidence: max(rules.confidence, ml.combinedProbability).clamp(0.0, 0.99),
      riskLevel: combinedLevel,
      indicators: indicators,
      detectedKeywords: rules.detectedKeywords,
      whyReasons: why,
      impersonatedBrand: rules.impersonatedBrand,
      mlProbability: ml.combinedProbability,
      recommendations: rules.recommendations,
    );
  }
}
