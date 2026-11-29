// ============================================
// PhishingScreen — Real-time Phishing Link & SMS Detector
// Analyzes URLs and SMS messages against multi-factor heuristic checks.
// ============================================

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../models/phishing_analysis_result.dart';
import '../providers/phishing_provider.dart';

class PhishingScreen extends StatefulWidget {
  const PhishingScreen({super.key});

  @override
  State<PhishingScreen> createState() => _PhishingScreenState();
}

class _PhishingScreenState extends State<PhishingScreen> {
  final TextEditingController _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Color _getRiskColor(PhishingRiskLevel level) {
    switch (level) {
      case PhishingRiskLevel.dangerous:
        return AppColors.danger;
      case PhishingRiskLevel.suspicious:
        return AppColors.warning;
      case PhishingRiskLevel.lowRisk:
        return AppColors.safe;
      case PhishingRiskLevel.unknown:
        return AppColors.textSecondary;
    }
  }

  Future<void> _handleDeepScan(BuildContext context, PhishingProvider provider) async {
    final hasConsent = await provider.hasDeepScanConsent();
    if (!context.mounted) return;

    if (!hasConsent) {
      final redactedPreview = PhishingProvider.redactSensitiveDigits(provider.inputText);
      final approved = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: AppColors.surface,
          title: const Text(
            'Cloud Deep Scan Consent',
            style: TextStyle(color: AppColors.textPrimary, fontSize: 16),
          ),
          content: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text(
                  'Deep Scan sends the message and extracted URLs to the SecureVault backend for redirect expansion, Safe Browsing, domain-age lookup, and optional AI review.\n\nCNICs, phone numbers, and OTP/PIN codes are redacted on-device before upload:',
                  style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
                ),
                const SizedBox(height: 10),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: AppColors.background,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: AppColors.cardBorder),
                  ),
                  child: Text(
                    redactedPreview,
                    style: const TextStyle(
                      color: AppColors.textPrimary,
                      fontSize: 11,
                      fontFamily: 'monospace',
                    ),
                  ),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Cancel'),
            ),
            ElevatedButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary),
              child: const Text('Agree & Scan', style: TextStyle(color: Colors.black)),
            ),
          ],
        ),
      );
      if (approved != true) return;
      await provider.setDeepScanConsent(true);
    }

    await provider.deepScanWithCloud();
  }

  Future<bool?> _confirmSmsPermissionDialog(BuildContext context) {
    return showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Enable On-Device SMS Scanning?', style: TextStyle(color: Colors.white, fontSize: 17)),
        content: const Text(
          'SecureVault will request RECEIVE_SMS permission to scan incoming SMS messages locally on your device for smishing links.\n\n'
          '• Messages are analyzed 100% on-device and never uploaded.\n'
          '• Note: Google Play restricts RECEIVE_SMS for non-default SMS apps; this optional feature is intended for direct APK / academic evaluation. Paste-URL remains the default.',
          style: TextStyle(color: AppColors.textSecondary, fontSize: 13, height: 1.45),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel', style: TextStyle(color: AppColors.textSecondary)),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
            child: const Text('Allow & Enable'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('Phishing & Smishing Detector'),
        backgroundColor: AppColors.background,
        elevation: 0,
        actions: [
          IconButton(
            icon: const Icon(Icons.clear_all),
            tooltip: 'Clear',
            onPressed: () {
              _controller.clear();
              Provider.of<PhishingProvider>(context, listen: false).clear();
            },
          ),
        ],
      ),
      body: Consumer<PhishingProvider>(
        builder: (context, provider, child) {
          final result = provider.result;
          final isAnalyzing = provider.isAnalyzing;

          return SingleChildScrollView(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                // ── Input Card ──
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: AppColors.cardBorder),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          const Text(
                            'Analyze Link or SMS',
                            style: TextStyle(
                              color: AppColors.textPrimary,
                              fontWeight: FontWeight.bold,
                              fontSize: 16,
                            ),
                          ),
                          TextButton.icon(
                            onPressed: () async {
                              final data = await Clipboard.getData('text/plain');
                              if (data?.text != null && data!.text!.isNotEmpty) {
                                _controller.text = data.text!;
                                provider.setInputText(data.text!);
                              }
                            },
                            icon: const Icon(Icons.paste, size: 16, color: AppColors.primary),
                            label: const Text(
                              'Paste',
                              style: TextStyle(color: AppColors.primary, fontSize: 13),
                            ),
                            style: TextButton.styleFrom(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                              visualDensity: VisualDensity.compact,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        controller: _controller,
                        maxLines: 3,
                        style: const TextStyle(color: AppColors.textPrimary, fontSize: 14),
                        onChanged: (val) => provider.setInputText(val),
                        decoration: InputDecoration(
                          hintText: 'Paste suspicious URL or SMS message here...\ne.g. http://jazzcash-verify.xyz or "Your account has been suspended..."',
                          hintStyle: const TextStyle(color: AppColors.textHint, fontSize: 13),
                          filled: true,
                          fillColor: AppColors.surfaceLight,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(12),
                            borderSide: BorderSide.none,
                          ),
                        ),
                      ),
                      const SizedBox(height: 14),
                      ElevatedButton.icon(
                        onPressed: isAnalyzing
                            ? null
                            : () {
                                if (_controller.text.trim().isEmpty) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    const SnackBar(
                                      content: Text('Please enter or paste a URL / message to analyze'),
                                      backgroundColor: AppColors.warning,
                                    ),
                                  );
                                  return;
                                }
                                provider.analyze(_controller.text);
                              },
                        icon: isAnalyzing
                            ? const SizedBox(
                                width: 18,
                                height: 18,
                                child: CircularProgressIndicator(
                                  strokeWidth: 2,
                                  color: AppColors.background,
                                ),
                              )
                            : const Icon(Icons.security),
                        label: Text(isAnalyzing ? 'Scanning Heuristics...' : 'Scan For Threats'),
                        style: ElevatedButton.styleFrom(
                          backgroundColor: AppColors.secondary,
                          foregroundColor: Colors.white,
                          padding: const EdgeInsets.symmetric(vertical: 13),
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(10),
                          ),
                          textStyle: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),

                const SizedBox(height: 14),

                // ── Optional On-Device Incoming SMS Scanner Toggle ──
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: AppColors.cardBorder),
                  ),
                  child: Row(
                    children: [
                      const Icon(Icons.sms_outlined, color: AppColors.primary, size: 22),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: const [
                            Text(
                              'Auto-Scan Incoming SMS (Foreground Only)',
                              style: TextStyle(
                                color: AppColors.textPrimary,
                                fontWeight: FontWeight.w600,
                                fontSize: 13.5,
                              ),
                            ),
                            Text(
                              'Optional RECEIVE_SMS flow; active only while app is open. Analyzed 100% on-device.',
                              style: TextStyle(color: AppColors.textSecondary, fontSize: 11.5),
                            ),
                          ],
                        ),
                      ),
                      Switch(
                        value: provider.smsScanEnabled,
                        activeThumbColor: AppColors.primary,
                        onChanged: (val) async {
                          if (val) {
                            final proceed = await _confirmSmsPermissionDialog(context);
                            if (proceed != true) return;
                          }
                          final ok = await provider.setSmsScanEnabled(val);
                          if (context.mounted && val && !ok) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text('SMS permission denied. You can still paste SMS text above.'),
                                backgroundColor: AppColors.warning,
                              ),
                            );
                          }
                        },
                      ),
                    ],
                  ),
                ),

                const SizedBox(height: 14),

                // ── Demo Payload Chips ──
                const Text(
                  'Quick Demo Samples:',
                  style: TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 8),
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: PhishingProvider.demoCases.entries.map((entry) {
                      return Padding(
                        padding: const EdgeInsets.only(right: 8),
                        child: ActionChip(
                          label: Text(entry.key),
                          labelStyle: const TextStyle(
                            color: AppColors.textPrimary,
                            fontSize: 11,
                          ),
                          backgroundColor: AppColors.surface,
                          side: const BorderSide(color: AppColors.cardBorder),
                          onPressed: () {
                            _controller.text = entry.value;
                            provider.loadSample(entry.value);
                          },
                        ),
                      );
                    }).toList(),
                  ),
                ),

                const SizedBox(height: 20),

                // ── Analysis Results Section ──
                if (result != null) ...[
                  // 1. Overall Score & Status Card
                  _buildThreatStatusCard(result),

                  const SizedBox(height: 12),

                  // 1b. Optional Cloud Deep Scan Button
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed: provider.isDeepScanning
                          ? null
                          : () => _handleDeepScan(context, provider),
                      icon: provider.isDeepScanning
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.cloud_sync_outlined, size: 18),
                      label: Text(
                        provider.isDeepScanning
                            ? 'Running Cloud Deep Scan...'
                            : 'Deep Scan with AI (Redacted)',
                      ),
                      style: OutlinedButton.styleFrom(
                        foregroundColor: AppColors.primary,
                        side: const BorderSide(color: AppColors.primary),
                        padding: const EdgeInsets.symmetric(vertical: 12),
                      ),
                    ),
                  ),
                  if (provider.deepScanError != null) ...[
                    const SizedBox(height: 8),
                    Text(
                      provider.deepScanError!,
                      style: const TextStyle(color: AppColors.warning, fontSize: 11),
                    ),
                  ],

                  const SizedBox(height: 16),

                  // 2. Brand Impersonation Alert Banner
                  if (result.impersonatedBrand != null) ...[
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: AppColors.danger.withValues(alpha: 0.15),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: AppColors.danger, width: 1.5),
                      ),
                      child: Row(
                        children: [
                          const Icon(Icons.dangerous, color: AppColors.danger, size: 28),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  'Brand Impersonation: ${result.impersonatedBrand}',
                                  style: const TextStyle(
                                    color: AppColors.danger,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 15,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  'This site fraudulently mimics ${result.impersonatedBrand} to harvest credentials.',
                                  style: const TextStyle(
                                    color: AppColors.textPrimary,
                                    fontSize: 12,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 16),
                  ],

                  // 3. Heuristic Indicators Breakdown
                  const Text(
                    'Heuristic Threat Vectors',
                    style: TextStyle(
                      color: AppColors.textPrimary,
                      fontWeight: FontWeight.bold,
                      fontSize: 16,
                    ),
                  ),
                  const SizedBox(height: 10),

                  ...result.indicators.map((ind) => _buildIndicatorCard(ind)),

                  const SizedBox(height: 16),

                  // 4. Defensive Recommendations
                  _buildRecommendationsCard(result),
                ],
              ],
            ),
          );
        },
      ),
    );
  }

  Widget _buildThreatStatusCard(PhishingAnalysisResult result) {
    final color = _getRiskColor(result.riskLevel);
    final statusText = switch (result.riskLevel) {
      PhishingRiskLevel.dangerous => 'DANGEROUS / LIKELY PHISHING',
      PhishingRiskLevel.suspicious => 'SUSPICIOUS LINK / SMS',
      PhishingRiskLevel.lowRisk => 'LOW RISK (NOT A GUARANTEE)',
      PhishingRiskLevel.unknown => 'UNKNOWN (NOT ENOUGH INFO)',
    };

    final subtitleText = switch (result.riskLevel) {
      PhishingRiskLevel.dangerous =>
        'High probability of malicious credential phishing or smishing scam.',
      PhishingRiskLevel.suspicious =>
        'Multiple suspicious cues detected. Proceed with extreme caution.',
      PhishingRiskLevel.lowRisk =>
        'Low risk (no indicators found – not a guarantee). Always verify sender.',
      PhishingRiskLevel.unknown =>
        'Unknown (not enough information). Consider running Deep Scan with AI if unsure.',
    };

    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color, width: 1.5),
      ),
      child: Row(
        children: [
          // Risk Score Circle
          Stack(
            alignment: Alignment.center,
            children: [
              SizedBox(
                width: 68,
                height: 68,
                child: CircularProgressIndicator(
                  value: result.riskScore / 100,
                  strokeWidth: 7,
                  backgroundColor: AppColors.surfaceLight,
                  valueColor: AlwaysStoppedAnimation(color),
                ),
              ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '${result.riskScore}',
                    style: TextStyle(
                      color: color,
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const Text(
                    'RISK',
                    style: TextStyle(
                      color: AppColors.textHint,
                      fontSize: 9,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(width: 18),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: color.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: color.withValues(alpha: 0.4)),
                  ),
                  child: Text(
                    statusText,
                    style: TextStyle(
                      color: color,
                      fontSize: 11,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  subtitleText,
                  style: const TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 12,
                    height: 1.3,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  'Confidence: ${(result.confidence * 100).round()}%'
                  '${result.mlProbability != null ? ' • ML Score: ${(result.mlProbability! * 100).round()}%' : ''}',
                  style: const TextStyle(
                    color: AppColors.textHint,
                    fontSize: 11,
                  ),
                ),
                if (result.whyReasons.isNotEmpty) ...[
                  const SizedBox(height: 6),
                  ...result.whyReasons.take(3).map(
                        (reason) => Text(
                          '• $reason',
                          style: const TextStyle(
                            color: AppColors.textSecondary,
                            fontSize: 11,
                          ),
                        ),
                      ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildIndicatorCard(ThreatIndicator ind) {
    final isTriggered = ind.isTriggered;
    final color = isTriggered ? AppColors.danger : AppColors.safe;

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: isTriggered
              ? AppColors.danger.withValues(alpha: 0.4)
              : AppColors.cardBorder,
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            isTriggered ? Icons.warning_amber : Icons.check_circle_outline,
            color: color,
            size: 20,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      child: Text(
                        ind.title,
                        style: TextStyle(
                          color: isTriggered ? AppColors.textPrimary : AppColors.textSecondary,
                          fontWeight: FontWeight.bold,
                          fontSize: 13,
                        ),
                      ),
                    ),
                    Container(
                      margin: const EdgeInsets.only(right: 6),
                      padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 2),
                      decoration: BoxDecoration(
                        color: AppColors.surfaceLight,
                        borderRadius: BorderRadius.circular(4),
                      ),
                      child: Text(
                        ind.source.toUpperCase(),
                        style: const TextStyle(
                          color: AppColors.textHint,
                          fontSize: 9,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ),
                    if (isTriggered)
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        decoration: BoxDecoration(
                          color: color.withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(4),
                        ),
                        child: Text(
                          ind.severity.name.toUpperCase(),
                          style: TextStyle(
                            color: color,
                            fontSize: 9,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  ind.description,
                  style: const TextStyle(
                    color: AppColors.textHint,
                    fontSize: 11,
                    height: 1.3,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRecommendationsCard(PhishingAnalysisResult result) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: const [
              Icon(Icons.shield, color: AppColors.primary, size: 20),
              SizedBox(width: 8),
              Text(
                'Defensive Action Plan',
                style: TextStyle(
                  color: AppColors.textPrimary,
                  fontWeight: FontWeight.bold,
                  fontSize: 15,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          ...result.recommendations.map(
            (rec) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('• ', style: TextStyle(color: AppColors.primary, fontSize: 14)),
                  Expanded(
                    child: Text(
                      rec,
                      style: const TextStyle(
                        color: AppColors.textSecondary,
                        fontSize: 12,
                        height: 1.3,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
