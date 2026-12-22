// ============================================
// AboutScreen — Developer & University Attribution
// WHY: University project requirement — clearly shows the developer's
// name, university, and course. Also serves as the app's "About" page.
// ============================================

import 'package:flutter/material.dart';

import '../../../core/constants/app_colors.dart';

class AboutScreen extends StatelessWidget {
  const AboutScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('About'),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back),
          onPressed: () => Navigator.of(context).pop(),
        ),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            const SizedBox(height: 20),

            // ── App Logo / Icon ──
            Container(
              width: 100,
              height: 100,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [
                    AppColors.primary,
                    AppColors.primary.withValues(alpha: 0.6),
                  ],
                ),
              ),
              child: const Icon(
                Icons.shield,
                size: 48,
                color: Colors.black,
              ),
            ),
            const SizedBox(height: 16),

            // ── App Name ──
            const Text(
              'SecureVault',
              style: TextStyle(
                fontSize: 28,
                fontWeight: FontWeight.bold,
                color: AppColors.textPrimary,
              ),
            ),
            const SizedBox(height: 4),
            const Text(
              'Mobile Cybersecurity Suite',
              style: TextStyle(
                fontSize: 16,
                color: AppColors.primary,
                fontWeight: FontWeight.w500,
              ),
            ),
            const SizedBox(height: 4),
            const Text(
              'Version 2.0.0',
              style: TextStyle(color: AppColors.textHint),
            ),

            const SizedBox(height: 32),
            const Divider(),
            const SizedBox(height: 24),

            // ── Developer Info ──
            _buildInfoCard(
              icon: Icons.person,
              title: 'Developed by',
              value: 'Suleman',
            ),
            const SizedBox(height: 12),
            _buildInfoCard(
              icon: Icons.school,
              title: 'University',
              value: 'Air University, Islamabad',
            ),
            const SizedBox(height: 12),
            _buildInfoCard(
              icon: Icons.book,
              title: 'Program',
              value: 'BS Information Technology',
            ),
            const SizedBox(height: 12),
            _buildInfoCard(
              icon: Icons.computer,
              title: 'Course',
              value: 'Mobile Computing (Final Project)',
            ),

            const SizedBox(height: 32),
            const Divider(),
            const SizedBox(height: 24),

            // ── Tech Stack ──
            const Align(
              alignment: Alignment.centerLeft,
              child: Text(
                'TECH STACK',
                style: TextStyle(
                  color: AppColors.primary,
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.2,
                ),
              ),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                _buildChip('Flutter'),
                _buildChip('Dart'),
                _buildChip('Kotlin'),
                _buildChip('Node.js'),
                _buildChip('Express'),
                _buildChip('MongoDB'),
                _buildChip('React'),
                _buildChip('AES-256-GCM'),
                _buildChip('JWT'),
              ],
            ),

            const SizedBox(height: 32),
            const Divider(),
            const SizedBox(height: 16),

            // ── OS & Device Hardening Features ──
            const Align(
              alignment: Alignment.centerLeft,
              child: Text(
                'BUILT-IN SECURITY HARDENING',
                style: TextStyle(
                  color: AppColors.primary,
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.2,
                ),
              ),
            ),
            const SizedBox(height: 12),
            _buildHardeningCard(),

            const SizedBox(height: 24),

            // ── Security Statement ──
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: AppColors.primary.withValues(alpha: 0.08),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(
                  color: AppColors.primary.withValues(alpha: 0.2),
                ),
              ),
              child: const Row(
                children: [
                  Icon(Icons.verified_user, color: AppColors.primary),
                  SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'SecureVault uses zero-knowledge architecture. '
                      'Your data is encrypted on your device — our servers '
                      'never see your passwords.',
                      style: TextStyle(
                        color: AppColors.textSecondary,
                        fontSize: 13,
                        height: 1.4,
                      ),
                    ),
                  ),
                ],
              ),
            ),

            const SizedBox(height: 32),
            Text(
              '© 2026 Suleman — Air University, Islamabad',
              style: TextStyle(
                color: AppColors.textHint.withValues(alpha: 0.6),
                fontSize: 12,
              ),
            ),
            const SizedBox(height: 20),
          ],
        ),
      ),
    );
  }

  /// Builds an info card row with icon, label, and value
  Widget _buildInfoCard({
    required IconData icon,
    required String title,
    required String value,
  }) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Row(
        children: [
          Icon(icon, color: AppColors.primary, size: 22),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: AppColors.textHint,
                    fontSize: 12,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  value,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildHardeningCard() {
    const items = [
      (
        Icons.screenshot_monitor_outlined,
        'FLAG_SECURE Window Protection',
        'Blocks screenshots & recent-app previews in release builds.',
      ),
      (
        Icons.key_outlined,
        'Android Keystore Key Isolation',
        'Device-encrypted storage for tokens, salts & verifiers.',
      ),
      (
        Icons.content_paste_off_outlined,
        'Clipboard Clear on Lock',
        'Clears copied credentials automatically when vault locks.',
      ),
      (
        Icons.analytics_outlined,
        'Anonymous Threat Telemetry',
        'Always enabled — shares coarse, zero-PII threat counts only.',
      ),
    ];

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Column(
        children: [
          for (var i = 0; i < items.length; i++) ...[
            if (i > 0) const Divider(height: 20),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(items[i].$1, color: AppColors.primary, size: 20),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        items[i].$2,
                        style: const TextStyle(
                          color: AppColors.textPrimary,
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        items[i].$3,
                        style: const TextStyle(
                          color: AppColors.textSecondary,
                          fontSize: 12,
                          height: 1.35,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  /// Tech stack chip
  Widget _buildChip(String label) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: AppColors.surfaceLight,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Text(
        label,
        style: const TextStyle(
          color: AppColors.textSecondary,
          fontSize: 13,
        ),
      ),
    );
  }
}
