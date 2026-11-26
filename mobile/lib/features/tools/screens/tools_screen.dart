// ============================================
// ToolsScreen — Security Tools Grid
// WHY: Central hub for all security scanning tools.
// Each card navigates to its dedicated tool screen.
// Using GoRouter's nested routes (e.g., /tools/breach).
// ============================================

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../../../core/constants/app_colors.dart';

/// Data model for each tool card
class _ToolItem {
  final IconData icon;
  final String title;
  final String description;
  final String route;      // GoRouter path to navigate to
  final Color color;

  const _ToolItem({
    required this.icon,
    required this.title,
    required this.description,
    required this.route,
    required this.color,
  });
}

class ToolsScreen extends StatelessWidget {
  const ToolsScreen({super.key});

  // All available security tools
  static const List<_ToolItem> _tools = [
    _ToolItem(
      icon: Icons.search,
      title: 'Breach Checker',
      description: 'Find leaked passwords using HaveIBeenPwned',
      route: '/tools/breach',
      color: AppColors.danger,
    ),
    _ToolItem(
      icon: Icons.apps,
      title: 'App Permissions',
      description: 'Audit risky app permissions on your device',
      route: '/tools/permissions',
      color: AppColors.warning,
    ),
    _ToolItem(
      icon: Icons.link_off,
      title: 'Phishing Detector',
      description: 'Analyze suspicious URLs and SMS messages',
      route: '/tools/phishing',
      color: AppColors.secondary,
    ),
    _ToolItem(
      icon: Icons.wifi,
      title: 'Wi-Fi Scanner',
      description: 'Check nearby network security and threats',
      route: '/tools/wifi',
      color: AppColors.primary,
    ),
  ];

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(title: const Text('Security Tools')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Scan & Protect',
              style: TextStyle(
                fontSize: 24,
                fontWeight: FontWeight.bold,
                color: AppColors.textPrimary,
              ),
            ),
            const SizedBox(height: 4),
            const Text(
              'Tap a tool to start scanning',
              style: TextStyle(color: AppColors.textSecondary),
            ),
            const SizedBox(height: 20),

            // ── 2x2 Tools Grid ──
            Expanded(
              child: GridView.builder(
                itemCount: _tools.length,
                gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
                  crossAxisCount: 2,
                  crossAxisSpacing: 12,
                  mainAxisSpacing: 12,
                  childAspectRatio: 0.95,
                ),
                itemBuilder: (context, index) {
                  final tool = _tools[index];
                  return _buildToolCard(context, tool);
                },
              ),
            ),
          ],
        ),
      ),
    );
  }

  /// Builds a single tool card with icon, title, and description
  Widget _buildToolCard(BuildContext context, _ToolItem tool) {
    return GestureDetector(
      onTap: () => context.go(tool.route),
      child: Container(
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: AppColors.surface,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: AppColors.cardBorder),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Tool icon in colored container
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: tool.color.withValues(alpha: 0.15),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(tool.icon, color: tool.color, size: 28),
            ),
            const Spacer(),

            // Tool name
            Text(
              tool.title,
              style: const TextStyle(
                color: AppColors.textPrimary,
                fontWeight: FontWeight.w600,
                fontSize: 15,
              ),
            ),
            const SizedBox(height: 4),

            // Short description
            Text(
              tool.description,
              style: const TextStyle(
                color: AppColors.textSecondary,
                fontSize: 12,
                height: 1.3,
              ),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
          ],
        ),
      ),
    );
  }
}
