// ============================================
// DashboardScreen — Aggregated Security Dashboard (0-100)
// Central home screen that monitors all cybersecurity modules in real time.
// ============================================

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../breach/providers/breach_provider.dart';
import '../../permissions/providers/permission_provider.dart';
import '../../vault/providers/vault_provider.dart';
import '../../wifi/providers/wifi_provider.dart';
import '../models/security_score_breakdown.dart';
import '../providers/dashboard_provider.dart';

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key});

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _refreshScores();
    });
  }

  void _refreshScores() {
    final vault = Provider.of<VaultProvider>(context, listen: false);
    final permissions = Provider.of<PermissionProvider>(context, listen: false);
    final wifi = Provider.of<WifiProvider>(context, listen: false);
    final breach = Provider.of<BreachProvider>(context, listen: false);

    Provider.of<DashboardProvider>(context, listen: false).recalculate(
      vaultProvider: vault,
      permissionProvider: permissions,
      wifiProvider: wifi,
      breachProvider: breach,
    );
  }

  Color _getScoreColor(int score) {
    if (score >= 85) return AppColors.safe;
    if (score >= 70) return AppColors.primary;
    if (score >= 50) return AppColors.warning;
    return AppColors.danger;
  }

  @override
  Widget build(BuildContext context) {
    final vault = Provider.of<VaultProvider>(context);
    final permissions = Provider.of<PermissionProvider>(context);
    final wifi = Provider.of<WifiProvider>(context);
    final breach = Provider.of<BreachProvider>(context);

    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('SecureVault'),
        backgroundColor: AppColors.background,
        elevation: 0,
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: 'Run Full Audit',
            onPressed: () {
              Provider.of<DashboardProvider>(context, listen: false)
                  .runFullSecurityAudit(
                vaultProvider: vault,
                permissionProvider: permissions,
                wifiProvider: wifi,
                breachProvider: breach,
              );
            },
          ),
          IconButton(
            icon: const Icon(Icons.info_outline),
            tooltip: 'About Project',
            onPressed: () => context.push('/settings'),
          ),
        ],
      ),
      body: Consumer<DashboardProvider>(
        builder: (context, dashboard, child) {
          final breakdown = dashboard.breakdown ??
              SecurityScoreBreakdown.calculate(
                isMasterPasswordSet: vault.isMasterPasswordSet,
                isBiometricEnabled: vault.isBiometricEnabled,
                vaultItemsCount: vault.items.length,
                pwnedPasswordsCount: breach.pwnedVaultItemsCount,
                totalAuditedApps: permissions.totalCount,
                criticalAppsCount: permissions.criticalCount,
                highRiskAppsCount: permissions.highCount,
                isWifiConnected: wifi.activeWifi?.connected ?? true,
                isWifiOpen: wifi.activeWifi?.isOpen ?? false,
                isWifiWep: wifi.activeWifi?.securityType.contains('WEP') ?? false,
                isCaptivePortal: wifi.activeWifi?.isCaptivePortal ?? false,
                isDnsSuspicious: wifi.activeWifi?.riskFactors
                        .any((r) => r.contains('DNS')) ??
                    false,
                hasFlagSecure: true,
                hasClipboardProtection: true,
              );

          final isAuditing = dashboard.isAuditing;

          return RefreshIndicator(
            onRefresh: () async {
              await dashboard.runFullSecurityAudit(
                vaultProvider: vault,
                permissionProvider: permissions,
                wifiProvider: wifi,
                breachProvider: breach,
              );
            },
            color: AppColors.primary,
            child: SingleChildScrollView(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // ── Student / Project Attribution Banner ──
                  _buildAttributionHeader(),

                  const SizedBox(height: 18),

                  // ── Main Circular Security Score Gauge ──
                  _buildMainScoreGauge(breakdown, isAuditing),

                  const SizedBox(height: 18),

                  // ── Quick Full Audit Button ──
                  _buildAuditActionButton(
                      dashboard, vault, permissions, wifi, breach),

                  const SizedBox(height: 20),

                  // ── Actionable Security Alerts Carousel / Cards ──
                  if (breakdown.urgentIssues.isNotEmpty) ...[
                    _buildSectionHeader(
                      'Action Required',
                      '${breakdown.urgentIssues.length} items need attention',
                      color: AppColors.danger,
                    ),
                    const SizedBox(height: 10),
                    ...breakdown.urgentIssues.map((issue) => _buildIssueCard(issue)),
                    const SizedBox(height: 20),
                  ] else ...[
                    _buildAllSecureBanner(),
                    const SizedBox(height: 20),
                  ],

                  // ── 4 Core Pillars Grid ──
                  _buildSectionHeader(
                    'Security Modules',
                    'Real-time protection status',
                  ),
                  const SizedBox(height: 12),
                  _buildPillarsGrid(vault, permissions, wifi, breach),

                  const SizedBox(height: 20),

                  // ── System Hardening Footer ──
                  _buildSystemHardeningCard(),

                  const SizedBox(height: 24),
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildAttributionHeader() {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: AppColors.primary.withValues(alpha: 0.15),
              shape: BoxShape.circle,
            ),
            child: const Icon(Icons.school, color: AppColors.primary, size: 20),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: const [
                Text(
                  'Suleman • BS IT (Final Year Project)',
                  style: TextStyle(
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.bold,
                    fontSize: 13,
                  ),
                ),
                Text(
                  'Air University, Islamabad • Mobile Cybersecurity',
                  style: TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 11,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMainScoreGauge(SecurityScoreBreakdown breakdown, bool isAuditing) {
    final color = _getScoreColor(breakdown.totalScore);

    return Container(
      padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 20),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.5), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: color.withValues(alpha: 0.08),
            blurRadius: 20,
            spreadRadius: 2,
          ),
        ],
      ),
      child: Column(
        children: [
          // Circular Progress with Score & Grade
          Stack(
            alignment: Alignment.center,
            children: [
              SizedBox(
                width: 150,
                height: 150,
                child: CircularProgressIndicator(
                  value: breakdown.totalScore / 100,
                  strokeWidth: 12,
                  backgroundColor: AppColors.surfaceLight,
                  valueColor: AlwaysStoppedAnimation(color),
                ),
              ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '${breakdown.totalScore}',
                    style: TextStyle(
                      fontSize: 42,
                      fontWeight: FontWeight.bold,
                      color: color,
                      letterSpacing: -1,
                    ),
                  ),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 2),
                    decoration: BoxDecoration(
                      color: color.withValues(alpha: 0.2),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Text(
                      'GRADE ${breakdown.grade.code}',
                      style: TextStyle(
                        color: color,
                        fontSize: 12,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 16),
          Text(
            breakdown.grade.label,
            style: TextStyle(
              fontSize: 20,
              fontWeight: FontWeight.bold,
              color: color,
            ),
          ),
          const SizedBox(height: 4),
          const Text(
            'Aggregated across Vault, Permissions, Wi-Fi & Hardening',
            textAlign: TextAlign.center,
            style: TextStyle(
              color: AppColors.textSecondary,
              fontSize: 12,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildAuditActionButton(
    DashboardProvider dashboard,
    VaultProvider vault,
    PermissionProvider permissions,
    WifiProvider wifi,
    BreachProvider breach,
  ) {
    final isAuditing = dashboard.isAuditing;

    return ElevatedButton.icon(
      onPressed: isAuditing
          ? null
          : () {
              dashboard.runFullSecurityAudit(
                vaultProvider: vault,
                permissionProvider: permissions,
                wifiProvider: wifi,
                breachProvider: breach,
              );
            },
      icon: isAuditing
          ? const SizedBox(
              width: 18,
              height: 18,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: AppColors.background,
              ),
            )
          : const Icon(Icons.security),
      label: Text(
        isAuditing
            ? 'Running Full System Audit...'
            : 'Run One-Tap Security Audit',
      ),
      style: ElevatedButton.styleFrom(
        backgroundColor: AppColors.primary,
        foregroundColor: AppColors.background,
        padding: const EdgeInsets.symmetric(vertical: 14),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
        ),
        textStyle: const TextStyle(
          fontSize: 15,
          fontWeight: FontWeight.bold,
        ),
      ),
    );
  }

  Widget _buildSectionHeader(String title, String subtitle, {Color? color}) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(
          title,
          style: TextStyle(
            color: color ?? AppColors.textPrimary,
            fontSize: 17,
            fontWeight: FontWeight.bold,
          ),
        ),
        Text(
          subtitle,
          style: const TextStyle(
            color: AppColors.textSecondary,
            fontSize: 12,
          ),
        ),
      ],
    );
  }

  Widget _buildIssueCard(SecurityIssue issue) {
    final isCritical = issue.severity == IssueSeverity.critical;
    final color = isCritical ? AppColors.danger : AppColors.warning;

    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.6)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            isCritical ? Icons.error_outline : Icons.warning_amber,
            color: color,
            size: 24,
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  issue.title,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.bold,
                    fontSize: 14,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  issue.description,
                  style: const TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 12,
                  ),
                ),
                const SizedBox(height: 8),
                InkWell(
                  onTap: () => context.push(issue.actionRoute),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        issue.actionLabel,
                        style: TextStyle(
                          color: color,
                          fontWeight: FontWeight.bold,
                          fontSize: 12,
                        ),
                      ),
                      const SizedBox(width: 4),
                      Icon(Icons.arrow_forward, size: 14, color: color),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildAllSecureBanner() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.safe.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: AppColors.safe.withValues(alpha: 0.5)),
      ),
      child: Row(
        children: const [
          Icon(Icons.verified_user, color: AppColors.safe, size: 28),
          SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'All Core Defenses Active',
                  style: TextStyle(
                    color: AppColors.safe,
                    fontWeight: FontWeight.bold,
                    fontSize: 15,
                  ),
                ),
                SizedBox(height: 2),
                Text(
                  'No critical security vulnerabilities found. Keep biometrics and auto-lock enabled.',
                  style: TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 12,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildPillarsGrid(
    VaultProvider vault,
    PermissionProvider permissions,
    WifiProvider wifi,
    BreachProvider breach,
  ) {
    return GridView.count(
      crossAxisCount: 2,
      crossAxisSpacing: 12,
      mainAxisSpacing: 12,
      childAspectRatio: 1.15,
      shrinkWrap: true,
      physics: const NeverScrollableScrollPhysics(),
      children: [
        // Pillar 1: Password Vault
        _buildPillarCard(
          icon: Icons.lock_outline,
          title: 'Password Vault',
          metric: '${vault.items.length} Credentials',
          status: vault.isMasterPasswordSet ? 'Argon2id Active' : 'Setup Needed',
          isSecure: vault.isMasterPasswordSet,
          route: '/vault',
        ),

        // Pillar 2: App Permissions
        _buildPillarCard(
          icon: Icons.apps,
          title: 'Permissions',
          metric: '${permissions.totalCount} Audited',
          status: permissions.criticalCount > 0
              ? '${permissions.criticalCount} Risky Apps'
              : 'Clean Hygiene',
          isSecure: permissions.criticalCount == 0,
          route: '/tools/permissions',
        ),

        // Pillar 3: Wi-Fi Scanner
        _buildPillarCard(
          icon: Icons.wifi,
          title: 'Wi-Fi Security',
          metric: wifi.activeWifi?.band ?? '5 GHz Active',
          status: wifi.activeWifi?.securityType ?? 'WPA2 Protected',
          isSecure: wifi.activeWifi?.isOpen != true,
          route: '/tools/wifi',
        ),

        // Pillar 4: Phishing Shield
        _buildPillarCard(
          icon: Icons.shield_outlined,
          title: 'Phishing Shield',
          metric: 'Heuristics Ready',
          status: 'PK Fintech Guard',
          isSecure: true,
          route: '/tools/phishing',
        ),
      ],
    );
  }

  Widget _buildPillarCard({
    required IconData icon,
    required String title,
    required String metric,
    required String status,
    required bool isSecure,
    required String route,
  }) {
    final color = isSecure ? AppColors.safe : AppColors.danger;

    return InkWell(
      onTap: () => context.push(route),
      borderRadius: BorderRadius.circular(14),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: AppColors.surface,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: AppColors.cardBorder),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Icon(icon, color: AppColors.primary, size: 24),
                Container(
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(
                    color: color,
                    shape: BoxShape.circle,
                  ),
                ),
              ],
            ),
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.bold,
                    fontSize: 13,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  metric,
                  style: const TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 11,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  status,
                  style: TextStyle(
                    color: color,
                    fontWeight: FontWeight.bold,
                    fontSize: 10,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildSystemHardeningCard() {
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
              Icon(Icons.memory, color: AppColors.secondary, size: 20),
              SizedBox(width: 8),
              Text(
                'Operating System Hardening',
                style: TextStyle(
                  color: AppColors.textPrimary,
                  fontWeight: FontWeight.bold,
                  fontSize: 14,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          _buildHardeningRow(
            'FLAG_SECURE Window Protection',
            'Screenshots & recent-app switcher previews blocked',
            true,
          ),
          _buildHardeningRow(
            'Android Keystore Key Isolation',
            'Hardware-backed cryptographic storage',
            true,
          ),
          _buildHardeningRow(
            'Automated Clipboard Purge',
            'Purges sensitive copied credentials after 30 seconds',
            true,
          ),
        ],
      ),
    );
  }

  Widget _buildHardeningRow(String title, String desc, bool isActive) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.check, color: AppColors.safe, size: 16),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  desc,
                  style: const TextStyle(
                    color: AppColors.textHint,
                    fontSize: 10,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
