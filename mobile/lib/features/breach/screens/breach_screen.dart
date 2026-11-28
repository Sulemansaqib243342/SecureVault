// ============================================
// BreachScreen — HaveIBeenPwned k-Anonymity Breach Checker
// Provides real-time password leakage checking via HIBP,
// email breach exploration, and automated full-vault credential auditing.
// ============================================

import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../vault/providers/vault_provider.dart';
import '../providers/breach_provider.dart';

class BreachScreen extends StatefulWidget {
  const BreachScreen({super.key});

  @override
  State<BreachScreen> createState() => _BreachScreenState();
}

class _BreachScreenState extends State<BreachScreen>
    with SingleTickerProviderStateMixin {
  late TabController _tabController;
  final TextEditingController _passwordController = TextEditingController();
  final TextEditingController _emailController = TextEditingController();
  bool _obscurePassword = true;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 3, vsync: this);
  }

  @override
  void dispose() {
    _tabController.dispose();
    _passwordController.dispose();
    _emailController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('Breach Checker'),
        backgroundColor: AppColors.background,
        elevation: 0,
        bottom: TabBar(
          controller: _tabController,
          indicatorColor: AppColors.primary,
          labelColor: AppColors.primary,
          unselectedLabelColor: AppColors.textSecondary,
          tabs: const [
            Tab(icon: Icon(Icons.password), text: 'Password'),
            Tab(icon: Icon(Icons.email), text: 'Email'),
            Tab(icon: Icon(Icons.security), text: 'Vault Audit'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabController,
        children: [
          _buildPasswordTab(),
          _buildEmailTab(),
          _buildVaultAuditTab(),
        ],
      ),
    );
  }

  // ──────────────────────────────────────────────
  // TAB 1: Password Check (k-Anonymity)
  // ──────────────────────────────────────────────
  Widget _buildPasswordTab() {
    return Consumer<BreachProvider>(
      builder: (context, provider, child) {
        final result = provider.passwordResult;
        final error = provider.passwordError;
        final isLoading = provider.isLoadingPassword;

        return SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              // Info Banner explaining k-Anonymity
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: AppColors.surface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: AppColors.cardBorder),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.shield_outlined,
                        color: AppColors.primary, size: 32),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: const [
                          Text(
                            'k-Anonymity Protected',
                            style: TextStyle(
                              color: AppColors.textPrimary,
                              fontWeight: FontWeight.bold,
                              fontSize: 15,
                            ),
                          ),
                          SizedBox(height: 4),
                          Text(
                            'Your password never leaves this device. Only the first 5 characters of its SHA-1 hash are sent to HaveIBeenPwned.',
                            style: TextStyle(
                              color: AppColors.textSecondary,
                              fontSize: 12,
                              height: 1.4,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),

              const SizedBox(height: 24),

              // Password Input Field
              TextField(
                controller: _passwordController,
                obscureText: _obscurePassword,
                style: const TextStyle(color: AppColors.textPrimary),
                decoration: InputDecoration(
                  labelText: 'Enter Password to Check',
                  labelStyle: const TextStyle(color: AppColors.textSecondary),
                  hintText: 'e.g. MySecretPass#2026',
                  hintStyle: const TextStyle(color: AppColors.textHint),
                  prefixIcon:
                      const Icon(Icons.lock_outline, color: AppColors.primary),
                  suffixIcon: IconButton(
                    icon: Icon(
                      _obscurePassword
                          ? Icons.visibility_off
                          : Icons.visibility,
                      color: AppColors.textSecondary,
                    ),
                    onPressed: () {
                      setState(() {
                        _obscurePassword = !_obscurePassword;
                      });
                    },
                  ),
                  filled: true,
                  fillColor: AppColors.surface,
                  enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: const BorderSide(color: AppColors.cardBorder),
                  ),
                  focusedBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: const BorderSide(color: AppColors.primary),
                  ),
                ),
              ),

              const SizedBox(height: 16),

              // Check Button
              ElevatedButton.icon(
                onPressed: isLoading
                    ? null
                    : () {
                        final pwd = _passwordController.text;
                        if (pwd.isEmpty) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text('Please enter a password to check'),
                              backgroundColor: AppColors.warning,
                            ),
                          );
                          return;
                        }
                        provider.checkPassword(pwd);
                      },
                icon: isLoading
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: AppColors.background,
                        ),
                      )
                    : const Icon(Icons.search),
                label: Text(isLoading ? 'Checking...' : 'Check Password'),
                style: ElevatedButton.styleFrom(
                  backgroundColor: AppColors.primary,
                  foregroundColor: AppColors.background,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  textStyle: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),

              const SizedBox(height: 24),

              // Error display
              if (error != null)
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppColors.danger.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: AppColors.danger),
                  ),
                  child: Row(
                    children: [
                      const Icon(Icons.error_outline,
                          color: AppColors.danger),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          error,
                          style: const TextStyle(color: AppColors.danger),
                        ),
                      ),
                    ],
                  ),
                ),

              // Result display
              if (result != null) ...[
                Container(
                  padding: const EdgeInsets.all(20),
                  decoration: BoxDecoration(
                    color: AppColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(
                      color:
                          result.isPwned ? AppColors.danger : AppColors.safe,
                      width: 1.5,
                    ),
                  ),
                  child: Column(
                    children: [
                      Icon(
                        result.isPwned
                            ? Icons.warning_amber_rounded
                            : Icons.check_circle_outline,
                        color:
                            result.isPwned ? AppColors.danger : AppColors.safe,
                        size: 54,
                      ),
                      const SizedBox(height: 12),
                      Text(
                        result.isPwned
                            ? 'Compromised Password!'
                            : 'Good News: No Breach Found',
                        style: TextStyle(
                          fontSize: 20,
                          fontWeight: FontWeight.bold,
                          color: result.isPwned
                              ? AppColors.danger
                              : AppColors.safe,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        result.isPwned
                            ? 'This password was exposed ${NumberFormat('#,###').format(result.breachCount)} times across public data breaches.'
                            : 'This password does not appear in known public data breach records.',
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          color: AppColors.textSecondary,
                          fontSize: 14,
                          height: 1.4,
                        ),
                      ),
                      const SizedBox(height: 16),
                      Divider(color: AppColors.divider),
                      const SizedBox(height: 8),
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          const Text(
                            'SHA-1 Prefix Sent:',
                            style: TextStyle(
                              color: AppColors.textHint,
                              fontSize: 12,
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 8, vertical: 4),
                            decoration: BoxDecoration(
                              color: AppColors.surfaceLight,
                              borderRadius: BorderRadius.circular(6),
                            ),
                            child: Text(
                              result.sha1Prefix,
                              style: const TextStyle(
                                color: AppColors.primary,
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.bold,
                                fontSize: 13,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      if (result.isPwned)
                        Container(
                          margin: const EdgeInsets.only(top: 12),
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: AppColors.danger.withValues(alpha: 0.1),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Row(
                            children: const [
                              Icon(Icons.report_problem,
                                  color: AppColors.danger, size: 20),
                              SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  'Recommendation: Do not use this password for any account. Generate a random 16+ character password.',
                                  style: TextStyle(
                                    color: AppColors.danger,
                                    fontSize: 12,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        );
      },
    );
  }

  // ──────────────────────────────────────────────
  // TAB 2: Email Breach Lookup
  // ──────────────────────────────────────────────
  Widget _buildEmailTab() {
    return Consumer<BreachProvider>(
      builder: (context, provider, child) {
        final breaches = provider.emailBreaches;
        final error = provider.emailError;
        final isLoading = provider.isLoadingEmail;

        return SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _emailController,
                keyboardType: TextInputType.emailAddress,
                style: const TextStyle(color: AppColors.textPrimary),
                decoration: InputDecoration(
                  labelText: 'Enter Email Address',
                  labelStyle: const TextStyle(color: AppColors.textSecondary),
                  hintText: 'e.g. name@example.com',
                  hintStyle: const TextStyle(color: AppColors.textHint),
                  prefixIcon:
                      const Icon(Icons.email_outlined, color: AppColors.secondary),
                  filled: true,
                  fillColor: AppColors.surface,
                  enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: const BorderSide(color: AppColors.cardBorder),
                  ),
                  focusedBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: const BorderSide(color: AppColors.secondary),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              ElevatedButton.icon(
                onPressed: isLoading
                    ? null
                    : () {
                        final email = _emailController.text;
                        if (email.isEmpty) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text('Please enter an email address'),
                              backgroundColor: AppColors.warning,
                            ),
                          );
                          return;
                        }
                        provider.checkEmail(email);
                      },
                icon: isLoading
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: AppColors.background,
                        ),
                      )
                    : const Icon(Icons.travel_explore),
                label: Text(isLoading ? 'Searching Breaches...' : 'Scan Email'),
                style: ElevatedButton.styleFrom(
                  backgroundColor: AppColors.secondary,
                  foregroundColor: Colors.white,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  textStyle: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const SizedBox(height: 24),
              if (error != null)
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppColors.danger.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: AppColors.danger),
                  ),
                  child: Text(
                    error,
                    style: const TextStyle(color: AppColors.danger),
                  ),
                ),
              if (breaches != null) ...[
                Row(
                  children: [
                    Text(
                      'Breaches Found: ${breaches.length}',
                      style: const TextStyle(
                        color: AppColors.textPrimary,
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                if (breaches.isEmpty)
                  Container(
                    padding: const EdgeInsets.all(24),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: AppColors.safe),
                    ),
                    child: const Center(
                      child: Text(
                        'Clean! No breaches discovered for this address.',
                        style: TextStyle(color: AppColors.safe),
                      ),
                    ),
                  )
                else
                  ...breaches.map(
                    (b) => Container(
                      margin: const EdgeInsets.only(bottom: 14),
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: AppColors.cardBorder),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                b.title,
                                style: const TextStyle(
                                  color: AppColors.textPrimary,
                                  fontSize: 17,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                              Container(
                                padding: const EdgeInsets.symmetric(
                                    horizontal: 8, vertical: 4),
                                decoration: BoxDecoration(
                                  color: AppColors.danger.withValues(alpha: 0.2),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: Text(
                                  b.breachDate,
                                  style: const TextStyle(
                                    color: AppColors.danger,
                                    fontSize: 12,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          Text(
                            b.description,
                            style: const TextStyle(
                              color: AppColors.textSecondary,
                              fontSize: 13,
                              height: 1.4,
                            ),
                          ),
                          const SizedBox(height: 12),
                          Wrap(
                            spacing: 6,
                            runSpacing: 6,
                            children: b.dataClasses
                                .map(
                                  (dc) => Chip(
                                    label: Text(
                                      dc,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        color: AppColors.textPrimary,
                                      ),
                                    ),
                                    backgroundColor: AppColors.surfaceLight,
                                    padding: EdgeInsets.zero,
                                    visualDensity: VisualDensity.compact,
                                  ),
                                )
                                .toList(),
                          ),
                        ],
                      ),
                    ),
                  ),
              ],
            ],
          ),
        );
      },
    );
  }

  // ──────────────────────────────────────────────
  // TAB 3: Full Vault Automated Audit
  // ──────────────────────────────────────────────
  Widget _buildVaultAuditTab() {
    final vaultProvider = Provider.of<VaultProvider>(context);

    return Consumer<BreachProvider>(
      builder: (context, provider, child) {
        final isAuditing = provider.isAuditingVault;
        final progress = provider.auditProgress;
        final results = provider.vaultAuditResults;
        final error = provider.vaultAuditError;

        return SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Container(
                padding: const EdgeInsets.all(18),
                decoration: BoxDecoration(
                  color: AppColors.surface,
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: AppColors.cardBorder),
                ),
                child: Column(
                  children: [
                    const Icon(Icons.security_update_good,
                        color: AppColors.primary, size: 48),
                    const SizedBox(height: 12),
                    const Text(
                      'Zero-Knowledge Vault Audit',
                      style: TextStyle(
                        color: AppColors.textPrimary,
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 6),
                    const Text(
                      'Scans all passwords stored in your encrypted vault against HaveIBeenPwned without exposing credentials.',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: AppColors.textSecondary,
                        fontSize: 13,
                        height: 1.4,
                      ),
                    ),
                    const SizedBox(height: 16),
                    ElevatedButton.icon(
                      onPressed: isAuditing
                          ? null
                          : () {
                              if (!vaultProvider.isUnlocked) {
                                ScaffoldMessenger.of(context).showSnackBar(
                                  const SnackBar(
                                    content: Text('Please unlock your vault first!'),
                                    backgroundColor: AppColors.warning,
                                  ),
                                );
                                return;
                              }
                              provider.auditVault(vaultProvider);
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
                          : const Icon(Icons.play_arrow),
                      label: Text(
                        isAuditing
                            ? 'Auditing Vault (${(progress * 100).toInt()}%)...'
                            : 'Start Full Vault Audit',
                      ),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: AppColors.primary,
                        foregroundColor: AppColors.background,
                        padding: const EdgeInsets.symmetric(
                            horizontal: 24, vertical: 12),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(10),
                        ),
                      ),
                    ),
                    if (isAuditing) ...[
                      const SizedBox(height: 14),
                      LinearProgressIndicator(
                        value: progress,
                        backgroundColor: AppColors.surfaceLight,
                        valueColor:
                            const AlwaysStoppedAnimation(AppColors.primary),
                      ),
                    ],
                  ],
                ),
              ),

              const SizedBox(height: 20),

              if (error != null)
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: AppColors.danger.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: AppColors.danger),
                  ),
                  child: Text(
                    error,
                    style: const TextStyle(color: AppColors.danger),
                  ),
                ),

              if (results.isNotEmpty) ...[
                const Text(
                  'Audit Results',
                  style: TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 18,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 10),
                // 3-category summary cards: Leaked / Reused / Weak
                Row(
                  children: [
                    _buildAuditSummaryChip(
                      'Leaked',
                      provider.pwnedVaultItemsCount,
                      AppColors.danger,
                    ),
                    const SizedBox(width: 8),
                    _buildAuditSummaryChip(
                      'Reused',
                      provider.reusedVaultItemsCount,
                      AppColors.warning,
                    ),
                    const SizedBox(width: 8),
                    _buildAuditSummaryChip(
                      'Weak',
                      provider.weakVaultItemsCount,
                      Colors.orangeAccent,
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                ...results.map(
                  (r) {
                    final hasIssue = r.isPwned || r.isReused || r.isWeak;
                    final borderColor = r.isPwned
                        ? AppColors.danger
                        : (r.isReused || r.isWeak)
                            ? AppColors.warning
                            : AppColors.cardBorder;
                    return Container(
                      margin: const EdgeInsets.only(bottom: 12),
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: borderColor),
                      ),
                      child: Row(
                        children: [
                          Icon(
                            hasIssue
                                ? Icons.warning_amber
                                : Icons.check_circle_outline,
                            color: r.isPwned
                                ? AppColors.danger
                                : hasIssue
                                    ? AppColors.warning
                                    : AppColors.safe,
                            size: 30,
                          ),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  r.title,
                                  style: const TextStyle(
                                    color: AppColors.textPrimary,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 15,
                                  ),
                                ),
                                if (r.username.isNotEmpty)
                                  Text(
                                    r.username,
                                    style: const TextStyle(
                                      color: AppColors.textSecondary,
                                      fontSize: 12,
                                    ),
                                  ),
                                if (hasIssue) ...[
                                  const SizedBox(height: 6),
                                  Wrap(
                                    spacing: 6,
                                    runSpacing: 4,
                                    children: [
                                      if (r.isPwned)
                                        _buildIssueTag(
                                          'LEAKED (${NumberFormat('#,###').format(r.breachCount)}x)',
                                          AppColors.danger,
                                        ),
                                      if (r.isReused)
                                        _buildIssueTag('REUSED', AppColors.warning),
                                      if (r.isWeak)
                                        _buildIssueTag('WEAK', Colors.orangeAccent),
                                    ],
                                  ),
                                ],
                              ],
                            ),
                          ),
                          if (!hasIssue)
                            const Text(
                              'SAFE',
                              style: TextStyle(
                                color: AppColors.safe,
                                fontSize: 12,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                        ],
                      ),
                    );
                  },
                ),
              ],
            ],
          ),
        );
      },
    );
  }

  Widget _buildAuditSummaryChip(String label, int count, Color color) {
    return Expanded(
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 8),
        decoration: BoxDecoration(
          color: (count > 0 ? color : AppColors.safe).withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: (count > 0 ? color : AppColors.safe).withValues(alpha: 0.4),
          ),
        ),
        child: Column(
          children: [
            Text(
              '$count',
              style: TextStyle(
                color: count > 0 ? color : AppColors.safe,
                fontSize: 18,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 2),
            Text(
              label,
              style: const TextStyle(
                color: AppColors.textSecondary,
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildIssueTag(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.18),
        borderRadius: BorderRadius.circular(5),
      ),
      child: Text(
        text,
        style: TextStyle(
          color: color,
          fontSize: 10.5,
          fontWeight: FontWeight.bold,
        ),
      ),
    );
  }
}
