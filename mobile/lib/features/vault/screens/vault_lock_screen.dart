// ============================================
// VaultLockScreen — Master Password Setup & Unlock Screen
//
// WHY:
// 1. First Launch: Guides the user to create a strong Master Password.
//    Includes real-time password strength meter and warning that
//    zero-knowledge architecture means no one (not even the server)
//    can reset a forgotten master password.
// 2. Normal Flow: Acts as the biometric and PIN/password gate to
//    derive the decryption key and access the vault.
// ============================================

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/utils/password_generator.dart';
import '../providers/vault_provider.dart';

class VaultLockScreen extends StatefulWidget {
  const VaultLockScreen({super.key});

  @override
  State<VaultLockScreen> createState() => _VaultLockScreenState();
}

class _VaultLockScreenState extends State<VaultLockScreen> {
  final _passwordController = TextEditingController();
  final _confirmController = TextEditingController();
  bool _obscurePassword = true;
  bool _obscureConfirm = true;
  bool _isProcessing = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    // Auto-prompt biometrics if enabled
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final vault = context.read<VaultProvider>();
      if (vault.isMasterPasswordSet && vault.isBiometricEnabled) {
        vault.unlockWithBiometrics();
      }
    });
  }

  @override
  void dispose() {
    _passwordController.dispose();
    _confirmController.dispose();
    super.dispose();
  }

  Future<void> _handleUnlock() async {
    final password = _passwordController.text.trim();
    if (password.isEmpty) {
      setState(() => _errorMessage = 'Please enter your master password');
      return;
    }

    setState(() {
      _isProcessing = true;
      _errorMessage = null;
    });

    final success = await context.read<VaultProvider>().unlockWithPassword(password);

    if (mounted) {
      setState(() {
        _isProcessing = false;
        if (!success) {
          _errorMessage = 'Incorrect master password. Please try again.';
        }
      });
    }
  }

  Future<void> _handleSetup() async {
    final password = _passwordController.text.trim();
    final confirm = _confirmController.text.trim();

    if (password.length < 8) {
      setState(() => _errorMessage = 'Master password must be at least 8 characters');
      return;
    }

    if (password != confirm) {
      setState(() => _errorMessage = 'Passwords do not match');
      return;
    }

    setState(() {
      _isProcessing = true;
      _errorMessage = null;
    });

    final success = await context.read<VaultProvider>().setupMasterPassword(password);

    if (mounted) {
      setState(() {
        _isProcessing = false;
        if (!success) {
          _errorMessage = 'Failed to initialize vault. Please try again.';
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final vault = context.watch<VaultProvider>();
    final isSetupMode = !vault.isMasterPasswordSet;
    final strength = PasswordStrengthMeter.evaluate(_passwordController.text);

    return Scaffold(
      backgroundColor: AppColors.background,
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 16),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                // Glowing Lock Icon
                Container(
                  width: 90,
                  height: 90,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: AppColors.primary.withValues(alpha: 0.1),
                    border: Border.all(
                      color: AppColors.primary.withValues(alpha: 0.3),
                      width: 2,
                    ),
                  ),
                  child: Icon(
                    isSetupMode ? Icons.shield_outlined : Icons.lock_outline,
                    size: 44,
                    color: AppColors.primary,
                  ),
                ),
                const SizedBox(height: 20),

                Text(
                  isSetupMode ? 'Create Master Password' : 'Vault Locked',
                  style: const TextStyle(
                    fontSize: 24,
                    fontWeight: FontWeight.bold,
                    color: AppColors.textPrimary,
                  ),
                ),
                const SizedBox(height: 8),

                Text(
                  isSetupMode
                      ? 'This key encrypts everything. It is never sent to any server.'
                      : 'Enter your master password or use biometrics to unlock',
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: AppColors.textSecondary, fontSize: 14),
                ),
                const SizedBox(height: 28),

                // Error Message Banner
                if (_errorMessage != null) ...[
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: AppColors.danger.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: AppColors.danger),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.error_outline, color: AppColors.danger, size: 20),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            _errorMessage!,
                            style: const TextStyle(color: AppColors.danger, fontSize: 13),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                ],

                // Master Password Input
                TextField(
                  controller: _passwordController,
                  obscureText: _obscurePassword,
                  onChanged: (val) {
                    if (isSetupMode) setState(() {});
                  },
                  decoration: InputDecoration(
                    labelText: isSetupMode ? 'Create Master Password' : 'Enter Master Password',
                    prefixIcon: const Icon(Icons.key, color: AppColors.textHint),
                    suffixIcon: IconButton(
                      icon: Icon(
                        _obscurePassword ? Icons.visibility_off : Icons.visibility,
                        color: AppColors.textHint,
                      ),
                      onPressed: () => setState(() => _obscurePassword = !_obscurePassword),
                    ),
                  ),
                ),

                // Password Strength Meter (only in setup mode)
                if (isSetupMode && _passwordController.text.isNotEmpty) ...[
                  const SizedBox(height: 10),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: LinearProgressIndicator(
                      value: strength.score,
                      backgroundColor: AppColors.surfaceLight,
                      valueColor: AlwaysStoppedAnimation<Color>(
                        strength.percentage >= 70
                            ? AppColors.safe
                            : strength.percentage >= 40
                                ? AppColors.warning
                                : AppColors.danger,
                      ),
                      minHeight: 5,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: Text(
                      'Strength: ${strength.percentage}% — ${strength.feedback}',
                      style: TextStyle(
                        fontSize: 12,
                        color: strength.percentage >= 70
                            ? AppColors.safe
                            : strength.percentage >= 40
                                ? AppColors.warning
                                : AppColors.danger,
                      ),
                    ),
                  ),
                ],

                // Confirm Password Input (only in setup mode)
                if (isSetupMode) ...[
                  const SizedBox(height: 16),
                  TextField(
                    controller: _confirmController,
                    obscureText: _obscureConfirm,
                    decoration: InputDecoration(
                      labelText: 'Confirm Master Password',
                      prefixIcon: const Icon(Icons.check_circle_outline, color: AppColors.textHint),
                      suffixIcon: IconButton(
                        icon: Icon(
                          _obscureConfirm ? Icons.visibility_off : Icons.visibility,
                          color: AppColors.textHint,
                        ),
                        onPressed: () => setState(() => _obscureConfirm = !_obscureConfirm),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Zero-Knowledge Warning
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: AppColors.warning.withValues(alpha: 0.1),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: AppColors.warning.withValues(alpha: 0.4)),
                    ),
                    child: const Row(
                      children: [
                        Icon(Icons.warning_amber_rounded, color: AppColors.warning, size: 22),
                        SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            'Warning: Zero-Knowledge encryption means there is NO "Forgot Password". If you lose this password, your vault cannot be recovered.',
                            style: TextStyle(color: AppColors.textSecondary, fontSize: 12, height: 1.4),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],

                const SizedBox(height: 24),

                // Submit Button
                SizedBox(
                  width: double.infinity,
                  height: 50,
                  child: ElevatedButton(
                    onPressed: _isProcessing
                        ? null
                        : (isSetupMode ? _handleSetup : _handleUnlock),
                    child: _isProcessing
                        ? const SizedBox(
                            width: 24,
                            height: 24,
                            child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black),
                          )
                        : Text(isSetupMode ? 'Create & Encrypt Vault' : 'Unlock Vault'),
                  ),
                ),

                // Biometrics Shortcut Button (only when password is set)
                if (!isSetupMode) ...[
                  const SizedBox(height: 16),
                  OutlinedButton.icon(
                    onPressed: () async {
                      final success = await vault.unlockWithBiometrics();
                      if (!success && context.mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(vault.isBiometricEnabled
                                ? 'Biometric scan cancelled or not recognized. Use Master Password.'
                                : 'Biometric unlock is not enabled yet. Unlock with password, then toggle in Settings.'),
                            backgroundColor: vault.isBiometricEnabled ? AppColors.cyberRed : AppColors.cyberBlue,
                          ),
                        );
                      }
                    },
                    icon: const Icon(Icons.fingerprint, color: AppColors.primary),
                    label: const Text('Unlock with Biometrics', style: TextStyle(color: AppColors.primary)),
                    style: OutlinedButton.styleFrom(
                      side: const BorderSide(color: AppColors.primary),
                      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
