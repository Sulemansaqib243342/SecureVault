// ============================================
// SettingsScreen — App Settings & Preferences
// WHY: Central location for security preferences (auto-lock timer,
// clipboard clear time, biometric toggle) and app info.
// Phase 2: Static layout. Later phases will wire real settings.
// ============================================

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';
import '../../../core/network/threat_reporter_service.dart';
import '../../auth/providers/auth_provider.dart';
import '../../vault/providers/vault_provider.dart';

class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  int _clipboardClearSeconds = 30;

  @override
  Widget build(BuildContext context) {
    final vault = context.watch<VaultProvider>();

    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        padding: const EdgeInsets.symmetric(vertical: 8),
        children: [
          // ── Security Section ──
          _buildSectionHeader('Security'),
          _buildSettingsTile(
            icon: Icons.fingerprint,
            title: 'Biometric Unlock',
            subtitle: vault.isBiometricEnabled
                ? 'Fingerprint unlock enabled'
                : 'Use fingerprint to unlock vault',
            trailing: Switch(
              value: vault.isBiometricEnabled,
              activeThumbColor: AppColors.primary,
              onChanged: (val) async {
                await _handleBiometricToggle(context, vault, val);
              },
            ),
          ),
          _buildSettingsTile(
            icon: Icons.timer_outlined,
            title: 'Auto-Lock Timer',
            subtitle: vault.autoLockMinutes == 0
                ? 'Immediately when backgrounded'
                : '${vault.autoLockMinutes} minute${vault.autoLockMinutes > 1 ? "s" : ""}',
            onTap: () => _showAutoLockDialog(vault),
          ),
          _buildSettingsTile(
            icon: Icons.content_paste_off,
            title: 'Clipboard Auto-Clear',
            subtitle: _clipboardClearSeconds == 0 ? 'Disabled' : '$_clipboardClearSeconds seconds',
            onTap: _showClipboardClearDialog,
          ),
          _buildSettingsTile(
            icon: Icons.bolt,
            title: 'Android System Autofill',
            subtitle: 'Enable SecureVault in phone settings to autofill passwords in other apps',
            onTap: () async {
              const MethodChannel('com.securevault.app/permissions').invokeMethod('openAutofillSettings');
            },
          ),
          FutureBuilder<bool>(
            future: ThreatReporterService().isTelemetryOptIn(),
            builder: (context, snapshot) {
              final optedIn = snapshot.data ?? false;
              return _buildSettingsTile(
                icon: Icons.analytics_outlined,
                title: 'Anonymous Threat Telemetry (Opt-In)',
                subtitle: 'Share coarse threat counts/categories with SOC. Never sends URLs, SMS text, SSIDs, or app names.',
                trailing: Switch(
                  value: optedIn,
                  activeThumbColor: AppColors.primary,
                  onChanged: (val) async {
                    await ThreatReporterService().setTelemetryOptIn(val);
                    if (mounted) setState(() {});
                  },
                ),
              );
            },
          ),

          const Divider(indent: 16, endIndent: 16),

          // ── Data Section ──
          _buildSectionHeader('Data & Cloud Sync'),
          Consumer<AuthProvider>(
            builder: (context, auth, _) {
              if (auth.isLoggedIn) {
                return Column(
                  children: [
                    _buildSettingsTile(
                      icon: Icons.account_circle,
                      title: 'Signed in as',
                      subtitle: auth.userEmail ?? 'Authenticated User',
                      trailing: TextButton(
                        onPressed: () async {
                          await auth.logout();
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(content: Text('Logged out from cloud sync.')),
                            );
                          }
                        },
                        child: const Text('Sign Out', style: TextStyle(color: AppColors.cyberRed)),
                      ),
                    ),
                    _buildSettingsTile(
                      icon: Icons.cloud_sync,
                      title: 'Sync Now',
                      subtitle: 'Push local updates & fetch cloud items',
                      onTap: () async {
                        final vault = context.read<VaultProvider>();
                        final res = await vault.syncWithCloud();
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text(res.success
                                  ? 'Synced successfully! (+${res.itemsUploaded} up, +${res.itemsDownloaded} down)'
                                  : (res.error ?? 'Sync failed')),
                              backgroundColor: res.success ? AppColors.cyberGreen : AppColors.cyberRed,
                            ),
                          );
                        }
                      },
                    ),
                  ],
                );
              } else {
                return _buildSettingsTile(
                  icon: Icons.cloud_queue,
                  title: 'Cloud Sync Account',
                  subtitle: 'Sign in to enable cross-device zero-knowledge sync',
                  trailing: ElevatedButton(
                    onPressed: () => context.push('/login'),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: AppColors.cyberBlue,
                      foregroundColor: Colors.black,
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                    ),
                    child: const Text('Sign In', style: TextStyle(fontWeight: FontWeight.bold)),
                  ),
                );
              }
            },
          ),
          _buildSettingsTile(
            icon: Icons.password_outlined,
            title: 'Change Master Password',
            subtitle: 'Re-encrypt vault with a new Master Password',
            onTap: () => _showChangeMasterPasswordDialog(vault),
          ),
          _buildSettingsTile(
            icon: Icons.download_outlined,
            title: 'Export Encrypted Backup',
            subtitle: 'Password-protected AES-256-GCM + Argon2id backup',
            onTap: () => _showExportVaultDialog(vault),
          ),
          _buildSettingsTile(
            icon: Icons.upload_outlined,
            title: 'Import Encrypted Backup',
            subtitle: 'Restore items from a password-protected backup',
            onTap: () => _showImportVaultDialog(vault),
          ),
          FutureBuilder<String>(
            future: ApiClient.instance.getBaseUrl(),
            builder: (context, snapshot) {
              final currentUrl = snapshot.data ?? ApiEndpoints.defaultBaseUrl;
              return _buildSettingsTile(
                icon: Icons.dns_outlined,
                title: 'Backend Server URL',
                subtitle: currentUrl,
                onTap: () => _showServerUrlDialog(context, currentUrl),
              );
            },
          ),

          const Divider(indent: 16, endIndent: 16),

          // ── App Info Section ──
          _buildSectionHeader('App'),
          _buildSettingsTile(
            icon: Icons.info_outline,
            title: 'About SecureVault',
            subtitle: 'Version, developer info, credits',
            onTap: () => context.go('/settings/about'),
          ),
          _buildSettingsTile(
            icon: Icons.description_outlined,
            title: 'Privacy Policy',
            subtitle: 'Zero-Knowledge cryptographic architecture guarantee',
            onTap: _showPrivacyPolicyDialog,
          ),
        ],
      ),
    );
  }

  /// Section header label
  Widget _buildSectionHeader(String title) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 4),
      child: Text(
        title.toUpperCase(),
        style: const TextStyle(
          color: AppColors.primary,
          fontSize: 12,
          fontWeight: FontWeight.w700,
          letterSpacing: 1.2,
        ),
      ),
    );
  }

  /// Reusable settings list tile
  Widget _buildSettingsTile({
    required IconData icon,
    required String title,
    required String subtitle,
    Widget? trailing,
    VoidCallback? onTap,
  }) {
    return ListTile(
      leading: Container(
        padding: const EdgeInsets.all(8),
        decoration: BoxDecoration(
          color: AppColors.surfaceLight,
          borderRadius: BorderRadius.circular(8),
        ),
        child: Icon(icon, color: AppColors.textSecondary, size: 22),
      ),
      title: Text(
        title,
        style: const TextStyle(
          color: AppColors.textPrimary,
          fontSize: 15,
          fontWeight: FontWeight.w500,
        ),
      ),
      subtitle: Text(
        subtitle,
        style: const TextStyle(color: AppColors.textHint, fontSize: 13),
      ),
      trailing: trailing ??
          (onTap != null
              ? const Icon(Icons.chevron_right, color: AppColors.textHint)
              : null),
      onTap: onTap,
    );
  }

  Future<void> _handleBiometricToggle(
    BuildContext context,
    VaultProvider vault,
    bool enable,
  ) async {
    final messenger = ScaffoldMessenger.of(context);
    if (!vault.isMasterPasswordSet) {
      messenger.showSnackBar(
        const SnackBar(
          content: Text('Please set up your Master Password in the Vault first.'),
          backgroundColor: AppColors.cyberBlue,
        ),
      );
      return;
    }

    if (enable) {
      if (vault.isUnlocked) {
        final success = await vault.setBiometricsEnabled(true);
        if (success) {
          messenger.showSnackBar(
            const SnackBar(
              content: Text('Biometric unlock enabled successfully!'),
              backgroundColor: AppColors.cyberGreen,
            ),
          );
        } else {
          messenger.showSnackBar(
            const SnackBar(
              content: Text('Fingerprint verification cancelled or not configured on this device.'),
              backgroundColor: AppColors.cyberRed,
            ),
          );
        }
      } else {
        // Vault is locked: prompt master password to derive key and enable
        _showEnableBiometricsPasswordDialog(context, vault);
      }
    } else {
      await vault.setBiometricsEnabled(false);
      messenger.showSnackBar(
        const SnackBar(
          content: Text('Biometric unlock disabled.'),
        ),
      );
    }
  }

  void _showEnableBiometricsPasswordDialog(BuildContext context, VaultProvider vault) {
    final pwdController = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) {
        return AlertDialog(
          backgroundColor: AppColors.surface,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          title: const Text('Verify Master Password', style: TextStyle(color: Colors.white, fontSize: 18)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'Enter your master password to authorize and configure biometric unlock:',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 13),
              ),
              const SizedBox(height: 14),
              TextField(
                controller: pwdController,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: InputDecoration(
                  labelText: 'Master Password',
                  filled: true,
                  fillColor: AppColors.background,
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel', style: TextStyle(color: AppColors.textSecondary)),
            ),
            ElevatedButton(
              onPressed: () async {
                final pwd = pwdController.text;
                if (pwd.isEmpty) return;
                final messenger = ScaffoldMessenger.of(context);
                Navigator.pop(ctx);
                final success = await vault.enableBiometricsWithPassword(pwd);
                if (success) {
                  messenger.showSnackBar(
                    const SnackBar(
                      content: Text('Biometric unlock enabled!'),
                      backgroundColor: AppColors.cyberGreen,
                    ),
                  );
                } else {
                  messenger.showSnackBar(
                    const SnackBar(
                      content: Text('Incorrect password or biometrics cancelled.'),
                      backgroundColor: AppColors.cyberRed,
                    ),
                  );
                }
              },
              style: ElevatedButton.styleFrom(
                backgroundColor: AppColors.primary,
                foregroundColor: Colors.black,
              ),
              child: const Text('Enable'),
            ),
          ],
        );
      },
    );
  }

  void _showServerUrlDialog(BuildContext context, String currentUrl) {
    if (kReleaseMode) {
      showDialog(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: AppColors.surface,
          title: const Text('Production Backend URL', style: TextStyle(color: Colors.white, fontSize: 18)),
          content: Text(
            'Release builds enforce HTTPS and are locked to:\n\n$currentUrl\n\nCustom HTTP URL overrides are only enabled in debug builds.',
            style: const TextStyle(color: AppColors.textSecondary, fontSize: 13),
          ),
          actions: [
            ElevatedButton(
              onPressed: () => Navigator.pop(ctx),
              style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
              child: const Text('OK'),
            ),
          ],
        ),
      );
      return;
    }

    final controller = TextEditingController(text: currentUrl);

    showDialog(
      context: context,
      builder: (ctx) {
        return AlertDialog(
          backgroundColor: AppColors.surface,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          title: const Text('Backend API Server URL (Debug)', style: TextStyle(color: Colors.white, fontSize: 18)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'Select preset or enter your backend API URL (e.g. your PC LAN IP in debug mode):',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 13),
              ),
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      onPressed: () {
                        controller.text = 'http://10.0.2.2:5050/api/v1';
                      },
                      style: OutlinedButton.styleFrom(
                        foregroundColor: AppColors.primary,
                        side: const BorderSide(color: AppColors.primary),
                        padding: const EdgeInsets.symmetric(vertical: 8),
                      ),
                      child: const Text('Emulator (10.0.2.2)', style: TextStyle(fontSize: 11)),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: OutlinedButton(
                      onPressed: () {
                        controller.text = 'https://securevault001.vercel.app/api/v1';
                      },
                      style: OutlinedButton.styleFrom(
                        foregroundColor: AppColors.cyberBlue,
                        side: const BorderSide(color: AppColors.cyberBlue),
                        padding: const EdgeInsets.symmetric(vertical: 8),
                      ),
                      child: const Text('Vercel Production', style: TextStyle(fontSize: 11)),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              TextField(
                controller: controller,
                style: const TextStyle(color: Colors.white, fontSize: 14),
                decoration: InputDecoration(
                  labelText: 'API Base URL',
                  filled: true,
                  fillColor: AppColors.background,
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel', style: TextStyle(color: AppColors.textSecondary)),
            ),
            ElevatedButton(
              onPressed: () async {
                final newUrl = controller.text.trim();
                if (newUrl.isNotEmpty) {
                  final messenger = ScaffoldMessenger.of(context);
                  Navigator.pop(ctx);
                  await ApiClient.instance.setBaseUrl(newUrl);
                  if (mounted) setState(() {});
                  messenger.showSnackBar(
                    SnackBar(
                      content: Text('API Server URL updated to: $newUrl'),
                      backgroundColor: AppColors.cyberGreen,
                    ),
                  );
                }
              },
              style: ElevatedButton.styleFrom(
                backgroundColor: AppColors.primary,
                foregroundColor: Colors.black,
              ),
              child: const Text('Save'),
            ),
          ],
        );
      },
    );
  }

  void _showAutoLockDialog(VaultProvider vault) {
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Auto-Lock Timer', style: TextStyle(color: Colors.white)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [0, 1, 5].map((mins) {
            final isSelected = vault.autoLockMinutes == mins;
            final label = mins == 0
                ? 'Immediately (on background)'
                : '$mins minute${mins > 1 ? "s" : ""}';
            return ListTile(
              title: Text(
                label,
                style: const TextStyle(color: Colors.white, fontSize: 14),
              ),
              trailing: isSelected ? const Icon(Icons.check, color: AppColors.primary) : null,
              onTap: () async {
                await vault.setAutoLockMinutes(mins);
                if (ctx.mounted) Navigator.pop(ctx);
                if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text('Auto-lock set to: $label'),
                      backgroundColor: AppColors.cyberGreen,
                    ),
                  );
                }
              },
            );
          }).toList(),
        ),
      ),
    );
  }

  void _showClipboardClearDialog() {
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Clipboard Auto-Clear', style: TextStyle(color: Colors.white)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [15, 30, 60, 0].map((secs) {
            final isSelected = _clipboardClearSeconds == secs;
            return ListTile(
              title: Text(
                secs == 0 ? 'Never Auto-Clear' : '$secs seconds',
                style: const TextStyle(color: Colors.white, fontSize: 14),
              ),
              trailing: isSelected ? const Icon(Icons.check, color: AppColors.primary) : null,
              onTap: () {
                setState(() => _clipboardClearSeconds = secs);
                Navigator.pop(ctx);
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text('Clipboard auto-clear set to: ${secs == 0 ? "Disabled" : "$secs seconds"}'),
                    backgroundColor: AppColors.cyberGreen,
                  ),
                );
              },
            );
          }).toList(),
        ),
      ),
    );
  }

  void _showChangeMasterPasswordDialog(VaultProvider vault) {
    if (!vault.isUnlocked) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please unlock your vault first.'),
          backgroundColor: AppColors.warning,
        ),
      );
      return;
    }

    final currentCtrl = TextEditingController();
    final newCtrl = TextEditingController();
    var busy = false;

    showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          backgroundColor: AppColors.surface,
          title: const Text('Change Master Password', style: TextStyle(color: Colors.white)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: currentCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(labelText: 'Current Master Password'),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: newCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(labelText: 'New Master Password (min 8 chars)'),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: busy ? null : () => Navigator.pop(ctx),
              child: const Text('Cancel'),
            ),
            ElevatedButton(
              style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
              onPressed: busy
                  ? null
                  : () async {
                      setState(() => busy = true);
                      final ok = await vault.changeMasterPassword(
                        currentPassword: currentCtrl.text,
                        newPassword: newCtrl.text,
                      );
                      if (!ctx.mounted) return;
                      Navigator.pop(ctx);
                      if (!mounted) return;
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(
                            ok
                                ? 'Master password changed and vault re-encrypted.'
                                : 'Failed: check current password and ensure new password is 8+ chars.',
                          ),
                          backgroundColor: ok ? AppColors.safe : AppColors.danger,
                        ),
                      );
                    },
              child: Text(busy ? 'Re-encrypting...' : 'Update'),
            ),
          ],
        ),
      ),
    );
  }

  void _showExportVaultDialog(VaultProvider vault) {
    if (!vault.isUnlocked) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please unlock your vault first to export backup.'),
          backgroundColor: AppColors.warning,
        ),
      );
      return;
    }

    final pwdCtrl = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Export Encrypted Backup', style: TextStyle(color: Colors.white)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'Enter a strong backup password (8+ chars). Your items will be encrypted with Argon2id + AES-256-GCM.',
              style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: pwdCtrl,
              obscureText: true,
              style: const TextStyle(color: Colors.white),
              decoration: const InputDecoration(labelText: 'Backup Password'),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
            onPressed: () async {
              try {
                final jsonStr = await vault.exportEncryptedBackup(pwdCtrl.text);
                await Clipboard.setData(ClipboardData(text: jsonStr));
                if (!ctx.mounted) return;
                Navigator.pop(ctx);
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text('Encrypted backup for ${vault.items.length} items copied to clipboard.'),
                    backgroundColor: AppColors.safe,
                  ),
                );
              } catch (e) {
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text('Export failed: $e'), backgroundColor: AppColors.danger),
                );
              }
            },
            child: const Text('Export & Copy'),
          ),
        ],
      ),
    );
  }

  void _showImportVaultDialog(VaultProvider vault) {
    if (!vault.isUnlocked) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please unlock your vault first to import a backup.'),
          backgroundColor: AppColors.warning,
        ),
      );
      return;
    }

    final jsonCtrl = TextEditingController();
    final pwdCtrl = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Import Encrypted Backup', style: TextStyle(color: Colors.white)),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: jsonCtrl,
                maxLines: 4,
                style: const TextStyle(color: Colors.white, fontSize: 11, fontFamily: 'monospace'),
                decoration: const InputDecoration(labelText: 'Paste Encrypted Backup JSON'),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: pwdCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(labelText: 'Backup Password'),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
            onPressed: () async {
              try {
                final count = await vault.importEncryptedBackup(
                  backupJson: jsonCtrl.text.trim(),
                  backupPassword: pwdCtrl.text,
                );
                if (!ctx.mounted) return;
                Navigator.pop(ctx);
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text('Imported $count item(s) into vault.'),
                    backgroundColor: AppColors.safe,
                  ),
                );
              } catch (e) {
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text('Import failed: $e'), backgroundColor: AppColors.danger),
                );
              }
            },
            child: const Text('Import'),
          ),
        ],
      ),
    );
  }

  void _showPrivacyPolicyDialog() {
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Row(
          children: [
            Icon(Icons.shield, color: AppColors.cyberGreen, size: 20),
            SizedBox(width: 8),
            Text('Zero-Knowledge Guarantee', style: TextStyle(color: Colors.white, fontSize: 16)),
          ],
        ),
        content: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: const [
              Text(
                '1. Client-Side Encryption\nAll credentials and notes are encrypted on your physical device using AES-256-GCM. Plaintext never leaves your phone.\n',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 12.5, height: 1.4),
              ),
              Text(
                '2. Zero-Knowledge Master Key\nYour Master Password is processed with memory-hard Argon2id. Neither SecureVault servers nor administrators have access to your keys.\n',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 12.5, height: 1.4),
              ),
              Text(
                '3. Defensive Telemetry Only\nThe SOC Admin hub collects strictly anonymized security telemetry counts (blocked phishing links, malicious SMS) for cybersecurity research and presentation defense.',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 12.5, height: 1.4),
              ),
            ],
          ),
        ),
        actions: [
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: AppColors.primary, foregroundColor: Colors.black),
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Understood'),
          ),
        ],
      ),
    );
  }
}
