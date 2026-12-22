// ============================================
// SettingsScreen — App Settings & Preferences
// WHY: Central location for security preferences (auto-lock timer,
// clipboard clear time, biometric toggle) and app info.
// Phase 2: Static layout. Later phases will wire real settings.
// ============================================

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/services/app_update_service.dart';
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

          const Divider(indent: 16, endIndent: 16),

          // ── Backup & Sync Section ──
          _buildSectionHeader('Backup & Sync'),
          Consumer<AuthProvider>(
            builder: (context, auth, _) {
              if (auth.isLoggedIn) {
                return _buildSettingsTile(
                  icon: Icons.account_circle,
                  title: 'Signed in as (Auto-Sync On)',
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
            subtitle: 'Restore items from a password-protected backup file',
            onTap: () => _showImportVaultDialog(vault),
          ),

          const Divider(indent: 16, endIndent: 16),

          // ── App Info Section ──
          _buildSectionHeader('App'),
          _buildSettingsTile(
            icon: Icons.system_update_outlined,
            title: 'Check for Updates',
            subtitle: 'Current version v${AppUpdateService.currentVersion}',
            onTap: _handleCheckForUpdates,
          ),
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

  Future<void> _handleCheckForUpdates() async {
    final messenger = ScaffoldMessenger.of(context);
    messenger.showSnackBar(
      const SnackBar(content: Text('Checking for updates...')),
    );
    try {
      final info = await AppUpdateService.instance.checkForUpdate();
      if (!mounted) return;
      messenger.hideCurrentSnackBar();
      if (info == null) {
        messenger.showSnackBar(
          const SnackBar(
            content: Text('You are on the latest version (v${AppUpdateService.currentVersion}).'),
            backgroundColor: AppColors.safe,
          ),
        );
        return;
      }
      _showUpdateAvailableDialog(info);
    } catch (e) {
      if (!mounted) return;
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        const SnackBar(
          content: Text('Could not check for updates. Please check your internet connection.'),
          backgroundColor: AppColors.warning,
        ),
      );
    }
  }

  void _showUpdateAvailableDialog(AppUpdateInfo info) {
    double progress = 0;
    bool downloading = false;
    String? statusText;

    showDialog(
      context: context,
      barrierDismissible: !downloading,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          backgroundColor: AppColors.surface,
          title: Text(
            'Update Available (${info.version})',
            style: const TextStyle(color: Colors.white, fontSize: 17),
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Your existing vault and data stay safe when installing this update.',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 12.5),
              ),
              if (info.releaseNotes.isNotEmpty) ...[
                const SizedBox(height: 10),
                Text(
                  info.releaseNotes.length > 260
                      ? '${info.releaseNotes.substring(0, 260)}...'
                      : info.releaseNotes,
                  style: const TextStyle(color: AppColors.textHint, fontSize: 12),
                ),
              ],
              if (downloading) ...[
                const SizedBox(height: 14),
                LinearProgressIndicator(value: progress > 0 ? progress : null),
                const SizedBox(height: 6),
                Text(
                  statusText ?? 'Downloading...',
                  style: const TextStyle(color: AppColors.textSecondary, fontSize: 12),
                ),
              ],
            ],
          ),
          actions: [
            TextButton(
              onPressed: downloading ? null : () => Navigator.pop(ctx),
              child: const Text('Later'),
            ),
            ElevatedButton(
              style: ElevatedButton.styleFrom(
                backgroundColor: AppColors.primary,
                foregroundColor: Colors.black,
              ),
              onPressed: downloading
                  ? null
                  : () async {
                      setDialogState(() {
                        downloading = true;
                        statusText = 'Downloading update...';
                      });
                      try {
                        final file = await AppUpdateService.instance.downloadUpdate(
                          info.downloadUrl,
                          onProgress: (received, total) {
                            if (total > 0) {
                              setDialogState(() {
                                progress = received / total;
                                statusText =
                                    'Downloading ${(progress * 100).toStringAsFixed(0)}%';
                              });
                            }
                          },
                        );
                        final result = await AppUpdateService.instance.installApk(file.path);
                        if (!ctx.mounted) return;
                        Navigator.pop(ctx);
                        if (!mounted) return;
                        if (result == 'PERMISSION_REQUIRED') {
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text(
                                'Allow "Install unknown apps" for SecureVault, then tap Check for Updates again.',
                              ),
                              backgroundColor: AppColors.warning,
                            ),
                          );
                        }
                      } catch (e) {
                        if (!ctx.mounted) return;
                        setDialogState(() {
                          downloading = false;
                          statusText = null;
                        });
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text('Update failed: $e'),
                            backgroundColor: AppColors.danger,
                          ),
                        );
                      }
                    },
              child: Text(downloading ? 'Downloading...' : 'Update Now'),
            ),
          ],
        ),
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
              'Enter a strong backup password (8+ chars). Choose where to save the encrypted .json file on your device.',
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
                final dateTag = DateTime.now().toIso8601String().split('T').first;
                final saved = await const MethodChannel('com.securevault.app/files')
                    .invokeMethod<bool>('saveBackupFile', {
                  'filename': 'securevault-backup-$dateTag.json',
                  'content': jsonStr,
                });
                if (!ctx.mounted) return;
                Navigator.pop(ctx);
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      saved == true
                          ? 'Encrypted backup (${vault.items.length} items) saved to device.'
                          : 'Export cancelled.',
                    ),
                    backgroundColor: saved == true ? AppColors.safe : AppColors.warning,
                  ),
                );
              } catch (e) {
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text('Export failed: $e'), backgroundColor: AppColors.danger),
                );
              }
            },
            child: const Text('Choose Location & Save'),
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
    var fileLoaded = false;

    showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          backgroundColor: AppColors.surface,
          title: const Text('Import Encrypted Backup', style: TextStyle(color: Colors.white)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                OutlinedButton.icon(
                  onPressed: () async {
                    try {
                      final content = await const MethodChannel('com.securevault.app/files')
                          .invokeMethod<String>('pickBackupFile');
                      if (content != null && content.trim().isNotEmpty) {
                        jsonCtrl.text = content.trim();
                        setDialogState(() => fileLoaded = true);
                      }
                    } catch (e) {
                      if (!mounted) return;
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text('Could not read file: $e'), backgroundColor: AppColors.danger),
                      );
                    }
                  },
                  icon: Icon(
                    fileLoaded ? Icons.check_circle : Icons.folder_open,
                    color: fileLoaded ? AppColors.safe : AppColors.primary,
                  ),
                  label: Text(
                    fileLoaded ? 'Backup File Selected ✓' : 'Select Backup File (.json)',
                    style: TextStyle(color: fileLoaded ? AppColors.safe : AppColors.primary),
                  ),
                  style: OutlinedButton.styleFrom(
                    side: BorderSide(color: fileLoaded ? AppColors.safe : AppColors.primary),
                  ),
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
                if (jsonCtrl.text.trim().isEmpty) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(
                      content: Text('Please select a backup file first.'),
                      backgroundColor: AppColors.warning,
                    ),
                  );
                  return;
                }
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
