// ============================================
// VaultItemDetailScreen — Item Details & Decrypted View
//
// WHY:
// 1. Shows decrypted credentials on demand.
// 2. Sensitive fields (password, CVV) are masked by default.
// 3. One-tap copy triggers ClipboardManager's 30s auto-clear countdown.
// ============================================

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/utils/clipboard_manager.dart';
import '../models/vault_item.dart';
import '../providers/vault_provider.dart';
import 'vault_item_edit_screen.dart';

class VaultItemDetailScreen extends StatefulWidget {
  final VaultItem item;

  const VaultItemDetailScreen({super.key, required this.item});

  @override
  State<VaultItemDetailScreen> createState() => _VaultItemDetailScreenState();
}

class _VaultItemDetailScreenState extends State<VaultItemDetailScreen> {
  bool _revealPassword = false;
  bool _revealCvv = false;

  void _copyToClipboard(String label, String? value) {
    if (value == null || value.isEmpty) return;

    ClipboardManager.copyWithAutoClear(value, timeoutSeconds: 30);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text('$label copied! Auto-clears in 30 seconds.'),
        duration: const Duration(seconds: 3),
        backgroundColor: AppColors.surface,
        action: SnackBarAction(
          label: 'Clear Now',
          textColor: AppColors.primary,
          onPressed: () => ClipboardManager.clearImmediately(),
        ),
      ),
    );
  }

  void _confirmDelete() {
    showDialog(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: const Text('Delete Vault Item?'),
        content: Text('Are you sure you want to delete "${widget.item.title}"?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogCtx),
            child: const Text('Cancel', style: TextStyle(color: AppColors.textHint)),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: AppColors.danger),
            onPressed: () async {
              Navigator.pop(dialogCtx);
              await context.read<VaultProvider>().deleteItem(widget.item.id);
              if (mounted) Navigator.pop(context);
            },
            child: const Text('Delete', style: TextStyle(color: Colors.white)),
          ),
        ],
      ),
    );
  }

  void _showAutofillSheet(VaultItem currentItem) {
    final data = currentItem.decryptedData;
    showModalBottomSheet(
      context: context,
      backgroundColor: AppColors.surface,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (ctx) {
        return Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  const Icon(Icons.bolt, color: AppColors.cyberBlue, size: 24),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Autofill Assistant: ${currentItem.title}',
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 16,
                        fontWeight: FontWeight.bold,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              const Text(
                'Instant 1-tap credentials helper for pasting into apps & websites (e.g. NADRA, Banking, Chrome).',
                style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
              ),
              const SizedBox(height: 18),
              if (data?.username != null && data!.username!.isNotEmpty)
                ElevatedButton.icon(
                  icon: const Icon(Icons.person, color: Colors.black),
                  label: Text('Copy Username: ${data.username}'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: AppColors.cyberBlue,
                    foregroundColor: Colors.black,
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                  ),
                  onPressed: () {
                    Navigator.pop(ctx);
                    _copyToClipboard('Username', data.username);
                  },
                ),
              const SizedBox(height: 10),
              if (data?.password != null && data!.password!.isNotEmpty)
                ElevatedButton.icon(
                  icon: const Icon(Icons.key, color: Colors.black),
                  label: const Text('Copy Password (Auto-clears in 30s)'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: AppColors.cyberGreen,
                    foregroundColor: Colors.black,
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                  ),
                  onPressed: () {
                    Navigator.pop(ctx);
                    _copyToClipboard('Password', data.password);
                  },
                ),
              const SizedBox(height: 14),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: AppColors.backgroundDark,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: AppColors.cardBorder),
                ),
                child: Row(
                  children: const [
                    Icon(Icons.info_outline, size: 18, color: AppColors.textHint),
                    SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Tip: Android system Autofill service can be set in Phone Settings > System > Autofill > SecureVault.',
                        style: TextStyle(color: AppColors.textSecondary, fontSize: 11),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final vault = context.watch<VaultProvider>();
    // Look up latest updated copy from provider
    final currentItem = vault.items.firstWhere(
      (it) => it.id == widget.item.id,
      orElse: () => widget.item,
    );
    final data = currentItem.decryptedData;

    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: Text(currentItem.title),
        actions: [
          IconButton(
            icon: const Icon(Icons.edit_outlined),
            tooltip: 'Edit',
            onPressed: () {
              Navigator.push(
                context,
                MaterialPageRoute(
                  builder: (context) => VaultItemEditScreen(itemToEdit: currentItem),
                ),
              );
            },
          ),
          IconButton(
            icon: const Icon(Icons.delete_outline, color: AppColors.danger),
            tooltip: 'Delete',
            onPressed: _confirmDelete,
          ),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Item Type Badge & Quick Autofill Row
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  decoration: BoxDecoration(
                    color: AppColors.primary.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    currentItem.type.label,
                    style: const TextStyle(
                      color: AppColors.primary,
                      fontWeight: FontWeight.bold,
                      fontSize: 12,
                    ),
                  ),
                ),
                if (currentItem.type == VaultItemType.login)
                  ElevatedButton.icon(
                    onPressed: () => _showAutofillSheet(currentItem),
                    icon: const Icon(Icons.bolt, size: 16, color: Colors.black),
                    label: const Text('Autofill Assistant', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: AppColors.cyberBlue,
                      foregroundColor: Colors.black,
                      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 20),

            // Login details
            if (currentItem.type == VaultItemType.login) ...[
              _buildDetailTile(
                icon: Icons.person_outline,
                label: 'Username / Email',
                value: data?.username ?? '—',
                onCopy: () => _copyToClipboard('Username', data?.username),
              ),
              const SizedBox(height: 12),
              _buildDetailTile(
                icon: Icons.lock_outline,
                label: 'Password',
                value: _revealPassword
                    ? (data?.password ?? '—')
                    : '••••••••••••',
                isPassword: true,
                onToggleVisibility: () => setState(() => _revealPassword = !_revealPassword),
                onCopy: () => _copyToClipboard('Password', data?.password),
              ),
              const SizedBox(height: 12),
              _buildDetailTile(
                icon: Icons.link,
                label: 'Website',
                value: data?.websiteUrl ?? '—',
                onCopy: () => _copyToClipboard('Website', data?.websiteUrl),
              ),
            ],

            // Card details
            if (currentItem.type == VaultItemType.creditCard) ...[
              _buildDetailTile(
                icon: Icons.person_outline,
                label: 'Cardholder Name',
                value: data?.cardHolder ?? '—',
                onCopy: () => _copyToClipboard('Cardholder', data?.cardHolder),
              ),
              const SizedBox(height: 12),
              _buildDetailTile(
                icon: Icons.credit_card,
                label: 'Card Number',
                value: data?.cardNumber ?? '—',
                onCopy: () => _copyToClipboard('Card number', data?.cardNumber),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: _buildDetailTile(
                      icon: Icons.calendar_today,
                      label: 'Expires',
                      value: data?.expiryDate ?? '—',
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: _buildDetailTile(
                      icon: Icons.security,
                      label: 'CVV',
                      value: _revealCvv ? (data?.cvv ?? '—') : '•••',
                      isPassword: true,
                      onToggleVisibility: () => setState(() => _revealCvv = !_revealCvv),
                      onCopy: () => _copyToClipboard('CVV', data?.cvv),
                    ),
                  ),
                ],
              ),
            ],

            // Note details
            if (currentItem.type == VaultItemType.secureNote) ...[
              Container(
                width: double.infinity,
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
                        const Text(
                          'Secure Note Contents',
                          style: TextStyle(color: AppColors.textHint, fontSize: 13),
                        ),
                        IconButton(
                          icon: const Icon(Icons.copy, size: 20, color: AppColors.textSecondary),
                          onPressed: () => _copyToClipboard('Note', data?.notes),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Text(
                      data?.notes ?? 'Empty note',
                      style: const TextStyle(
                        color: AppColors.textPrimary,
                        fontSize: 15,
                        height: 1.5,
                      ),
                    ),
                  ],
                ),
              ),
            ],

            const SizedBox(height: 32),

            // Metadata card
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: AppColors.surfaceLight,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Row(
                children: [
                  const Icon(Icons.shield_outlined, color: AppColors.safe, size: 18),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      'AES-256-GCM Encrypted • Version ${currentItem.version} • Sync: ${currentItem.isSynced ? "Synced" : "Local Only"}',
                      style: const TextStyle(color: AppColors.textHint, fontSize: 11),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDetailTile({
    required IconData icon,
    required String label,
    required String value,
    bool isPassword = false,
    VoidCallback? onToggleVisibility,
    VoidCallback? onCopy,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Row(
        children: [
          Icon(icon, color: AppColors.textHint, size: 22),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label, style: const TextStyle(color: AppColors.textHint, fontSize: 12)),
                const SizedBox(height: 2),
                Text(
                  value,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 15,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ],
            ),
          ),
          if (isPassword && onToggleVisibility != null)
            IconButton(
              icon: Icon(
                _revealPassword || _revealCvv ? Icons.visibility_off : Icons.visibility,
                color: AppColors.textHint,
                size: 20,
              ),
              onPressed: onToggleVisibility,
            ),
          if (onCopy != null)
            IconButton(
              icon: const Icon(Icons.copy, color: AppColors.textSecondary, size: 20),
              tooltip: 'Copy',
              onPressed: onCopy,
            ),
        ],
      ),
    );
  }
}
