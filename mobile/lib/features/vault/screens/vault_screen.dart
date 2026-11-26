// ============================================
// VaultScreen — Core Password Vault Interface
//
// WHY:
// 1. If vault is locked or Master Password not configured,
//    shows VaultLockScreen.
// 2. Once unlocked, shows active credentials list, search bar,
//    type filters, instant copy shortcuts, and quick lock button.
// ============================================

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/utils/clipboard_manager.dart';
import '../models/vault_item.dart';
import '../providers/vault_provider.dart';
import 'vault_item_detail_screen.dart';
import 'vault_item_edit_screen.dart';
import 'vault_lock_screen.dart';

class VaultScreen extends StatefulWidget {
  const VaultScreen({super.key});

  @override
  State<VaultScreen> createState() => _VaultScreenState();
}

class _VaultScreenState extends State<VaultScreen> {
  final _searchController = TextEditingController();
  VaultItemType? _selectedFilter; // Null = All items

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final vault = context.watch<VaultProvider>();

    // If loading secure storage
    if (vault.isLoading) {
      return const Scaffold(
        backgroundColor: AppColors.background,
        body: Center(child: CircularProgressIndicator(color: AppColors.primary)),
      );
    }

    // Gatekeeper: If locked or not setup, show VaultLockScreen
    if (!vault.isUnlocked) {
      return const VaultLockScreen();
    }

    final filteredItems = vault.filterItems(
      query: _searchController.text.trim(),
      type: _selectedFilter,
    );

    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('Password Vault'),
        actions: [
          // Cloud Sync button
          IconButton(
            icon: vault.isSyncing
                ? const SizedBox(
                    width: 20,
                    height: 20,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: AppColors.cyberBlue,
                    ),
                  )
                : const Icon(Icons.cloud_sync_outlined, color: AppColors.cyberBlue),
            tooltip: 'Sync with Cloud',
            onPressed: vault.isSyncing
                ? null
                : () async {
                    final res = await vault.syncWithCloud();
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(res.success
                              ? 'Sync complete! (+${res.itemsUploaded} uploaded, +${res.itemsDownloaded} downloaded)'
                              : (res.error ?? 'Sync failed')),
                          backgroundColor: res.success ? AppColors.cyberGreen : AppColors.cyberRed,
                          duration: const Duration(seconds: 3),
                        ),
                      );
                    }
                  },
          ),
          // Manual lock button
          IconButton(
            icon: const Icon(Icons.lock, color: AppColors.warning),
            tooltip: 'Lock Vault Now',
            onPressed: () {
              vault.lock();
              ScaffoldMessenger.of(context).showSnackBar(
                const SnackBar(
                  content: Text('Vault locked. Key wiped from memory.'),
                  duration: Duration(seconds: 2),
                ),
              );
            },
          ),
        ],
      ),
      body: Column(
        children: [
          // Search & Filter Header
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: TextField(
              controller: _searchController,
              onChanged: (val) => setState(() {}),
              decoration: InputDecoration(
                hintText: 'Search vault items...',
                prefixIcon: const Icon(Icons.search, color: AppColors.textHint),
                suffixIcon: _searchController.text.isNotEmpty
                    ? IconButton(
                        icon: const Icon(Icons.clear, color: AppColors.textHint),
                        onPressed: () {
                          _searchController.clear();
                          setState(() {});
                        },
                      )
                    : null,
                contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
              ),
            ),
          ),

          // Filter Chips (All, Logins, Cards, Notes)
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
            child: Row(
              children: [
                _buildFilterChip('All (${vault.items.length})', null),
                const SizedBox(width: 8),
                _buildFilterChip('Logins', VaultItemType.login),
                const SizedBox(width: 8),
                _buildFilterChip('Cards', VaultItemType.creditCard),
                const SizedBox(width: 8),
                _buildFilterChip('Notes', VaultItemType.secureNote),
              ],
            ),
          ),
          const SizedBox(height: 8),

          // Items List / Empty State
          Expanded(
            child: filteredItems.isEmpty
                ? _buildEmptyState()
                : ListView.separated(
                    padding: const EdgeInsets.all(16),
                    itemCount: filteredItems.length,
                    separatorBuilder: (context, index) => const SizedBox(height: 10),
                    itemBuilder: (context, index) {
                      final item = filteredItems[index];
                      return _buildItemCard(item);
                    },
                  ),
          ),
        ],
      ),

      // Add New Item FAB
      floatingActionButton: FloatingActionButton(
        onPressed: () {
          Navigator.push(
            context,
            MaterialPageRoute(
              builder: (context) => const VaultItemEditScreen(),
            ),
          );
        },
        backgroundColor: AppColors.primary,
        foregroundColor: Colors.black,
        child: const Icon(Icons.add),
      ),
    );
  }

  Widget _buildFilterChip(String label, VaultItemType? type) {
    final isSelected = _selectedFilter == type;
    return FilterChip(
      label: Text(label),
      selected: isSelected,
      onSelected: (selected) {
        setState(() => _selectedFilter = selected ? type : null);
      },
      selectedColor: AppColors.primary.withValues(alpha: 0.2),
      checkmarkColor: AppColors.primary,
      labelStyle: TextStyle(
        color: isSelected ? AppColors.primary : AppColors.textSecondary,
        fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
        fontSize: 12,
      ),
      backgroundColor: AppColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(
          color: isSelected ? AppColors.primary : AppColors.cardBorder,
        ),
      ),
    );
  }

  Widget _buildEmptyState() {
    final hasSearch = _searchController.text.isNotEmpty;
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(
              hasSearch ? Icons.search_off : Icons.lock_open_outlined,
              size: 56,
              color: AppColors.textHint,
            ),
            const SizedBox(height: 16),
            Text(
              hasSearch ? 'No matching items' : 'Vault is Empty',
              style: const TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.bold,
                color: AppColors.textPrimary,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              hasSearch
                  ? 'Try a different search term or filter'
                  : 'Tap the "+" button below to add your first password or card',
              textAlign: TextAlign.center,
              style: const TextStyle(color: AppColors.textSecondary, fontSize: 13),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildItemCard(VaultItem item) {
    IconData icon;
    Color iconColor;

    switch (item.type) {
      case VaultItemType.login:
        icon = Icons.login;
        iconColor = AppColors.primary;
        break;
      case VaultItemType.creditCard:
        icon = Icons.credit_card;
        iconColor = AppColors.secondary;
        break;
      case VaultItemType.secureNote:
        icon = Icons.note;
        iconColor = AppColors.warning;
        break;
    }

    final subtitle = item.type == VaultItemType.login
        ? (item.decryptedData?.username ?? 'No username')
        : item.type == VaultItemType.creditCard
            ? '•••• •••• •••• ${item.decryptedData?.cardNumber != null && item.decryptedData!.cardNumber!.length >= 4 ? item.decryptedData!.cardNumber!.substring(item.decryptedData!.cardNumber!.length - 4) : "****"}'
            : 'Encrypted Note';

    return Container(
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
        leading: Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: iconColor.withValues(alpha: 0.15),
            borderRadius: BorderRadius.circular(10),
          ),
          child: Icon(icon, color: iconColor, size: 22),
        ),
        title: Text(
          item.title,
          style: const TextStyle(
            color: AppColors.textPrimary,
            fontWeight: FontWeight.w600,
            fontSize: 15,
          ),
        ),
        subtitle: Text(
          subtitle,
          style: const TextStyle(color: AppColors.textSecondary, fontSize: 13),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        trailing: item.type == VaultItemType.login && item.decryptedData?.password != null
            ? Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  IconButton(
                    icon: const Icon(Icons.bolt, size: 22, color: AppColors.cyberBlue),
                    tooltip: '1-Tap Autofill Helper',
                    onPressed: () {
                      final pwd = item.decryptedData!.password!;
                      final user = item.decryptedData!.username;
                      ClipboardManager.copyWithAutoClear(pwd, timeoutSeconds: 30);
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(user != null && user.isNotEmpty
                              ? '${item.title} credentials ready! Password copied.'
                              : '${item.title} password copied!'),
                          backgroundColor: AppColors.cyberGreen,
                          duration: const Duration(seconds: 3),
                        ),
                      );
                    },
                  ),
                  const Icon(Icons.chevron_right, color: AppColors.textHint, size: 18),
                ],
              )
            : const Icon(Icons.chevron_right, color: AppColors.textHint),
        onTap: () {
          Navigator.push(
            context,
            MaterialPageRoute(
              builder: (context) => VaultItemDetailScreen(item: item),
            ),
          );
        },
      ),
    );
  }
}
