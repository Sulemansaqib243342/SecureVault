// ============================================
// BreachProvider — State management for Breach Checker
// Handles k-Anonymity HIBP password checks, email checks,
// and automated full-vault password auditing.
// ============================================

import 'package:flutter/foundation.dart';
import '../../vault/providers/vault_provider.dart';
import '../../vault/models/vault_item.dart';
import '../services/hibp_service.dart';

class VaultItemBreachReport {
  final VaultItem item;
  final String title;
  final String username;
  final bool isPwned;
  final int breachCount;

  VaultItemBreachReport({
    required this.item,
    required this.title,
    required this.username,
    required this.isPwned,
    required this.breachCount,
  });
}

class BreachProvider extends ChangeNotifier {
  final HibpService _hibpService;

  BreachProvider({HibpService? hibpService})
      : _hibpService = hibpService ?? HibpService();

  // ── Password Check State ──
  bool _isLoadingPassword = false;
  BreachCheckResult? _passwordResult;
  String? _passwordError;

  bool get isLoadingPassword => _isLoadingPassword;
  BreachCheckResult? get passwordResult => _passwordResult;
  String? get passwordError => _passwordError;

  // ── Email Check State ──
  bool _isLoadingEmail = false;
  List<EmailBreachInfo>? _emailBreaches;
  String? _emailError;

  bool get isLoadingEmail => _isLoadingEmail;
  List<EmailBreachInfo>? get emailBreaches => _emailBreaches;
  String? get emailError => _emailError;

  // ── Vault Audit State ──
  bool _isAuditingVault = false;
  double _auditProgress = 0.0;
  List<VaultItemBreachReport> _vaultAuditResults = [];
  String? _vaultAuditError;

  bool get isAuditingVault => _isAuditingVault;
  double get auditProgress => _auditProgress;
  List<VaultItemBreachReport> get vaultAuditResults => _vaultAuditResults;
  String? get vaultAuditError => _vaultAuditError;

  int get pwnedVaultItemsCount =>
      _vaultAuditResults.where((r) => r.isPwned).length;

  /// Check a single password against HIBP k-Anonymity API
  Future<void> checkPassword(String password) async {
    _isLoadingPassword = true;
    _passwordError = null;
    _passwordResult = null;
    notifyListeners();

    try {
      final result = await _hibpService.checkPassword(password);
      _passwordResult = result;
    } catch (e) {
      _passwordError = e.toString().replaceAll('Exception: ', '');
    } finally {
      _isLoadingPassword = false;
      notifyListeners();
    }
  }

  /// Check an email address for known breaches
  Future<void> checkEmail(String email) async {
    _isLoadingEmail = true;
    _emailError = null;
    _emailBreaches = null;
    notifyListeners();

    try {
      final results = await _hibpService.checkEmail(email);
      _emailBreaches = results;
    } catch (e) {
      _emailError = e.toString().replaceAll('Exception: ', '');
    } finally {
      _isLoadingEmail = false;
      notifyListeners();
    }
  }

  /// Audits all decrypted passwords in the local vault
  Future<void> auditVault(VaultProvider vaultProvider) async {
    if (!vaultProvider.isUnlocked) {
      _vaultAuditError = 'Please unlock your vault before running an audit.';
      notifyListeners();
      return;
    }

    _isAuditingVault = true;
    _auditProgress = 0.0;
    _vaultAuditResults = [];
    _vaultAuditError = null;
    notifyListeners();

    try {
      final items = vaultProvider.items
          .where((i) => i.type == VaultItemType.login && !i.isDeleted)
          .toList();

      if (items.isEmpty) {
        _vaultAuditError = 'No login credentials found in vault to audit.';
        _isAuditingVault = false;
        notifyListeners();
        return;
      }

      final results = <VaultItemBreachReport>[];

      for (int i = 0; i < items.length; i++) {
        final item = items[i];
        final decryptedData = item.decryptedData;
        final username = decryptedData?.username ?? '';
        final password = decryptedData?.password ?? '';

        if (password.isNotEmpty) {
          final check = await _hibpService.checkPassword(password);
          results.add(
            VaultItemBreachReport(
              item: item,
              title: item.title,
              username: username,
              isPwned: check.isPwned,
              breachCount: check.breachCount,
            ),
          );
        } else {
          results.add(
            VaultItemBreachReport(
              item: item,
              title: item.title,
              username: username,
              isPwned: false,
              breachCount: 0,
            ),
          );
        }

        _auditProgress = (i + 1) / items.length;
        notifyListeners();
      }

      // Sort with compromised accounts first
      results.sort((a, b) => b.breachCount.compareTo(a.breachCount));
      _vaultAuditResults = results;
    } catch (e) {
      _vaultAuditError = 'Audit interrupted: ${e.toString()}';
    } finally {
      _isAuditingVault = false;
      notifyListeners();
    }
  }

  void clearResults() {
    _passwordResult = null;
    _passwordError = null;
    _emailBreaches = null;
    _emailError = null;
    notifyListeners();
  }
}
