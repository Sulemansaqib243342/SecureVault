// ============================================
// DashboardProvider — State management for Aggregated Security Dashboard
// Consolidates real signals from Vault, Permissions, Wi-Fi, Phishing,
// Breach providers, and Android FLAG_SECURE status.
// ============================================

import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../../breach/providers/breach_provider.dart';
import '../../permissions/providers/permission_provider.dart';
import '../../permissions/services/permission_auditor_service.dart';
import '../../phishing/providers/phishing_provider.dart';
import '../../vault/providers/vault_provider.dart';
import '../../wifi/providers/wifi_provider.dart';
import '../models/security_score_breakdown.dart';

class DashboardProvider extends ChangeNotifier {
  final FlutterSecureStorage _storage;
  static const String _auditKey = 'sv_last_dashboard_audit';

  DashboardProvider({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(
                encryptedSharedPreferences: true,
                resetOnError: true,
              ),
            ) {
    _loadPersistedAudit();
  }

  SecurityScoreBreakdown _breakdown = SecurityScoreBreakdown.zero();
  bool _hasAudited = false;
  bool _isAuditing = false;
  bool _flagSecureActive = false;

  SecurityScoreBreakdown get breakdown => _breakdown;
  bool get hasAudited => _hasAudited;
  bool get isAuditing => _isAuditing;

  Future<void> _loadPersistedAudit() async {
    try {
      final raw = await _storage.read(key: _auditKey);
      if (raw != null && raw.isNotEmpty) {
        _breakdown = SecurityScoreBreakdown.fromMap(
          jsonDecode(raw) as Map<String, dynamic>,
        );
        _hasAudited = true;
        notifyListeners();
      }
    } catch (_) {}
  }

  Future<void> _persistAudit() async {
    try {
      await _storage.write(key: _auditKey, value: jsonEncode(_breakdown.toMap()));
    } catch (_) {}
  }

  Future<void> _refreshFlagSecure() async {
    _flagSecureActive = await PermissionAuditorService().isFlagSecureActive();
  }

  /// Recalculates the aggregated score based on real state of all providers
  void recalculate({
    required VaultProvider vaultProvider,
    required PermissionProvider permissionProvider,
    required WifiProvider wifiProvider,
    required BreachProvider breachProvider,
    PhishingProvider? phishingProvider,
  }) {
    final activeWifi = wifiProvider.activeWifi;

    _breakdown = SecurityScoreBreakdown.calculate(
      isMasterPasswordSet: vaultProvider.isMasterPasswordSet,
      isBiometricEnabled: vaultProvider.isBiometricEnabled,
      vaultItemsCount: vaultProvider.items.length,
      pwnedPasswordsCount: breachProvider.pwnedVaultItemsCount,
      weakPasswordsCount: breachProvider.weakVaultItemsCount,
      reusedPasswordsCount: breachProvider.reusedVaultItemsCount,
      totalAuditedApps: permissionProvider.totalCount,
      criticalAppsCount: permissionProvider.criticalCount,
      highRiskAppsCount: permissionProvider.highCount,
      isWifiConnected: activeWifi?.connected ?? false,
      isWifiOpen: activeWifi?.isOpen ?? false,
      isWifiWep: activeWifi?.securityType.contains('WEP') ?? false,
      isCaptivePortal: activeWifi?.isCaptivePortal ?? false,
      isDnsSuspicious:
          activeWifi?.riskFactors.any((r) => r.contains('DNS')) ?? false,
      isEvilTwinDetected: wifiProvider.evilTwinResult.detected ||
          wifiProvider.pinCheckResult.unknownBssidDetected ||
          wifiProvider.downgradeResult.downgraded,
      isTlsAnomalyDetected: wifiProvider.tlsAnomalyDetected,
      isPhishingBlocklistLoaded: phishingProvider?.isBlocklistLoaded ?? false,
      isSmsScannerEnabled: phishingProvider?.smsScanEnabled ?? false,
      recentPhishingThreatsCount: phishingProvider?.recentDangerousCount ?? 0,
      hasFlagSecure: _flagSecureActive,
      hasClipboardProtection: vaultProvider.isMasterPasswordSet,
    );

    notifyListeners();
  }

  /// Runs a comprehensive device security audit across all sub-modules
  Future<void> runFullSecurityAudit({
    required VaultProvider vaultProvider,
    required PermissionProvider permissionProvider,
    required WifiProvider wifiProvider,
    required BreachProvider breachProvider,
    PhishingProvider? phishingProvider,
  }) async {
    _isAuditing = true;
    notifyListeners();

    try {
      await Future.wait([
        _refreshFlagSecure(),
        wifiProvider.scan(),
        permissionProvider.scanApps(),
      ]);

      if (vaultProvider.isUnlocked) {
        await breachProvider.auditVault(vaultProvider);
      }

      _hasAudited = true;
      recalculate(
        vaultProvider: vaultProvider,
        permissionProvider: permissionProvider,
        wifiProvider: wifiProvider,
        breachProvider: breachProvider,
        phishingProvider: phishingProvider,
      );
      await _persistAudit();
    } finally {
      _isAuditing = false;
      notifyListeners();
    }
  }
}
