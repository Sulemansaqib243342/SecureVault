// ============================================
// DashboardProvider — State management for Aggregated Security Dashboard
// Consolidates real signals from Vault, Permissions, Wi-Fi, Phishing,
// Breach providers, and Android FLAG_SECURE status.
// ============================================

import 'package:flutter/foundation.dart';
import '../../breach/providers/breach_provider.dart';
import '../../permissions/providers/permission_provider.dart';
import '../../permissions/services/permission_auditor_service.dart';
import '../../phishing/providers/phishing_provider.dart';
import '../../vault/providers/vault_provider.dart';
import '../../wifi/providers/wifi_provider.dart';
import '../models/security_score_breakdown.dart';

class DashboardProvider extends ChangeNotifier {
  SecurityScoreBreakdown? _breakdown;
  bool _isAuditing = false;
  bool _flagSecureActive = false;

  SecurityScoreBreakdown? get breakdown => _breakdown;
  bool get isAuditing => _isAuditing;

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
      isEvilTwinDetected: wifiProvider.evilTwinResult.detected,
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
      await _refreshFlagSecure();
      await wifiProvider.scan();
      await permissionProvider.scanApps();

      if (vaultProvider.isUnlocked) {
        await breachProvider.auditVault(vaultProvider);
      }

      recalculate(
        vaultProvider: vaultProvider,
        permissionProvider: permissionProvider,
        wifiProvider: wifiProvider,
        breachProvider: breachProvider,
        phishingProvider: phishingProvider,
      );
    } finally {
      _isAuditing = false;
      notifyListeners();
    }
  }
}
