// ============================================
// DashboardProvider — State management for Aggregated Security Dashboard
// Consolidates inputs from Vault, Permissions, Wi-Fi, and Breach providers
// to maintain a real-time 0-100 Security Score.
// ============================================

import 'package:flutter/foundation.dart';
import '../../breach/providers/breach_provider.dart';
import '../../permissions/providers/permission_provider.dart';
import '../../vault/providers/vault_provider.dart';
import '../../wifi/providers/wifi_provider.dart';
import '../models/security_score_breakdown.dart';

class DashboardProvider extends ChangeNotifier {
  SecurityScoreBreakdown? _breakdown;
  bool _isAuditing = false;

  SecurityScoreBreakdown? get breakdown => _breakdown;
  bool get isAuditing => _isAuditing;

  /// Recalculates the aggregated score based on current state of all providers
  void recalculate({
    required VaultProvider vaultProvider,
    required PermissionProvider permissionProvider,
    required WifiProvider wifiProvider,
    required BreachProvider breachProvider,
  }) {
    final activeWifi = wifiProvider.activeWifi;

    _breakdown = SecurityScoreBreakdown.calculate(
      isMasterPasswordSet: vaultProvider.isMasterPasswordSet,
      isBiometricEnabled: vaultProvider.isBiometricEnabled,
      vaultItemsCount: vaultProvider.items.length,
      pwnedPasswordsCount: breachProvider.pwnedVaultItemsCount,
      totalAuditedApps: permissionProvider.totalCount,
      criticalAppsCount: permissionProvider.criticalCount,
      highRiskAppsCount: permissionProvider.highCount,
      isWifiConnected: activeWifi?.connected ?? true,
      isWifiOpen: activeWifi?.isOpen ?? false,
      isWifiWep: activeWifi?.securityType.contains('WEP') ?? false,
      isCaptivePortal: activeWifi?.isCaptivePortal ?? false,
      isDnsSuspicious:
          activeWifi?.riskFactors.any((r) => r.contains('DNS')) ?? false,
      hasFlagSecure: true, // Configured in MainActivity.kt
      hasClipboardProtection: true, // Automated clipboard clearer active
    );

    notifyListeners();
  }

  /// Runs a comprehensive device security audit across all sub-modules
  Future<void> runFullSecurityAudit({
    required VaultProvider vaultProvider,
    required PermissionProvider permissionProvider,
    required WifiProvider wifiProvider,
    required BreachProvider breachProvider,
  }) async {
    _isAuditing = true;
    notifyListeners();

    try {
      // 1. Scan Wi-Fi parameters
      await wifiProvider.scan();

      // 2. Scan installed Android apps and risky permissions
      await permissionProvider.scanApps();

      // 3. If vault is unlocked, audit vault passwords against HIBP
      if (vaultProvider.isUnlocked) {
        await breachProvider.auditVault(vaultProvider);
      }

      // 4. Update the composite score
      recalculate(
        vaultProvider: vaultProvider,
        permissionProvider: permissionProvider,
        wifiProvider: wifiProvider,
        breachProvider: breachProvider,
      );
    } finally {
      _isAuditing = false;
      notifyListeners();
    }
  }
}
