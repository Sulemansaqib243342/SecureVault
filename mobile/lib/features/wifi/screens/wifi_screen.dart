// ============================================
// WifiScreen — Wi-Fi Security Scanner & Rogue AP Auditor
// Analyzes active Wi-Fi encryption, gateway/DNS integrity,
// and detects rogue open access points.
// ============================================

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../models/wifi_network_info.dart';
import '../providers/wifi_provider.dart';

class WifiScreen extends StatefulWidget {
  const WifiScreen({super.key});

  @override
  State<WifiScreen> createState() => _WifiScreenState();
}

class _WifiScreenState extends State<WifiScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final provider = Provider.of<WifiProvider>(context, listen: false);
      if (provider.activeWifi == null) {
        provider.scan();
      }
    });
  }

  Color _getStatusColor(WifiSecurityStatus status) {
    switch (status) {
      case WifiSecurityStatus.insecure:
        return AppColors.danger;
      case WifiSecurityStatus.vulnerable:
        return AppColors.warning;
      case WifiSecurityStatus.secure:
        return AppColors.safe;
    }
  }

  IconData _getSignalIcon(int rssi) {
    if (rssi >= -60) return Icons.wifi;
    if (rssi >= -75) return Icons.wifi_2_bar;
    return Icons.wifi_1_bar;
  }

  Widget _buildAlertBanner(IconData icon, String title, String body, Color color) {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.6)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: color, size: 22),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: TextStyle(color: color, fontWeight: FontWeight.bold, fontSize: 13.5)),
                const SizedBox(height: 3),
                Text(body, style: const TextStyle(color: AppColors.textPrimary, fontSize: 12, height: 1.35)),
              ],
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: const Text('Wi-Fi Security Scanner'),
        backgroundColor: AppColors.background,
        elevation: 0,
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: 'Rescan Wi-Fi',
            onPressed: () {
              Provider.of<WifiProvider>(context, listen: false).scan();
            },
          ),
        ],
      ),
      body: Consumer<WifiProvider>(
        builder: (context, provider, child) {
          if (provider.isScanning && provider.activeWifi == null) {
            return Center(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: const [
                  CircularProgressIndicator(color: AppColors.primary),
                  SizedBox(height: 16),
                  Text(
                    'Scanning Wi-Fi Security...',
                    style: TextStyle(
                      color: AppColors.textPrimary,
                      fontWeight: FontWeight.bold,
                      fontSize: 16,
                    ),
                  ),
                  SizedBox(height: 6),
                  Text(
                    'Auditing encryption, gateway, and rogue AP signals',
                    style: TextStyle(color: AppColors.textSecondary, fontSize: 13),
                  ),
                ],
              ),
            );
          }

          final active = provider.activeWifi;

          return RefreshIndicator(
            onRefresh: () => provider.scan(),
            color: AppColors.primary,
            child: SingleChildScrollView(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (provider.locationPermissionDenied)
                    _buildAlertBanner(
                      Icons.location_off,
                      'Location Permission Denied',
                      'Android requires Location permission to read Wi-Fi SSIDs and scan nearby access points.',
                      AppColors.warning,
                    ),
                  if (provider.scanThrottled)
                    _buildAlertBanner(
                      Icons.hourglass_bottom,
                      'Android Wi-Fi Scan Throttled',
                      'Android 10+ limits Wi-Fi scans. Security capabilities for cached/fallback entries are marked Unknown.',
                      AppColors.warning,
                    ),
                  if (provider.evilTwinResult.detected)
                    _buildAlertBanner(
                      Icons.warning_amber_rounded,
                      'Possible Evil-Twin Indication',
                      provider.evilTwinResult.reason ?? 'Conflicting security types detected for the same SSID (indication only, not proof).',
                      AppColors.danger,
                    ),
                  if (provider.gatewayOrDnsChanged)
                    _buildAlertBanner(
                      Icons.router,
                      'Gateway / DNS Changed',
                      provider.gatewayChangeWarning ?? 'Network gateway or DNS changed since last connection.',
                      AppColors.danger,
                    ),
                  if (provider.tlsAnomalyDetected)
                    _buildAlertBanner(
                      Icons.https_outlined,
                      'HTTPS Certificate Anomaly',
                      provider.tlsWarning ?? 'TLS handshake anomaly detected on this network.',
                      AppColors.danger,
                    ),
                  if (provider.pinCheckResult.unknownBssidDetected ||
                      provider.pinCheckResult.weakerSecurityDetected)
                    _buildAlertBanner(
                      Icons.pin_drop_outlined,
                      'Pinned Network Mismatch (Indication Only)',
                      provider.pinCheckResult.warning ??
                          'Possible Evil-Twin indication (not proof): BSSID or security differs from your pinned profile.',
                      AppColors.danger,
                    ),
                  if (provider.downgradeResult.downgraded)
                    _buildAlertBanner(
                      Icons.trending_down,
                      'Security Downgrade Detected',
                      provider.downgradeResult.warning ??
                          'Possible Evil-Twin / downgrade indication (not proof).',
                      AppColors.danger,
                    ),
                  if (provider.dnsIntegrityResult.mismatchDetected)
                    _buildAlertBanner(
                      Icons.dns_outlined,
                      'DNS Integrity Divergence',
                      provider.dnsIntegrityResult.summary,
                      AppColors.warning,
                    ),
                  if (provider.httpsCanaryFailed)
                    _buildAlertBanner(
                      Icons.verified_outlined,
                      'HTTPS Canary Check Failed',
                      provider.httpsCanaryWarning ?? 'Possible proxy modification detected.',
                      AppColors.warning,
                    ),
                  if (provider.suspiciousSsids.isNotEmpty)
                    _buildAlertBanner(
                      Icons.phishing_outlined,
                      'Suspicious Nearby SSID(s)',
                      provider.suspiciousSsids.map((s) => s.reason).join(' '),
                      AppColors.warning,
                    ),
                  if (active != null && active.connected) ...[
                    // ── Trust Score & TOFU Pinning Card ──
                    _buildTrustAndPostureCard(provider, active),

                    const SizedBox(height: 14),

                    // ── Active Connection Card ──
                    _buildActiveWifiCard(active),

                    const SizedBox(height: 18),

                    // ── Security Diagnostics Checklist ──
                    _buildDiagnosticsCard(active),

                    const SizedBox(height: 18),

                    // ── Defensive Recommendations ──
                    _buildRecommendations(active),

                    const SizedBox(height: 22),
                  ] else if (active != null && !active.connected) ...[
                    Container(
                      padding: const EdgeInsets.all(18),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(color: AppColors.cardBorder),
                      ),
                      child: Row(
                        children: [
                          const Icon(Icons.wifi_off_rounded, color: AppColors.textSecondary, size: 32),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: const [
                                Text(
                                  'No Wi-Fi Network Connected',
                                  style: TextStyle(
                                    color: AppColors.textPrimary,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 16,
                                  ),
                                ),
                                SizedBox(height: 4),
                                Text(
                                  'Connect this device to a Wi-Fi network to run real-time security diagnostics.',
                                  style: TextStyle(
                                    color: AppColors.textSecondary,
                                    fontSize: 12,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 22),
                  ],

                  // ── Nearby Access Points List ──
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Text(
                        'Nearby Access Points',
                        style: TextStyle(
                          color: AppColors.textPrimary,
                          fontWeight: FontWeight.bold,
                          fontSize: 16,
                        ),
                      ),
                      Text(
                        '${provider.nearbyNetworks.length} detected',
                        style: const TextStyle(
                          color: AppColors.textSecondary,
                          fontSize: 12,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),

                  if (provider.nearbyNetworks.isEmpty)
                    Container(
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: AppColors.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: AppColors.cardBorder),
                      ),
                      child: Column(
                        children: [
                          Text(
                            provider.locationPermissionDenied
                                ? 'Nearby scan blocked: Location permission is off.'
                                : (active != null && !active.isLocationEnabled)
                                    ? 'Nearby scan unavailable: Android Location Services (GPS) is turned off.'
                                    : 'No nearby access points discovered. Android 10+ throttles background/foreground Wi-Fi scans (max 4 scans per 2 minutes).',
                            textAlign: TextAlign.center,
                            style: const TextStyle(color: AppColors.textSecondary, fontSize: 12),
                          ),
                          const SizedBox(height: 10),
                          OutlinedButton.icon(
                            onPressed: provider.isScanning ? null : () => provider.scan(),
                            icon: const Icon(Icons.refresh, size: 16),
                            label: const Text('Retry Scan'),
                          ),
                        ],
                      ),
                    )
                  else
                    ...provider.nearbyNetworks.map(
                      (ap) => _buildNearbyApCard(ap),
                    ),

                  if (provider.history.isNotEmpty) ...[
                    const SizedBox(height: 22),
                    const Text(
                      'Local Scan History (Hashed IDs)',
                      style: TextStyle(
                        color: AppColors.textPrimary,
                        fontWeight: FontWeight.bold,
                        fontSize: 16,
                      ),
                    ),
                    const SizedBox(height: 8),
                    ...provider.history.take(8).map((h) => Container(
                          margin: const EdgeInsets.only(bottom: 6),
                          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                          decoration: BoxDecoration(
                            color: AppColors.surface,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: AppColors.cardBorder),
                          ),
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    h.ssidHashPrefix,
                                    style: const TextStyle(
                                      color: AppColors.textPrimary,
                                      fontWeight: FontWeight.bold,
                                      fontFamily: 'monospace',
                                      fontSize: 12,
                                    ),
                                  ),
                                  Text(
                                    '${h.band} • ${h.securityType}',
                                    style: const TextStyle(
                                      color: AppColors.textSecondary,
                                      fontSize: 11,
                                    ),
                                  ),
                                ],
                              ),
                              Text(
                                'Trust ${h.trustScore}/100',
                                style: TextStyle(
                                  color: h.trustScore >= 80
                                      ? AppColors.safe
                                      : (h.trustScore >= 50
                                          ? AppColors.warning
                                          : AppColors.danger),
                                  fontWeight: FontWeight.bold,
                                  fontSize: 12,
                                ),
                              ),
                            ],
                          ),
                        )),
                  ],
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildTrustAndPostureCard(WifiProvider provider, ActiveWifiNetwork active) {
    final trust = provider.trustScoreResult;
    final score = trust?.trustScore ?? (100 - active.riskScore);
    final scoreColor = score >= 80
        ? AppColors.safe
        : (score >= 50 ? AppColors.warning : AppColors.danger);

    final congestionText = active.channelCongestionCount >= 0
        ? '${active.channelCongestionCount} AP(s) nearby'
        : 'Not available on this device';
    final wpsText = active.wpsKnown
        ? (active.hasWps ? 'Enabled' : 'Disabled')
        : 'Not available on this device';

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: scoreColor.withValues(alpha: 0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'Network Trust Score: $score / 100',
                style: TextStyle(
                  color: scoreColor,
                  fontWeight: FontWeight.bold,
                  fontSize: 15,
                ),
              ),
              Row(
                children: [
                  if (provider.pinCheckResult.isPinned) ...[
                    if (provider.pinCheckResult.unknownBssidDetected)
                      TextButton(
                        onPressed: () => provider.addCurrentBssidToPinned(),
                        child: const Text('Add Mesh BSSID', style: TextStyle(fontSize: 11)),
                      ),
                    TextButton.icon(
                      onPressed: () => provider.unpinCurrentNetwork(),
                      icon: const Icon(Icons.push_pin, size: 15),
                      label: const Text('Pinned', style: TextStyle(fontSize: 11)),
                    ),
                  ] else
                    OutlinedButton.icon(
                      onPressed: () => provider.pinCurrentNetwork(),
                      icon: const Icon(Icons.push_pin_outlined, size: 15),
                      label: const Text('Mark as Mine', style: TextStyle(fontSize: 11)),
                    ),
                ],
              ),
            ],
          ),
          if (trust != null) ...[
            const SizedBox(height: 4),
            Text(
              trust.advice,
              style: const TextStyle(color: AppColors.textPrimary, fontSize: 12),
            ),
          ],
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              Chip(
                label: Text('VPN: ${active.isVpnActive ? "Active" : "Off"}', style: const TextStyle(fontSize: 10)),
                backgroundColor: AppColors.surfaceLight,
              ),
              Chip(
                label: Text(
                  'Private DNS: ${active.isPrivateDnsActive ? (active.privateDnsServer ?? "Active") : "Off"}',
                  style: const TextStyle(fontSize: 10),
                ),
                backgroundColor: AppColors.surfaceLight,
              ),
              Chip(
                label: Text('Hidden SSID: ${active.isHiddenSsid ? "Yes" : "No"}', style: const TextStyle(fontSize: 10)),
                backgroundColor: AppColors.surfaceLight,
              ),
              Chip(
                label: Text('Congestion: $congestionText', style: const TextStyle(fontSize: 10)),
                backgroundColor: AppColors.surfaceLight,
              ),
              Chip(
                label: Text('WPS: $wpsText', style: const TextStyle(fontSize: 10)),
                backgroundColor: AppColors.surfaceLight,
              ),
            ],
          ),
          if (!active.isVpnActive || !active.isPrivateDnsActive) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              children: [
                if (!active.isVpnActive)
                  OutlinedButton.icon(
                    onPressed: () => provider.openSystemSettings('vpn'),
                    icon: const Icon(Icons.vpn_lock, size: 15),
                    label: const Text('VPN Settings', style: TextStyle(fontSize: 11)),
                  ),
                if (!active.isPrivateDnsActive)
                  OutlinedButton.icon(
                    onPressed: () => provider.openSystemSettings('private_dns'),
                    icon: const Icon(Icons.dns, size: 15),
                    label: const Text('Private DNS Settings', style: TextStyle(fontSize: 11)),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildActiveWifiCard(ActiveWifiNetwork active) {
    final statusColor = _getStatusColor(active.status);

    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: statusColor, width: 1.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: statusColor.withValues(alpha: 0.15),
                  shape: BoxShape.circle,
                ),
                child: Icon(_getSignalIcon(active.rssi), color: statusColor, size: 28),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      active.ssid,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        color: AppColors.textPrimary,
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'BSSID: ${active.bssid}',
                      style: const TextStyle(
                        color: AppColors.textHint,
                        fontSize: 11,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ],
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: statusColor.withValues(alpha: 0.2),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: statusColor),
                ),
                child: Text(
                  active.status.name.toUpperCase(),
                  style: TextStyle(
                    color: statusColor,
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Divider(color: AppColors.divider),
          const SizedBox(height: 10),

          // Network Parameters Grid
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              _buildNetworkMetric('Encryption', active.securityType),
              _buildNetworkMetric('Band', active.band),
              _buildNetworkMetric('Signal', '${active.rssi} dBm'),
              _buildNetworkMetric('Link Speed', '${active.linkSpeed} Mbps'),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildNetworkMetric(String label, String value) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: const TextStyle(color: AppColors.textHint, fontSize: 11),
        ),
        const SizedBox(height: 3),
        Text(
          value,
          style: const TextStyle(
            color: AppColors.textPrimary,
            fontSize: 12,
            fontWeight: FontWeight.bold,
          ),
        ),
      ],
    );
  }

  Widget _buildDiagnosticsCard(ActiveWifiNetwork active) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: AppColors.cardBorder),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Security Diagnostics',
            style: TextStyle(
              color: AppColors.textPrimary,
              fontWeight: FontWeight.bold,
              fontSize: 15,
            ),
          ),
          const SizedBox(height: 12),

          _buildDiagnosticRow(
            title: 'Protocol Encryption',
            subtitle: active.securityType,
            isPassed: !active.isOpen && !active.securityType.contains('WEP'),
            warningText: active.isOpen ? 'Open network - Zero encryption' : null,
          ),
          _buildDiagnosticRow(
            title: 'Captive Portal / MitM Trap',
            subtitle: active.isCaptivePortal
                ? 'Portal redirect active'
                : 'Direct Internet connection verified',
            isPassed: !active.isCaptivePortal,
            warningText: active.isCaptivePortal ? 'Captive portal can inspect traffic' : null,
          ),
          _buildDiagnosticRow(
            title: 'Gateway IP & Route',
            subtitle: 'Gateway: ${active.gateway}',
            isPassed: true,
          ),
          _buildDiagnosticRow(
            title: 'DNS Server Integrity',
            subtitle: active.dnsServers.isNotEmpty
                ? 'DNS: ${active.dnsServers.join(", ")}'
                : 'Default router DNS',
            isPassed: active.riskFactors.none((rf) => rf.contains('DNS')),
            warningText: active.riskFactors.firstWhere(
              (rf) => rf.contains('DNS'),
              orElse: () => '',
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDiagnosticRow({
    required String title,
    required String subtitle,
    required bool isPassed,
    String? warningText,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            isPassed ? Icons.check_circle : Icons.warning_amber,
            color: isPassed ? AppColors.safe : AppColors.danger,
            size: 18,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  subtitle,
                  style: const TextStyle(
                    color: AppColors.textSecondary,
                    fontSize: 11,
                  ),
                ),
                if (warningText != null && warningText.isNotEmpty)
                  Text(
                    warningText,
                    style: const TextStyle(
                      color: AppColors.danger,
                      fontSize: 11,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRecommendations(ActiveWifiNetwork active) {
    final isRisky = active.status != WifiSecurityStatus.secure;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isRisky
            ? AppColors.danger.withValues(alpha: 0.12)
            : AppColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
          color: isRisky ? AppColors.danger.withValues(alpha: 0.4) : AppColors.cardBorder,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                isRisky ? Icons.shield_outlined : Icons.verified_user_outlined,
                color: isRisky ? AppColors.danger : AppColors.primary,
                size: 20,
              ),
              const SizedBox(width: 8),
              Text(
                isRisky ? 'Defensive Action Required' : 'Network Security Advice',
                style: TextStyle(
                  color: isRisky ? AppColors.danger : AppColors.textPrimary,
                  fontWeight: FontWeight.bold,
                  fontSize: 15,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            isRisky
                ? '• Enable a VPN immediately to encrypt your mobile traffic.\n'
                  '• Never log into banking apps or provide passwords while on unencrypted or captive networks.\n'
                  '• Disable "Auto-reconnect" for public hotspots in Android Wi-Fi settings.'
                : '• Network is secured with strong WPA2/WPA3 authentication.\n'
                  '• DNS servers are responding properly without redirection anomalies.',
            style: const TextStyle(
              color: AppColors.textSecondary,
              fontSize: 12,
              height: 1.4,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildNearbyApCard(NearbyWifiNetwork ap) {
    final isOpen = ap.isOpen;
    final apColor = isOpen ? AppColors.danger : AppColors.textSecondary;

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: AppColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: isOpen ? AppColors.danger.withValues(alpha: 0.4) : AppColors.cardBorder,
        ),
      ),
      child: Row(
        children: [
          Icon(_getSignalIcon(ap.level), color: apColor, size: 22),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  ap.ssid,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.bold,
                    fontSize: 14,
                  ),
                ),
                Text(
                  ap.bssid,
                  style: const TextStyle(
                    color: AppColors.textHint,
                    fontSize: 11,
                    fontFamily: 'monospace',
                  ),
                ),
              ],
            ),
          ),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
            decoration: BoxDecoration(
              color: isOpen ? AppColors.danger.withValues(alpha: 0.15) : AppColors.surfaceLight,
              borderRadius: BorderRadius.circular(6),
              border: Border.all(
                color: isOpen ? AppColors.danger.withValues(alpha: 0.5) : AppColors.cardBorder,
              ),
            ),
            child: Text(
              ap.security,
              style: TextStyle(
                color: isOpen ? AppColors.danger : AppColors.textPrimary,
                fontSize: 10,
                fontWeight: FontWeight.bold,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

extension _IterableExtension<T> on Iterable<T> {
  bool none(bool Function(T element) test) {
    for (final element in this) {
      if (test(element)) return false;
    }
    return true;
  }
}
