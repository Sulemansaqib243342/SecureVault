// ============================================
// WifiNetworkInfo — Models for Active & Nearby Wi-Fi Networks
// Includes pure Dart Evil-Twin / Rogue AP heuristic detector.
// ============================================

enum WifiSecurityStatus {
  secure,
  vulnerable,
  insecure,
}

class EvilTwinResult {
  final bool detected;
  final String? reason;
  final List<String> flaggedSsids;

  const EvilTwinResult({
    required this.detected,
    this.reason,
    this.flaggedSsids = const [],
  });
}

/// Pure function to detect possible Evil-Twin / Rogue AP anomalies from scan results.
/// Labelled clearly as an *indication*, not definitive proof (mesh APs can share SSIDs).
class WifiEvilTwinDetector {
  WifiEvilTwinDetector._();

  static EvilTwinResult detect(List<NearbyWifiNetwork> networks) {
    final bySsid = <String, List<NearbyWifiNetwork>>{};
    for (final n in networks) {
      if (n.ssid.isEmpty || n.ssid == 'Hidden Network') continue;
      bySsid.putIfAbsent(n.ssid, () => []).add(n);
    }

    final flagged = <String>[];
    final reasons = <String>[];

    for (final entry in bySsid.entries) {
      final list = entry.value;
      if (list.length < 2) continue;

      final uniqueBssids = list.map((e) => e.bssid).where((b) => b.isNotEmpty).toSet();
      if (uniqueBssids.length < 2) continue;

      final securities = list
          .map((e) => e.security.toUpperCase())
          .where((s) => s != 'UNKNOWN')
          .toSet();
      final bands = list.map((e) => e.frequency > 4900 ? '5G' : '2.4G').toSet();

      if (securities.length > 1) {
        flagged.add(entry.key);
        reasons.add(
          'Possible Evil-Twin indication (not proof): SSID "${entry.key}" seen on ${uniqueBssids.length} BSSIDs with conflicting security (${securities.join(" vs ")}).',
        );
      } else if (bands.length > 1 && securities.isNotEmpty) {
        // Dual-band routers are normal, only note if security differs; keep clean.
      }
    }

    return EvilTwinResult(
      detected: flagged.isNotEmpty,
      reason: reasons.isNotEmpty ? reasons.join(' ') : null,
      flaggedSsids: flagged,
    );
  }
}

class ActiveWifiNetwork {
  final bool connected;
  final String ssid;
  final String bssid;
  final int rssi; // dBm
  final int linkSpeed; // Mbps
  final int frequency; // MHz
  final String band; // 2.4 GHz vs 5 GHz
  final String gateway;
  final List<String> dnsServers;
  final String securityType;
  final bool isOpen;
  final bool hasWps;
  final bool isCaptivePortal;
  final int riskScore; // 0 - 100
  final WifiSecurityStatus status;
  final List<String> riskFactors;
  final bool isHiddenSsid;
  final int channelCongestionCount; // -1 if unavailable on device
  final bool wpsKnown;
  final bool isVpnActive;
  final bool isPrivateDnsActive;
  final String? privateDnsServer;
  final bool isLocationEnabled;

  const ActiveWifiNetwork({
    required this.connected,
    required this.ssid,
    required this.bssid,
    required this.rssi,
    required this.linkSpeed,
    required this.frequency,
    required this.band,
    required this.gateway,
    required this.dnsServers,
    required this.securityType,
    required this.isOpen,
    this.hasWps = false,
    required this.isCaptivePortal,
    required this.riskScore,
    required this.status,
    required this.riskFactors,
    this.isHiddenSsid = false,
    this.channelCongestionCount = -1,
    this.wpsKnown = false,
    this.isVpnActive = false,
    this.isPrivateDnsActive = false,
    this.privateDnsServer,
    this.isLocationEnabled = true,
  });

  factory ActiveWifiNetwork.fromMap(Map<dynamic, dynamic> map) {
    final statusStr = (map['status'] as String? ?? 'SECURE').toUpperCase();
    final status = switch (statusStr) {
      'INSECURE' => WifiSecurityStatus.insecure,
      'VULNERABLE' => WifiSecurityStatus.vulnerable,
      _ => WifiSecurityStatus.secure,
    };

    return ActiveWifiNetwork(
      connected: map['connected'] as bool? ?? false,
      ssid: map['ssid'] as String? ?? 'Unknown Network',
      bssid: map['bssid'] as String? ?? '00:00:00:00:00:00',
      rssi: (map['rssi'] as num?)?.toInt() ?? -60,
      linkSpeed: (map['linkSpeed'] as num?)?.toInt() ?? 0,
      frequency: (map['frequency'] as num?)?.toInt() ?? 2412,
      band: map['band'] as String? ?? '2.4 GHz',
      gateway: map['gateway'] as String? ?? '192.168.1.1',
      dnsServers:
          (map['dnsServers'] as List<dynamic>?)?.cast<String>() ?? [],
      securityType: map['securityType'] as String? ?? 'Unknown',
      isOpen: map['isOpen'] as bool? ?? false,
      hasWps: map['hasWps'] as bool? ?? false,
      isCaptivePortal: map['isCaptivePortal'] as bool? ?? false,
      riskScore: (map['riskScore'] as num?)?.toInt() ?? 0,
      status: status,
      riskFactors:
          (map['riskFactors'] as List<dynamic>?)?.cast<String>() ?? [],
      isHiddenSsid: map['isHiddenSsid'] as bool? ?? false,
      channelCongestionCount: (map['channelCongestionCount'] as num?)?.toInt() ?? -1,
      wpsKnown: map['wpsKnown'] as bool? ?? false,
      isVpnActive: map['isVpnActive'] as bool? ?? false,
      isPrivateDnsActive: map['isPrivateDnsActive'] as bool? ?? false,
      privateDnsServer: map['privateDnsServer'] as String?,
      isLocationEnabled: map['isLocationEnabled'] as bool? ?? true,
    );
  }

  Map<String, dynamic> toMap() => {
    'connected': connected,
    'ssid': ssid,
    'bssid': bssid,
    'rssi': rssi,
    'linkSpeed': linkSpeed,
    'frequency': frequency,
    'band': band,
    'gateway': gateway,
    'dnsServers': dnsServers,
    'securityType': securityType,
    'isOpen': isOpen,
    'hasWps': hasWps,
    'isCaptivePortal': isCaptivePortal,
    'riskScore': riskScore,
    'status': status.name.toUpperCase(),
    'riskFactors': riskFactors,
    'isHiddenSsid': isHiddenSsid,
    'channelCongestionCount': channelCongestionCount,
    'wpsKnown': wpsKnown,
    'isVpnActive': isVpnActive,
    'isPrivateDnsActive': isPrivateDnsActive,
    'privateDnsServer': privateDnsServer,
    'isLocationEnabled': isLocationEnabled,
  };
}

class NearbyWifiNetwork {
  final String ssid;
  final String bssid;
  final String security;
  final bool hasWps;
  final int level; // RSSI in dBm
  final int frequency;
  final bool isOpen;
  final bool scanThrottled;

  const NearbyWifiNetwork({
    required this.ssid,
    required this.bssid,
    required this.security,
    this.hasWps = false,
    required this.level,
    required this.frequency,
    required this.isOpen,
    this.scanThrottled = false,
  });

  factory NearbyWifiNetwork.fromMap(Map<dynamic, dynamic> map) {
    return NearbyWifiNetwork(
      ssid: map['ssid'] as String? ?? 'Hidden Network',
      bssid: map['bssid'] as String? ?? '',
      security: map['security'] as String? ?? 'Unknown',
      hasWps: map['hasWps'] as bool? ?? false,
      level: (map['level'] as num?)?.toInt() ?? -70,
      frequency: (map['frequency'] as num?)?.toInt() ?? 2412,
      isOpen: map['isOpen'] as bool? ?? false,
      scanThrottled: map['scanThrottled'] as bool? ?? false,
    );
  }

  Map<String, dynamic> toMap() => {
    'ssid': ssid,
    'bssid': bssid,
    'security': security,
    'hasWps': hasWps,
    'level': level,
    'frequency': frequency,
    'isOpen': isOpen,
    'scanThrottled': scanThrottled,
  };
}
