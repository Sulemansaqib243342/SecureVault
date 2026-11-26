// ============================================
// WifiNetworkInfo — Models for Active & Nearby Wi-Fi Networks
// ============================================

enum WifiSecurityStatus {
  secure,
  vulnerable,
  insecure,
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
  final bool isCaptivePortal;
  final int riskScore; // 0 - 100
  final WifiSecurityStatus status;
  final List<String> riskFactors;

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
    required this.isCaptivePortal,
    required this.riskScore,
    required this.status,
    required this.riskFactors,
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
      securityType: map['securityType'] as String? ?? 'WPA2-PSK',
      isOpen: map['isOpen'] as bool? ?? false,
      isCaptivePortal: map['isCaptivePortal'] as bool? ?? false,
      riskScore: (map['riskScore'] as num?)?.toInt() ?? 0,
      status: status,
      riskFactors:
          (map['riskFactors'] as List<dynamic>?)?.cast<String>() ?? [],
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
    'isCaptivePortal': isCaptivePortal,
    'riskScore': riskScore,
    'status': status.name.toUpperCase(),
    'riskFactors': riskFactors,
  };
}

class NearbyWifiNetwork {
  final String ssid;
  final String bssid;
  final String security;
  final int level; // RSSI in dBm
  final int frequency;
  final bool isOpen;

  const NearbyWifiNetwork({
    required this.ssid,
    required this.bssid,
    required this.security,
    required this.level,
    required this.frequency,
    required this.isOpen,
  });

  factory NearbyWifiNetwork.fromMap(Map<dynamic, dynamic> map) {
    return NearbyWifiNetwork(
      ssid: map['ssid'] as String? ?? 'Hidden Network',
      bssid: map['bssid'] as String? ?? '',
      security: map['security'] as String? ?? 'WPA2',
      level: (map['level'] as num?)?.toInt() ?? -70,
      frequency: (map['frequency'] as num?)?.toInt() ?? 2412,
      isOpen: map['isOpen'] as bool? ?? false,
    );
  }

  Map<String, dynamic> toMap() => {
    'ssid': ssid,
    'bssid': bssid,
    'security': security,
    'level': level,
    'frequency': frequency,
    'isOpen': isOpen,
  };
}
