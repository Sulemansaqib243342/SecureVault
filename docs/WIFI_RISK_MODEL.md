# SecureVault — Wi-Fi Risk & Trust Score Model

Every finding in the Wi-Fi Security Scanner is explicitly presented as an **indication, not proof**. Dual-band mesh routers, CDN geo-routing, and Android scan throttling can all produce legitimate variations.

## Trust Score Formula (`WifiSecurityAnalyzer.computeTrustScore`)

Starting from **100** (clamped to `[0, 100]`):

| Signal | Weight | Notes |
| --- | ---: | --- |
| Open (unencrypted) network | `-45` | Traffic in range can be sniffed |
| WEP encryption | `-40` | Obsolete and rapidly crackable |
| WPA-TKIP cipher | `-20` | Deprecated cipher |
| Unknown encryption (scan throttled) | `-10` | Honest uncertainty when Android throttles `scanResults` |
| WPS enabled | `-10` | Offline PIN brute-force exposure |
| Captive portal active | `-15` | Network intercepts HTTP/DNS for login |
| Possible Evil-Twin (conflicting security on same SSID) | `-25` | Indication only |
| Pinned network mismatch (TOFU unknown BSSID or weaker security) | `-25` | User can add mesh/extender BSSIDs |
| Security downgrade vs last visit | `-20` | Tracked per salted SSID hash |
| Gateway or DNS changed vs last visit | `-15` | Tracked per salted SSID hash |
| DNS-over-HTTPS divergence (outside `/16` CDN tolerance or private IP) | `-15` | System resolver vs Cloudflare DoH |
| TLS handshake / certificate anomaly | `-30` | Possible HTTPS interception |
| HTTPS canary mismatch | `-20` | Deterministic `/api/v1/wifi/canary` SHA-256 check |
| Active VPN (`TRANSPORT_VPN`) | `+10` | Mitigates local link sniffing |
| Private DNS (`LinkProperties.isPrivateDnsActive`) | `+5` | Encrypts DNS queries |

## Advice Bands

- **80–100:** Good hygiene — OK for banking, logins, and general browsing.
- **50–79:** Caution — OK for casual browsing; avoid sensitive banking/logins unless using a trusted VPN.
- **0–49:** High risk — Avoid banking and password logins; enable VPN & Private DNS or switch to mobile data.

## Explicit Android Platform Limits (Not Implemented)

1. **ARP-spoof detection via `/proc/net/arp`:** Blocked on Android 10+ (API 29+) for non-system apps.
2. **Auditing saved Wi-Fi networks:** `WifiManager.getConfiguredNetworks()` returns an empty list for normal apps on Android 10+.
3. **Router port-scanning / default-credential testing:** Excluded by design (defensive-only policy).
