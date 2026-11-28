# SecureVault Security Score Model (0–100)

The Security Dashboard computes a transparent, real-time **0–100** posture score across five weighted pillars in `SecurityScoreBreakdown.calculate(...)` (`mobile/lib/features/dashboard/models/security_score_breakdown.dart`):

| Pillar | Max Points | Signals & Penalties |
| :--- | :---: | :--- |
| **1. Password Vault & Hygiene** | **30** | +12 Master Password established; +4 Opt-in Biometric unlock; +4 Vault has ≥1 item; +10 Password Hygiene (minus 4 per leaked HIBP password, minus 2 per reused password, minus 2 per weak password). |
| **2. App Permissions Hygiene** | **25** | Starts at 25 after a scan (15 if no permission audit has been run yet); minus 8 per `CRITICAL` app, minus 4 per `HIGH` risk app. |
| **3. Wi-Fi & Network Security** | **20** | Starts at 20; minus 15 if Open/Unencrypted, minus 12 if WEP, minus 8 if HTTPS TLS certificate anomaly detected, minus 6 if DNS suspicious, minus 6 if Evil-Twin indication detected, minus 5 if Captive Portal active. |
| **4. Phishing & Threat Awareness** | **15** | +5 On-device heuristic engine; +5 OpenPhish local blocklist loaded; +3 Opt-in SMS smishing scanner active; +2 Clean threat posture (minus 3 per recent dangerous phishing detection, up to -8). |
| **5. System Hardening** | **10** | +5 `FLAG_SECURE` window protection verified via `MainActivity.isFlagSecureActive`; +5 Auto-lock / clipboard-clear-on-lock protection active. |

## Grade Thresholds
- **A+ (Cyber Hardened):** 90–100
- **A (Protected):** 78–89
- **B (Moderate Risk):** 60–77
- **C (Vulnerable):** 40–59
- **F (Critical Attention Required):** 0–39
