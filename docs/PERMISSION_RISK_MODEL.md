# SecureVault Permission Risk Model

The App Permission Auditor separates **capabilities** (neutral informational labels such as *"Can read SMS"* or *"Can use camera"*) from **risk** (behavioral and structural red flags).

All weights are stored in `mobile/assets/config/permission_weights.json` and evaluated in `PermissionRiskScorer` (`mobile/lib/features/permissions/services/permission_risk_scorer.dart`).

---

## 1. Granted vs. Requested Permissions
- **Granted permissions** (`PackageInfo.REQUESTED_PERMISSION_GRANTED`) contribute `perGrantedDangerousPermission` (**7 pts** each).
- **Requested-only (denied/ungranted) permissions** contribute `0.2x` (**1.4 pts** each).

## 2. Red-Flag Signals (Add Risk)
| Signal | Weight | Reason Shown to User |
| :--- | :---: | :--- |
| Sideloaded / Unknown Installer | `+25` | Installed outside trusted app stores (`com.android.vending`, Samsung, Huawei, Amazon, Oppo, Xiaomi). |
| Enabled Accessibility Service | `+30` | Can read screen content and simulate taps. |
| Active Notification Listener | `+25` | Can read incoming OTPs and notifications. |
| Active Device Administrator | `+25` | Can lock device or resist uninstallation. |
| `REQUEST_INSTALL_PACKAGES` Granted | `+25` | Can silently prompt/install unknown APKs. |
| Overlay (`SYSTEM_ALERT_WINDOW`) Granted | `+20` | Can draw fake login overlays over banking apps. |
| Hidden Non-System App (No Launcher) | `+20` | No launcher icon despite being user-installed. |
| Legacy `targetSdkVersion < 29` | `+10` | Bypasses modern Android scoped storage & permission restrictions. |
| Granted SMS + (Contacts or Overlay) | `+25` | Classic OTP-theft + exfiltration/overlay combination. |
| Recently Installed (`< 7 days`) + Sensitive | `+10` | Newly installed app with high-privilege permissions. |
| **Certificate Changed on Pinned App** | **Score 95 (`CRITICAL`)** | Signing certificate changed since user marked app trusted. |

## 3. Trust Signals (Reduce Risk)
| Trust Signal | Discount |
| :--- | :---: |
| System / Preinstalled App | `-35` |
| Installed from Trusted Store | `-25` |
| Remote `TrustedApp` Registry Match (`packageName` + `certSha256`) | `-40` |
| Local User Trust Pin (`packageName` + `certSha256`) | `-40` |
| Long-Installed (`> 30 days`) with 0 Red Flags | `-10` |

## 4. Risk Thresholds
- **CRITICAL:** Score ≥ 70 **and** at least 1 behavioral/structural red flag (or `certChanged == true`).
- **HIGH:** Score 45–69 (or ≥ 70 with 0 red flags).
- **MEDIUM:** Score 20–44.
- **LOW:** Score 0–19.

---

## 5. Sample Evaluation Table (10 Test Profiles)

| # | App Profile | Installer | Granted Perms & Signals | Expected Risk Level |
| :-: | :--- | :--- | :--- | :--- |
| 1 | AI Assistant (ChatGPT-style) | Google Play | Camera, Mic, Storage (long-installed) | **LOW** |
| 2 | Link to Windows / Companion | Google Play | Contacts, Notifications, Storage | **LOW / MEDIUM** |
| 3 | Ride-Hailing App | Google Play | Location, Phone State, Overlay | **LOW / MEDIUM** |
| 4 | Banking App (in TrustedApp Registry) | Google Play / Other | Location, Camera, Phone State (cert verified) | **LOW** |
| 5 | Banking App (Phone-Transferred, Clean) | None | Camera, Location (long-installed, no red flags) | **MEDIUM** |
| 6 | Sideloaded Flashlight Utility | None (Sideloaded) | Granted SMS + Contacts + Overlay | **CRITICAL** |
| 7 | Sideloaded Screen Helper | None (Sideloaded) | Enabled Accessibility Service + Overlay | **CRITICAL** |
| 8 | Sideloaded APK Dropper | None (Sideloaded) | `REQUEST_INSTALL_PACKAGES` granted + Hidden (no launcher) | **CRITICAL** |
| 9 | Repackaged / Re-signed Pinned App | Any | Previously user-pinned, `certSha256` changed | **CRITICAL** (Alert) |
| 10 | System Settings / Dialer | System | System flag + Camera/Contacts | **LOW** |
