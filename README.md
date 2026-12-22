# SecureVault 🛡️
### Mobile Cybersecurity Suite & Zero-Knowledge Password Vault (Android)

**Academic Project:** Final Year Project (FYP) / Mobile Computing  
**Student Developer:** Suleman  
**Degree:** Bachelor of Science in Information Technology (BS IT)  
**Institution:** Air University, Islamabad, Pakistan  

---

## 📖 Overview

**SecureVault** is an all-in-one defensive mobile cybersecurity suite and zero-knowledge credentials vault engineered for Android. Built with a security-first philosophy, SecureVault guarantees that the user's master password, derived encryption keys, and sensitive credentials **never leave the client device**.

Even in the event of an adversary acquiring full access to the cloud backend or dumping the remote MongoDB database, the stored vault records remain mathematically undecipherable.

---

## 🏛️ System Architecture

```
                                +-----------------------------------+
                                |      Android Client (Flutter)     |
                                |  • Argon2id Key Derivation        |
                                |  • AES-256-GCM Encryption Engine  |
                                |  • Local SQLite (Ciphertext Only) |
                                |  • Android FLAG_SECURE & Keystore |
                                +-----------------------------------+
                                        |                   |
                     (Ciphertext + Nonce)                   | (Anonymized Telemetry)
                                        v                   v
                    +---------------------------------------------------+
                    |         Node.js / Express REST API Backend        |
                    |  • JWT Authentication (15m Access + 7d Refresh)   |
                    |  • Last-Write-Wins (LWW) Delta Sync Broker        |
                    |  • Anonymized Threat Telemetry Ingestion          |
                    +---------------------------------------------------+
                                        |                   |
                                        v                   v
                    +---------------------------+   +-------------------+
                    |    MongoDB Atlas Cluster  |   | React SOC Admin   |
                    |  • Pure Ciphertext Blobs  |   | • Threat Visuals  |
                    |  • Anonymous Threat Logs  |   | • Real-time Feeds |
                    +---------------------------+   +-------------------+
```

---

## 🚀 Core Features

### 1. 🔐 Zero-Knowledge Password Vault
- **Client-Side AES-256-GCM:** Authenticated symmetric encryption with 128-bit authentication tags and unique 96-bit random IVs for every record; item `title` and `itemType` are encrypted inside the payload (zero plaintext metadata on disk or in MongoDB).
- **Argon2id + HKDF-SHA256 Key Separation:** Memory-hard key derivation (`64 MB`, `2` iterations, `2` parallelism, 256-bit output) split via HKDF-SHA256 into an independent Master Encryption Key (MEK) and Local Verifier Key.
- **Opt-In Biometric Unlock:** Device-protected unlock (`EncryptedSharedPreferences` + `local_auth`), opt-in from Settings (never auto-enabled without consent).
- **Automatic Background Cloud Sync:** Zero-knowledge ciphertext sync runs automatically on unlock and after vault edits (manual encrypted export/import uses native Android file pickers).
- **Lock-on-Background & Clipboard Security:** `WidgetsBindingObserver` locks the vault on background (Immediately / 1 min / 5 min) and wipes the clipboard on lock.

### 2. 🔍 HaveIBeenPwned Breach Checker ($k$-Anonymity)
- Checks saved vault passwords against billions of leaked credentials using the mathematical **$k$-Anonymity privacy model**.
- Only the first 5 hexadecimal characters of the SHA-1 hash are transmitted; remaining suffix matching occurs locally on device.
- Includes HTTP `Add-Padding: true` side-channel payload mitigation.

### 3. 📱 Native Android App Permission Auditor
- Native Kotlin platform channel (`PermissionAuditor.kt`) queries Android's `PackageManager`.
- Rule-based risk scoring detects dangerous permission combinations (e.g. `READ_SMS` + `READ_CONTACTS` + `SYSTEM_ALERT_WINDOW`).
- Direct deep link opens system settings so users can revoke permissions with 1 tap.

### 4. 🎣 Phishing URL & Smishing Threat Detector
- Layered detection: **Heuristic Rules** (OpenPhish blocklist, length-aware Levenshtein + token-boundary brand matching, Roman Urdu/Urdu/English smishing patterns) → **On-Device ML** (`MlClassifier` TF-IDF + Logistic Regression) → **Optional Cloud Deep Scan** (`POST /api/v1/analyze` with on-device CNIC/phone/OTP redaction).
- Optional opt-in `RECEIVE_SMS` **foreground scanning only** (active while the app is open).

### 5. 📡 Wi-Fi Security & Rogue AP Scanner
- Native Kotlin `WifiSecurityScanner.kt` inspects encryption protocols (WPA3, WPA2, WEP, Open, Android 13+ `currentSecurityType`), `6 GHz` band, hidden SSID, channel congestion, VPN (`TRANSPORT_VPN`), and Private DNS posture.
- Pure-Dart `WifiSecurityAnalyzer` provides TOFU network pinning (salted SSID hash + BSSID set), security downgrade alerts, DoH vs system DNS integrity (`/16` CDN tolerance), HTTPS canary verification, suspicious SSID imitation checks, local hashed scan history, and a 0–100 Trust Score. All findings are framed as **indications, not proof**.

### 6. 📊 Security Dashboard & Aggregated Scoring Engine (0-100)
- Real-time weighted cyber posture score combining Vault, Permissions, Wi-Fi, Phishing, and Hardening.
- Letter grades ($A+, A, B, C, F$) with 1-tap quick remediation action shortcuts.

### 7. 💻 React SOC Admin Telemetry Portal
- Dedicated administrative dashboard built with React 19, Vite, and Lucide icons.
- Displays aggregate threat intelligence without possessing access to any user credentials.
- 1-tap examiner demo seeder to populate realistic attack scenarios for academic presentations.

---

## 🛠️ Step-by-Step Running Guide

### Prerequisites
- Flutter SDK (v3.13+)
- Node.js (v18+)
- Android Studio & Emulator (API 30+)

### 1. Start Node.js Backend Server
```powershell
cd "d:\Projects\Secure Vault\backend"
npm install
# Copy .env.example to .env and configure MONGODB_URI, >=32-char JWT secrets,
# ADMIN_EMAIL, and ADMIN_PASSWORD_HASH (via node scripts/hash-admin-password.js)
npm start
```
*Server starts on `http://localhost:5050` connected to MongoDB Atlas (release APK builds enforce `https://` via `--dart-define=API_BASE_URL=https://...`).*

### 2. Run Android Mobile App
In a second terminal:
```powershell
cd "d:\Projects\Secure Vault\mobile"
flutter run
```
*App builds with `FLAG_SECURE` window shielding on your Android emulator/device.*

### 3. Launch React Admin Web Dashboard
In a third terminal:
```powershell
cd "d:\Projects\Secure Vault\admin"
npm run dev
```
*Open `http://localhost:5173` in your browser and sign in using the administrator email and password configured in `backend/.env`.*

---

## 🧪 Verification & Test Results

| Component | Test Suite | Result |
| :--- | :--- | :--- |
| **Mobile Unit Tests** | `flutter test` (all 7 suites, 45 tests) | ✅ 45 / 45 PASS |
| **Mobile Code Health** | `flutter analyze` | ✅ 0 issues |
| **Android Release APK** | `flutter build apk --release` (R8 minified) | ✅ Built `app-release.apk` (`54.8 MB`) |
| **Backend Security & API** | `node test-deepscan.js` (6/6) & `node test-api.js` (14/14) | ✅ 100% PASS |
| **Admin Web Build** | `npm run lint` (`oxlint` 0 errors) & `npm run build` | ✅ `✓ built in 763ms` |

---

## 📚 Academic Documentation Links
- [Complete Architecture & Threat Model Spec](file:///d:/Projects/Secure%20Vault/docs/PHASE_0_ARCHITECTURE_SPEC.md)
- [STRIDE Threat Modeling Matrix](file:///d:/Projects/Secure%20Vault/docs/THREAT_MODEL_STRIDE.md)
- [Comprehensive Viva & Defense Guide (Top 20 Questions)](file:///d:/Projects/Secure%20Vault/docs/VIVA_QUESTIONS.md)
