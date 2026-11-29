# SecureVault: Mobile Cybersecurity Suite & Zero-Knowledge Password Vault

**Final Year Project Report**  
**Developer:** Suleman  
**Program:** Bachelor of Science in Information Technology (BS IT)  
**Institution:** Air University, Islamabad, Pakistan  

---

## Abstract
Mobile users increasingly rely on smartphones for banking, fintech, and identity portals, yet face credential theft, smishing (SMS phishing), over-privileged applications, and rogue Wi-Fi networks. **SecureVault** is an integrated Android cybersecurity suite and zero-knowledge password vault designed to protect user credentials and device posture without trusting cloud infrastructure. Vault records—including titles and item types—are encrypted client-side using **AES-256-GCM** with keys derived via **Argon2id** and separated via **HKDF-SHA256**. Complementary defensive modules provide $k$-Anonymity breach/reuse/weakness auditing, registrable-domain and OpenPhish-backed phishing detection, native Kotlin `PackageManager` permission auditing, Wi-Fi Evil-Twin/WPS/TLS inspection, and an opt-in, privacy-preserving React SOC telemetry dashboard.

---

## 1. Problem Statement
1. **Cloud Trust Exposure:** Conventional password managers or naive student implementations often store plaintext metadata (`title`, `type`), use weak key derivation, or allow server administrators to reset accounts.
2. **Fragmented Mobile Defense:** Users lack a unified, privacy-respecting tool on Android to evaluate app permission combinations, Wi-Fi interception risks, and localized Pakistani smishing lures (e.g., JazzCash, EasyPaisa, BISP, Meezan Bank) on-device.

## 2. Objectives
- Implement a strict **zero-knowledge** credential vault where plaintext secrets and metadata never leave the device.
- Enforce **Argon2id + HKDF-SHA256** key separation and **AES-256-GCM** authenticated encryption.
- Build on-device defensive scanners for **Breach/Reuse/Weakness**, **Phishing/Smishing**, **App Permissions**, and **Wi-Fi Security**.
- Provide an authenticated **React SOC Telemetry Hub** using **Recharts** that aggregates anonymous threat trends without exposing user PII.

## 3. System Architecture
SecureVault follows a four-tier architecture:
1. **Android Mobile Client (`mobile/`):** Flutter UI, `VaultCrypto` (Argon2id + HKDF-SHA256 + AES-256-GCM), `sqflite` v2 local storage (ciphertext only, zero plaintext metadata), and native Kotlin `MethodChannel` / `EventChannel` bridges (`PermissionAuditor.kt`, `WifiSecurityScanner.kt`, `VaultAutofillService.kt`, `MainActivity.kt` with `FLAG_SECURE`).
2. **Node.js / Express REST API (`backend/`):** JWT authentication (separate `securevault-admin` audience for admins), Google ID token verification (`google-auth-library`), `zod` input validation, `express-rate-limit`, `helmet`, `CORS_ORIGINS` allowlist, and Last-Write-Wins (LWW) sync broker.
3. **MongoDB Atlas (`Users`, `VaultItems`, `ThreatLogs`):** Persists salted bcrypt auth hashes, pure ciphertext vault blobs, and coarse anonymized threat counts.
4. **React SOC Admin Portal (`admin/`):** Vite + React 19 + Recharts dashboard with `sessionStorage` token handling and automatic 401 logout.

## 4. Technology Choices & Justification
- **Flutter + Kotlin Platform Channels:** Delivers cross-platform reactive UI while retaining direct access to Android `PackageManager`, `WifiManager`, `AutofillService`, and `FLAG_SECURE`.
- **Argon2id (`64 MB`, `t=2`, `p=2`) + HKDF-SHA256:** Resists GPU/ASIC cracking and ensures the local password verifier key is cryptographically independent from the Master Encryption Key (MEK).
- **AES-256-GCM:** Provides confidentiality and 128-bit integrity tags to detect database or transit tampering.
- **Node.js + Express + MongoDB + Zod:** Fast JSON API development with strict runtime schema validation and aggregation pipelines for 7-day threat timelines.
- **Recharts:** Lightweight, responsive React charting library for category bars, severity donuts, and 7-day trend areas.

## 5. Module Descriptions
1. **Zero-Knowledge Password Vault:** Supports Login, Payment Card (with `MM/YY`, 16-digit card, and CVV validation), and Secure Note items; auto-locks on background (`WidgetsBindingObserver`) and clears clipboard on lock; supports native Android `AutofillService`.
2. **Breach, Reuse & Weakness Checker:** Uses HaveIBeenPwned $k$-Anonymity (5-char SHA-1 prefix + `Add-Padding: true`), in-memory SHA-256 reuse detection, and `PasswordStrengthMeter` weakness scoring.
3. **Phishing & Smishing Detector:** Layered architecture combining deterministic rules (registrable-domain `eTLD+1`, token-boundary brand matching, homoglyph + length-aware Levenshtein, Roman Urdu/Urdu/English smishing patterns, OpenPhish feed), pure-Dart on-device ML (`MlClassifier` TF-IDF + Logistic Regression), and optional opt-in cloud Deep Scan (`POST /api/v1/analyze` with on-device digit redaction and SSRF-guarded redirect expansion). `RECEIVE_SMS` is opt-in and foreground-only.
4. **App Permission Auditor:** Evaluates installed packages using externalized weights (`assets/config/permission_weights.json`), granted-vs-requested state (`REQUESTED_PERMISSION_GRANTED`), red-flag signals (sideloading, Accessibility, Notification Listener, Device Admin, Overlay, hidden launcher), and a remote/cached `TrustedApp` registry (`packageName` + `certSha256`).
5. **Wi-Fi Security Scanner:** Reports IPv4 gateway/DNS, band (`2.4/5/6 GHz`), WPS, VPN/Private DNS posture, TOFU trusted-network pinning (salted SSID hash + BSSIDs), security downgrade alerts, DoH vs system DNS integrity (`/16` CDN tolerance), HTTPS canary verification, suspicious SSID checks, local hashed history, and a 0–100 Trust Score (documented in [WIFI_RISK_MODEL.md](WIFI_RISK_MODEL.md)). All findings are labeled as **indications, not proof**.
6. **Aggregated Security Score (0–100):** Computes a real-signal score across 5 pillars documented in `docs/SECURITY_SCORE.md`.

## 6. Security Design & Threat Model
All STRIDE threats—including remediated audit findings (unauthenticated admin routes, fake Google Auth, plaintext metadata leakage, and unthrottled/PII telemetry)—are documented in [THREAT_MODEL_STRIDE.md](THREAT_MODEL_STRIDE.md).

## 7. Testing & Verification
Automated unit tests (`flutter test`: 45/45 passing), static analysis (`flutter analyze`: 0 issues), backend security tests (`node test-deepscan.js`: 6/6 passing; `node test-api.js`: 14/14 passing), admin build/lint (`oxlint` 0 errors + `vite build` in 763ms), and R8-minified release APK packaging (`54.8 MB`) are detailed in [TEST_CASES.md](TEST_CASES.md).

## 8. Limitations & Future Work
Key limitations and planned enhancements (`BiometricPrompt.CryptoObject` binding, SQLCipher evaluation, Play Store `RECEIVE_SMS` compliance, certificate pinning) are honestly documented in [FUTURE_WORK.md](FUTURE_WORK.md).

## 9. Conclusion
SecureVault demonstrates that strong client-side cryptography (Argon2id + HKDF-SHA256 + AES-256-GCM) can be combined with practical, privacy-preserving on-device mobile security scanners and a hardened SOC telemetry hub without compromising zero-knowledge guarantees.

## 10. References
1. Biryukov, A., Dinu, D., & Khovratovich, D. (2021). *Argon2: Memory-Hard Function for Password Hashing and Proof-of-Work Applications* (RFC 9106).
2. Krawczyk, H., & Eronen, P. (2010). *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)* (RFC 5869).
3. NIST SP 800-38D: *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*.
4. OWASP Mobile Application Security Verification Standard (MASVS) v2.
5. HaveIBeenPwned Pwned Passwords Range API ($k$-Anonymity Model).
