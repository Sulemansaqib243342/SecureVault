# SecureVault — STRIDE Threat Model & Security Matrix

**System:** SecureVault — Mobile Cybersecurity Suite & Zero-Knowledge Credentials Vault  
**Developer:** Suleman (BS IT, Air University, Islamabad)  
**Target Platform:** Android (Flutter + Native Kotlin Platform Channels), Node.js / Express API, React SOC Admin  

---

## 1. System Decomposition & Trust Boundaries

The system is partitioned into four major trust zones separated by cryptographic and operating system boundaries:

```
[ Untrusted Internet / Public Wi-Fi ]
                  |
     (HTTPS Enforced in Release Builds; OS TLS Verification)
                  |
[ Android Application Sandbox ] <--- (Opt-In Device-Protected EncryptedSharedPreferences + local_auth)
  • Flutter UI & Cryptographic Engine (Argon2id + HKDF-SHA256 + AES-256-GCM)
  • Platform Channels (PackageManager, WifiManager, optional RECEIVE_SMS)
  • Local SQLite Database (Zero Plaintext Metadata — Ciphertext Only)
                  |
     (HTTPS / JWT Access Tokens / Ciphertext ONLY)
                  |
[ Backend API Boundary (Node.js / Express) ]
  • Helmet HTTP Headers, CORS Allowlist, Rate Limiters, Zod Validators
  • Google ID Token Verifier (google-auth-library)
  • Sync Broker (Last-Write-Wins Resolver)
  • Anonymized Threat Telemetry Receiver
                  |
[ Persistent Storage Layer (MongoDB Atlas Cluster) ]
  • Users Collection (Client Salt, Bcrypt Password Hash, Refresh Tokens)
  • VaultItems Collection (Pure Ciphertext, IV, Auth Tag — No Title/Type)
  • ThreatLogs Collection (Zero-PII Coarse Attack Trends)
```

---

## 2. Comprehensive STRIDE Threat Evaluation (Including Audit Remediations)

| Threat Category | Potential Attack Vector | Impact Level | Architectural Mitigation in SecureVault |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | Adversary sets up a rogue server or proxy (MitM) to impersonate the SecureVault API backend. | High | **HTTPS Enforced in Release Builds** (`kReleaseMode` check in `ApiClient`) with OS TLS certificate validation + **TLS sanity check** in `WifiProvider`. Even if TLS were broken, the backend only ever handles ciphertext; master passwords never cross the network. |
| **S — Spoofing** | **Fake Google Sign-In (`Audit Finding`):** Attacker submits any victim email to `POST /auth/google` without token verification to obtain a JWT. | Critical | **Fixed:** `POST /auth/google` now requires a Google **ID token**, verified server-side with `google-auth-library` (`OAuth2Client.verifyIdToken`) against `GOOGLE_CLIENT_ID`. Client-supplied emails and offline fallbacks were removed. |
| **S — Spoofing** | Attacker impersonates legitimate financial institutions via SMS or URL (e.g. fake JazzCash or Meezan Bank login portal). | High | **Registrable-Domain + Levenshtein (`<= 2`) + Homoglyph + OpenPhish** on-device phishing engine with brand-owned allowlists (`googleusercontent.com`, `microsoftonline.com`) to eliminate false positives. |
| **T — Tampering** | Adversary alters ciphertext, IV, or metadata in MongoDB Atlas or during network transit. | Critical | **AES-256-GCM Authenticated Encryption** produces a 128-bit authentication tag calculated over the ciphertext and nonce. If a single bit is modified, decryption throws `SecretBoxAuthenticationError`. |
| **T — Tampering** | Malicious app attempts SQL injection into the local SQLite database. | Medium | All local database operations use parameterized `sqflite` queries, and schema v2 stores only `id`, ciphertext, IV, authTag, and sync counters. |
| **R — Repudiation** | User denies performing an action, or telemetry is flooded/poisoned. | Medium | Telemetry `POST /threats/report` is rate-limited (`threatReportLimiter`) and validated with strict `zod` schemas (`threatReportSchema`). |
| **I — Information Disclosure** | **Metadata Leakage (`Audit Finding`):** Plaintext `title` and `itemType` stored in SQLite and MongoDB reveal which banks or services a user holds. | High | **Fixed:** `title` and `itemType` were moved inside the AES-256-GCM encrypted payload (`DecryptedVaultData`), migrated out of SQLite (schema v2) and removed from MongoDB `VaultItem` and sync schemas. |
| **I — Information Disclosure** | **Telemetry Privacy (`Audit Finding`):** Raw SMS text, URLs, SSIDs, or package names sent to telemetry endpoint without consent. | High | **Fixed:** Telemetry is strictly **opt-in** in Settings (default OFF) and dispatches only coarse category/severity/brand/TLD counts — never raw SMS text, URLs, SSIDs, BSSIDs, or app package names. |
| **I — Information Disclosure** | Database administrator dumps MongoDB Atlas collections. | Critical | **Zero-Knowledge Architecture:** Argon2id (`64 MB, t=2, p=2`) + HKDF-SHA256 (`MEK` vs `Verifier Key`) runs strictly on-device. |
| **I — Information Disclosure** | Background screen capture or clipboard snooping after leaving the app. | High | `WindowManager.LayoutParams.FLAG_SECURE` in `MainActivity.kt`, **Lock-on-Background** (`WidgetsBindingObserver` configurable 0/1/5 min), and **Clipboard Clear on Lock**. |
| **I — Information Disclosure** | Eavesdropper infers password check results via HaveIBeenPwned packet sizes. | Medium | **k-Anonymity + Padding:** Sends only 5-char SHA-1 prefix with `Add-Padding: true`. |
| **D — Denial of Service** | Malicious client floods auth, admin login, refresh, or threat report endpoints. | High | `express-rate-limit` on `/auth/*` (15/15m), `/admin/login` (5/15m), `/threats/report` (30/15m), and general APIs (200/15m), plus explicit `CORS_ORIGINS` allowlist. |
| **E — Elevation of Privilege** | **Admin Route Exposure & Account Takeover (`Audit Finding`):** Unauthenticated `/admin/users`, `/admin/seed-threats`, `/threats`, and `/admin/users/:id/reset` routes, plus hardcoded default admin credentials. | Critical | **Fixed:** Added `adminAuth` (with `aud: 'securevault-admin'`) to all admin/threat-feed routes, removed `/users/:id/reset` completely, disabled `seed-threats` in production, enforced bcrypt `ADMIN_PASSWORD_HASH` + timing-safe email comparison + startup secret checks. |

---

## 3. Residual Risk & Future Hardening

1. **Biometric Key Binding:** Biometric unlock currently uses device-protected `EncryptedSharedPreferences` gated by `local_auth` rather than per-operation `BiometricPrompt.CryptoObject` Keystore binding (documented in `docs/FUTURE_WORK.md`).
2. **Rooted / Compromised Android OS:** If an adversary has root access while the vault is unlocked in RAM, volatile memory could be inspected.
