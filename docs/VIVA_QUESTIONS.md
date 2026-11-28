# SecureVault — Comprehensive Viva & Defense Q&A (20 Questions)

**Student:** Suleman | **Degree:** BS IT | **Institution:** Air University, Islamabad

---

### Q1: What does "Zero-Knowledge" mean in SecureVault, and how do you prove it?
**Answer:** Zero-Knowledge means the backend server and MongoDB Atlas never see plaintext credentials, master passwords, or encryption keys. Encryption (`AES-256-GCM`) and key derivation (`Argon2id` + `HKDF-SHA256`) occur 100% on the Android device. Even item metadata (`title` and `itemType`) is encrypted inside `ciphertext` so MongoDB and local SQLite store only `itemId`, `ciphertext`, `iv`, `authTag`, `version`, and `updatedAt`.

### Q2: What exact Argon2id parameters do you use, and why?
**Answer:** `VaultCrypto.deriveMasterKey` uses `DartArgon2id` with **64 MB memory (`64 * 1024` KiB)**, **2 iterations**, **2 parallel threads**, and **32-byte (256-bit) output** with a 16-byte random salt. Memory-hardness forces cracking hardware to allocate 64 MB RAM per guess, neutralizing GPU/ASIC parallelization.

### Q3: How does HKDF-SHA256 key separation work in your vault?
**Answer:** The 256-bit Argon2id output is never used directly for both encryption and local password verification. `VaultCrypto.deriveSubkeys` feeds the Argon2id output into `Hkdf(hmac: Hmac.sha256(), outputLength: 32)` with two distinct `info` strings: `'SecureVault-MEK-v1'` for the AES-256-GCM Master Encryption Key (MEK) and `'SecureVault-Verifier-v1'` for the local verifier (`hkdf_v1:...`).

### Q4: Why did you choose AES-256-GCM over AES-CBC?
**Answer:** AES-GCM is an Authenticated Encryption with Associated Data (AEAD) cipher. It produces a 128-bit authentication tag alongside encryption using a fresh 96-bit random IV per operation. Any 1-bit tampering in SQLite or MongoDB throws `SecretBoxAuthenticationError` on decryption.

### Q5: How does your Google Sign-In work without breaking zero-knowledge?
**Answer:** `google_sign_in` obtains a cryptographic Google **ID token** on Android and sends it to `POST /api/v1/auth/google`, where `google-auth-library` verifies its signature, audience (`GOOGLE_CLIENT_ID`), and `email_verified` claim. Google Sign-In only authenticates the cloud sync session — the vault still requires a separate user-chosen Master Password that never leaves the device.

### Q6: How do you protect admin routes and prevent user-to-admin token escalation?
**Answer:** All admin endpoints (`/admin/stats/*`, `/admin/users`, `/admin/seed-threats`, `GET /threats`) require `adminAuth`. Admin JWTs are signed with `audience: 'securevault-admin'` (and optional `JWT_ADMIN_SECRET`), and `adminAuth` enforces `audience: 'securevault-admin'` on `jwt.verify`, so a user JWT can never access admin routes. Admin login compares email in constant time (`SHA-256` + `crypto.timingSafeEqual`) and verifies the password against bcrypt `ADMIN_PASSWORD_HASH`.

### Q7: Why did you remove the admin "Emergency Password Reset" feature?
**Answer:** Allowing an administrator to reset a user's account password and return a temporary password creates an account-takeover primitive and contradicts zero-knowledge principles. Removing it ensures admins have zero access to user accounts or vault data.

### Q8: How is biometric unlock implemented, and what is its honest limitation?
**Answer:** Biometric unlock is **opt-in** from Settings (never auto-enabled on setup). When enabled, the MEK is stored in Android `EncryptedSharedPreferences` (`FlutterSecureStorage`) and gated by `local_auth`. Honestly, this is **device-protected**, not per-operation `BiometricPrompt.CryptoObject`-bound; binding via a custom Kotlin `CryptoObject` channel is documented in `docs/FUTURE_WORK.md`.

### Q9: Why did you keep `sqflite` instead of migrating to `sqflite_sqlcipher`?
**Answer:** Every vault item's entire payload—including `title`, `itemType`, `username`, `password`, `cardNumber`, `cvv`, and `notes`—is encrypted with AES-256-GCM before touching SQLite, and schema v2 removed all plaintext metadata columns. Keeping `sqflite` avoids ~15–20 MB of native SQLCipher NDK binary bloat while maintaining zero plaintext vault metadata on disk.

### Q10: How does lock-on-background and clipboard protection work?
**Answer:** `SecureVaultApp` implements `WidgetsBindingObserver` (`didChangeAppLifecycleState`) to notify `VaultProvider.onAppPaused()` / `onAppResumed()` with configurable timeout (`0` = immediately on background, `1` min, `5` min). Calling `VaultProvider.lock()` wipes `_masterKey` and decrypted items from RAM and clears the system clipboard.

### Q11: How does the HaveIBeenPwned Breach Checker protect user privacy?
**Answer:** It uses **$k$-Anonymity**: the app hashes the password with SHA-1 locally, sends only the first 5 hex characters to `api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`, and checks the full hash suffix locally. It also detects **weak** passwords (`PasswordStrengthMeter`) and **reused** passwords via in-memory SHA-256 digests.

### Q12: How did you fix false positives in the Phishing Detector?
**Answer:** Instead of naive `host.contains(brand)` substring matching, `PhishingDetectorService` extracts the registrable domain (`eTLD+1`), normalizes homoglyphs, checks an allowlist of official brand-owned domains (e.g., `googleusercontent.com`, `microsoftonline.com`), and flags typosquatting using **Levenshtein edit distance ≤ 2**. It also checks URL shorteners, long URLs (`> 100` chars), and a locally cached **OpenPhish** community feed.

### Q13: Why is SMS scanning (`RECEIVE_SMS`) opt-in, and what are the Play Store implications?
**Answer:** Google Play restricts `RECEIVE_SMS` to default SMS handlers or approved financial/security apps. Therefore, SecureVault keeps paste-URL/SMS as the default flow and offers `RECEIVE_SMS` scanning strictly as an **opt-in** feature with an explicit permission disclosure dialog; all SMS analysis stays 100% on-device.

### Q14: How do you ensure threat telemetry does not leak user PII?
**Answer:** Telemetry is **opt-in** in Settings (default OFF). `ThreatReporterService` strips raw URLs, SMS bodies, SSIDs, BSSIDs, and app package names, sending only coarse categories (`PHISHING_URL`, `MALICIOUS_SMS`, `RISKY_APP`, `WEAK_WIFI`), risk levels, and whitelisted metadata keys validated by `zod` on the backend.

### Q15: How does the Wi-Fi Scanner detect Evil-Twin APs, Gateway/DNS changes, and TLS interception?
**Answer:** `WifiEvilTwinDetector` flags conflicting security types across multiple BSSIDs sharing an SSID (clearly labeled as an *indication, not proof*). `WifiProvider` stores gateway/DNS profiles keyed by `SHA-256(SSID)` to warn on changes, and performs a standard `SecureSocket` TLS handshake to well-known hosts without disabling certificate verification to detect interception proxies.

### Q16: Why did you remove substring matching from `PermissionAuditor.kt`?
**Answer:** Substring matching (e.g., `nameLower.contains("maps")` or `pkgLower.contains("bank")`) allows malware to evade auditing simply by naming itself `"Secure Bank"` or `"Maps Helper"`. Now, verification requires an **exact package-name allowlist** combined with Google Play Store (`com.android.vending`) installer verification and a valid signing certificate, with weights loaded from `assets/config/permission_weights.json`.

### Q17: How is the 0–100 Security Score calculated now?
**Answer:** All 5 pillars use real signals documented in `docs/SECURITY_SCORE.md`: Vault & Hygiene (30 pts, including weak/reused/leaked counts), App Permissions (25 pts), Wi-Fi Security (20 pts, including Evil-Twin & TLS anomalies), Phishing Awareness (15 pts, based on OpenPhish feed, SMS scanner, and recent detections), and System Hardening (10 pts, querying `MainActivity.isFlagSecureActive`).

### Q18: How does Last-Write-Wins (LWW) synchronization resolve conflicts?
**Answer:** Each `VaultItem` carries `clientUpdatedAt` (UTC epoch ms) and `version`. During `POST /api/v1/vault/sync`, the backend compares `change.updatedAt > existing.updatedAt` per `(userId, itemId)` and returns all server items modified since `lastSyncTimestamp`. Deleted items use `isDeleted: true` tombstones.

### Q19: What release-readiness hardening did you apply for production?
**Answer:** `API_BASE_URL` is configurable via `--dart-define`, `ApiClient` enforces `https://` in `kReleaseMode`, `build.gradle.kts` loads release signing keys from gitignored `key.properties`, and R8 (`isMinifyEnabled = true`, `isShrinkResources = true`) shrinks the release APK to 54.4 MB with ProGuard keep rules for Kotlin platform channels.

### Q20: What are the main limitations of SecureVault?
**Answer:** (1) Master password recovery is impossible by design if forgotten; (2) Biometric unlock is device-protected (`EncryptedSharedPreferences`) rather than `CryptoObject`-bound; (3) Android 10+ throttles background Wi-Fi scans, so unmatched networks are marked `"Unknown"`; (4) Google Sign-In requires configuring OAuth Client IDs and SHA-1 in Google Cloud Console.
