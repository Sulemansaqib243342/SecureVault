# SecureVault — Comprehensive Viva & Defense Q&A (35 Questions)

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
**Answer:** Telemetry is always enabled (disclosed clearly in the **About** screen) and strictly zero-PII. `ThreatReporterService` strips raw URLs, SMS bodies, SSIDs, BSSIDs, and app package names, sending only coarse categories (`PHISHING_URL`, `MALICIOUS_SMS`, `RISKY_APP`, `WEAK_WIFI`), risk levels, and whitelisted metadata keys validated by `zod` on the backend.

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

---

### Q21: How does your layered phishing/smishing detector work?
**Answer:** It runs three layers in order: (1) **Deterministic Rules** (OpenPhish blocklist, length-aware Levenshtein + token-boundary brand matching, Roman Urdu/Urdu/English smishing patterns); (2) **On-Device ML** (`MlClassifier` running exported `char_wb` 3–5 gram TF-IDF + Logistic Regression weights offline in pure Dart); and (3) **Optional Cloud Deep Scan** (`POST /api/v1/analyze` for redirect expansion, Safe Browsing, RDAP domain age, and optional LLM review).

### Q22: Can an ML or LLM result ever override a deterministic rules match to mark a dangerous message safe?
**Answer:** **No.** Both `MlClassifier.combineRulesAndMl` and `PhishingProvider.deepScanWithCloud` enforce a monotonic safety rule: ML or cloud/LLM output can raise or corroborate suspicion, but can **never** downgrade a rules-based `dangerous` verdict.

### Q23: Why did you stop using a bare "Safe" verdict in the Phishing Detector?
**Answer:** A detector can never prove a message is 100% safe—zero-day lures or unseen domains may exist. Replacing `"Safe"` with `"Low risk (no indicators found – not a guarantee)"` and `"Unknown (not enough information)"` communicates uncertainty honestly.

### Q24: How does Deep Scan protect user privacy if the user opts in?
**Answer:** Before calling `POST /api/v1/analyze`, `PhishingProvider.redactSensitiveDigits` strips CNICs (`[REDACTED_CNIC]`), 12–19 digit card/account numbers (`[REDACTED_NUMBER]`), Pakistani mobile numbers (`[REDACTED_PHONE]`), and 4–8 digit OTP/PIN codes (`[REDACTED_CODE]`) on-device, shows a consent preview dialog, and the backend never persists the analyzed text.

### Q25: How do you prevent SSRF when expanding shortened URLs in `deepScanService.js`?
**Answer:** `safeExpandRedirects` resolves DNS before every hop, blocks loopback (`127.0.0.0/8`, `::1`), link-local/IMDS (`169.254.169.254`), and RFC 1918 private IPs via `isPrivateOrReservedIp`, uses `redirect: 'manual'` so each redirect target is re-validated before fetching, and caps at 3 hops with a 3-second timeout.

### Q26: What are the honest limitations of your on-device ML model (`docs/ML_EVALUATION.md`)?
**Answer:** During training, the UCI SMS Spam Collection fetch returned HTTP 502, so the model was trained on our 160-row synthetic Pakistani/Roman Urdu/English dataset (`ml/data/synthetic_smishing_pk.csv`). While it achieved F1 `0.9895` on the synthetic split, real-world generalization requires a larger labeled corpus of live SMS messages.

### Q27: Why did a static app allowlist fail for legitimate apps like ChatGPT or Microsoft Link to Windows?
**Answer:** Any static allowlist is incomplete. Previously, any non-allowlisted app was scored solely by `declaredPermissions × 10`, pushing legitimate apps with camera/mic/notifications into CRITICAL. Now, `PermissionRiskScorer` separates neutral **Capabilities** from **Risk**, scores **granted** permissions higher than **requested-but-ungranted** ones, and reserves CRITICAL for real red-flag combinations (sideloaded + Accessibility/Overlay/Device Admin, or certificate mismatch).

### Q28: How does the remote `TrustedApp` registry verify apps securely?
**Answer:** The backend exposes a public read-only `GET /api/v1/trusted-apps` endpoint (ETag-cached) and admin-only CRUD. The app matches **both** `packageName` and signing-certificate `certSha256`; if a locally pinned app's certificate changes later, it raises a red alert ("app was re-signed").

### Q29: What is the difference between granted and requested permissions in `PermissionAuditor.kt`?
**Answer:** `PackageManager` returns all permissions declared in an app's manifest (`requestedPermissions`), even if the user denied them. `PermissionAuditor.kt` checks `PackageInfo.requestedPermissionsFlags` (`REQUESTED_PERMISSION_GRANTED`) and `AppOpsManager` for `SYSTEM_ALERT_WINDOW`, weighting ungranted permissions much lower.

### Q30: Why are Wi-Fi findings labeled as "indications, not proof"?
**Answer:** Legitimate enterprise/mesh networks use multiple BSSIDs for one SSID, CDNs return different IPs per POP, and Android 10+ throttles Wi-Fi scans (`max 4 scans / 2 min`). Framing alerts as indications prevents users from misinterpreting normal mesh handoffs or CDN routing as confirmed attacks.

### Q31: How does your DNS integrity check avoid false positives on CDNs?
**Answer:** `WifiSecurityAnalyzer.evaluateDnsIntegrity` compares system resolver IPv4s against Cloudflare DoH (`cloudflare-dns.com/dns-query`). It flags a mismatch only if the system returns a private/loopback IP for a public canary, or if there is zero IP overlap **and** zero `/16` subnet overlap.

### Q32: What Wi-Fi checks did you explicitly exclude due to Android 10+ restrictions?
**Answer:** (1) Reading `/proc/net/arp` for ARP spoofing (blocked on Android 10+ for normal apps); (2) `WifiManager.getConfiguredNetworks()` for auditing saved networks (returns empty for non-system apps); and (3) router port-scanning or default-password guessing (excluded by defensive-only policy).

### Q33: How does your SMS scanner handle Android background restrictions?
**Answer:** Currently `RECEIVE_SMS` is registered dynamically inside `MainActivity` while the Flutter engine is active, so it is **foreground scanning only** and clearly labeled as such in the UI and documentation.

### Q34: How did you fix the legacy v1 vault migration data-loss bug?
**Answer:** Previously, re-encrypting v1 items called `createEncrypted` (generating a new UUID), so `updateItem` matched no rows. Now `VaultProvider.migrateLegacyItems` preserves original `VaultItem.id`s, executes inside `VaultDatabase.replaceItemsInTransaction`, and aborts before switching the verifier if any item fails to decrypt.

### Q35: How do Master Password Change and Encrypted Backup Export/Import work?
**Answer:** `changeMasterPassword` verifies the current password, generates a fresh 16-byte Argon2id salt and new HKDF subkeys, re-encrypts all items atomically in SQLite, and updates the verifier. `VaultBackupService` exports/imports a portable `securevault-backup-v1` JSON envelope encrypted with an independent Argon2id + HKDF-SHA256 + AES-256-GCM key and a SHA-256 integrity check.
