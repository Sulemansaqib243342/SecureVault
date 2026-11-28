# SecureVault — Future Work & Honest Limitations

Items below were evaluated during the audit and deferred to Future Work with honest technical explanations:

1. **Per-Operation Biometric Keystore Binding (`BiometricPrompt.CryptoObject`)**
   - *Current State:* Opt-in biometric unlock stores the HKDF-derived Master Encryption Key in Android `EncryptedSharedPreferences` (`flutter_secure_storage`) and gates access with `local_auth`.
   - *Limitation:* This is **device-protected**, not cryptographically bound per-operation to an Android Keystore `Cipher` via `BiometricPrompt.CryptoObject` (`setUserAuthenticationRequired(true)`).
   - *Future Work:* Implement a dedicated Kotlin `BiometricCryptoChannel` that wraps/unwraps the MEK with an AES-256 Keystore key requiring `AUTH_BIOMETRIC_STRONG` and handles `KeyPermanentlyInvalidatedException` when fingerprints change.

2. **Full-Database Encryption (`sqflite_sqlcipher`)**
   - *Current State:* `sqflite` schema v2 stores only `id`, `encryptedData`, `iv`, `authTag`, `version`, `clientUpdatedAt`, `isDeleted`, and `isSynced` (zero plaintext metadata).
   - *Reason Deferred:* `sqflite_sqlcipher` bundles native SQLCipher binaries (~15–20 MB APK size increase) and complicates key-lifecycle management before vault unlock. Because all payload fields including `title` and `itemType` are AES-256-GCM encrypted per item, no sensitive metadata exists in plaintext locally.

3. **Google Play Policy Compliance for `RECEIVE_SMS`**
   - *Current State:* `RECEIVE_SMS` is implemented as an optional, opt-in on-device scanner with a disclosure dialog, while paste-URL/SMS remains the default.
   - *Limitation:* Google Play restricts `RECEIVE_SMS` to default SMS handlers or pre-approved apps. Publishing on Google Play would require either removing `RECEIVE_SMS` (keeping paste/share-sheet) or completing Google's Permissions Declaration Form.

4. **Signing-Certificate SHA-256 Pinning in `PermissionAuditor.kt`**
   - *Current State:* Verified apps require an exact package name match, Play Store installer (`com.android.vending`) or system app flag, and a valid signing certificate.
   - *Future Work:* Maintain an updated JSON asset of official vendor signing-certificate SHA-256 fingerprints for Pakistani banks and mobility apps.

5. **API Certificate Pinning (SPKI Pinning)**
   - *Current State:* Release builds enforce `https://` using the Android OS trust store, and `WifiProvider` runs a TLS sanity check.
   - *Future Work:* Pin the Render/production backend's SPKI SHA-256 hash (with backup pin) in `Dio` / `OkHttp`.
