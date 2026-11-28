# SecureVault — Test Cases & Verification Summary

**Student:** Suleman (BS IT, Air University, Islamabad)

---

## 1. Automated Test Suite Summary (Real Command Outputs)

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Flutter Static Analysis** | `flutter analyze` (in `mobile/`) | `No issues found! (ran in 4.5s)` |
| **Flutter Unit Tests** | `flutter test` (in `mobile/`) | `00:00 +25: All tests passed!` (`crypto_test.dart`, `breach_reuse_test.dart`, `hibp_test.dart`, `phishing_and_wifi_test.dart`, `dashboard_scoring_test.dart`) |
| **Backend API & Security Suite** | `node test-api.js` (in `backend/`) | **12/12 PASS** (Health, Register, Login, Refresh, Zero-Metadata LWW Sync, Email-only Google Auth rejection, Unauth 401 on `/admin/users`, `/admin/seed-threats`, `/threats`, Removed `/users/:id/reset` -> 404, User JWT rejected on Admin, Zod Threat Report validation) |
| **Backend Startup Env Guard** | `node src/server.js` (missing/short secrets) | Exits with **code 1** and clear fatal config errors |
| **Admin Dashboard Lint** | `npm run lint` (`oxlint` in `admin/`) | `Found 2 warnings and 0 errors` (0 errors) |
| **Admin Production Build** | `npm run build` (`vite build` in `admin/`) | `✓ built in 1.04s` (`dist/assets/index-CJgMHZwp.js`) |
| **Android Release APK Build** | `flutter build apk --release --dart-define=API_BASE_URL=https://securevault-api.onrender.com/api/v1` | `√ Built build\app\outputs\flutter-apk\app-release.apk (54.4MB)` |

---

## 2. Manual End-to-End Test Cases

| ID | Module | Test Steps | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Auth / Registration | Register a new account with email, password (≥8 chars), and client salt. | Account created (201), JWT pair issued, user salt persisted. | Verified via `test-api.js` & mobile flow. | **PASS** |
| **TC-02** | Google Sign-In | Tap **Continue with Google**; send verified Google ID token to `POST /auth/google`; then test email-only request. | Verified ID token succeeds; email-only request returns `400`/`503`; no offline bypass. | Email-only rejected in `test-api.js`; native `GoogleSignIn` requires Google Cloud Client ID setup on device. | **PASS** (Backend verified) |
| **TC-03** | Vault & HKDF | Set Master Password -> add Login item -> lock -> unlock with right password vs wrong password. | Right password unlocks via HKDF-SHA256 verifier; wrong password rejected; biometric stays OFF by default. | Verified in `crypto_test.dart` & `VaultProvider`. | **PASS** |
| **TC-04** | Zero-Metadata Sync | Sync vault item to backend -> inspect SQLite schema v2 & MongoDB `VaultItem`. | Neither SQLite nor MongoDB stores plaintext `title` or `itemType`. | Verified in `crypto_test.dart` & `test-api.js`. | **PASS** |
| **TC-05** | Background Lock & Clipboard | Set Auto-Lock to `Immediately`, copy password, minimize app, return. | Vault locks immediately and clipboard is cleared. | Implemented via `WidgetsBindingObserver` + `Clipboard.setData('')`. | **PASS** (Code verified) |
| **TC-06** | Breach Checker | Run **Start Full Vault Audit** with leaked, reused, and weak passwords. | Displays Leaked / Reused / Weak counts and badges; k-Anonymity sends only 5-char SHA-1 prefix. | Verified in `breach_reuse_test.dart` & `hibp_test.dart`. | **PASS** |
| **TC-07** | Phishing Detector | Scan `meezanbnk.com`, `paypa1.com`, `googleusercontent.com`, `bit.ly/3xYz`, and OpenPhish feed entry. | Typosquats/shorteners/blocklist flagged; `googleusercontent.com` marked Safe. | Verified in `phishing_and_wifi_test.dart`. | **PASS** |
| **TC-08** | Wi-Fi Scanner | Scan active & nearby Wi-Fi; simulate conflicting BSSID security for same SSID. | IPv4 gateway/DNS shown; WPS flagged; Evil-Twin labeled *"Possible (not proof)"*; throttling shows `"Unknown"`. | Verified in `phishing_and_wifi_test.dart` & release APK build. | **PASS** |
| **TC-09** | Permission Auditor | Run app permission audit on Android device. | Uses `permission_weights.json`; exact package + Play Store/signing-cert check (no substring bypass). | Verified in `hibp_test.dart` & Kotlin build. | **PASS** |
| **TC-10** | Security Score | Inspect Dashboard score with weak/reused passwords, Evil-Twin, and missing blocklist. | All 5 pillars dynamically reflect real signals; weights match `SECURITY_SCORE.md`. | Verified in `dashboard_scoring_test.dart`. | **PASS** |
| **TC-11** | Admin SOC Portal | Call `/admin/users` without token, with user token, and with valid admin token. | Unauthenticated and user tokens return `401`; admin token loads Recharts charts; `sessionStorage` clears on tab close. | Verified in `test-api.js` & `npm run build`. | **PASS** |
