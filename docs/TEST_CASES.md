# SecureVault — Test Cases & Verification Summary

**Student:** Suleman (BS IT, Air University, Islamabad)

---

## 1. Automated Test Suite Summary (Real Command Outputs)

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Flutter Static Analysis** | `flutter analyze` (in `mobile/`) | `No issues found! (ran in 2.0s)` |
| **Flutter Unit Tests** | `flutter test` (in `mobile/`) | `00:01 +45: All tests passed!` (`crypto_test.dart`, `breach_reuse_test.dart`, `hibp_test.dart`, `permission_scorer_test.dart`, `phishing_and_wifi_test.dart`, `wifi_security_analyzer_test.dart`, `dashboard_scoring_test.dart`) |
| **Backend Deep Scan Tests** | `node test-deepscan.js` (in `backend/`) | **6 / 6 PASS** (SSRF IP blocking, DNS rebinding & redirect hop blocking, mocked LLM + RDAP, `/api/v1/analyze` 401 & zod 400) |
| **Backend API & Security Suite** | `node test-api.js` (in `backend/`) | **14 / 14 PASS** (Health, Register, Login, Refresh, Zero-Metadata LWW Sync, Email-only Google Auth rejection, Unauth 401 on `/admin/users`, `/admin/seed-threats`, `/threats`, Removed `/users/:id/reset` -> 404, User JWT rejected on Admin, Zod Threat Report validation, Admin JWT rejected on `/vault/sync`, `X-Forwarded-For` proxy rate limit, `TrustedApp` registry) |
| **Admin Dashboard Lint** | `npm run lint` (`oxlint` in `admin/`) | `Found 2 warnings and 0 errors` (0 errors) |
| **Admin Production Build** | `npm run build` (`vite build` in `admin/`) | `✓ built in 763ms` (`dist/assets/index-BXCa5yAX.js`) |
| **Android Release APK Build** | `flutter build apk --release --dart-define=API_BASE_URL=https://securevault001.vercel.app/api/v1` | `√ Built build\app\outputs\flutter-apk\app-release.apk (54.8MB)` |

---

## 2. Manual End-to-End Test Cases

| ID | Module | Test Steps | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Auth / Registration | Register a new account with email, password (≥8 chars), and client salt. | Account created (201), JWT pair issued, user salt persisted. | Verified via `test-api.js`. | **PASS** (Backend verified) |
| **TC-02** | Google Sign-In | Tap **Continue with Google**; send verified Google ID token to `POST /auth/google`; then test email-only request. | Verified ID token succeeds; email-only request returns `400`/`503`. | Email-only rejected in `test-api.js`. | **Not yet executed on device** (Google OAuth UI flow) |
| **TC-03** | Vault, HKDF & Migration | Set Master Password -> migrate legacy v1 items -> change Master Password -> export/import backup. | Preserves item IDs on migration; re-keys atomically; encrypted backup verifies SHA-256 + AES-256-GCM. | Verified in `crypto_test.dart`. | **PASS** (Unit verified) |
| **TC-04** | Zero-Metadata Sync | Sync vault item to backend -> inspect SQLite schema v2 & MongoDB `VaultItem`. | Neither SQLite nor MongoDB stores plaintext `title` or `itemType`. | Verified in `crypto_test.dart` & `test-api.js`. | **PASS** |
| **TC-05** | Background Lock & Clipboard | Set Auto-Lock to `Immediately`, copy password, minimize app, return. | Vault locks immediately and clipboard is cleared. | Implemented via `WidgetsBindingObserver` + `Clipboard.setData('')`. | **Not yet executed on device** |
| **TC-06** | Breach Checker | Run **Start Full Vault Audit** with leaked, reused, and weak passwords. | Displays Leaked / Reused / Weak counts; k-Anonymity sends only 5-char SHA-1 prefix. | Verified in `breach_reuse_test.dart` & `hibp_test.dart`. | **PASS** (Unit verified) |
| **TC-07** | Layered Phishing Detector | Scan Roman Urdu OTP scam, `bbc.com`, `pineapple.com`, `googleusercontent.com`, and Deep Scan (redacted). | Rules + ML detect smishing without false-flagging `bbc.com`/`pineapple.com`; Deep Scan redacts CNIC/phone/OTP. | Verified in `phishing_and_wifi_test.dart` & `test-deepscan.js`. | **PASS** (Unit verified) |
| **TC-08** | Wi-Fi Scanner | Scan active & nearby Wi-Fi; test TOFU pinning, downgrade, `/16` DoH DNS tolerance, and suspicious SSID. | Shows Trust Score, VPN/Private DNS posture, and labels findings as *indications, not proof*. | Verified in `wifi_security_analyzer_test.dart` & `phishing_and_wifi_test.dart`. | **Not yet executed on device** (Live radio scan) |
| **TC-09** | Permission Auditor | Audit Play-installed AI app vs sideloaded SMS/Accessibility/Overlay app vs cert-changed trusted app. | Play AI app is LOW/MEDIUM (not CRITICAL); sideloaded spyware is CRITICAL; cert change alerts. | Verified in `permission_scorer_test.dart` & `test-api.js`. | **Not yet executed on device** (Live `PackageManager`) |
| **TC-10** | Security Score | Inspect Dashboard score with weak/reused passwords, Evil-Twin, and missing blocklist. | All 5 pillars dynamically reflect real signals; weights match `SECURITY_SCORE.md`. | Verified in `dashboard_scoring_test.dart`. | **PASS** (Unit verified) |
| **TC-11** | Admin SOC Portal | Call `/admin/users` without token, with user token, and with valid admin token. | Unauthenticated and user tokens return `401`; admin token loads Recharts charts; `sessionStorage` clears on tab close. | Verified in `test-api.js` & `npm run build`. | **PASS** |
