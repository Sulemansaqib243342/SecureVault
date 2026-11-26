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
     (TLS 1.3 / SAN Cert Validation)
                  |
[ Android Application Sandbox ] <--- (Hardware-backed Keystore / BiometricPrompt)
  • Flutter UI & Cryptographic Engine (Argon2id + AES-256-GCM)
  • Platform Channels (PackageManager, WifiManager)
  • Encrypted SQLite Database (Zero-Knowledge Ciphertext)
                  |
     (TLS 1.3 / JWT Access Tokens / Ciphertext ONLY)
                  |
[ Backend API Boundary (Node.js / Express) ]
  • Helmet HTTP Headers, Rate Limiters, Zod Validators
  • Sync Broker (Last-Write-Wins Resolver)
  • Anonymized Threat Telemetry Receiver
                  |
[ Persistent Storage Layer (MongoDB Atlas Cluster) ]
  • Users Collection (Client Salt, Password Hash, Refresh Tokens)
  • VaultItems Collection (Pure Ciphertext, IV, Auth Tag)
  • ThreatLogs Collection (Zero-PII Attack Trends)
```

---

## 2. Comprehensive STRIDE Threat Evaluation

| Threat Category | Potential Attack Vector | Impact Level | Architectural Mitigation in SecureVault |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | Adversary sets up a rogue server or proxy (MitM) to impersonate the SecureVault API backend. | High | **Strict TLS 1.3 Encryption** enforced on all endpoints with Subject Alternative Name (SAN) certificate validation. Even if TLS were broken, the backend only ever handles ciphertext; master passwords never cross the network. |
| **S — Spoofing** | Attacker impersonates legitimate financial institutions via SMS or URL (e.g. fake JazzCash or Meezan Bank login portal). | High | **Multi-vector Heuristic Phishing Engine** evaluates IP hostnames, high-risk TLDs (.xyz, .top), IDN homograph punycode deceptions, and brand name typosquatting directly on device. |
| **T — Tampering** | Adversary alters ciphertext, IV, or metadata in MongoDB Atlas or during network transit. | Critical | **AES-256-GCM Authenticated Encryption** produces a 128-bit authentication tag calculated over the ciphertext and nonce. If a single bit is modified, decryption throws an integrity validation exception, immediately discarding the corrupted record. |
| **T — Tampering** | Malicious app attempts to inject malicious input into the SQLite database. | Medium | All local database operations use **parameterized SQL queries** (`sqflite`), preventing SQL injection. In addition, sensitive fields are stored exclusively as encrypted Base64 blobs. |
| **R — Repudiation** | User denies performing an action, or administrator denies falsifying threat data. | Low | Telemetry events and vault items store UTC epoch timestamps (`clientUpdatedAt`, `reportedAt`) with monotonically incrementing `version` counters for conflict auditing. |
| **I — Information Disclosure** | Database administrator dumps MongoDB Atlas collections or backend disk storage is breached. | Critical | **Zero-Knowledge Architecture:** The server and database possess **zero knowledge** of plaintext vault data, master passwords, or encryption keys. Attackers only acquire AES-256-GCM ciphertext without the Argon2id key, rendering the leaked data mathematically useless. |
| **I — Information Disclosure** | Malicious app running in background records screen or captures previews in Android's recent apps switcher. | High | Native window is secured with **`WindowManager.LayoutParams.FLAG_SECURE`** in `MainActivity.kt`. Screenshots, screen recording, and switcher thumbnail caches are blocked by Android OS kernel. |
| **I — Information Disclosure** | Clipboard snooping: Background applications read copied passwords from Android clipboard. | High | **Automated 30-Second Clipboard Purge:** The app starts an asynchronous countdown whenever a password or sensitive field is copied; at expiration, the clipboard buffer is wiped clean. |
| **I — Information Disclosure** | Eavesdropper analyzes network packet sizes when querying HaveIBeenPwned breach API. | Medium | **k-Anonymity + Mathematical Padding:** App sends only the 5-char SHA-1 prefix and supplies the `Add-Padding: true` HTTP header, preventing payload size side-channel inference. |
| **D — Denial of Service** | Malicious client floods auth or sync endpoints with repetitive requests to exhaust database resources. | High | Implemented **`express-rate-limit`**: Auth endpoints are restricted to 15 requests per 15 minutes per IP; API endpoints are restricted to 200 requests per 15 minutes. Strict payload size limits (`express.json({ limit: '10mb' })`). |
| **D — Denial of Service** | Background app spams `WifiManager.startScan()`, triggering Android 9+ scan throttling. | Low | **Throttling Mitigation:** The scanner catches scan exceptions and falls back directly to `wifiManager.scanResults` and active `LinkProperties`, guaranteeing zero UI freezes. |
| **E — Elevation of Privilege** | Standard mobile user attempts to access administrative threat analytics endpoints. | High | **Role-Based Access Control (RBAC):** Express middleware (`adminAuth.js`) verifies JWT claims for `role: 'admin'`. Standard user tokens with `role: 'user'` are rejected with HTTP 403 Forbidden. |
| **E — Elevation of Privilege** | Malicious Android app exploits accessibility services to draw fake login overlays over SecureVault. | High | `PermissionAuditor.kt` actively scans installed apps for `SYSTEM_ALERT_WINDOW` combined with SMS/Internet access, flagging them as **CRITICAL** risk and alerting the user to revoke permissions. |

---

## 3. Residual Risk & Future Hardening

1. **Rooted / Compromised Android OS:** If the user roots their device and grants root privileges to malware with memory-dumping capabilities, in-memory plaintext in RAM during active unlock could theoretically be inspected. Future hardening: Integrate SafetyNet / Play Integrity API attestation.
2. **Cold Boot Attacks:** In-memory encryption keys remain in volatile RAM while the vault is actively unlocked. SecureVault mitigates this via a configurable **Auto-Lock Timer** (default: 5 minutes) that scrubs keys from memory upon inactivity or app minimization.
