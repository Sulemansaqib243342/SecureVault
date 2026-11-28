# SecureVault - Mobile Cybersecurity Suite (Android)
**Developer:** Suleman, BS Information Technology, Air University, Islamabad  
**Course:** Mobile Computing (Final Project)  
**Supervisor / University Evaluation Specification**

---

## 1. Executive Summary & Architectural Overview

SecureVault is an all-in-one defensive mobile cybersecurity and zero-knowledge credentials vault built for Android. The system adheres to strict cryptographic zero-knowledge standards: the master password and derived encryption keys never leave the Android device. The backend server and database store only encrypted ciphertext payloads, ensuring that even in the event of a total database leak or rogue administrator, user plaintext data cannot be decrypted.

### System Components:
1. **Android Client (Flutter + Kotlin Platform Channels):** User interface, client-side AES-256-GCM / Argon2id + HKDF-SHA256 encryption, local SQLite database (`sqflite` storing ciphertext only with zero plaintext metadata), opt-in device-protected biometric unlock (`EncryptedSharedPreferences` + `local_auth`), and low-level Android security auditing (`PackageManager`, `WifiManager`, and optional on-device `RECEIVE_SMS`).
2. **Backend API (Node.js + Express):** RESTful service responsible for JWT authentication (access & refresh tokens), sync broker for encrypted ciphertext blobs, and receiver of anonymized threat telemetry.
3. **Admin Dashboard (React + Vite + Recharts):** Administrative monitoring panel displaying aggregate threat telemetry (phishing attempts detected, malicious permissions flagged, insecure Wi-Fi access points) without access to any user credentials.

---

## 2. System Architecture Diagrams

### 2.1 High-Level Architecture Diagram
```mermaid
flowchart TD
    subgraph MobileDevice["Android Mobile Client (SecureVault App)"]
        UI["Flutter UI Layer (Clean Architecture / Provider)"]
        Crypto["Crypto Engine (cryptography: Argon2id + AES-256-GCM)"]
        LocalDB[("Local SQLCipher / Encrypted Storage")]
        KeyStore["Android Keystore (Hardware-Backed)"]
        PlatformChannels["Kotlin Platform Channels (Android APIs)"]
        
        UI --> Crypto
        Crypto <--> LocalDB
        LocalDB <--> KeyStore
        UI --> PlatformChannels
        PlatformChannels --> AndroidOS["Android OS (PackageManager, WifiManager, SMS)"]
    end

    subgraph CloudBackend["Node.js / Express Backend"]
        API["Express REST API (Helmet, Rate Limiter, Zod)"]
        AuthMiddleware["JWT Authentication Middleware"]
        SyncEngine["Sync Engine (Last-Write-Wins Resolver)"]
        TelemetryHandler["Anonymous Telemetry Collector"]
        
        API --> AuthMiddleware
        API --> SyncEngine
        API --> TelemetryHandler
    end

    subgraph DataStorage["MongoDB Atlas"]
        UserCol[("Users Collection (Auth + Salt)")]
        VaultCol[("VaultItems Collection (Pure Ciphertext + IV)")]
        ThreatCol[("ThreatTelemetry Collection (Anonymous)")]
    end

    subgraph AdminPortal["Admin Dashboard (React + Vite)"]
        AdminUI["React Admin Dashboard (Recharts)"]
    end

    %% Network Connections
    MobileDevice -- "HTTPS Enforced in Release (Ciphertext Only)" --> API
    SyncEngine <--> VaultCol
    AuthMiddleware <--> UserCol
    TelemetryHandler <--> ThreatCol
    AdminPortal -- "HTTPS / HTTP Dev (Admin JWT)" --> API
```

### 2.2 Zero-Knowledge Cryptographic Flow
```mermaid
sequenceDiagram
    autonumber
    actor User as Suleman (User)
    participant App as Mobile App (Flutter)
    participant Engine as Crypto Engine (Argon2id / AES-GCM)
    participant Storage as Local SQLCipher DB
    participant Server as Node.js Backend
    participant DB as MongoDB Atlas

    User->>App: Enter Master Password (MP)
    Note over App,Engine: Master Password NEVER saved to disk or sent over network
    App->>Engine: Derive Master Secret via Argon2id(MP, Salt, mem=64MB, t=2, p=2) + HKDF-SHA256 split
    Engine->>Engine: HKDF-SHA256(MK) -> Encryption Key (EK) + Auth Key (AK)
    User->>App: Create Vault Item (e.g. Bank Card / Password)
    App->>Engine: AES-256-GCM Encrypt(Plaintext, EK, 12-byte IV)
    Engine-->>App: Ciphertext + 16-byte Auth Tag + IV
    App->>Storage: Store locally with state "dirty"
    App->>Server: POST /api/v1/vault/sync (Transmits Ciphertext, IV, Tag, Timestamp)
    Note over Server: Server CANNOT decrypt. Has no EK or MP.
    Server->>DB: Upsert Ciphertext document
    Server-->>App: Sync OK (HTTP 200)
```

---

## 3. Android Platform Feasibility & Constraint Analysis

To satisfy university evaluation criteria, the following real-world Android OS constraints are addressed with robust technical mitigations:

| Android Constraint | Real-World Limitation | SecureVault Engineering Mitigation |
| :--- | :--- | :--- |
| **Wi-Fi Scan Throttling** | Introduced in Android 9 (API 28) and enforced in Android 10+. Foreground apps can call `WifiManager.startScan()` only **4 times every 2 minutes**. Background apps are completely throttled. | 1. If `startScan()` returns false or throws a throttling exception, SecureVault immediately falls back to `wifiManager.scanResults` (reading cached scan results).<br>2. Active network security auditing (Gateway IP check, DNS server anomaly detection, SSL/TLS certificate pin sanity check) does not require scanning and runs in real time on the active connection. |
| **SMS Reading Permissions** | Google Play Developer Policy severely restricts `RECEIVE_SMS` and `READ_SMS` unless the app is designated as the default SMS handler. | 1. For university project defense and sideloaded APK testing, runtime permissions are requested with explicit in-app rationale.<br>2. **Fail-safe fallback:** SecureVault provides a "Clipboard & Text Link Scanner" where users can paste any SMS or URL directly into the analyzer without granting SMS permissions. |
| **Screenshot & Screen Recording Leakage** | Malicious apps with screen-recording capabilities or Android's recent-app switcher could capture decrypted vault records. | The Android native window is secured with `WindowManager.LayoutParams.FLAG_SECURE` via Kotlin/MainActivity on initialization. This blacks out the app in the recent-tasks switcher and blocks screenshots / video capture. |
| **Clipboard Snooping** | Android apps can observe the clipboard. When a user copies a password, it remains in clipboard memory indefinitely on older Android versions. | A background timer automatically clears the Android clipboard after exactly 30 seconds if the copied string matches the generated or fetched credential. |
| **Biometric Unlock (Opt-In)** | Convenience vs. hardware key binding on diverse Android OEMs. | SecureVault provides opt-in biometric unlock via `local_auth` gating a key stored in Android `EncryptedSharedPreferences` (device-protected, not per-operation `BiometricPrompt.CryptoObject`-bound). |

---

## 4. Complete Project Directory Structure

```text
SecureVault/
├── docs/                                  # Engineering specifications, STRIDE, Viva notes
│   ├── PHASE_0_ARCHITECTURE_SPEC.md       # Full architecture & API spec
│   ├── THREAT_MODEL_STRIDE.md             # Security STRIDE matrix
│   └── VIVA_QUESTIONS.md                  # University viva preparation guide
│
├── mobile/                                # Flutter Mobile Client
│   ├── android/                           # Android Native Host
│   │   └── app/src/main/kotlin/com/securevault/app/
│   │       ├── MainActivity.kt            # Platform Channel Coordinator + FLAG_SECURE
│   │       ├── PermissionAuditor.kt       # PackageManager rule-based risk auditor
│   │       ├── WifiSecurityScanner.kt     # WifiManager defensive scanner & anomaly detector
│   │       └── SmsBroadcastReceiver.kt    # Incoming SMS threat detector
│   ├── lib/
│   │   ├── main.dart                      # App entry point & dependency wiring
│   │   ├── core/                          # Cross-cutting concerns
│   │   │   ├── constants/                 # Colors, typography, API URLs, risk weights
│   │   │   ├── crypto/                    # Argon2id, AES-256-GCM, HKDF implementations
│   │   │   ├── network/                   # Dio/Http client, JWT interceptor, SSL pinning
│   │   │   ├── storage/                   # SQLCipher database helper + SecureStorage
│   │   │   └── utils/                     # Password generator, clipboard manager, helpers
│   │   ├── features/                      # Feature modules
│   │   │   ├── auth/                      # Master password setup, login, biometric gate
│   │   │   ├── vault/                     # Password, card & secure note management
│   │   │   ├── breach/                    # HaveIBeenPwned k-anonymity SHA-1 checker
│   │   │   ├── permissions/               # Android installed apps permission risk auditor
│   │   │   ├── phishing/                  # URL heuristic analyzer, TLD & brand typo detector
│   │   │   ├── wifi/                      # Wi-Fi scanner, evil-twin heuristics, DNS checks
│   │   │   ├── dashboard/                 # Aggregated Security Score (0-100)
│   │   │   └── about/                     # Student attribution & academic info
│   │   └── widgets/                       # Reusable UI components (buttons, badges, modals)
│   └── pubspec.yaml                       # Mobile dependencies
│
├── backend/                               # Node.js + Express REST API
│   ├── package.json
│   ├── .env.example                       # Environment template
│   └── src/
│       ├── server.js                      # HTTP server initialization
│       ├── app.js                         # Express configuration, Helmet, CORS, Rate Limit
│       ├── config/                        # DB connection, JWT secrets
│       ├── controllers/                   # Auth, VaultSync, ThreatLog, Admin controllers
│       ├── middleware/                    # authGuard, adminGuard, rateLimiter, validator
│       ├── models/                        # Mongoose schemas (User, VaultItem, ThreatLog)
│       ├── routes/                        # Express API route declarations
│       ├── services/                      # Sync resolution service, notification service
│       └── utils/                         # Logger, error handlers, crypto helpers
│
└── admin/                                 # React + Vite Admin Dashboard
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── App.jsx                        # Root React component + routing
        ├── components/                    # Charts, tables, stat cards, layout
        ├── pages/                         # LoginPage, DashboardOverview, ThreatAnalytics
        └── services/                      # Axios API client for admin endpoints
```

---

## 5. Database Schemas (MongoDB Atlas & Mongoose)

### 5.1 User Collection (`users`)
Stores authentication identifiers, password verification verifier (derived separately from vault key), and salt.
```javascript
const UserSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    index: true
  },
  // Auth password hash (used ONLY to authenticate with the server; NOT the vault key)
  authPasswordHash: {
    type: String,
    required: true
  },
  // Unique random salt used by client for Argon2id key derivation
  clientKdfSalt: {
    type: String,
    required: true
  },
  role: {
    type: String,
    enum: ['user', 'admin'],
    default: 'user'
  },
  refreshToken: {
    type: String,
    default: null
  },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});
```

### 5.2 Vault Item Collection (`vault_items`)
Stores **only** encrypted ciphertext and synchronization metadata. Plaintext fields do not exist in the database.
```javascript
const VaultItemSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true
  },
  // Client-generated UUID (idempotent across offline sync)
  itemId: {
    type: String,
    required: true,
    index: true
  },
  // Type of item: 1 = Login, 2 = Credit Card, 3 = Secure Note
  itemType: {
    type: Number,
    required: true
  },
  // Base64 encoded AES-256-GCM ciphertext
  encryptedData: {
    type: String,
    required: true
  },
  // Base64 encoded 12-byte initialization vector
  iv: {
    type: String,
    required: true
  },
  // Base64 encoded 16-byte GCM authentication tag
  authTag: {
    type: String,
    required: true
  },
  // Monotonically increasing version counter for conflict tracking
  version: {
    type: Number,
    default: 1
  },
  // Client timestamp in UTC milliseconds (used for Last-Write-Wins)
  clientUpdatedAt: {
    type: Number,
    required: true
  },
  // Soft delete flag (tombstone) to propagate deletions across devices
  isDeleted: {
    type: Boolean,
    default: false
  }
}, { timestamps: true });

VaultItemSchema.index({ userId: 1, itemId: 1 }, { unique: true });
```

### 5.3 Anonymized Threat Telemetry Collection (`threat_logs`)
Stores high-level threat trends reported by the mobile suite. No PII (Personally Identifiable Information) or user identifiers are attached.
```javascript
const ThreatLogSchema = new mongoose.Schema({
  threatCategory: {
    type: String,
    enum: ['PHISHING_URL', 'MALICIOUS_SMS', 'RISKY_APP', 'WEAK_WIFI'],
    required: true,
    index: true
  },
  riskLevel: {
    type: String,
    enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
    required: true
  },
  triggerReason: {
    type: String,
    required: true // e.g. "Typosquatting detected: jazzcash-verify.com" or "Flashlight with READ_SMS"
  },
  metadata: {
    type: Map,
    of: String // Sanitized details e.g. TLD, WifiAuthType
  },
  reportedAt: {
    type: Date,
    default: Date.now,
    index: true
  }
});
```

---

## 6. Complete REST API Specification

### Base URL: `/api/v1`

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | None | Register new user with email, `authPasswordHash`, and `clientKdfSalt` |
| `POST` | `/auth/login` | None | Login user; returns access token (15m) + refresh token (7d) |
| `POST` | `/auth/refresh` | Refresh JWT | Generate new access token |
| `POST` | `/auth/logout` | Bearer JWT | Revoke user's refresh token |
| `GET` | `/vault/items` | Bearer JWT | Fetch all encrypted items modified after `since` timestamp |
| `POST` | `/vault/sync` | Bearer JWT | Batch push local changes; resolves conflicts via Last-Write-Wins (LWW) |
| `POST` | `/threats/report` | Bearer JWT / Anon | Submit an anonymized threat detection event for admin telemetry |
| `POST` | `/admin/login` | None | Admin credential login |
| `GET` | `/admin/stats/overview` | Admin JWT | Aggregated totals: registered users, threats detected by category |
| `GET` | `/admin/stats/threats` | Admin JWT | Time-series threat history for Recharts visualization |

### 6.1 Last-Write-Wins (LWW) Conflict Resolution Algorithm
When the mobile client synchronizes with `/api/v1/vault/sync`:
1. The client sends a batch array of items: `[{ itemId, itemType, encryptedData, iv, authTag, version, clientUpdatedAt, isDeleted }]`.
2. For each item in the payload, the backend retrieves the existing record from MongoDB by `(userId, itemId)`.
3. If no record exists, the server inserts the item.
4. If a record exists:
   - If `payload.clientUpdatedAt > existing.clientUpdatedAt`, the incoming record overwrites the server record and increments `version`.
   - If `payload.clientUpdatedAt <= existing.clientUpdatedAt`, the server record is preserved.
5. The server returns:
   - `accepted`: Array of `itemId`s that were successfully updated or inserted.
   - `conflicts`: Array of updated server records that the client must pull to update its local state.

---

## 7. STRIDE Threat Model

| Threat Category | Potential Attack Vector | SecureVault Mitigation |
| :--- | :--- | :--- |
| **S** - Spoofing | Attacker impersonates the backend server to intercept vault items. | HTTPS enforced in release builds (`kReleaseMode` URL check) using OS-trusted TLS; master passwords and plaintext never cross the network. |
| **T** - Tampering | Attacker intercepts and modifies ciphertext payloads in transit or in MongoDB. | AES-256-GCM uses a 128-bit authentication tag. If any byte of the ciphertext or IV is altered, decryption fails with an integrity exception before data is displayed. |
| **R** - Repudiation | Rogue user claims threat logs were falsified by administrators. | Threat telemetry logs are cryptographically timestamped and schema-restricted; audit logs track admin review actions. |
| **I** - Information Disclosure | Database administrator dumps MongoDB or the server is compromised. | Zero-knowledge design: the server only contains AES-256-GCM ciphertext. Without the user's master password (which is never sent to the server), the stored data is mathematically undecipherable. |
| **D** - Denial of Service | Malicious actor spams the authentication or sync endpoints to exhaust resources. | Express rate limiting (`express-rate-limit`): 100 requests per 15 minutes per IP; strict payload limits (`express.json({ limit: '100kb' })`). |
| **E** - Elevation of Privilege | Regular user accesses administrative threat analytics. | Role-Based Access Control (RBAC): JWT claims contain `role: 'user'` or `role: 'admin'`. Middleware rejects non-admin users with HTTP 403 Forbidden. |

---

## 8. Summary for Viva Evaluation (What Suleman Must Master)
1. **Zero-Knowledge Principle:** "The server stores our data, but is mathematically blind to its contents. The master password never crosses the network."
2. **Argon2id vs PBKDF2:** "Argon2id is memory-hard and GPU/ASIC resistant, making brute-force cracking of master passwords practically impossible compared to older algorithms."
3. **AES-256-GCM (Authenticated Encryption):** "Unlike CBC mode which requires separate HMAC for integrity, GCM mode provides both confidentiality and tamper detection simultaneously through its 128-bit authentication tag."
4. **k-Anonymity in Breach Checking:** "We never send the user's password or full hash to HaveIBeenPwned. We send only the first 5 hexadecimal characters of its SHA-1 hash. The API returns ~500 candidate suffixes, and our app matches the rest locally."
5. **Android OS Sandboxing & Platform Channels:** "Kotlin platform channels bridge Flutter's UI with native Android APIs like `PackageManager` and `WifiManager` to audit installed app permissions and inspect local network security."
