# SecureVault — Comprehensive Academic Viva & Defense Preparation Guide

**Candidate:** Suleman  
**Degree:** BS Information Technology (BS IT)  
**Institution:** Air University, Islamabad  
**Course:** Mobile Computing / Final Year Project (FYP)  
**Project:** SecureVault — Mobile Cybersecurity Suite & Zero-Knowledge Credentials Vault  

---

## 📌 Top 20 Examiner Questions & Rigorous Academic Answers

### Q1: What does "Zero-Knowledge Architecture" mean in SecureVault?
**Answer:**  
"Zero-Knowledge means the cloud backend and database are mathematically blind to the user's plaintext data. When a user creates or modifies an account credential, note, or credit card, the encryption is performed **entirely on the Android client** using AES-256-GCM. The derived encryption key is generated locally from the user's master password and a hardware-unique salt via Argon2id. Only the Base64 ciphertext, the 12-byte initialization vector (IV), and the 16-byte authentication tag are transmitted to the server. The master password never crosses the network, so even if an attacker or rogue administrator achieves full database access, they cannot decrypt the user's records."

---

### Q2: Why did you choose Argon2id instead of PBKDF2, BCrypt, or SHA-256 for key derivation?
**Answer:**  
"Older algorithms like SHA-256 or PBKDF2 are computationally CPU-bound, which makes them highly vulnerable to parallelized hardware brute-force attacks using modern GPUs, FPGAs, and ASICs.  
**Argon2id** (the winner of the Password Hashing Competition, RFC 9106) is a **memory-hard algorithm**. It forces the cracking hardware to allocate substantial physical RAM per candidate guess, neutralizing GPU/ASIC parallelization. Argon2id combines Argon2d (data-dependent memory access for maximum GPU resistance) and Argon2i (data-independent memory access for side-channel cache-timing defense), making it the gold standard in modern cryptographic key derivation."

---

### Q3: What is AES-256-GCM and why is it preferred over AES-CBC or AES-ECB?
**Answer:**  
"1. **ECB (Electronic Codebook)** is completely insecure because identical plaintext blocks produce identical ciphertext blocks, preserving structural patterns.  
2. **CBC (Cipher Block Chaining)** provides confidentiality but lacks built-in message integrity, making it vulnerable to padding oracle attacks unless paired with a separate HMAC (Encrypt-then-MAC).  
3. **AES-256-GCM (Galois/Counter Mode)** is an **Authenticated Encryption with Associated Data (AEAD)** cipher. It provides both confidentiality (via counter mode streaming) and cryptographic integrity simultaneously through a 128-bit authentication tag calculated over Galois field multiplication. If an attacker modifies even a single bit of the ciphertext or IV in transit or in the database, the decryption process fails with an authentication error before any plaintext is returned."

---

### Q4: Why must the IV (Initialization Vector) / Nonce be unique for every encryption in GCM?
**Answer:**  
"In Galois/Counter Mode, if the same encryption key and 96-bit (12-byte) IV are reused across two distinct plaintext messages (nonce reuse), an adversary can compute the XOR of the two plaintexts and recover the GHASH authentication key ($H$). This destroys both confidentiality and integrity, allowing attackers to forge valid ciphertext. In SecureVault, every single encryption operation generates a cryptographically secure random 12-byte nonce via `Random.secure()`."

---

### Q5: How does the HaveIBeenPwned Breach Checker work without leaking passwords?
**Answer:**  
"It uses the **$k$-Anonymity mathematical privacy model**:  
1. When a user checks a password, SecureVault hashes it on device using SHA-1, producing a 40-character hexadecimal string:  
   $$\text{SHA-1}(\text{"password"}) = \text{5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8}$$
2. The app extracts only the **first 5 characters** (`5BAA6`) as a prefix and sends it via:  
   `GET https://api.pwnedpasswords.com/range/5BAA6`  
3. HaveIBeenPwned returns a list of approximately 500 candidate 35-character suffixes and their breach counts.  
4. SecureVault performs a **local linear search** on device for its remaining 35-character suffix (`1E4C9B93F3F0...`).  
5. Neither HaveIBeenPwned nor an eavesdropper can deduce which of the ~500 passwords belonged to the user. We also include the `Add-Padding: true` HTTP header to prevent response-size side-channel analysis."

---

### Q6: How does Last-Write-Wins (LWW) conflict resolution work in cloud synchronization?
**Answer:**  
"When syncing offline-edited vault records with `/api/v1/vault/sync`:  
1. Each item carries a UTC millisecond timestamp (`clientUpdatedAt`) and a monotonically increasing `version` counter.  
2. If an item exists on both client and server with differing contents, the backend compares the two timestamps:  
   $$\text{Winner} = \max(\text{remote.clientUpdatedAt}, \text{local.clientUpdatedAt})$$  
3. Whichever record has the higher timestamp overwrites the older record.  
4. Deletions are preserved through **soft-delete tombstones** (`isDeleted = true`) with updated timestamps, preventing an outdated device from re-creating a deleted credential."

---

### Q7: What is `FLAG_SECURE` in Android and why is it critical in SecureVault?
**Answer:**  
"In `MainActivity.kt`, we configure:  
```kotlin
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
```  
`FLAG_SECURE` is an Android WindowManager flag that treats the content of the window as secure:  
1. It blocks users and background malware from taking screenshots or capturing screen video recordings.  
2. It causes the Android recent-tasks switcher (overview screen) to display a blank/black placeholder thumbnail instead of the decrypted vault contents, preventing visual credential theft."

---

### Q8: How does SecureVault prevent clipboard snooping?
**Answer:**  
"When a user taps 'Copy' on a password or card number, Android puts the string into the global system clipboard, which other apps could potentially read. SecureVault launches a background timer that tracks the copied credential; after **exactly 30 seconds**, if the clipboard still contains that value, SecureVault overwrites the clipboard with an empty string:  
```dart
Clipboard.setData(const ClipboardData(text: ''));
```  
This drastically narrows the window of vulnerability."

---

### Q9: How do Flutter Platform Channels work in your app?
**Answer:**  
"Platform Channels bridge Dart code with native Android OS code using binary message serialization over a `MethodChannel`:  
- In Dart: `MethodChannel('com.securevault.app/permissions').invokeMethod('getInstalledAppsWithPermissions')`  
- In Kotlin (`MainActivity.kt`): A `MethodCallHandler` receives the call, executes native Android APIs (such as `PackageManager` or `WifiManager`) on a background thread (`thread { ... }`), and sends the result back to Dart asynchronously via `result.success(...)`."

---

### Q10: How does the App Permission Auditor determine risk?
**Answer:**  
"It audits installed packages via `PackageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)` and applies a rule-based behavioral scoring algorithm:  
- **SMS Interception (`READ_SMS`, `RECEIVE_SMS`):** +30 penalty (ability to intercept banking 2FA OTP codes).  
- **Surveillance Combo (`RECORD_AUDIO` + `CAMERA` + `LOCATION`):** +35 penalty (spyware pattern).  
- **Data Exfiltration (`READ_CONTACTS` + `INTERNET`):** +25 penalty (stealing address books).  
- **Clickjacking Overlay (`SYSTEM_ALERT_WINDOW`):** +30 penalty (drawing fake login overlays).  
Scores are mapped to: Low (<20), Medium (20-44), High (45-69), and Critical ($\ge 70$)."

---

### Q11: Why is `QUERY_ALL_PACKAGES` permission necessary on Android 11+?
**Answer:**  
"Starting in Android 11 (API Level 30), Google introduced **Package Visibility Filtering** to enhance user privacy. By default, an app cannot see other installed applications unless explicitly declared in `<queries>`. For an all-in-one defensive security auditor, declaring `<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>` is required so `PackageManager` can inspect all user-installed applications."

---

### Q12: How does the Phishing URL Detector work without calling third-party cloud APIs?
**Answer:**  
"It runs an on-device multi-vector heuristic rules engine:  
1. **Direct IP Hostnames:** Flags numeric IPs (`http://192.168.1.1` or `http://103.x.x.x`).  
2. **Punycode / IDN Homographs:** Detects `xn--` and Cyrillic character spoofing (e.g. Cyrillic 'а' replacing Latin 'a').  
3. **High-Risk TLDs:** Penalizes abuse-heavy extensions (`.xyz`, `.top`, `.tk`, `.ml`, `.buzz`, `.click`).  
4. **Brand Typosquatting:** Uses substring and edit-distance matching against Pakistani institutions (JazzCash, EasyPaisa, Meezan Bank, HBL, NADRA) and global platforms (PayPal, Google).  
5. **Deceptive Subdomain Depth:** Flags excessive subdomain chaining (`login.verify.meezanbank.com.attacker.xyz`).  
6. **Protocol Security:** Penalizes unencrypted `http://`."

---

### Q13: How does SecureVault mitigate Android Wi-Fi scan throttling?
**Answer:**  
"In Android 9 (API 28) and Android 10+, Google introduced scan throttling: foreground apps can only call `WifiManager.startScan()` 4 times in a 2-minute window. If called more frequently, `startScan()` returns false or fails. SecureVault handles this by:  
1. Catching exceptions gracefully.  
2. Falling back to `wifiManager.scanResults` (reading the OS cached scan table).  
3. Inspecting the active connection directly via `ConnectivityManager` and `LinkProperties` (Gateway IP, DNS server addresses, encryption flags, signal RSSI), which is never throttled."

---

### Q14: How does the Wi-Fi Scanner detect Evil-Twin / Rogue Access Points?
**Answer:**  
"An Evil-Twin AP mimics a legitimate network's SSID (e.g., 'Campus_WiFi' or 'Airport_Free_WiFi') to trick clients into connecting so adversaries can perform Man-in-the-Middle (MitM) attacks. SecureVault detects this by:  
1. Scanning for duplicate SSIDs operating on different BSSIDs with downgraded security (e.g., an Open network with the exact same name as a WPA2 network).  
2. Inspecting DNS server responses to detect rogue external DNS redirectors.  
3. Checking for active captive portal redirection flags."

---

### Q15: How is the Aggregated Security Score (0-100) calculated on the Dashboard?
**Answer:**  
"The score is a weighted composite index across 5 domains:  
1. **Password Vault & Cryptography (30%):** Argon2id setup (+15), Biometric Keystore lock (+5), Vault credentials count (+5), 0 breached passwords (+5).  
2. **App Permissions Hygiene (25%):** Penalized by counts of Critical (-8 per app) and High (-4 per app) risky apps.  
3. **Wi-Fi Transport Security (20%):** Penalized for Open Wi-Fi (-15), WEP (-12), Captive Portal (-5), and DNS anomalies (-6).  
4. **Phishing & Smishing Defense (15%):** Active heuristic analysis coverage.  
5. **Operating System Hardening (10%):** `FLAG_SECURE` (+5) + 30-sec clipboard purge (+5)."

---

### Q16: How are JWT access tokens and refresh tokens managed?
**Answer:**  
"SecureVault uses short-lived **15-minute Access Tokens** and long-lived **7-day Refresh Tokens**:  
- Tokens are stored in Android hardware-backed Keystore via `flutter_secure_storage`.  
- Dio network client uses an `InterceptorsWrapper`: when an API returns HTTP 401 Unauthorized, the interceptor transparently calls `/auth/refresh`, updates the tokens in secure storage, and retries the original request without user interruption.  
- **Token Rotation:** Each refresh request invalidates the previous refresh token and issues a new pair, mitigating stolen token replay attacks."

---

### Q17: What is the purpose of the React Admin Dashboard if SecureVault is zero-knowledge?
**Answer:**  
"The Admin Dashboard provides a Security Operations Center (SOC) view for **anonymized threat telemetry**:  
- It monitors real-time attack trends (e.g. how many phishing attempts, SMS scams, or rogue APs were blocked across the mobile user base).  
- It displays registered user totals and ciphertext counts without possessing the keys to decrypt anything.  
- It proves the zero-knowledge principle: administrators can verify system health without violating user confidentiality."

---

### Q18: What is the difference between Symmetric and Asymmetric Encryption, and why do you use AES?
**Answer:**  
"Asymmetric encryption (e.g. RSA, ECC) uses public/private key pairs and is computationally expensive, primarily suited for key exchange or digital signatures. Symmetric encryption (e.g. AES) uses the same key for encryption and decryption and is orders of magnitude faster. Because a password vault encrypts and decrypts large quantities of records on a battery-constrained mobile device, AES-256-GCM is the optimal choice for high throughput and authenticated hardware-accelerated security."

---

### Q19: What happens if an Android user changes their fingerprint or enrolls a new biometric profile?
**Answer:**  
"Android's Biometric Keystore allows configuring keys with `setUserAuthenticationRequired(true)`. If a new fingerprint or biometric enrollment is added to the Android OS, the hardware security module (TEE/StrongBox) invalidates the biometric key. The user must authenticate using their Argon2id master password to re-authorize biometric unlock, preventing unauthorized users who gain physical PIN access from enrolling their fingerprint."

---

### Q20: If the user forgets their Master Password, can you recover it?
**Answer:**  
"**No.** In a true zero-knowledge system, password recovery via the server is mathematically impossible because the master password is never stored or sent anywhere. The client stores only a PBKDF2/Argon2 password verifier hash to confirm correct password entry. If the master password is lost, the encrypted records cannot be decrypted. This is a deliberate, uncompromising security design feature, not a bug."
