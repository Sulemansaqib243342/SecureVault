// ============================================
// VaultCrypto — Core Zero-Knowledge Cryptographic Engine
//
// CRYPTOGRAPHIC DECISIONS & WHY:
// 1. Argon2id KDF:
//    - Password-hashing competition winner (RFC 9106).
//    - 64 MB memory cost + 2 iterations + 2 parallelism makes offline
//      brute-force cracking economically infeasible on consumer hardware.
//
// 2. HKDF-SHA256 Key Separation:
//    - The Argon2id output is never used directly for both encryption and
//      local verification. Instead, HKDF-SHA256 derives two domain-separated
//      256-bit subkeys using distinct `info` strings:
//      a) Master Encryption Key (MEK, info: 'SecureVault-MEK-v1')
//      b) Local Verifier Key (VK, info: 'SecureVault-Verifier-v1')
//      Compromising or computing the verifier never reveals the MEK.
//
// 3. AES-256-GCM (Galois/Counter Mode):
//    - Authenticated Encryption with Associated Data (AEAD).
//    - 128-bit authentication tag detects any tampering in SQLite or MongoDB.
//    - Fresh 96-bit (12-byte) IV generated per encryption operation.
// ============================================

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:crypto/crypto.dart' as crypto;

/// Container holding encrypted ciphertext, IV, and GCM authentication tag
class EncryptedPayload {
  final String ciphertext; // Base64 encoded AES-GCM ciphertext
  final String iv;         // Base64 encoded 12-byte Nonce / IV
  final String authTag;    // Base64 encoded 16-byte GCM authentication tag

  const EncryptedPayload({
    required this.ciphertext,
    required this.iv,
    required this.authTag,
  });

  Map<String, String> toMap() => {
    'ciphertext': ciphertext,
    'iv': iv,
    'authTag': authTag,
  };

  factory EncryptedPayload.fromMap(Map<String, dynamic> map) => EncryptedPayload(
    ciphertext: map['ciphertext'] as String,
    iv: map['iv'] as String,
    authTag: map['authTag'] as String,
  );
}

/// Domain-separated subkeys derived via HKDF-SHA256 from Argon2id output
class DerivedVaultKeys {
  final SecretKey encryptionKey;
  final SecretKey verifierKey;

  const DerivedVaultKeys({
    required this.encryptionKey,
    required this.verifierKey,
  });
}

class VaultCrypto {
  VaultCrypto._();

  static const String verifierV2Prefix = 'hkdf_v1:';
  static final _aesGcm = AesGcm.with256bits();
  static final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);

  /// Generates a cryptographically secure random salt (default 16 bytes = 128 bits)
  static Uint8List generateSalt([int length = 16]) {
    final random = Random.secure();
    final salt = Uint8List(length);
    for (int i = 0; i < length; i++) {
      salt[i] = random.nextInt(256);
    }
    return salt;
  }

  /// Derives a 256-bit Master Key from Master Password + Salt using Argon2id.
  /// WHY: Protects against offline dictionary and rainbow-table attacks.
  static Future<SecretKey> deriveMasterKey({
    required String masterPassword,
    required Uint8List salt,
  }) async {
    final argon2 = DartArgon2id(
      memory: 64 * 1024, // 64 MB of RAM
      parallelism: 2,    // 2 parallel threads
      iterations: 2,     // 2 computational passes
      hashLength: 32,    // 256-bit key output
    );

    return await argon2.deriveKeyFromPassword(
      password: masterPassword,
      nonce: salt,
    );
  }

  /// Splits the Argon2id master secret into domain-separated subkeys via HKDF-SHA256.
  /// WHY: Ensures the local password verifier key and the AES-GCM encryption key
  /// are cryptographically independent (RFC 5869).
  static Future<DerivedVaultKeys> deriveSubkeys({
    required SecretKey argon2Output,
    required Uint8List salt,
  }) async {
    final encryptionKey = await _hkdf.deriveKey(
      secretKey: argon2Output,
      nonce: salt,
      info: utf8.encode('SecureVault-MEK-v1'),
    );
    final verifierKey = await _hkdf.deriveKey(
      secretKey: argon2Output,
      nonce: salt,
      info: utf8.encode('SecureVault-Verifier-v1'),
    );
    return DerivedVaultKeys(
      encryptionKey: encryptionKey,
      verifierKey: verifierKey,
    );
  }

  /// Computes the versioned HKDF-derived local password verifier.
  static Future<String> computeVerifier({
    required SecretKey verifierKey,
    required Uint8List salt,
  }) async {
    final bytes = await verifierKey.extractBytes();
    final digest = sha256Hash('${base64Encode(bytes)}:${base64Encode(salt)}');
    return '$verifierV2Prefix$digest';
  }

  /// Fast fallback KDF for low-memory environments (PBKDF2 with 100,000 iterations)
  static Future<SecretKey> deriveMasterKeyPbkdf2({
    required String masterPassword,
    required Uint8List salt,
  }) async {
    final pbkdf2 = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: 100000,
      bits: 256,
    );

    return await pbkdf2.deriveKeyFromPassword(
      password: masterPassword,
      nonce: salt,
    );
  }

  /// Encrypts plaintext string using AES-256-GCM.
  /// Automatically generates a fresh 96-bit random IV for this operation.
  static Future<EncryptedPayload> encrypt({
    required String plaintext,
    required SecretKey secretKey,
  }) async {
    final plaintextBytes = utf8.encode(plaintext);

    // Encrypt with AES-GCM (generates fresh random 12-byte IV internally)
    final secretBox = await _aesGcm.encrypt(
      plaintextBytes,
      secretKey: secretKey,
    );

    return EncryptedPayload(
      ciphertext: base64Encode(secretBox.cipherText),
      iv: base64Encode(secretBox.nonce),
      authTag: base64Encode(secretBox.mac.bytes),
    );
  }

  /// Decrypts AES-256-GCM payload.
  /// Throws [SecretBoxAuthenticationError] if ciphertext or IV has been tampered with.
  static Future<String> decrypt({
    required EncryptedPayload payload,
    required SecretKey secretKey,
  }) async {
    final cipherTextBytes = base64Decode(payload.ciphertext);
    final nonceBytes = base64Decode(payload.iv);
    final macBytes = base64Decode(payload.authTag);

    final secretBox = SecretBox(
      cipherTextBytes,
      nonce: nonceBytes,
      mac: Mac(macBytes),
    );

    final decryptedBytes = await _aesGcm.decrypt(
      secretBox,
      secretKey: secretKey,
    );

    return utf8.decode(decryptedBytes);
  }

  /// Computes SHA-256 hash of a string
  static String sha256Hash(String input) {
    final bytes = utf8.encode(input);
    final digest = crypto.sha256.convert(bytes);
    return digest.toString();
  }
}
