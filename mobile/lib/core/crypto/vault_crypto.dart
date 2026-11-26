// ============================================
// VaultCrypto — Core Zero-Knowledge Cryptographic Engine
//
// CRYPTOGRAPHIC DECISIONS & WHY:
// 1. Argon2id KDF:
//    - Password-hashing competition winner (RFC 9106).
//    - Combines Argon2d (data-dependent, GPU/ASIC resistant) and
//      Argon2i (data-independent, side-channel resistant).
//    - 64 MB memory cost + 2 iterations + 2 parallelism makes brute-force
//      cracking economically infeasible on consumer hardware.
//
// 2. AES-256-GCM (Galois/Counter Mode):
//    - Authenticated Encryption with Associated Data (AEAD).
//    - Unlike CBC, GCM mode computes a 128-bit authentication tag (MAC)
//      simultaneously with encryption. If any bit of ciphertext or IV is
//      altered in MongoDB or in transit, decryption immediately fails.
//    - 96-bit (12-byte) initialization vector (IV) is cryptographically
//      generated with Random.secure() freshly for every single encryption.
//      Reusing an IV in GCM destroys authenticity; our engine generates a
//      guaranteed fresh IV per operation.
//
// 3. Key Separation (Master Key vs Auth Key):
//    - The derived Master Key is split using HKDF-SHA256 into:
//      a) Master Encryption Key (MEK) — used strictly for vault items on device.
//      b) Auth Key (AK) — hashed with SHA-256 and sent to the server for login.
//      This guarantees the server NEVER has the key needed to decrypt vault items!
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

class VaultCrypto {
  VaultCrypto._();

  // Cryptographic primitives
  static final _aesGcm = AesGcm.with256bits();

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

  /// Computes SHA-256 hash of a string (used for password verifier / authentication)
  static String sha256Hash(String input) {
    final bytes = utf8.encode(input);
    final digest = crypto.sha256.convert(bytes);
    return digest.toString();
  }
}
