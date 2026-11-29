// ============================================
// VaultBackupService — Password-Protected Encrypted Export & Import
//
// Uses Argon2id + HKDF-SHA256 + AES-256-GCM + SHA-256 integrity verification
// so backups are portable across devices without exposing the device's MEK.
// ============================================

import 'dart:convert';
import 'package:crypto/crypto.dart' as crypto;
import '../models/vault_item.dart';
import '../../../core/crypto/vault_crypto.dart';

class VaultBackupEntry {
  final String title;
  final VaultItemType itemType;
  final DecryptedVaultData data;

  const VaultBackupEntry({
    required this.title,
    required this.itemType,
    required this.data,
  });
}

class VaultBackupService {
  VaultBackupService._();

  static const String backupFormat = 'securevault-backup-v1';

  /// Exports decrypted vault items into a password-protected JSON envelope.
  static Future<String> exportBackup({
    required List<VaultItem> items,
    required String backupPassword,
  }) async {
    if (backupPassword.length < 8) {
      throw ArgumentError('Backup password must be at least 8 characters.');
    }

    final exportedItems = items
        .where((it) => it.decryptedData != null)
        .map((it) => {
              'title': it.title,
              'itemType': it.type.name,
              'data': it.decryptedData!.toMap(),
            })
        .toList();

    final plaintext = jsonEncode({
      'app': 'SecureVault',
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'items': exportedItems,
    });

    final salt = VaultCrypto.generateSalt(16);
    final saltB64 = base64Encode(salt);
    final argon2 = await VaultCrypto.deriveMasterKey(
      masterPassword: backupPassword,
      salt: salt,
    );
    final subkeys = await VaultCrypto.deriveSubkeys(
      argon2Output: argon2,
      salt: salt,
    );
    final encrypted = await VaultCrypto.encrypt(
      plaintext: plaintext,
      secretKey: subkeys.encryptionKey,
    );

    final integrityInput = '$saltB64:${encrypted.ciphertext}:${encrypted.iv}:${encrypted.authTag}';
    final integritySha256 = crypto.sha256.convert(utf8.encode(integrityInput)).toString();

    return jsonEncode({
      'format': backupFormat,
      'kdf': 'argon2id',
      'salt': saltB64,
      'encrypted': encrypted.toMap(),
      'integritySha256': integritySha256,
    });
  }

  /// Verifies integrity and decrypts a password-protected backup JSON envelope.
  static Future<List<VaultBackupEntry>> decryptBackup({
    required String backupJson,
    required String backupPassword,
  }) async {
    final decoded = jsonDecode(backupJson) as Map<String, dynamic>;
    if (decoded['format'] != backupFormat) {
      throw const FormatException('Unsupported backup format.');
    }

    final saltB64 = decoded['salt']?.toString() ?? '';
    final encMap = decoded['encrypted'] as Map<String, dynamic>?;
    final expectedIntegrity = decoded['integritySha256']?.toString() ?? '';
    if (saltB64.isEmpty || encMap == null || expectedIntegrity.isEmpty) {
      throw const FormatException('Malformed backup envelope.');
    }

    final payload = EncryptedPayload(
      ciphertext: encMap['ciphertext']?.toString() ?? '',
      iv: encMap['iv']?.toString() ?? '',
      authTag: encMap['authTag']?.toString() ?? '',
    );

    final integrityInput = '$saltB64:${payload.ciphertext}:${payload.iv}:${payload.authTag}';
    final actualIntegrity = crypto.sha256.convert(utf8.encode(integrityInput)).toString();
    if (actualIntegrity != expectedIntegrity) {
      throw const FormatException('Backup integrity check failed (file may be corrupted or tampered).');
    }

    final salt = base64Decode(saltB64);
    final argon2 = await VaultCrypto.deriveMasterKey(
      masterPassword: backupPassword,
      salt: salt,
    );
    final subkeys = await VaultCrypto.deriveSubkeys(
      argon2Output: argon2,
      salt: salt,
    );

    final plaintext = await VaultCrypto.decrypt(
      payload: payload,
      secretKey: subkeys.encryptionKey,
    );
    final body = jsonDecode(plaintext) as Map<String, dynamic>;
    final rawItems = body['items'] as List<dynamic>? ?? [];

    return rawItems.whereType<Map<String, dynamic>>().map((m) {
      final typeName = m['itemType']?.toString() ?? 'login';
      final itemType = VaultItemType.values.firstWhere(
        (t) => t.name == typeName,
        orElse: () => VaultItemType.login,
      );
      final dataMap = (m['data'] as Map<String, dynamic>?) ?? <String, dynamic>{};
      return VaultBackupEntry(
        title: m['title']?.toString() ?? 'Imported Item',
        itemType: itemType,
        data: DecryptedVaultData.fromMap(dataMap),
      );
    }).toList();
  }
}
