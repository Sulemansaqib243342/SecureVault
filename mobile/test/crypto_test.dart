import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/core/crypto/vault_crypto.dart';
import 'package:secure_vault/features/vault/models/vault_item.dart';
import 'package:secure_vault/features/vault/providers/vault_provider.dart';
import 'package:secure_vault/features/vault/services/vault_backup_service.dart';

void main() {
  test('AES-256-GCM and Argon2id test', () async {
    final algorithm = AesGcm.with256bits();
    final secretKey = await algorithm.newSecretKey();
    final secretBox = await algorithm.encrypt(
      utf8.encode('SecureVault Test Plaintext'),
      secretKey: secretKey,
    );
    expect(secretBox.nonce.length, 12);
    expect(secretBox.mac.bytes.length, 16);

    final decrypted = await algorithm.decrypt(secretBox, secretKey: secretKey);
    expect(utf8.decode(decrypted), 'SecureVault Test Plaintext');

    final argon2 = DartArgon2id(
      memory: 1000,
      parallelism: 1,
      iterations: 1,
      hashLength: 32,
    );
    final derivedSecretKey = await argon2.deriveKeyFromPassword(
      password: 'MasterPassword123!',
      nonce: utf8.encode('random_salt_16bytes!'),
    );
    final keyBytes = await derivedSecretKey.extractBytes();
    expect(keyBytes.length, 32);
  });

  test('HKDF-SHA256 produces distinct MEK and Verifier subkeys and rejects wrong password', () async {
    final salt = Uint8List.fromList(List<int>.generate(16, (i) => i + 1));
    final argon2 = DartArgon2id(memory: 1024, parallelism: 1, iterations: 1, hashLength: 32);

    final rightOutput = await argon2.deriveKeyFromPassword(
      password: 'CorrectMasterPassword!',
      nonce: salt,
    );
    final wrongOutput = await argon2.deriveKeyFromPassword(
      password: 'WrongMasterPassword!',
      nonce: salt,
    );

    final rightKeys = await VaultCrypto.deriveSubkeys(argon2Output: rightOutput, salt: salt);
    final wrongKeys = await VaultCrypto.deriveSubkeys(argon2Output: wrongOutput, salt: salt);

    final mekBytes = await rightKeys.encryptionKey.extractBytes();
    final vkBytes = await rightKeys.verifierKey.extractBytes();

    expect(mekBytes.length, 32);
    expect(vkBytes.length, 32);
    expect(mekBytes, isNot(equals(vkBytes)));

    final rightVerifier = await VaultCrypto.computeVerifier(verifierKey: rightKeys.verifierKey, salt: salt);
    final wrongVerifier = await VaultCrypto.computeVerifier(verifierKey: wrongKeys.verifierKey, salt: salt);

    expect(rightVerifier.startsWith(VaultCrypto.verifierV2Prefix), isTrue);
    expect(wrongVerifier, isNot(equals(rightVerifier)));
  });

  test('AES-256-GCM detects ciphertext tampering', () async {
    final key = SecretKey(List<int>.filled(32, 7));
    final payload = await VaultCrypto.encrypt(
      plaintext: '{"secret":"my-password"}',
      secretKey: key,
    );

    final tamperedBytes = base64Decode(payload.ciphertext);
    tamperedBytes[0] = tamperedBytes[0] ^ 0xFF;
    final tamperedPayload = EncryptedPayload(
      ciphertext: base64Encode(tamperedBytes),
      iv: payload.iv,
      authTag: payload.authTag,
    );

    expect(
      () async => await VaultCrypto.decrypt(payload: tamperedPayload, secretKey: key),
      throwsA(isA<SecretBoxAuthenticationError>()),
    );
  });

  test('VaultItem encrypts title and itemType inside payload with zero plaintext SQLite metadata', () async {
    final key = SecretKey(List<int>.filled(32, 9));
    final item = await VaultItem.createEncrypted(
      title: 'Meezan Bank',
      type: VaultItemType.login,
      data: const DecryptedVaultData(
        username: 'user@example.com',
        password: 'BankPassword!99',
        websiteUrl: 'https://meezanbank.com',
      ),
      secretKey: key,
    );

    final sqliteMap = item.toSqliteMap();
    expect(sqliteMap.containsKey('title'), isFalse);
    expect(sqliteMap.containsKey('type'), isFalse);
    expect(sqliteMap['encryptedData'], isNotEmpty);

    // Simulate reload from SQLite (title/type absent) and decrypt
    final reloaded = VaultItem.fromSqliteMap(sqliteMap);
    expect(reloaded.title, 'Encrypted Item');

    final decrypted = await reloaded.decryptWithKey(key);
    expect(decrypted.title, 'Meezan Bank');
    expect(decrypted.type, VaultItemType.login);
    expect(decrypted.decryptedData?.password, 'BankPassword!99');
  });

  test('Legacy vault migration preserves IDs and handles missing v1 title', () async {
    final oldKey = SecretKey(List<int>.filled(32, 3));
    final newKey = SecretKey(List<int>.filled(32, 8));

    // Legacy item 1: has title inside encrypted payload
    final item1 = await VaultItem.createEncrypted(
      title: 'Old Gmail',
      type: VaultItemType.login,
      data: const DecryptedVaultData(username: 'u1', password: 'p1'),
      secretKey: oldKey,
    );

    // Legacy item 2: simulates v1->v2 DB migration where payload has no title
    final rawPayload = await VaultCrypto.encrypt(
      plaintext: '{"username":"u2","password":"p2"}',
      secretKey: oldKey,
    );
    final item2 = VaultItem(
      id: 'legacy-fixed-id-002',
      encryptedData: rawPayload.ciphertext,
      iv: rawPayload.iv,
      authTag: rawPayload.authTag,
      version: 2,
      clientUpdatedAt: 1700000000000,
    );

    final migrated = await VaultProvider.migrateLegacyItems(
      items: [item1, item2],
      oldKey: oldKey,
      newKey: newKey,
    );

    expect(migrated, isNotNull);
    expect(migrated!.length, 2);
    expect(migrated[0].id, item1.id);
    expect(migrated[0].version, item1.version + 1);
    expect(migrated[0].isSynced, isFalse);
    expect(migrated[1].id, 'legacy-fixed-id-002');
    expect(migrated[1].version, 3);

    final dec1 = await migrated[0].decryptWithKey(newKey);
    final dec2 = await migrated[1].decryptWithKey(newKey);
    expect(dec1.title, 'Old Gmail');
    expect(dec1.decryptedData?.password, 'p1');
    expect(dec2.title, 'Legacy Item (Tap to Rename)');
    expect(dec2.decryptedData?.password, 'p2');
  });

  test('Legacy vault migration aborts cleanly on decryption failure', () async {
    final oldKey = SecretKey(List<int>.filled(32, 3));
    final newKey = SecretKey(List<int>.filled(32, 8));

    final goodItem = await VaultItem.createEncrypted(
      title: 'Good Item',
      type: VaultItemType.login,
      data: const DecryptedVaultData(username: 'u1', password: 'p1'),
      secretKey: oldKey,
    );

    final badItem = VaultItem(
      id: 'corrupt-id-999',
      encryptedData: base64Encode([1, 2, 3, 4]),
      iv: base64Encode(List<int>.filled(12, 1)),
      authTag: base64Encode(List<int>.filled(16, 2)),
      version: 1,
      clientUpdatedAt: 1700000000000,
    );

    final migrated = await VaultProvider.migrateLegacyItems(
      items: [goodItem, badItem],
      oldKey: oldKey,
      newKey: newKey,
    );

    expect(migrated, isNull);
  });

  test('Encrypted export/import round-trips with Argon2id + AES-256-GCM and rejects tampering', () async {
    final vaultKey = SecretKey(List<int>.filled(32, 9));
    final rawItem = await VaultItem.createEncrypted(
      title: 'GitHub',
      type: VaultItemType.login,
      data: const DecryptedVaultData(username: 'dev', password: 'BackupTestPassword!99'),
      secretKey: vaultKey,
    );
    final decryptedItem = await rawItem.decryptWithKey(vaultKey);

    final backupJson = await VaultBackupService.exportBackup(
      items: [decryptedItem],
      backupPassword: 'ExportPassphrase#2026',
    );

    final imported = await VaultBackupService.decryptBackup(
      backupJson: backupJson,
      backupPassword: 'ExportPassphrase#2026',
    );
    expect(imported.length, 1);
    expect(imported.first.title, 'GitHub');
    expect(imported.first.data.username, 'dev');
    expect(imported.first.data.password, 'BackupTestPassword!99');

    // Wrong password fails
    await expectLater(
      () => VaultBackupService.decryptBackup(
        backupJson: backupJson,
        backupPassword: 'WrongPassphrase#2026',
      ),
      throwsException,
    );

    // Tampered integrity check fails
    final tampered = backupJson.replaceFirst('argon2id', 'argon2id').replaceFirst(
          '"integritySha256":"',
          '"integritySha256":"0000',
        );
    await expectLater(
      () => VaultBackupService.decryptBackup(
        backupJson: tampered,
        backupPassword: 'ExportPassphrase#2026',
      ),
      throwsFormatException,
    );
  });
}
