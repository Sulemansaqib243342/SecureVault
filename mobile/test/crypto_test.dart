import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/core/crypto/vault_crypto.dart';
import 'package:secure_vault/features/vault/models/vault_item.dart';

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
}
