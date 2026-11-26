import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('AES-256-GCM and Argon2id test', () async {
    // 1. AES-256-GCM
    final algorithm = AesGcm.with256bits();
    final secretKey = await algorithm.newSecretKey();
    final secretBox = await algorithm.encrypt(
      utf8.encode('SecureVault Test Plaintext'),
      secretKey: secretKey,
    );
    expect(secretBox.nonce.length, 12); // 96-bit standard GCM IV
    expect(secretBox.mac.bytes.length, 16); // 128-bit authentication tag

    final decrypted = await algorithm.decrypt(secretBox, secretKey: secretKey);
    expect(utf8.decode(decrypted), 'SecureVault Test Plaintext');

    // 2. Argon2id Key Derivation
    final argon2 = DartArgon2id(
      memory: 1000, // 1MB for fast testing
      parallelism: 1,
      iterations: 1,
      hashLength: 32, // 256 bits = 32 bytes
    );
    final derivedSecretKey = await argon2.deriveKeyFromPassword(
      password: 'MasterPassword123!',
      nonce: utf8.encode('random_salt_16bytes!'),
    );
    final keyBytes = await derivedSecretKey.extractBytes();
    expect(keyBytes.length, 32);

    // 3. Encrypt with derived key
    final box2 = await algorithm.encrypt(
      utf8.encode('Item Secret'),
      secretKey: derivedSecretKey,
    );
    final dec2 = await algorithm.decrypt(box2, secretKey: derivedSecretKey);
    expect(utf8.decode(dec2), 'Item Secret');
  });
}
