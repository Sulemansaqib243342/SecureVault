import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/core/utils/password_generator.dart';
import 'package:secure_vault/features/breach/providers/breach_provider.dart';

void main() {
  group('Breach & Password Hygiene (Reuse + Weak)', () {
    test('findReusedPasswordDigests detects duplicate passwords without storing plaintext', () {
      final digests = BreachProvider.findReusedPasswordDigests([
        'UniquePass#101',
        'SharedSecret!22',
        'AnotherUnique#303',
        'SharedSecret!22',
        '',
      ]);

      expect(digests.length, 1);
    });

    test('evaluateStrength flags weak passwords and accepts strong ones', () {
      final weak = BreachProvider.evaluateStrength('123456');
      expect(
        weak.label == PasswordStrengthLabel.veryWeak ||
            weak.label == PasswordStrengthLabel.weak,
        isTrue,
      );

      final strong = BreachProvider.evaluateStrength('Tr0ub4dor&3!SecureVault');
      expect(
        strong.label == PasswordStrengthLabel.strong ||
            strong.label == PasswordStrengthLabel.veryStrong,
        isTrue,
      );
    });
  });
}
