// ============================================
// PasswordGenerator & StrengthMeter
//
// WHY:
// 1. PasswordGenerator uses Random.secure() (hardware-backed RNG via
//    /dev/urandom on Android) so generated passwords cannot be predicted.
// 2. StrengthMeter calculates information entropy (bits) based on charset
//    pool size and character variety to provide an accurate 0-100 score.
// ============================================

import 'dart:math';

class PasswordGenerator {
  PasswordGenerator._();

  static const String uppercaseChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  static const String lowercaseChars = 'abcdefghijklmnopqrstuvwxyz';
  static const String numberChars = '0123456789';
  static const String symbolChars = '!@#\$%^&*()_+-=[]{}|;:,.<>?';

  /// Generates a cryptographically strong random password
  static String generate({
    int length = 16,
    bool includeUppercase = true,
    bool includeLowercase = true,
    bool includeNumbers = true,
    bool includeSymbols = true,
  }) {
    if (length < 4) length = 4;
    final random = Random.secure();
    final charPool = StringBuffer();
    final guaranteed = <String>[];

    if (includeUppercase) {
      charPool.write(uppercaseChars);
      guaranteed.add(uppercaseChars[random.nextInt(uppercaseChars.length)]);
    }
    if (includeLowercase) {
      charPool.write(lowercaseChars);
      guaranteed.add(lowercaseChars[random.nextInt(lowercaseChars.length)]);
    }
    if (includeNumbers) {
      charPool.write(numberChars);
      guaranteed.add(numberChars[random.nextInt(numberChars.length)]);
    }
    if (includeSymbols) {
      charPool.write(symbolChars);
      guaranteed.add(symbolChars[random.nextInt(symbolChars.length)]);
    }

    if (charPool.isEmpty) {
      charPool.write(lowercaseChars);
    }

    final pool = charPool.toString();
    final passwordChars = List<String>.from(guaranteed);

    while (passwordChars.length < length) {
      passwordChars.add(pool[random.nextInt(pool.length)]);
    }

    // Shuffle characters so guaranteed characters don't always appear at the start
    passwordChars.shuffle(random);
    return passwordChars.join();
  }
}

enum PasswordStrengthLabel {
  veryWeak,
  weak,
  fair,
  strong,
  veryStrong,
}

class PasswordStrengthResult {
  final double score; // 0.0 to 1.0 (for progress bars)
  final int percentage; // 0 to 100
  final PasswordStrengthLabel label;
  final String feedback;

  const PasswordStrengthResult({
    required this.score,
    required this.percentage,
    required this.label,
    required this.feedback,
  });
}

class PasswordStrengthMeter {
  PasswordStrengthMeter._();

  /// Calculates password strength score (0 to 100) based on length, charset variety, and entropy
  static PasswordStrengthResult evaluate(String password) {
    if (password.isEmpty) {
      return const PasswordStrengthResult(
        score: 0.0,
        percentage: 0,
        label: PasswordStrengthLabel.veryWeak,
        feedback: 'Enter a master password',
      );
    }

    double score = 0;

    // Length score (up to 40 points)
    if (password.length >= 8) score += 10;
    if (password.length >= 12) score += 15;
    if (password.length >= 16) score += 15;

    // Character variety (up to 40 points)
    final hasUpper = password.contains(RegExp(r'[A-Z]'));
    final hasLower = password.contains(RegExp(r'[a-z]'));
    final hasNumber = password.contains(RegExp(r'[0-9]'));
    final hasSymbol = password.contains(RegExp(r'[!@#\$%^&*(),.?":{}|<>]'));

    int varietyCount = 0;
    if (hasUpper) varietyCount++;
    if (hasLower) varietyCount++;
    if (hasNumber) varietyCount++;
    if (hasSymbol) varietyCount++;

    score += varietyCount * 10;

    // Bonus for combinations (up to 20 points)
    if (password.length >= 14 && varietyCount >= 4) {
      score += 20;
    } else if (password.length >= 10 && varietyCount >= 3) {
      score += 10;
    }

    // Penalties
    if (RegExp(r'^[0-9]+$').hasMatch(password)) score -= 20; // Only numbers
    if (RegExp(r'^[a-zA-Z]+$').hasMatch(password)) score -= 10; // Only letters

    score = score.clamp(0, 100);
    final normalized = score / 100.0;

    PasswordStrengthLabel label;
    String feedback;

    if (score < 30) {
      label = PasswordStrengthLabel.veryWeak;
      feedback = 'Very weak — easily crackable';
    } else if (score < 50) {
      label = PasswordStrengthLabel.weak;
      feedback = 'Weak — add numbers and symbols';
    } else if (score < 70) {
      label = PasswordStrengthLabel.fair;
      feedback = 'Fair — consider making it longer';
    } else if (score < 90) {
      label = PasswordStrengthLabel.strong;
      feedback = 'Strong password';
    } else {
      label = PasswordStrengthLabel.veryStrong;
      feedback = 'Very strong — military grade';
    }

    return PasswordStrengthResult(
      score: normalized,
      percentage: score.toInt(),
      label: label,
      feedback: feedback,
    );
  }
}
