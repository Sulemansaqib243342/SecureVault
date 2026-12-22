// ============================================
// HibpService — HaveIBeenPwned k-Anonymity API Client
//
// WHY k-Anonymity:
// We NEVER send the user's password or full hash over the network.
// 1. Password is converted to UTF-8 and hashed with SHA-1 on device.
// 2. We extract the first 5 hexadecimal characters (prefix) and send only that.
// 3. The API returns ~500 candidate 35-character suffixes and leak counts.
// 4. We search for our suffix locally in the returned candidate list.
// Neither HaveIBeenPwned nor an eavesdropper can deduce the actual password!
// ============================================

import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';

class BreachCheckResult {
  final bool isPwned;
  final int breachCount;
  final String sha1Prefix;
  final String sha1Suffix;

  const BreachCheckResult({
    required this.isPwned,
    required this.breachCount,
    required this.sha1Prefix,
    required this.sha1Suffix,
  });
}

class EmailBreachInfo {
  final String title;
  final String domain;
  final String breachDate;
  final int pwnCount;
  final String description;
  final List<String> dataClasses;

  const EmailBreachInfo({
    required this.title,
    required this.domain,
    required this.breachDate,
    required this.pwnCount,
    required this.description,
    required this.dataClasses,
  });
}

class HibpService {
  final Dio _dio;

  HibpService({Dio? dio})
      : _dio = dio ??
            Dio(
              BaseOptions(
                connectTimeout: const Duration(seconds: 10),
                receiveTimeout: const Duration(seconds: 10),
                headers: {
                  'User-Agent': 'SecureVault-Cybersecurity-Suite',
                  // Add-Padding prevents network side-channel attack based on response length
                  'Add-Padding': 'true',
                },
              ),
            );

  /// Checks if a password exists in known data breaches via HIBP k-Anonymity API
  Future<BreachCheckResult> checkPassword(String password) async {
    if (password.isEmpty) {
      return const BreachCheckResult(
        isPwned: false,
        breachCount: 0,
        sha1Prefix: '',
        sha1Suffix: '',
      );
    }

    // Step 1: Compute SHA-1 hash of UTF-8 encoded password
    final bytes = utf8.encode(password);
    final digest = sha1.convert(bytes);
    final fullHash = digest.toString().toUpperCase();

    // Step 2: Split into 5-char prefix and 35-char suffix
    final prefix = fullHash.substring(0, 5);
    final suffix = fullHash.substring(5);

    try {
      // Step 3: Query HIBP range API with the 5-char prefix only
      final response = await _dio.get<String>(
        'https://api.pwnedpasswords.com/range/$prefix',
        options: Options(responseType: ResponseType.plain),
      );

      final responseText = response.data ?? '';
      final lines = const LineSplitter().convert(responseText);

      // Step 4: Search locally for the remaining 35-character suffix
      int count = 0;
      for (final line in lines) {
        final parts = line.split(':');
        if (parts.length >= 2) {
          final returnedSuffix = parts[0].trim().toUpperCase();
          final returnedCount = int.tryParse(parts[1].trim()) ?? 0;

          if (returnedSuffix == suffix) {
            count = returnedCount;
            break;
          }
        }
      }

      return BreachCheckResult(
        isPwned: count > 0,
        breachCount: count,
        sha1Prefix: prefix,
        sha1Suffix: suffix,
      );
    } on DioException catch (e) {
      if (e.type == DioExceptionType.connectionError ||
          e.type == DioExceptionType.connectionTimeout) {
        throw Exception('Network error: Unable to reach HaveIBeenPwned service.');
      }
      final detail = e.message ?? e.error?.toString() ?? e.type.name;
      throw Exception('Breach check failed: $detail');
    }
  }

  /// Checks email address for compromised accounts
  Future<List<EmailBreachInfo>> checkEmail(String email) async {
    final cleanEmail = email.trim().toLowerCase();
    if (cleanEmail.isEmpty) return [];

    try {
      final response = await _dio.get(
        'https://haveibeenpwned.com/api/v3/breachedaccount/$cleanEmail?truncateResponse=false',
        options: Options(
          validateStatus: (status) => status != null && (status == 200 || status == 404),
        ),
      );

      if (response.statusCode == 200 && response.data is List) {
        final List<dynamic> data = response.data;
        return data.map((b) {
          return EmailBreachInfo(
            title: b['Title'] ?? 'Breach',
            domain: b['Domain'] ?? '',
            breachDate: b['BreachDate'] ?? '',
            pwnCount: b['PwnCount'] ?? 0,
            description: b['Description'] ?? '',
            dataClasses: List<String>.from(b['DataClasses'] ?? []),
          );
        }).toList();
      }
      return [];
    } catch (_) {
      return [];
    }
  }
}
