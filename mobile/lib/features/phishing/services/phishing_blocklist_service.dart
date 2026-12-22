// ============================================
// PhishingBlocklistService — Privacy-Friendly Local Phishing Feed
//
// WHY: Instead of sending user URLs to an external lookup API (which leaks
// browsing history), we periodically download the public OpenPhish community
// feed (`https://openphish.com/feed.txt`, no API key required) and match locally.
// ============================================

import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class PhishingBlocklistService {
  static final PhishingBlocklistService instance = PhishingBlocklistService._();
  PhishingBlocklistService._();

  static const String openPhishFeedUrl = 'https://openphish.com/feed.txt';
  static const String _cacheKeyUrls = 'sv_openphish_urls';
  static const String _cacheKeyUpdatedAt = 'sv_openphish_updated_at';
  static const Duration _refreshInterval = Duration(hours: 12);

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );
  final Set<String> _blockedHosts = {};
  final Set<String> _blockedUrls = {};
  bool _isLoaded = false;

  bool get isLoaded => _isLoaded;
  int get entryCount => _blockedUrls.length;

  /// Loads cached feed or refreshes from OpenPhish if stale (> 12h)
  Future<void> ensureLoaded() async {
    if (_isLoaded && _blockedUrls.isNotEmpty) return;

    try {
      final cachedRaw = await _storage.read(key: _cacheKeyUrls);
      final updatedAtStr = await _storage.read(key: _cacheKeyUpdatedAt);
      if (cachedRaw != null && cachedRaw.isNotEmpty) {
        _parseFeed(cachedRaw);
        _isLoaded = true;
      }

      final updatedAt = int.tryParse(updatedAtStr ?? '') ?? 0;
      final age = DateTime.now().millisecondsSinceEpoch - updatedAt;
      if (!_isLoaded || age > _refreshInterval.inMilliseconds) {
        await refreshFeed();
      }
    } catch (e) {
      debugPrint('PhishingBlocklistService ensureLoaded error: $e');
    }
  }

  /// Downloads OpenPhish community feed and caches it locally
  Future<void> refreshFeed() async {
    try {
      final dio = Dio(BaseOptions(
        connectTimeout: const Duration(seconds: 8),
        receiveTimeout: const Duration(seconds: 10),
        responseType: ResponseType.plain,
      ));
      final res = await dio.get<String>(openPhishFeedUrl);
      if (res.statusCode == 200 && res.data != null && res.data!.isNotEmpty) {
        _parseFeed(res.data!);
        _isLoaded = true;
        await _storage.write(key: _cacheKeyUrls, value: res.data!);
        await _storage.write(
          key: _cacheKeyUpdatedAt,
          value: DateTime.now().millisecondsSinceEpoch.toString(),
        );
      }
    } catch (e) {
      debugPrint('OpenPhish feed refresh skipped (offline or timeout): $e');
    }
  }

  /// Seed entries in-memory (used for unit testing without network calls)
  void seedForTest(List<String> urls) {
    _parseFeed(urls.join('\n'));
    _isLoaded = true;
  }

  void _parseFeed(String raw) {
    _blockedUrls.clear();
    _blockedHosts.clear();
    for (final line in raw.split('\n')) {
      final trimmed = line.trim().toLowerCase();
      if (trimmed.isEmpty || !trimmed.startsWith('http')) continue;
      _blockedUrls.add(trimmed);
      final uri = Uri.tryParse(trimmed);
      if (uri != null && uri.host.isNotEmpty) {
        _blockedHosts.add(uri.host.toLowerCase());
      }
    }
  }

  /// Checks if a URL or host matches the locally cached OpenPhish blocklist
  bool isBlacklisted(String urlStr) {
    final normalized = urlStr.trim().toLowerCase();
    if (_blockedUrls.contains(normalized)) return true;
    final uri = Uri.tryParse(normalized);
    if (uri != null && _blockedHosts.contains(uri.host.toLowerCase())) {
      return true;
    }
    return false;
  }
}
