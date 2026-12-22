// ============================================
// AppUpdateService — In-App GitHub Releases Updater
//
// WHY: Sideloaded Android APKs cannot auto-update silently like Play Store apps.
// This service checks the official GitHub Releases API over HTTPS, downloads the
// signed APK asset into the scoped cache/updates directory, and launches Android's
// Package Installer so existing vault data is preserved on in-place update.
// ============================================

import 'dart:io';

import 'package:dio/dio.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

class AppUpdateInfo {
  final String version;
  final String releaseNotes;
  final String downloadUrl;
  final int sizeBytes;

  const AppUpdateInfo({
    required this.version,
    required this.releaseNotes,
    required this.downloadUrl,
    required this.sizeBytes,
  });
}

class AppUpdateService {
  AppUpdateService._();
  static final AppUpdateService instance = AppUpdateService._();

  static const String currentVersion = '2.0.0';
  static const String _latestReleaseApi =
      'https://api.github.com/repos/Sulemansaqib243342/SecureVault/releases/latest';
  static const MethodChannel _filesChannel =
      MethodChannel('com.securevault.app/files');

  static const Set<String> _allowedHosts = {
    'github.com',
    'api.github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
  };

  final Dio _dio = Dio(
    BaseOptions(
      connectTimeout: const Duration(seconds: 15),
      receiveTimeout: const Duration(seconds: 60),
      headers: const {'Accept': 'application/vnd.github+json'},
    ),
  );

  /// Pure semantic version comparison (ignores leading 'v' and build metadata '+N').
  static bool isVersionNewer(String remote, String current) {
    List<int> parse(String raw) {
      final cleaned = raw.trim().replaceFirst(RegExp(r'^[vV]'), '').split('+').first;
      return cleaned
          .split('.')
          .map((part) => int.tryParse(part.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0)
          .toList();
    }

    final r = parse(remote);
    final c = parse(current);
    final len = r.length > c.length ? r.length : c.length;
    for (var i = 0; i < len; i++) {
      final rv = i < r.length ? r[i] : 0;
      final cv = i < c.length ? c[i] : 0;
      if (rv != cv) return rv > cv;
    }
    return false;
  }

  /// Ensures update downloads only occur over HTTPS from official GitHub hosts.
  static bool isTrustedDownloadUrl(String rawUrl) {
    final uri = Uri.tryParse(rawUrl);
    if (uri == null || uri.scheme.toLowerCase() != 'https') return false;
    final host = uri.host.toLowerCase();
    return _allowedHosts.contains(host) || host.endsWith('.githubusercontent.com');
  }

  /// Checks GitHub Releases for a newer APK. Returns null if up to date.
  Future<AppUpdateInfo?> checkForUpdate() async {
    final response = await _dio.get<Map<String, dynamic>>(_latestReleaseApi);
    final data = response.data;
    if (data == null) return null;

    final tagName = (data['tag_name'] as String? ?? '').trim();
    if (tagName.isEmpty || !isVersionNewer(tagName, currentVersion)) {
      return null;
    }

    final assets = (data['assets'] as List<dynamic>? ?? []);
    Map<String, dynamic>? apkAsset;
    for (final a in assets) {
      if (a is Map<String, dynamic>) {
        final name = (a['name'] as String? ?? '').toLowerCase();
        if (name.endsWith('.apk')) {
          apkAsset = a;
          break;
        }
      }
    }
    if (apkAsset == null) return null;

    final url = apkAsset['browser_download_url'] as String? ?? '';
    if (!isTrustedDownloadUrl(url)) return null;

    return AppUpdateInfo(
      version: tagName,
      releaseNotes: (data['body'] as String? ?? '').trim(),
      downloadUrl: url,
      sizeBytes: (apkAsset['size'] as num?)?.toInt() ?? 0,
    );
  }

  /// Downloads the APK into cache/updates/securevault-update.apk.
  Future<File> downloadUpdate(
    String url, {
    void Function(int received, int total)? onProgress,
  }) async {
    if (!isTrustedDownloadUrl(url)) {
      throw Exception('Untrusted update URL rejected.');
    }
    final tempDir = await getTemporaryDirectory();
    final updatesDir = Directory('${tempDir.path}/updates');
    if (!await updatesDir.exists()) {
      await updatesDir.create(recursive: true);
    }
    final filePath = '${updatesDir.path}/securevault-update.apk';
    final file = File(filePath);
    if (await file.exists()) {
      await file.delete();
    }

    await _dio.download(
      url,
      filePath,
      onReceiveProgress: onProgress,
    );
    return file;
  }

  /// Launches Android's Package Installer for an already downloaded APK.
  /// Returns 'STARTED' or 'PERMISSION_REQUIRED'.
  Future<String> installApk(String filePath) async {
    final result = await _filesChannel.invokeMethod<String>(
      'installApk',
      {'filePath': filePath},
    );
    return result ?? 'STARTED';
  }
}
