import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'api_endpoints.dart';

class ApiClient {
  ApiClient._();
  static final ApiClient instance = ApiClient._();

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );
  late final Dio _dio;

  static const String _keyAccessToken = 'sv_jwt_access_token';
  static const String _keyRefreshToken = 'sv_jwt_refresh_token';
  static const String _keyBaseUrl = 'sv_api_base_url';

  bool _isRefreshing = false;
  bool _initialized = false;

  // WHY: If Android Keystore throws BadPaddingException/BAD_DECRYPT after an
  // upgrade or reinstall, clear the unreadable entry and treat it as missing
  // instead of crashing every outbound HTTP request.
  Future<String?> _safeRead(String key) async {
    try {
      return await _storage.read(key: key);
    } catch (_) {
      try {
        await _storage.delete(key: key);
      } catch (_) {}
      return null;
    }
  }

  Future<void> _safeWrite(String key, String value) async {
    try {
      await _storage.write(key: key, value: value);
    } catch (_) {
      try {
        await _storage.delete(key: key);
        await _storage.write(key: key, value: value);
      } catch (_) {}
    }
  }

  Future<void> _safeDelete(String key) async {
    try {
      await _storage.delete(key: key);
    } catch (_) {}
  }

  void initialize() {
    if (_initialized) return;
    _initialized = true;

    _dio = Dio(
      BaseOptions(
        baseUrl: ApiEndpoints.defaultBaseUrl,
        connectTimeout: const Duration(seconds: 25),
        receiveTimeout: const Duration(seconds: 25),
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
      ),
    );

    _dio.interceptors.add(
      InterceptorsWrapper(
        onRequest: (options, handler) async {
          if (!kReleaseMode) {
            final customUrl = await _safeRead(_keyBaseUrl);
            if (customUrl != null && customUrl.trim().isNotEmpty) {
              options.baseUrl = customUrl.trim();
            }
          }
          // WHY: Enforce HTTPS in release builds so JWTs, salts, and telemetry
          // are never transmitted over plaintext HTTP in production.
          if (kReleaseMode && !options.baseUrl.toLowerCase().startsWith('https://')) {
            return handler.reject(
              DioException(
                requestOptions: options,
                type: DioExceptionType.badCertificate,
                error: 'HTTPS is required in release builds. Configure --dart-define=API_BASE_URL=https://...',
              ),
            );
          }
          final path = options.path;
          final isPublicAuthRoute = path == ApiEndpoints.login ||
              path == ApiEndpoints.register ||
              path == ApiEndpoints.googleAuth ||
              path == ApiEndpoints.refresh;
          if (!isPublicAuthRoute) {
            final token = await _safeRead(_keyAccessToken);
            if (token != null && token.isNotEmpty) {
              options.headers['Authorization'] = 'Bearer $token';
            }
          }
          return handler.next(options);
        },
        onError: (DioException error, handler) async {
          if (error.response?.statusCode == 401 && !_isRefreshing) {
            final refreshed = await _refreshToken();
            if (refreshed) {
              final token = await _safeRead(_keyAccessToken);
              final opts = Options(
                method: error.requestOptions.method,
                headers: {
                  ...error.requestOptions.headers,
                  'Authorization': 'Bearer $token',
                },
              );
              try {
                final response = await _dio.request(
                  error.requestOptions.path,
                  data: error.requestOptions.data,
                  queryParameters: error.requestOptions.queryParameters,
                  options: opts,
                );
                return handler.resolve(response);
              } catch (e) {
                return handler.next(error);
              }
            }
          }
          return handler.next(error);
        },
      ),
    );
  }

  Future<bool> _refreshToken() async {
    _isRefreshing = true;
    try {
      final refreshToken = await _safeRead(_keyRefreshToken);
      if (refreshToken == null || refreshToken.isEmpty) {
        _isRefreshing = false;
        return false;
      }

      String baseUrl = ApiEndpoints.defaultBaseUrl;
      if (!kReleaseMode) {
        final customUrl = await _safeRead(_keyBaseUrl);
        if (customUrl != null && customUrl.trim().isNotEmpty) {
          baseUrl = customUrl.trim();
        }
      }

      final res = await Dio().post(
        '$baseUrl${ApiEndpoints.refresh}',
        data: {'refreshToken': refreshToken},
        options: Options(headers: {'Content-Type': 'application/json'}),
      );

      if (res.statusCode == 200 && res.data['success'] == true) {
        await _safeWrite(_keyAccessToken, res.data['accessToken']);
        await _safeWrite(_keyRefreshToken, res.data['refreshToken']);
        _isRefreshing = false;
        return true;
      }
    } catch (_) {
      await clearTokens();
    }
    _isRefreshing = false;
    return false;
  }

  Dio get client => _dio;

  Future<void> saveTokens({required String accessToken, required String refreshToken}) async {
    await _safeWrite(_keyAccessToken, accessToken);
    await _safeWrite(_keyRefreshToken, refreshToken);
  }

  Future<void> clearTokens() async {
    await _safeDelete(_keyAccessToken);
    await _safeDelete(_keyRefreshToken);
  }

  Future<String?> getAccessToken() async => await _safeRead(_keyAccessToken);
  Future<String?> getRefreshToken() async => await _safeRead(_keyRefreshToken);

  Future<bool> hasValidSession() async {
    final token = await _safeRead(_keyAccessToken);
    return token != null && token.isNotEmpty;
  }

  Future<String> getBaseUrl() async {
    if (!kReleaseMode) {
      final customUrl = await _safeRead(_keyBaseUrl);
      if (customUrl != null && customUrl.trim().isNotEmpty) {
        return customUrl.trim();
      }
    }
    return ApiEndpoints.defaultBaseUrl;
  }

  Future<void> setBaseUrl(String url) async {
    if (kReleaseMode) {
      throw UnsupportedError('Custom server URL overrides are disabled in release builds.');
    }
    final trimmed = url.trim();
    await _safeWrite(_keyBaseUrl, trimmed);
    _dio.options.baseUrl = trimmed;
  }
}
