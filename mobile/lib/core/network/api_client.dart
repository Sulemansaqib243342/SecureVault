import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'api_endpoints.dart';

class ApiClient {
  ApiClient._();
  static final ApiClient instance = ApiClient._();

  final FlutterSecureStorage _storage = const FlutterSecureStorage();
  late final Dio _dio;

  static const String _keyAccessToken = 'sv_jwt_access_token';
  static const String _keyRefreshToken = 'sv_jwt_refresh_token';
  static const String _keyBaseUrl = 'sv_api_base_url';

  bool _isRefreshing = false;
  bool _initialized = false;

  void initialize() {
    if (_initialized) return;
    _initialized = true;

    _dio = Dio(
      BaseOptions(
        baseUrl: ApiEndpoints.defaultBaseUrl,
        connectTimeout: const Duration(seconds: 10),
        receiveTimeout: const Duration(seconds: 10),
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
      ),
    );

    _dio.interceptors.add(
      InterceptorsWrapper(
        onRequest: (options, handler) async {
          final customUrl = await _storage.read(key: _keyBaseUrl);
          if (customUrl != null && customUrl.trim().isNotEmpty) {
            options.baseUrl = customUrl.trim();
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
          final token = await _storage.read(key: _keyAccessToken);
          if (token != null && token.isNotEmpty) {
            options.headers['Authorization'] = 'Bearer $token';
          }
          return handler.next(options);
        },
        onError: (DioException error, handler) async {
          // Debug-only physical phone fallback if 10.0.2.2 (emulator IP) fails:
          if (!kReleaseMode &&
              (error.type == DioExceptionType.connectionError ||
                  error.type == DioExceptionType.connectionTimeout) &&
              error.requestOptions.baseUrl.contains('10.0.2.2')) {
            const fallbackUrl = 'http://192.168.100.103:5050/api/v1';
            await _storage.write(key: _keyBaseUrl, value: fallbackUrl);
            _dio.options.baseUrl = fallbackUrl;
            error.requestOptions.baseUrl = fallbackUrl;

            try {
              final response = await _dio.request(
                error.requestOptions.path,
                data: error.requestOptions.data,
                queryParameters: error.requestOptions.queryParameters,
                options: Options(
                  method: error.requestOptions.method,
                  headers: error.requestOptions.headers,
                ),
              );
              return handler.resolve(response);
            } catch (_) {}
          }

          if (error.response?.statusCode == 401 && !_isRefreshing) {
            final refreshed = await _refreshToken();
            if (refreshed) {
              final token = await _storage.read(key: _keyAccessToken);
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
      final refreshToken = await _storage.read(key: _keyRefreshToken);
      if (refreshToken == null || refreshToken.isEmpty) {
        _isRefreshing = false;
        return false;
      }

      final customUrl = await _storage.read(key: _keyBaseUrl);
      final baseUrl = (customUrl != null && customUrl.trim().isNotEmpty)
          ? customUrl.trim()
          : ApiEndpoints.defaultBaseUrl;

      final res = await Dio().post(
        '$baseUrl${ApiEndpoints.refresh}',
        data: {'refreshToken': refreshToken},
        options: Options(headers: {'Content-Type': 'application/json'}),
      );

      if (res.statusCode == 200 && res.data['success'] == true) {
        await _storage.write(key: _keyAccessToken, value: res.data['accessToken']);
        await _storage.write(key: _keyRefreshToken, value: res.data['refreshToken']);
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
    await _storage.write(key: _keyAccessToken, value: accessToken);
    await _storage.write(key: _keyRefreshToken, value: refreshToken);
  }

  Future<void> clearTokens() async {
    await _storage.delete(key: _keyAccessToken);
    await _storage.delete(key: _keyRefreshToken);
  }

  Future<String?> getAccessToken() async => await _storage.read(key: _keyAccessToken);
  Future<String?> getRefreshToken() async => await _storage.read(key: _keyRefreshToken);

  Future<bool> hasValidSession() async {
    final token = await _storage.read(key: _keyAccessToken);
    return token != null && token.isNotEmpty;
  }

  Future<String> getBaseUrl() async {
    final customUrl = await _storage.read(key: _keyBaseUrl);
    return (customUrl != null && customUrl.trim().isNotEmpty)
        ? customUrl.trim()
        : ApiEndpoints.defaultBaseUrl;
  }

  Future<void> setBaseUrl(String url) async {
    final trimmed = url.trim();
    if (kReleaseMode && !trimmed.toLowerCase().startsWith('https://')) {
      throw ArgumentError('Release builds require an HTTPS backend URL.');
    }
    await _storage.write(key: _keyBaseUrl, value: trimmed);
    _dio.options.baseUrl = trimmed;
  }
}
