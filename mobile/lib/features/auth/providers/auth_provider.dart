import 'dart:convert';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:google_sign_in/google_sign_in.dart';
import '../../../core/crypto/vault_crypto.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';

class AuthProvider extends ChangeNotifier {
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );
  final ApiClient _apiClient = ApiClient.instance;

  static const String _keyUserEmail = 'sv_user_email';
  static const String _keyUserSalt = 'sv_user_salt';
  static const String _googleWebClientId = String.fromEnvironment('GOOGLE_CLIENT_ID');

  bool _isLoggedIn = false;
  bool _isLoading = false;
  String? _userEmail;
  String? _userSalt;
  String? _errorMessage;

  bool get isLoggedIn => _isLoggedIn;
  bool get isLoading => _isLoading;
  String? get userEmail => _userEmail;
  String? get userSalt => _userSalt;
  String? get errorMessage => _errorMessage;

  Future<void> initialize() async {
    _apiClient.initialize();
    _isLoggedIn = await _apiClient.hasValidSession();
    try {
      _userEmail = await _storage.read(key: _keyUserEmail);
      _userSalt = await _storage.read(key: _keyUserSalt);
    } catch (_) {
      _userEmail = null;
      _userSalt = null;
    }
    notifyListeners();
  }

  Future<bool> register({
    required String email,
    required String password,
    required String salt,
  }) async {
    _isLoading = true;
    _errorMessage = null;
    notifyListeners();

    try {
      final res = await _apiClient.client.post(
        ApiEndpoints.register,
        data: {
          'email': email.trim().toLowerCase(),
          'password': password,
          'salt': salt,
        },
      );

      if (res.statusCode == 201 && res.data['success'] == true) {
        final data = res.data;
        await _apiClient.saveTokens(
          accessToken: data['accessToken'],
          refreshToken: data['refreshToken'],
        );
        _userEmail = email.trim().toLowerCase();
        _userSalt = salt;
        await _storage.write(key: _keyUserEmail, value: _userEmail);
        await _storage.write(key: _keyUserSalt, value: _userSalt);
        _isLoggedIn = true;
        _isLoading = false;
        notifyListeners();
        return true;
      } else {
        _errorMessage = res.data['error'] ?? 'Registration failed';
      }
    } catch (e) {
      _errorMessage = _parseError(e);
    }

    _isLoading = false;
    notifyListeners();
    return false;
  }

  Future<bool> login({
    required String email,
    required String password,
  }) async {
    _isLoading = true;
    _errorMessage = null;
    notifyListeners();

    try {
      final res = await _apiClient.client.post(
        ApiEndpoints.login,
        data: {
          'email': email.trim().toLowerCase(),
          'password': password,
        },
      );

      if (res.statusCode == 200 && res.data['success'] == true) {
        final data = res.data;
        await _apiClient.saveTokens(
          accessToken: data['accessToken'],
          refreshToken: data['refreshToken'],
        );
        _userEmail = data['user']['email'];
        _userSalt = data['user']['salt'];
        await _storage.write(key: _keyUserEmail, value: _userEmail);
        await _storage.write(key: _keyUserSalt, value: _userSalt);
        _isLoggedIn = true;
        _isLoading = false;
        notifyListeners();
        return true;
      } else {
        _errorMessage = res.data['error'] ?? 'Login failed';
      }
    } catch (e) {
      _errorMessage = _parseError(e);
    }

    _isLoading = false;
    notifyListeners();
    return false;
  }

  /// Authenticates using native Google Sign-In and verifies the Google ID token
  /// on the backend. Never trusts client-submitted emails or offline fallbacks.
  Future<bool> loginWithGoogle() async {
    _isLoading = true;
    _errorMessage = null;
    notifyListeners();

    try {
      final googleSignIn = GoogleSignIn(
        scopes: const ['email', 'profile'],
        serverClientId: _googleWebClientId.isNotEmpty ? _googleWebClientId : null,
      );

      final googleUser = await googleSignIn.signIn();
      if (googleUser == null) {
        _errorMessage = 'Google sign-in was cancelled.';
        _isLoading = false;
        notifyListeners();
        return false;
      }

      final googleAuth = await googleUser.authentication;
      final idToken = googleAuth.idToken;
      if (idToken == null || idToken.isEmpty) {
        _errorMessage = 'Could not obtain a Google ID token. Ensure GOOGLE_CLIENT_ID is configured.';
        _isLoading = false;
        notifyListeners();
        return false;
      }

      final saltBytes = VaultCrypto.generateSalt(16);
      final saltHex = base64UrlEncode(saltBytes);

      final res = await _apiClient.client.post(
        ApiEndpoints.googleAuth,
        data: {
          'idToken': idToken,
          'salt': saltHex,
        },
      );

      if ((res.statusCode == 200 || res.statusCode == 201) && res.data['success'] == true) {
        final data = res.data;
        await _apiClient.saveTokens(
          accessToken: data['accessToken'],
          refreshToken: data['refreshToken'],
        );
        _userEmail = data['user']['email'];
        _userSalt = data['user']['salt'];
        await _storage.write(key: _keyUserEmail, value: _userEmail);
        await _storage.write(key: _keyUserSalt, value: _userSalt);
        _isLoggedIn = true;
        _isLoading = false;
        notifyListeners();
        return true;
      } else {
        _errorMessage = res.data['error'] ?? 'Google authentication failed';
      }
    } catch (e) {
      // WHY: Never silently log a user in on exception; fail closed and report error.
      _errorMessage = _parseError(e);
    }

    _isLoading = false;
    notifyListeners();
    return false;
  }

  Future<void> logout() async {
    try {
      final refToken = await _apiClient.getRefreshToken();
      if (refToken != null) {
        await _apiClient.client.post(
          ApiEndpoints.logout,
          data: {'refreshToken': refToken},
        );
      }
    } catch (_) {}

    await _apiClient.clearTokens();
    await _storage.delete(key: _keyUserEmail);
    await _storage.delete(key: _keyUserSalt);
    _isLoggedIn = false;
    _userEmail = null;
    _userSalt = null;
    notifyListeners();
  }

  String _parseError(dynamic e) {
    if (e is DioException) {
      if (e.response?.data is Map && e.response?.data['error'] != null) {
        return e.response?.data['error'].toString() ?? 'Server error';
      }
      if (e.type == DioExceptionType.connectionTimeout ||
          e.type == DioExceptionType.sendTimeout ||
          e.type == DioExceptionType.receiveTimeout) {
        return 'Server took too long to respond. Please check your internet and try again.';
      }
      if (e.type == DioExceptionType.connectionError) {
        return 'Cannot reach the server. Please check your internet connection.';
      }
      if (e.type == DioExceptionType.badCertificate) {
        return 'Secure connection (HTTPS) failed: ${e.error ?? 'certificate error'}';
      }
      if (e.response?.statusCode != null) {
        return 'Server error (HTTP ${e.response!.statusCode}). Please try again.';
      }
      final detail = e.message ?? e.error?.toString() ?? e.type.name;
      return 'Network error: $detail';
    }
    return 'Authentication failed: $e';
  }
}
