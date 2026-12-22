// ============================================
// AppProvider — Global app state manager
// WHY: Provider pattern gives us a single source of truth for
// app-wide state like onboarding status and authentication.
// GoRouter listens to this via refreshListenable to automatically
// redirect users to the right screen.
// ============================================

import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class AppProvider extends ChangeNotifier {
  // ── State Fields ──
  bool _isLoading = true;            // True while reading stored preferences
  bool _isOnboardingComplete = false; // Has the user seen the onboarding slides?
  bool _isAuthenticated = false;      // Has the user unlocked with master password?

  // ── Getters (read-only access from UI) ──
  bool get isLoading => _isLoading;
  bool get isOnboardingComplete => _isOnboardingComplete;
  bool get isAuthenticated => _isAuthenticated;

  // WHY flutter_secure_storage: It uses Android Keystore under the hood,
  // so even if someone roots the phone, they can't read our stored values.
  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );

  /// Called once at app startup to load saved state
  Future<void> initialize() async {
    try {
      // Check if the user has already completed onboarding
      final onboarded = await _storage.read(key: 'onboarding_complete');
      _isOnboardingComplete = onboarded == 'true';
    } catch (e) {
      // If secure storage fails (rare), default to showing onboarding
      _isOnboardingComplete = false;
      debugPrint('SecureStorage read error: $e');
    }

    _isLoading = false;
    notifyListeners(); // Tell GoRouter and UI to re-evaluate
  }

  /// Mark onboarding as complete so the user won't see it again
  Future<void> completeOnboarding() async {
    await _storage.write(key: 'onboarding_complete', value: 'true');
    _isOnboardingComplete = true;
    notifyListeners(); // GoRouter redirect will navigate to home
  }

  /// Set authentication status (Phase 3 will implement real auth)
  void setAuthenticated(bool value) {
    _isAuthenticated = value;
    notifyListeners();
  }

  /// Reset all state (useful for logout / testing)
  Future<void> reset() async {
    await _storage.deleteAll();
    _isOnboardingComplete = false;
    _isAuthenticated = false;
    notifyListeners();
  }
}
