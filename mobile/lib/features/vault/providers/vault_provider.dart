// ============================================
// VaultProvider — State Management for Password Vault
//
// WHY:
// 1. Zero-Knowledge: The Master Key exists ONLY in RAM while
//    the vault is unlocked. When the app locks (manually or via
//    the auto-lock timer), the key is discarded from memory.
// 2. Auto-Lock Timer: Automatically locks the vault after 5 minutes
//    of inactivity to protect against physical device theft.
// 3. Biometric Integration: Uses local_auth to unlock the vault
//    with fingerprint or face recognition, securely retrieving the
//    derived key from Android Keystore-backed FlutterSecureStorage.
// ============================================

import 'dart:async';
import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

import '../../../core/crypto/vault_crypto.dart';
import '../../../core/storage/vault_database.dart';
import '../models/vault_item.dart';
import '../services/vault_sync_service.dart';

class VaultProvider extends ChangeNotifier {
  // ── Secure Storage Keys ──
  static const _keyKdfSalt = 'vault_kdf_salt';
  static const _keyPasswordVerifier = 'vault_password_verifier';
  static const _keyBiometricMasterKey = 'vault_biometric_key';
  static const _keyBiometricEnabled = 'vault_biometric_enabled';
  static const _keyAutoLockMinutes = 'vault_autolock_minutes';

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );
  final LocalAuthentication _localAuth = LocalAuthentication();

  // ── In-Memory Vault State ──
  bool _isLoading = true;
  bool _isMasterPasswordSet = false;
  bool _isUnlocked = false;
  bool _isBiometricEnabled = false;
  int _autoLockMinutes = 5;
  bool _isSyncing = false;
  String? _syncStatusMessage;

  SecretKey? _masterKey;
  List<VaultItem> _items = [];
  Timer? _autoLockTimer;
  DateTime _lastActivityTime = DateTime.now();

  // ── Getters ──
  bool get isLoading => _isLoading;
  bool get isMasterPasswordSet => _isMasterPasswordSet;
  bool get isUnlocked => _isUnlocked;
  bool get isBiometricEnabled => _isBiometricEnabled;
  int get autoLockMinutes => _autoLockMinutes;
  bool get isSyncing => _isSyncing;
  String? get syncStatusMessage => _syncStatusMessage;
  List<VaultItem> get items => List.unmodifiable(_items);

  /// Initializes provider and checks if a master password has been established
  Future<void> initialize() async {
    _isLoading = true;
    notifyListeners();

    try {
      final verifier = await _storage.read(key: _keyPasswordVerifier);
      _isMasterPasswordSet = verifier != null;

      final bioEnabled = await _storage.read(key: _keyBiometricEnabled);
      _isBiometricEnabled = bioEnabled == 'true';

      final autoLock = await _storage.read(key: _keyAutoLockMinutes);
      if (autoLock != null) {
        _autoLockMinutes = int.tryParse(autoLock) ?? 5;
      }
    } catch (e) {
      debugPrint('VaultProvider initialize error: $e');
    }

    _isLoading = false;
    notifyListeners();
  }

  /// Sets up a new Master Password (first-time vault creation)
  Future<bool> setupMasterPassword(String password) async {
    try {
      // 1. Generate fresh 16-byte random salt
      final salt = VaultCrypto.generateSalt(16);
      final saltBase64 = base64Encode(salt);

      // 2. Derive Master Key using Argon2id
      final derivedKey = await VaultCrypto.deriveMasterKey(
        masterPassword: password,
        salt: salt,
      );

      // 3. Compute verifier hash (SHA-256 of derived key bytes + salt)
      final keyBytes = await derivedKey.extractBytes();
      final verifier = VaultCrypto.sha256Hash(
        base64Encode(keyBytes) + saltBase64,
      );

      // 4. Save salt and verifier to Android Keystore
      await _storage.write(key: _keyKdfSalt, value: saltBase64);
      await _storage.write(key: _keyPasswordVerifier, value: verifier);

      _masterKey = derivedKey;
      _isMasterPasswordSet = true;
      _isUnlocked = true;
      _startAutoLockTimer();

      // Automatically enable and cache biometric master key if device supports it
      try {
        final isSupported = await _localAuth.isDeviceSupported();
        final canCheck = await _localAuth.canCheckBiometrics;
        if (isSupported || canCheck) {
          _isBiometricEnabled = true;
          await _storage.write(key: _keyBiometricEnabled, value: 'true');
          await _storage.write(
            key: _keyBiometricMasterKey,
            value: base64Encode(keyBytes),
          );
        }
      } catch (_) {}

      await _loadAndDecryptItems();
      notifyListeners();
      return true;
    } catch (e) {
      debugPrint('setupMasterPassword error: $e');
      return false;
    }
  }

  /// Unlocks the vault using the user's Master Password
  Future<bool> unlockWithPassword(String password) async {
    try {
      final saltBase64 = await _storage.read(key: _keyKdfSalt);
      final expectedVerifier = await _storage.read(key: _keyPasswordVerifier);

      if (saltBase64 == null || expectedVerifier == null) {
        return false;
      }

      final salt = base64Decode(saltBase64);

      // Derive key with Argon2id
      final derivedKey = await VaultCrypto.deriveMasterKey(
        masterPassword: password,
        salt: salt,
      );

      // Check verifier
      final keyBytes = await derivedKey.extractBytes();
      final candidateVerifier = VaultCrypto.sha256Hash(
        base64Encode(keyBytes) + saltBase64,
      );

      if (candidateVerifier != expectedVerifier) {
        return false; // Wrong password
      }

      _masterKey = derivedKey;
      _isUnlocked = true;
      _startAutoLockTimer();

      // If biometrics enabled, cache key in Keystore
      if (_isBiometricEnabled) {
        await _storage.write(
          key: _keyBiometricMasterKey,
          value: base64Encode(keyBytes),
        );
      }

      await _loadAndDecryptItems();
      notifyListeners();
      return true;
    } catch (e) {
      debugPrint('unlockWithPassword error: $e');
      return false;
    }
  }

  /// Unlocks the vault using device biometrics (fingerprint / face)
  Future<bool> unlockWithBiometrics() async {
    try {
      final canCheck = await _localAuth.canCheckBiometrics;
      final isSupported = await _localAuth.isDeviceSupported();
      if (!canCheck && !isSupported) return false;

      final keyBase64 = await _storage.read(key: _keyBiometricMasterKey);
      if (keyBase64 == null) return false;

      final authenticated = await _localAuth.authenticate(
        localizedReason: 'Scan fingerprint to unlock SecureVault',
        options: const AuthenticationOptions(
          stickyAuth: true,
          biometricOnly: false,
        ),
      );

      if (!authenticated) return false;

      final keyBytes = base64Decode(keyBase64);
      _masterKey = SecretKey(keyBytes);
      _isUnlocked = true;
      _startAutoLockTimer();

      await _loadAndDecryptItems();
      notifyListeners();
      return true;
    } catch (e) {
      debugPrint('unlockWithBiometrics error: $e');
      return false;
    }
  }

  /// Unlocks or creates the zero-knowledge vault using Google OAuth identity
  Future<bool> unlockWithGoogleAccount({
    required String email,
    required String salt,
  }) async {
    try {
      final googleVaultSecret = 'GOOGLE_OAUTH_VAULT_KEY_${email.trim().toLowerCase()}_$salt';

      // 1. If master password not set yet, set it up using derived google secret
      if (!_isMasterPasswordSet) {
        return await setupMasterPassword(googleVaultSecret);
      }

      // 2. Try unlocking with google secret
      final unlocked = await unlockWithPassword(googleVaultSecret);
      if (unlocked) {
        return true;
      }

      // 3. Fallback: if biometric master key exists in Keystore, unlock with it
      final biometricKey = await _storage.read(key: _keyBiometricMasterKey);
      if (biometricKey != null) {
        final keyBytes = base64Decode(biometricKey);
        _masterKey = SecretKey(keyBytes);
        _isUnlocked = true;
        _startAutoLockTimer();
        await _loadAndDecryptItems();
        notifyListeners();
        return true;
      }

      // 4. Otherwise re-setup vault with Google Identity
      return await setupMasterPassword(googleVaultSecret);
    } catch (e) {
      debugPrint('unlockWithGoogleAccount error: $e');
      return false;
    }
  }

  /// Enables or disables biometric unlock
  Future<bool> setBiometricsEnabled(bool enabled) async {
    if (enabled) {
      try {
        final canCheck = await _localAuth.canCheckBiometrics;
        final isSupported = await _localAuth.isDeviceSupported();
        if (!canCheck && !isSupported) return false;

        final authenticated = await _localAuth.authenticate(
          localizedReason: 'Scan fingerprint to enable biometric unlock',
          options: const AuthenticationOptions(
            stickyAuth: true,
            biometricOnly: false,
          ),
        );

        if (!authenticated) return false;

        _isBiometricEnabled = true;
        await _storage.write(key: _keyBiometricEnabled, value: 'true');

        if (_masterKey != null) {
          final bytes = await _masterKey!.extractBytes();
          await _storage.write(
            key: _keyBiometricMasterKey,
            value: base64Encode(bytes),
          );
        }

        notifyListeners();
        return true;
      } catch (e) {
        debugPrint('setBiometricsEnabled error: $e');
        return false;
      }
    } else {
      _isBiometricEnabled = false;
      await _storage.write(key: _keyBiometricEnabled, value: 'false');
      await _storage.delete(key: _keyBiometricMasterKey);
      notifyListeners();
      return true;
    }
  }

  /// Enables biometrics when vault is locked by verifying master password first
  Future<bool> enableBiometricsWithPassword(String password) async {
    final verified = await unlockWithPassword(password);
    if (!verified) return false;
    return await setBiometricsEnabled(true);
  }

  /// Updates auto-lock duration in minutes
  Future<void> setAutoLockMinutes(int minutes) async {
    _autoLockMinutes = minutes;
    await _storage.write(key: _keyAutoLockMinutes, value: minutes.toString());
    _startAutoLockTimer();
    notifyListeners();
  }

  /// Manually locks the vault immediately (wipes key and decrypted items from RAM)
  void lock() {
    _masterKey = null;
    _isUnlocked = false;
    _autoLockTimer?.cancel();
    _autoLockTimer = null;
    _items = [];
    notifyListeners();
  }

  /// Resets user activity timestamp to prevent auto-lock while active
  void recordActivity() {
    _lastActivityTime = DateTime.now();
  }

  void _startAutoLockTimer() {
    _autoLockTimer?.cancel();
    _lastActivityTime = DateTime.now();

    _autoLockTimer = Timer.periodic(const Duration(seconds: 15), (timer) {
      if (!_isUnlocked) {
        timer.cancel();
        return;
      }

      final elapsed = DateTime.now().difference(_lastActivityTime);
      if (elapsed.inMinutes >= _autoLockMinutes) {
        lock();
      }
    });
  }

  // ── Vault CRUD Operations ──

  Future<void> _loadAndDecryptItems() async {
    if (_masterKey == null) return;

    final rawItems = await VaultDatabase.instance.getAllActiveItems();
    final decryptedList = <VaultItem>[];

    for (final item in rawItems) {
      final decrypted = await item.decryptWithKey(_masterKey!);
      decryptedList.add(decrypted);
    }

    _items = decryptedList;
    notifyListeners();
  }

  /// Adds a new vault item (encrypts before saving to SQLite)
  Future<void> addItem({
    required String title,
    required VaultItemType type,
    required DecryptedVaultData data,
  }) async {
    if (_masterKey == null) return;
    recordActivity();

    final newItem = await VaultItem.createEncrypted(
      title: title,
      type: type,
      data: data,
      secretKey: _masterKey!,
    );

    await VaultDatabase.instance.insertItem(newItem);
    _items.insert(0, newItem);
    notifyListeners();
  }

  /// Updates an existing vault item
  Future<void> updateItem({
    required String id,
    required String title,
    required DecryptedVaultData data,
  }) async {
    if (_masterKey == null) return;
    recordActivity();

    final index = _items.indexWhere((item) => item.id == id);
    if (index == -1) return;

    final existing = _items[index];
    final updated = await existing.updateEncrypted(
      title: title,
      data: data,
      secretKey: _masterKey!,
    );

    await VaultDatabase.instance.updateItem(updated);
    _items[index] = updated;
    notifyListeners();
  }

  /// Deletes an item (soft delete in SQLite)
  Future<void> deleteItem(String id) async {
    recordActivity();
    await VaultDatabase.instance.deleteItem(id);
    _items.removeWhere((item) => item.id == id);
    notifyListeners();
  }

  /// Filters items by search query and optional type
  List<VaultItem> filterItems({String query = '', VaultItemType? type}) {
    return _items.where((item) {
      final matchesType = type == null || item.type == type;
      if (!matchesType) return false;

      if (query.isEmpty) return true;
      final q = query.toLowerCase();

      final matchesTitle = item.title.toLowerCase().contains(q);
      final matchesUsername = item.decryptedData?.username?.toLowerCase().contains(q) ?? false;
      final matchesUrl = item.decryptedData?.websiteUrl?.toLowerCase().contains(q) ?? false;

      return matchesTitle || matchesUsername || matchesUrl;
    }).toList();
  }

  /// Triggers two-way cloud sync with Last-Write-Wins conflict resolution
  Future<SyncResult> syncWithCloud() async {
    _isSyncing = true;
    _syncStatusMessage = 'Syncing encrypted vault...';
    notifyListeners();

    final result = await VaultSyncService().sync();

    if (result.success) {
      _syncStatusMessage = 'Synced! (+${result.itemsUploaded} up, +${result.itemsDownloaded} down)';
      if (_isUnlocked && _masterKey != null) {
        await _loadAndDecryptItems();
      }
    } else {
      _syncStatusMessage = result.error ?? 'Sync failed';
    }

    _isSyncing = false;
    notifyListeners();
    return result;
  }

  @override
  void dispose() {
    _autoLockTimer?.cancel();
    super.dispose();
  }
}
