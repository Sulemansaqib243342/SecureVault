// ============================================
// VaultProvider — State Management for Password Vault
//
// WHY:
// 1. Zero-Knowledge: The Master Encryption Key (HKDF-derived MEK) exists
//    ONLY in RAM while the vault is unlocked. When the app locks (manually,
//    on background, or via inactivity timer), the key is wiped from memory
//    and the clipboard is cleared.
// 2. Biometric Unlock (Opt-In, Device-Protected): Biometrics are NEVER
//    auto-enabled without consent. When enabled in Settings, the MEK is cached
//    in Android EncryptedSharedPreferences (device-protected) and gated by
//    local_auth BiometricPrompt (not per-operation CryptoObject-bound).
// ============================================

import 'dart:async';
import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

import '../../../core/crypto/vault_crypto.dart';
import '../../../core/network/api_client.dart';
import '../../../core/storage/vault_database.dart';
import '../models/vault_item.dart';
import '../services/vault_backup_service.dart';
import '../services/vault_sync_service.dart';

class VaultProvider extends ChangeNotifier {
  // ── Secure Storage Keys ──
  static const _keyKdfSalt = 'vault_kdf_salt';
  static const _keyPasswordVerifier = 'vault_password_verifier';
  static const _keyBiometricMasterKey = 'vault_biometric_key';
  static const _keyBiometricEnabled = 'vault_biometric_enabled';
  static const _keyAutoLockMinutes = 'vault_autolock_minutes';

  final FlutterSecureStorage _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      resetOnError: true,
    ),
  );
  final LocalAuthentication _localAuth = LocalAuthentication();

  // ── In-Memory Vault State ──
  bool _isLoading = true;
  bool _isMasterPasswordSet = false;
  bool _isUnlocked = false;
  bool _isBiometricEnabled = false;
  int _autoLockMinutes = 5; // 0 = immediately on background, 1 = 1 min, 5 = 5 min
  bool _isSyncing = false;
  String? _syncStatusMessage;

  SecretKey? _masterKey;
  List<VaultItem> _items = [];
  Timer? _autoLockTimer;
  DateTime _lastActivityTime = DateTime.now();
  DateTime? _backgroundedAt;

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

  /// Pure migration helper: decrypts all legacy items with [oldKey] and re-encrypts
  /// them with [newKey] while preserving their original [VaultItem.id].
  /// Returns `null` if ANY item fails to decrypt so the caller can abort safely.
  static Future<List<VaultItem>?> migrateLegacyItems({
    required List<VaultItem> items,
    required SecretKey oldKey,
    required SecretKey newKey,
  }) async {
    final migrated = <VaultItem>[];
    for (final item in items) {
      final decrypted = await item.decryptWithKey(oldKey);
      if (decrypted.decryptedData == null) {
        return null;
      }
      final reEncrypted = await item.updateEncrypted(
        title: decrypted.title,
        data: decrypted.decryptedData!,
        secretKey: newKey,
      );
      migrated.add(reEncrypted);
    }
    return migrated;
  }

  /// Sets up a new Master Password (first-time vault creation).
  /// WHY: Biometrics are NOT auto-enabled here; users opt in explicitly in Settings.
  Future<bool> setupMasterPassword(String password) async {
    try {
      final salt = VaultCrypto.generateSalt(16);
      final saltBase64 = base64Encode(salt);

      final argon2Key = await VaultCrypto.deriveMasterKey(
        masterPassword: password,
        salt: salt,
      );

      // HKDF-SHA256 key separation: distinct MEK and Verifier Key
      final subkeys = await VaultCrypto.deriveSubkeys(
        argon2Output: argon2Key,
        salt: salt,
      );
      final verifier = await VaultCrypto.computeVerifier(
        verifierKey: subkeys.verifierKey,
        salt: salt,
      );

      await _storage.write(key: _keyKdfSalt, value: saltBase64);
      await _storage.write(key: _keyPasswordVerifier, value: verifier);

      _masterKey = subkeys.encryptionKey;
      _isMasterPasswordSet = true;
      _isUnlocked = true;
      _startAutoLockTimer();

      await _loadAndDecryptItems();
      notifyListeners();
      return true;
    } catch (e) {
      debugPrint('setupMasterPassword error: $e');
      return false;
    }
  }

  /// Unlocks the vault using the user's Master Password (supports one-time migration
  /// from legacy non-HKDF verifiers to HKDF-SHA256 separated keys).
  Future<bool> unlockWithPassword(String password) async {
    try {
      final saltBase64 = await _storage.read(key: _keyKdfSalt);
      final expectedVerifier = await _storage.read(key: _keyPasswordVerifier);

      if (saltBase64 == null || expectedVerifier == null) {
        return false;
      }

      final salt = base64Decode(saltBase64);
      final argon2Key = await VaultCrypto.deriveMasterKey(
        masterPassword: password,
        salt: salt,
      );
      final subkeys = await VaultCrypto.deriveSubkeys(
        argon2Output: argon2Key,
        salt: salt,
      );

      SecretKey activeKey;

      if (expectedVerifier.startsWith(VaultCrypto.verifierV2Prefix)) {
        final candidateVerifier = await VaultCrypto.computeVerifier(
          verifierKey: subkeys.verifierKey,
          salt: salt,
        );
        if (candidateVerifier != expectedVerifier) {
          return false; // Wrong password
        }
        activeKey = subkeys.encryptionKey;
      } else {
        // One-time migration from legacy v1 verifier (raw Argon2 key) to HKDF v2
        final legacyBytes = await argon2Key.extractBytes();
        final legacyVerifier = VaultCrypto.sha256Hash(
          base64Encode(legacyBytes) + saltBase64,
        );
        if (legacyVerifier != expectedVerifier) {
          return false; // Wrong password
        }

        // Re-encrypt existing items under the new HKDF-derived MEK (preserving IDs!)
        final existingItems = await VaultDatabase.instance.getAllActiveItems();
        final migratedItems = await migrateLegacyItems(
          items: existingItems,
          oldKey: argon2Key,
          newKey: subkeys.encryptionKey,
        );
        if (migratedItems == null) {
          // Abort migration if any item failed to decrypt; keep legacy verifier intact
          return false;
        }

        await VaultDatabase.instance.replaceItemsInTransaction(migratedItems);

        final newVerifier = await VaultCrypto.computeVerifier(
          verifierKey: subkeys.verifierKey,
          salt: salt,
        );
        await _storage.write(key: _keyPasswordVerifier, value: newVerifier);
        activeKey = subkeys.encryptionKey;
      }

      _masterKey = activeKey;
      _isUnlocked = true;
      _startAutoLockTimer();

      if (_isBiometricEnabled) {
        final keyBytes = await activeKey.extractBytes();
        await _storage.write(
          key: _keyBiometricMasterKey,
          value: base64Encode(keyBytes),
        );
      }

      await _loadAndDecryptItems();
      notifyListeners();
      unawaited(_triggerAutoSync());
      return true;
    } catch (e) {
      debugPrint('unlockWithPassword error: $e');
      return false;
    }
  }

  /// Unlocks the vault using device biometrics (fingerprint / face).
  /// Note: The cached key is device-protected in EncryptedSharedPreferences and
  /// gated by local_auth UI authentication (not per-operation CryptoObject-bound).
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
      unawaited(_triggerAutoSync());
      return true;
    } catch (e) {
      debugPrint('unlockWithBiometrics error: $e');
      return false;
    }
  }

  /// Enables or disables biometric unlock (opt-in from Settings)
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

  /// Updates auto-lock duration in minutes (0 = immediately on background)
  Future<void> setAutoLockMinutes(int minutes) async {
    _autoLockMinutes = minutes;
    await _storage.write(key: _keyAutoLockMinutes, value: minutes.toString());
    _startAutoLockTimer();
    notifyListeners();
  }

  /// Called by WidgetsBindingObserver when app moves to background
  void onAppPaused() {
    if (!_isUnlocked) return;
    _backgroundedAt = DateTime.now();
    if (_autoLockMinutes == 0) {
      lock();
    }
  }

  /// Called by WidgetsBindingObserver when app returns to foreground
  void onAppResumed() {
    if (!_isUnlocked || _backgroundedAt == null) {
      _backgroundedAt = null;
      return;
    }
    final elapsed = DateTime.now().difference(_backgroundedAt!);
    _backgroundedAt = null;
    if (elapsed.inMinutes >= _autoLockMinutes) {
      lock();
    }
  }

  /// Manually locks the vault immediately (wipes key, decrypted items, and clipboard)
  void lock() {
    _masterKey = null;
    _isUnlocked = false;
    _autoLockTimer?.cancel();
    _autoLockTimer = null;
    _backgroundedAt = null;
    _items = [];
    // WHY: Clear clipboard on lock so copied passwords/cards are not left exposed.
    try {
      Clipboard.setData(const ClipboardData(text: ''));
    } catch (_) {}
    notifyListeners();
  }

  /// Resets user activity timestamp to prevent auto-lock while active
  void recordActivity() {
    _lastActivityTime = DateTime.now();
  }

  void _startAutoLockTimer() {
    _autoLockTimer?.cancel();
    _lastActivityTime = DateTime.now();
    if (_autoLockMinutes <= 0) return;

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
    unawaited(_triggerAutoSync());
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
    unawaited(_triggerAutoSync());
  }

  /// Deletes an item (soft delete in SQLite)
  Future<void> deleteItem(String id) async {
    recordActivity();
    await VaultDatabase.instance.deleteItem(id);
    _items.removeWhere((item) => item.id == id);
    notifyListeners();
    unawaited(_triggerAutoSync());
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

  /// Silently syncs in the background when authenticated (zero manual button needed).
  Future<void> _triggerAutoSync() async {
    try {
      if (_isSyncing) return;
      final hasSession = await ApiClient.instance.hasValidSession();
      if (!hasSession) return;
      await syncWithCloud();
    } catch (_) {}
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

  /// Atomically re-keys the entire vault with a new Master Password.
  /// WHY: Generates a fresh Argon2id salt, derives new HKDF subkeys, re-encrypts
  /// all items in a single SQLite transaction, updates the verifier, and marks
  /// items unsynced so cloud copies are updated on next sync.
  Future<bool> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
  }) async {
    if (!_isUnlocked || _masterKey == null || newPassword.length < 8) {
      return false;
    }

    try {
      final oldSaltB64 = await _storage.read(key: _keyKdfSalt);
      final expectedVerifier = await _storage.read(key: _keyPasswordVerifier);
      if (oldSaltB64 == null || expectedVerifier == null) return false;

      final oldSalt = base64Decode(oldSaltB64);
      final oldArgon2 = await VaultCrypto.deriveMasterKey(
        masterPassword: currentPassword,
        salt: oldSalt,
      );
      final oldSubkeys = await VaultCrypto.deriveSubkeys(
        argon2Output: oldArgon2,
        salt: oldSalt,
      );

      final candidateVerifier = await VaultCrypto.computeVerifier(
        verifierKey: oldSubkeys.verifierKey,
        salt: oldSalt,
      );
      if (candidateVerifier != expectedVerifier) {
        return false; // Wrong current password
      }

      // Derive fresh salt + new HKDF subkeys
      final newSalt = VaultCrypto.generateSalt(16);
      final newSaltB64 = base64Encode(newSalt);
      final newArgon2 = await VaultCrypto.deriveMasterKey(
        masterPassword: newPassword,
        salt: newSalt,
      );
      final newSubkeys = await VaultCrypto.deriveSubkeys(
        argon2Output: newArgon2,
        salt: newSalt,
      );
      final newVerifier = await VaultCrypto.computeVerifier(
        verifierKey: newSubkeys.verifierKey,
        salt: newSalt,
      );

      final existingItems = await VaultDatabase.instance.getAllActiveItems();
      final reEncrypted = await migrateLegacyItems(
        items: existingItems,
        oldKey: oldSubkeys.encryptionKey,
        newKey: newSubkeys.encryptionKey,
      );
      if (reEncrypted == null) {
        return false; // Abort cleanly if any item fails to decrypt
      }

      await VaultDatabase.instance.replaceItemsInTransaction(reEncrypted);
      await _storage.write(key: _keyKdfSalt, value: newSaltB64);
      await _storage.write(key: _keyPasswordVerifier, value: newVerifier);
      _masterKey = newSubkeys.encryptionKey;

      if (_isBiometricEnabled) {
        final keyBytes = await newSubkeys.encryptionKey.extractBytes();
        await _storage.write(
          key: _keyBiometricMasterKey,
          value: base64Encode(keyBytes),
        );
      }

      await _loadAndDecryptItems();
      notifyListeners();
      return true;
    } catch (e) {
      debugPrint('changeMasterPassword error: $e');
      return false;
    }
  }

  /// Exports all decrypted vault items as a password-protected AES-256-GCM + Argon2id backup.
  Future<String> exportEncryptedBackup(String backupPassword) async {
    if (!_isUnlocked || _masterKey == null) {
      throw StateError('Vault must be unlocked before exporting.');
    }
    return VaultBackupService.exportBackup(
      items: _items,
      backupPassword: backupPassword,
    );
  }

  /// Verifies integrity, decrypts a password-protected backup, and imports items
  /// encrypted under the active vault MEK.
  Future<int> importEncryptedBackup({
    required String backupJson,
    required String backupPassword,
  }) async {
    if (!_isUnlocked || _masterKey == null) {
      throw StateError('Vault must be unlocked before importing.');
    }
    final entries = await VaultBackupService.decryptBackup(
      backupJson: backupJson,
      backupPassword: backupPassword,
    );

    var count = 0;
    for (final entry in entries) {
      final item = await VaultItem.createEncrypted(
        title: entry.title,
        type: entry.itemType,
        data: entry.data,
        secretKey: _masterKey!,
      );
      await VaultDatabase.instance.insertItem(item);
      count++;
    }
    await _loadAndDecryptItems();
    notifyListeners();
    return count;
  }

  @override
  void dispose() {
    _autoLockTimer?.cancel();
    super.dispose();
  }
}
