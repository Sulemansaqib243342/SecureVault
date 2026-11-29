// ============================================
// VaultItem & DecryptedVaultData Models
//
// WHY:
// 1. Zero-Metadata Leakage: Sensitive fields AND metadata (`title`, `itemType`)
//    are encrypted inside `encryptedData` (AES-256-GCM ciphertext). Neither
//    the local SQLite database nor MongoDB stores plaintext titles or item types.
//
// 2. DecryptedVaultData represents the plaintext record in RAM only
//    after successful decryption with the HKDF-derived Master Encryption Key.
// ============================================

import 'dart:convert';
import 'package:uuid/uuid.dart';
import '../../../core/crypto/vault_crypto.dart';

enum VaultItemType {
  login(1, 'Login'),
  creditCard(2, 'Payment Card'),
  secureNote(3, 'Secure Note');

  final int code;
  final String label;
  const VaultItemType(this.code, this.label);

  static VaultItemType fromCode(int code) {
    return VaultItemType.values.firstWhere(
      (e) => e.code == code,
      orElse: () => VaultItemType.login,
    );
  }
}

/// Decrypted plaintext payload that exists only in memory (RAM)
class DecryptedVaultData {
  // Encrypted metadata (never stored in plaintext on disk or server)
  final String? title;
  final VaultItemType? itemType;

  // Login fields
  final String? username;
  final String? password;
  final String? websiteUrl;

  // Credit Card fields
  final String? cardHolder;
  final String? cardNumber;
  final String? expiryDate;
  final String? cvv;

  // Secure Note fields
  final String? notes;

  const DecryptedVaultData({
    this.title,
    this.itemType,
    this.username,
    this.password,
    this.websiteUrl,
    this.cardHolder,
    this.cardNumber,
    this.expiryDate,
    this.cvv,
    this.notes,
  });

  DecryptedVaultData copyWith({
    String? title,
    VaultItemType? itemType,
  }) {
    return DecryptedVaultData(
      title: title ?? this.title,
      itemType: itemType ?? this.itemType,
      username: username,
      password: password,
      websiteUrl: websiteUrl,
      cardHolder: cardHolder,
      cardNumber: cardNumber,
      expiryDate: expiryDate,
      cvv: cvv,
      notes: notes,
    );
  }

  Map<String, dynamic> toMap() => {
    if (title != null) 'title': title,
    if (itemType != null) 'itemType': itemType!.code,
    if (username != null) 'username': username,
    if (password != null) 'password': password,
    if (websiteUrl != null) 'websiteUrl': websiteUrl,
    if (cardHolder != null) 'cardHolder': cardHolder,
    if (cardNumber != null) 'cardNumber': cardNumber,
    if (expiryDate != null) 'expiryDate': expiryDate,
    if (cvv != null) 'cvv': cvv,
    if (notes != null) 'notes': notes,
  };

  factory DecryptedVaultData.fromMap(Map<String, dynamic> map) => DecryptedVaultData(
    title: map['title'] as String?,
    itemType: map['itemType'] != null
        ? VaultItemType.fromCode((map['itemType'] as num).toInt())
        : null,
    username: map['username'] as String?,
    password: map['password'] as String?,
    websiteUrl: map['websiteUrl'] as String?,
    cardHolder: map['cardHolder'] as String?,
    cardNumber: map['cardNumber'] as String?,
    expiryDate: map['expiryDate'] as String?,
    cvv: map['cvv'] as String?,
    notes: map['notes'] as String?,
  );

  String toJson() => jsonEncode(toMap());
  factory DecryptedVaultData.fromJson(String jsonStr) =>
      DecryptedVaultData.fromMap(jsonDecode(jsonStr) as Map<String, dynamic>);
}

/// Vault item model as persisted in SQLite and synchronized with server.
/// On disk and on the wire, only `id`, ciphertext, IV, authTag, and sync metadata exist.
class VaultItem {
  final String id;                  // UUID v4
  final String title;               // In-memory decrypted title (never persisted in plaintext)
  final VaultItemType type;         // In-memory decrypted type (never persisted in plaintext)
  final String encryptedData;       // Base64 AES-256-GCM ciphertext of JSON (includes title + type)
  final String iv;                  // Base64 12-byte initialization vector
  final String authTag;             // Base64 16-byte GCM authentication tag
  final int version;                // Monotonically increasing sync counter
  final int clientUpdatedAt;        // Milliseconds UTC (for Last-Write-Wins conflict resolution)
  final bool isDeleted;             // Tombstone flag for synchronization
  final bool isSynced;              // Local dirty flag (0 = needs sync to server)

  // In-memory decrypted cache (nullable, only present when unlocked)
  final DecryptedVaultData? decryptedData;

  const VaultItem({
    required this.id,
    this.title = 'Encrypted Item',
    this.type = VaultItemType.login,
    required this.encryptedData,
    required this.iv,
    required this.authTag,
    this.version = 1,
    required this.clientUpdatedAt,
    this.isDeleted = false,
    this.isSynced = false,
    this.decryptedData,
  });

  /// Factory to create and encrypt a new item (including title & type) with the MEK
  static Future<VaultItem> createEncrypted({
    required String title,
    required VaultItemType type,
    required DecryptedVaultData data,
    required dynamic secretKey, // SecretKey from cryptography package
  }) async {
    const uuid = Uuid();
    final fullData = data.copyWith(title: title, itemType: type);
    final jsonPlaintext = fullData.toJson();

    final payload = await VaultCrypto.encrypt(
      plaintext: jsonPlaintext,
      secretKey: secretKey,
    );

    final now = DateTime.now().millisecondsSinceEpoch;

    return VaultItem(
      id: uuid.v4(),
      title: title,
      type: type,
      encryptedData: payload.ciphertext,
      iv: payload.iv,
      authTag: payload.authTag,
      version: 1,
      clientUpdatedAt: now,
      isDeleted: false,
      isSynced: false,
      decryptedData: fullData,
    );
  }

  /// Re-encrypts an existing item with updated data and increments version
  Future<VaultItem> updateEncrypted({
    required String title,
    required DecryptedVaultData data,
    required dynamic secretKey,
  }) async {
    final fullData = data.copyWith(title: title, itemType: type);
    final jsonPlaintext = fullData.toJson();
    final payload = await VaultCrypto.encrypt(
      plaintext: jsonPlaintext,
      secretKey: secretKey,
    );

    final now = DateTime.now().millisecondsSinceEpoch;

    return VaultItem(
      id: id,
      title: title,
      type: type,
      encryptedData: payload.ciphertext,
      iv: payload.iv,
      authTag: payload.authTag,
      version: version + 1,
      clientUpdatedAt: now,
      isDeleted: false,
      isSynced: false,
      decryptedData: fullData,
    );
  }

  /// Decrypts the encrypted payload and populates in-memory title, type, and decryptedData
  Future<VaultItem> decryptWithKey(dynamic secretKey) async {
    try {
      final decryptedJson = await VaultCrypto.decrypt(
        payload: EncryptedPayload(
          ciphertext: encryptedData,
          iv: iv,
          authTag: authTag,
        ),
        secretKey: secretKey,
      );

      final data = DecryptedVaultData.fromJson(decryptedJson);
      // Legacy v1->v2 DB items lost their plaintext title column; provide a clear
      // placeholder when title is absent inside encrypted JSON so the user can rename it.
      final resolvedTitle = (data.title != null && data.title!.trim().isNotEmpty)
          ? data.title!
          : (title == 'Encrypted Item' ? 'Legacy Item (Tap to Rename)' : title);
      return copyWith(
        title: resolvedTitle,
        type: data.itemType ?? type,
        decryptedData: data,
      );
    } catch (e) {
      // In case of integrity failure or wrong key
      return this;
    }
  }

  VaultItem copyWith({
    String? title,
    VaultItemType? type,
    String? encryptedData,
    String? iv,
    String? authTag,
    int? version,
    int? clientUpdatedAt,
    bool? isDeleted,
    bool? isSynced,
    DecryptedVaultData? decryptedData,
  }) {
    return VaultItem(
      id: id,
      title: title ?? this.title,
      type: type ?? this.type,
      encryptedData: encryptedData ?? this.encryptedData,
      iv: iv ?? this.iv,
      authTag: authTag ?? this.authTag,
      version: version ?? this.version,
      clientUpdatedAt: clientUpdatedAt ?? this.clientUpdatedAt,
      isDeleted: isDeleted ?? this.isDeleted,
      isSynced: isSynced ?? this.isSynced,
      decryptedData: decryptedData ?? this.decryptedData,
    );
  }

  /// Persists ONLY ciphertext and sync metadata to SQLite (zero plaintext metadata).
  Map<String, dynamic> toSqliteMap() => {
    'id': id,
    'encryptedData': encryptedData,
    'iv': iv,
    'authTag': authTag,
    'version': version,
    'clientUpdatedAt': clientUpdatedAt,
    'isDeleted': isDeleted ? 1 : 0,
    'isSynced': isSynced ? 1 : 0,
  };

  factory VaultItem.fromSqliteMap(Map<String, dynamic> map) => VaultItem(
    id: map['id'] as String,
    title: (map['title'] as String?) ?? 'Encrypted Item',
    type: map['type'] != null
        ? VaultItemType.fromCode(map['type'] as int)
        : VaultItemType.login,
    encryptedData: map['encryptedData'] as String,
    iv: map['iv'] as String,
    authTag: map['authTag'] as String,
    version: map['version'] as int,
    clientUpdatedAt: map['clientUpdatedAt'] as int,
    isDeleted: (map['isDeleted'] as int) == 1,
    isSynced: (map['isSynced'] as int) == 1,
  );
}
