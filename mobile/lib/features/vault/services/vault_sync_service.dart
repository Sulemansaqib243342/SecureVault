import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/api_endpoints.dart';
import '../../../core/storage/vault_database.dart';
import '../models/vault_item.dart';

class SyncResult {
  final bool success;
  final int itemsUploaded;
  final int itemsDownloaded;
  final String? error;

  SyncResult({
    required this.success,
    this.itemsUploaded = 0,
    this.itemsDownloaded = 0,
    this.error,
  });
}

class VaultSyncService {
  final VaultDatabase _db = VaultDatabase.instance;
  final ApiClient _apiClient = ApiClient.instance;
  final FlutterSecureStorage _storage = const FlutterSecureStorage();

  static const String _keyLastSyncTimestamp = 'sv_last_sync_timestamp';

  Future<int> getLastSyncTimestamp() async {
    final val = await _storage.read(key: _keyLastSyncTimestamp);
    return val != null ? int.tryParse(val) ?? 0 : 0;
  }

  Future<void> setLastSyncTimestamp(int timestamp) async {
    await _storage.write(key: _keyLastSyncTimestamp, value: timestamp.toString());
  }

  Future<SyncResult> sync() async {
    final hasSession = await _apiClient.hasValidSession();
    if (!hasSession) {
      return SyncResult(
        success: false,
        error: 'Please sign in to cloud sync in Settings.',
      );
    }

    try {
      final lastSyncTimestamp = await getLastSyncTimestamp();

      // 1. Fetch local unsynced items
      final unsyncedItems = await _db.getUnsyncedItems();

      final payloadChanges = unsyncedItems.map((item) => {
        'itemId': item.id,
        'title': item.title,
        'ciphertext': item.encryptedData,
        'iv': item.iv,
        'authTag': item.authTag,
        'itemType': _mapTypeToString(item.type),
        'version': item.version,
        'updatedAt': item.clientUpdatedAt,
        'isDeleted': item.isDeleted,
      }).toList();

      // 2. Call backend sync endpoint (LWW conflict resolution)
      final response = await _apiClient.client.post(
        ApiEndpoints.sync,
        data: {
          'lastSyncTimestamp': lastSyncTimestamp,
          'changes': payloadChanges,
        },
      );

      if (response.statusCode != 200 || response.data['success'] != true) {
        return SyncResult(
          success: false,
          error: response.data['error'] ?? 'Server rejected synchronization.',
        );
      }

      final data = response.data;
      final int newSyncTimestamp = data['syncTimestamp'];
      final List serverChanges = data['serverChanges'] ?? [];

      // Mark locally sent items as synced
      if (unsyncedItems.isNotEmpty) {
        await _db.markItemsSynced(unsyncedItems.map((e) => e.id).toList());
      }

      int downloaded = 0;

      // 3. Apply server changes to local database using Last-Write-Wins
      for (final sItem in serverChanges) {
        final itemId = sItem['itemId'] as String;
        final serverUpdatedAt = sItem['updatedAt'] as int;
        final isDeleted = sItem['isDeleted'] as bool;
        final existing = await _db.getItem(itemId);

        if (existing == null) {
          if (!isDeleted) {
            final newItem = VaultItem(
              id: itemId,
              title: sItem['title'] ?? 'Item',
              type: _mapStringToType(sItem['itemType'] as String?),
              encryptedData: sItem['ciphertext'],
              iv: sItem['iv'],
              authTag: sItem['authTag'],
              version: (sItem['version'] as num?)?.toInt() ?? 1,
              clientUpdatedAt: serverUpdatedAt,
              isDeleted: false,
              isSynced: true,
            );
            await _db.insertItem(newItem);
            downloaded++;
          }
        } else {
          // Compare timestamps (LWW): If server is newer, overwrite local copy
          if (serverUpdatedAt > existing.clientUpdatedAt) {
            if (isDeleted) {
              await _db.deleteItem(itemId);
            } else {
              final updatedItem = VaultItem(
                id: itemId,
                title: sItem['title'] ?? existing.title,
                type: _mapStringToType(sItem['itemType'] as String?),
                encryptedData: sItem['ciphertext'],
                iv: sItem['iv'],
                authTag: sItem['authTag'],
                version: (sItem['version'] as num?)?.toInt() ?? existing.version + 1,
                clientUpdatedAt: serverUpdatedAt,
                isDeleted: false,
                isSynced: true,
              );
              await _db.updateItem(updatedItem);
            }
            downloaded++;
          }
        }
      }

      await setLastSyncTimestamp(newSyncTimestamp);

      return SyncResult(
        success: true,
        itemsUploaded: payloadChanges.length,
        itemsDownloaded: downloaded,
      );
    } catch (e) {
      return SyncResult(
        success: false,
        error: e.toString(),
      );
    }
  }

  String _mapTypeToString(VaultItemType type) {
    switch (type) {
      case VaultItemType.creditCard:
        return 'card';
      case VaultItemType.secureNote:
        return 'note';
      case VaultItemType.login:
        return 'login';
    }
  }

  VaultItemType _mapStringToType(String? typeStr) {
    switch (typeStr) {
      case 'card':
        return VaultItemType.creditCard;
      case 'note':
        return VaultItemType.secureNote;
      case 'login':
      default:
        return VaultItemType.login;
    }
  }
}
