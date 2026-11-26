// ============================================
// VaultDatabase — Local SQLite Database Helper
//
// WHY:
// 1. Offline-First: The user can access and search credentials
//    without any network connectivity.
// 2. Security: The SQLite database stores only ciphertext, IVs,
//    and auth tags. Plaintext credentials are NEVER written to the database.
// 3. Tombstone Deletion: Deleted items are marked isDeleted=1 so the
//    deletion can be propagated to the backend server during sync.
// ============================================

import 'package:path/path.dart' as p;
import 'package:sqflite/sqflite.dart';
import '../../features/vault/models/vault_item.dart';

class VaultDatabase {
  static final VaultDatabase instance = VaultDatabase._init();
  static Database? _database;

  VaultDatabase._init();

  Future<Database> get database async {
    if (_database != null) return _database!;
    _database = await _initDB('securevault_local.db');
    return _database!;
  }

  Future<Database> _initDB(String filePath) async {
    final dbPath = await getDatabasesPath();
    final path = p.join(dbPath, filePath);

    return await openDatabase(
      path,
      version: 1,
      onCreate: _createDB,
    );
  }

  Future<void> _createDB(Database db, int version) async {
    await db.execute('''
      CREATE TABLE vault_items (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        type INTEGER NOT NULL,
        encryptedData TEXT NOT NULL,
        iv TEXT NOT NULL,
        authTag TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        clientUpdatedAt INTEGER NOT NULL,
        isDeleted INTEGER NOT NULL DEFAULT 0,
        isSynced INTEGER NOT NULL DEFAULT 0
      )
    ''');

    // Index for quick querying of active non-deleted items
    await db.execute(
      'CREATE INDEX idx_vault_active ON vault_items (isDeleted, type)',
    );
  }

  /// Inserts or replaces a vault item
  Future<void> insertItem(VaultItem item) async {
    final db = await instance.database;
    await db.insert(
      'vault_items',
      item.toSqliteMap(),
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  /// Updates an existing item
  Future<void> updateItem(VaultItem item) async {
    final db = await instance.database;
    await db.update(
      'vault_items',
      item.toSqliteMap(),
      where: 'id = ?',
      whereArgs: [item.id],
    );
  }

  /// Soft-deletes an item (sets tombstone flag isDeleted = 1)
  Future<void> deleteItem(String id) async {
    final db = await instance.database;
    final now = DateTime.now().millisecondsSinceEpoch;
    await db.update(
      'vault_items',
      {
        'isDeleted': 1,
        'isSynced': 0, // Needs sync to propagate deletion
        'clientUpdatedAt': now,
      },
      where: 'id = ?',
      whereArgs: [id],
    );
  }

  /// Hard-deletes an item permanently (used when server confirms deletion)
  Future<void> hardDeleteItem(String id) async {
    final db = await instance.database;
    await db.delete(
      'vault_items',
      where: 'id = ?',
      whereArgs: [id],
    );
  }

  /// Fetches a single item by ID
  Future<VaultItem?> getItem(String id) async {
    final db = await instance.database;
    final maps = await db.query(
      'vault_items',
      where: 'id = ?',
      whereArgs: [id],
      limit: 1,
    );
    if (maps.isNotEmpty) {
      return VaultItem.fromSqliteMap(maps.first);
    }
    return null;
  }

  /// Fetches all active (non-deleted) items from local storage
  Future<List<VaultItem>> getAllActiveItems() async {
    final db = await instance.database;
    final result = await db.query(
      'vault_items',
      where: 'isDeleted = 0',
      orderBy: 'clientUpdatedAt DESC',
    );
    return result.map((json) => VaultItem.fromSqliteMap(json)).toList();
  }

  /// Fetches all unsynced items (for sync with Node.js backend in Phase 4)
  Future<List<VaultItem>> getUnsyncedItems() async {
    final db = await instance.database;
    final result = await db.query(
      'vault_items',
      where: 'isSynced = 0',
    );
    return result.map((json) => VaultItem.fromSqliteMap(json)).toList();
  }

  /// Marks items as synced
  Future<void> markItemsSynced(List<String> itemIds) async {
    final db = await instance.database;
    final batch = db.batch();
    for (final id in itemIds) {
      batch.update(
        'vault_items',
        {'isSynced': 1},
        where: 'id = ?',
        whereArgs: [id],
      );
    }
    await batch.commit(noResult: true);
  }

  /// Total count of active items
  Future<int> getActiveCount() async {
    final db = await instance.database;
    final result = await db.rawQuery(
      'SELECT COUNT(*) as count FROM vault_items WHERE isDeleted = 0',
    );
    return Sqflite.firstIntValue(result) ?? 0;
  }

  /// Clears local database (e.g. on logout or master password reset)
  Future<void> clearAll() async {
    final db = await instance.database;
    await db.delete('vault_items');
  }
}
