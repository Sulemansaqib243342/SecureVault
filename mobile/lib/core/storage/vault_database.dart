// ============================================
// VaultDatabase — Local SQLite Database Helper
//
// WHY:
// 1. Offline-First: The user can access and search credentials
//    without any network connectivity.
// 2. Zero-Metadata Persistence: Schema v2 stores ONLY ciphertext, IVs,
//    auth tags, and sync metadata. Plaintext titles, item types, and
//    credentials NEVER exist in SQLite columns.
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
      version: 2,
      onCreate: _createDB,
      onUpgrade: _upgradeDB,
    );
  }

  Future<void> _createDB(Database db, int version) async {
    await db.execute('''
      CREATE TABLE vault_items (
        id TEXT PRIMARY KEY,
        encryptedData TEXT NOT NULL,
        iv TEXT NOT NULL,
        authTag TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        clientUpdatedAt INTEGER NOT NULL,
        isDeleted INTEGER NOT NULL DEFAULT 0,
        isSynced INTEGER NOT NULL DEFAULT 0
      )
    ''');

    await db.execute(
      'CREATE INDEX idx_vault_active ON vault_items (isDeleted, clientUpdatedAt)',
    );
  }

  /// Migrates v1 databases (which had plaintext `title` and `type` columns)
  /// to v2 (zero plaintext metadata columns).
  Future<void> _upgradeDB(Database db, int oldVersion, int newVersion) async {
    if (oldVersion < 2) {
      await db.execute('''
        CREATE TABLE vault_items_v2 (
          id TEXT PRIMARY KEY,
          encryptedData TEXT NOT NULL,
          iv TEXT NOT NULL,
          authTag TEXT NOT NULL,
          version INTEGER NOT NULL DEFAULT 1,
          clientUpdatedAt INTEGER NOT NULL,
          isDeleted INTEGER NOT NULL DEFAULT 0,
          isSynced INTEGER NOT NULL DEFAULT 0
        )
      ''');

      await db.execute('''
        INSERT INTO vault_items_v2 (id, encryptedData, iv, authTag, version, clientUpdatedAt, isDeleted, isSynced)
        SELECT id, encryptedData, iv, authTag, version, clientUpdatedAt, isDeleted, isSynced
        FROM vault_items
      ''');

      await db.execute('DROP TABLE vault_items');
      await db.execute('ALTER TABLE vault_items_v2 RENAME TO vault_items');
      await db.execute(
        'CREATE INDEX idx_vault_active ON vault_items (isDeleted, clientUpdatedAt)',
      );
    }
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

  /// Atomically updates all migrated items inside a single SQLite transaction.
  /// WHY: Prevents partial migration or data loss if a failure occurs mid-batch.
  Future<void> replaceItemsInTransaction(List<VaultItem> items) async {
    if (items.isEmpty) return;
    final db = await instance.database;
    await db.transaction((txn) async {
      for (final item in items) {
        await txn.update(
          'vault_items',
          item.toSqliteMap(),
          where: 'id = ?',
          whereArgs: [item.id],
        );
      }
    });
  }

  /// Soft-deletes an item (sets tombstone flag isDeleted = 1)
  Future<void> deleteItem(String id) async {
    final db = await instance.database;
    final now = DateTime.now().millisecondsSinceEpoch;
    await db.update(
      'vault_items',
      {
        'isDeleted': 1,
        'isSynced': 0,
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

  /// Fetches all unsynced items for cloud sync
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
