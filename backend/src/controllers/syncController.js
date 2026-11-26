const VaultItem = require('../models/VaultItem');
const { syncSchema } = require('../utils/validators');

/**
 * POST /api/v1/vault/sync
 * Two-way Delta Synchronization with Last-Write-Wins (LWW) Conflict Resolution
 */
const syncVault = async (req, res, next) => {
  try {
    const parseResult = syncSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: parseResult.error.errors[0].message,
      });
    }

    const { lastSyncTimestamp, changes } = parseResult.data;
    const userId = req.user.id;
    const syncTimestamp = Date.now();

    // Step 1: Process client-side local changes (LWW algorithm)
    for (const change of changes) {
      const existing = await VaultItem.findOne({ userId, itemId: change.itemId });

      if (!existing) {
        // New item created on client
        await VaultItem.create({
          userId,
          itemId: change.itemId,
          title: change.title || 'Item',
          ciphertext: change.ciphertext,
          iv: change.iv,
          authTag: change.authTag,
          itemType: change.itemType,
          version: change.version,
          updatedAt: change.updatedAt,
          isDeleted: change.isDeleted,
        });
      } else {
        // Item exists: Compare client timestamp vs server timestamp (LWW)
        if (change.updatedAt > existing.updatedAt) {
          // Client modification is newer -> Client wins
          existing.title = change.title || existing.title;
          existing.ciphertext = change.ciphertext;
          existing.iv = change.iv;
          existing.authTag = change.authTag;
          existing.itemType = change.itemType;
          existing.version = change.version;
          existing.updatedAt = change.updatedAt;
          existing.isDeleted = change.isDeleted;
          await existing.save();
        }
        // If server updatedAt >= client updatedAt, server wins -> ignore client change
      }
    }

    // Step 2: Fetch server items updated after client's lastSyncTimestamp
    const serverChanges = await VaultItem.find({
      userId,
      updatedAt: { $gt: lastSyncTimestamp },
    }).lean();

    res.status(200).json({
      success: true,
      syncTimestamp,
      serverChanges: serverChanges.map((item) => ({
        itemId: item.itemId,
        title: item.title || 'Item',
        ciphertext: item.ciphertext,
        iv: item.iv,
        authTag: item.authTag,
        itemType: item.itemType,
        version: item.version,
        updatedAt: item.updatedAt,
        isDeleted: item.isDeleted,
      })),
    });
  } catch (error) {
    next(error);
  }
};

module.exports = { syncVault };
