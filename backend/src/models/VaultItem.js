const mongoose = require('mongoose');

const vaultItemSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    itemId: {
      type: String,
      required: true,
      index: true,
    },
    title: {
      type: String,
      default: 'Item',
    },
    // Zero-Knowledge Encrypted Payload (Server CANNOT decrypt this)
    ciphertext: {
      type: String,
      required: true,
    },
    iv: {
      type: String,
      required: true,
    },
    authTag: {
      type: String,
      required: true,
    },
    itemType: {
      type: String,
      enum: ['login', 'card', 'note', 'identity'],
      default: 'login',
    },
    version: {
      type: Number,
      default: 1,
    },
    // Client timestamp (epoch milliseconds) for Last-Write-Wins (LWW) conflict resolution
    updatedAt: {
      type: Number,
      required: true,
      index: true,
    },
    // Soft delete tombstone for syncing deletions across devices
    isDeleted: {
      type: Boolean,
      default: false,
      index: true,
    },
  },
  {
    timestamps: false, // We use client's explicit epoch milliseconds `updatedAt` for LWW
  }
);

// Ensure itemId is unique per user
vaultItemSchema.index({ userId: 1, itemId: 1 }, { unique: true });
// Fast query for delta sync
vaultItemSchema.index({ userId: 1, updatedAt: 1 });

module.exports = mongoose.model('VaultItem', vaultItemSchema);
