const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    passwordHash: {
      type: String,
      required: [true, 'Password hash is required'],
    },
    // Salt used by client-side Argon2id to derive master encryption key
    salt: {
      type: String,
      required: [true, 'Client master salt is required'],
    },
    refreshTokens: {
      type: [String],
      default: [],
    },
    recoveryKey: {
      type: String,
      default: () => 'REC-' + Math.random().toString(36).substring(2, 8).toUpperCase() + '-' + Math.random().toString(36).substring(2, 8).toUpperCase(),
    },
    accountStatus: {
      type: String,
      enum: ['ACTIVE', 'RECOVERY_REQUESTED', 'SUSPENDED'],
      default: 'ACTIVE',
    },
    devices: [
      {
        deviceId: { type: String, default: 'dev-primary' },
        deviceName: { type: String, default: "Suleman's Android Device" },
        osVersion: { type: String, default: 'Android 14 (API 34)' },
        ipAddress: { type: String, default: '192.168.100.103' },
        lastSync: { type: Date, default: Date.now },
      },
    ],
  },
  {
    timestamps: true,
  }
);

module.exports = mongoose.model('User', userSchema);
