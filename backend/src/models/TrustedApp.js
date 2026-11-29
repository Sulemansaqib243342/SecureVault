const mongoose = require('mongoose');

const trustedAppSchema = new mongoose.Schema({
  packageName: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    index: true,
  },
  certSha256: {
    type: [String],
    default: [],
  },
  displayName: {
    type: String,
    required: true,
    trim: true,
  },
  category: {
    type: String,
    enum: ['banking', 'mobility', 'messaging', 'productivity', 'utility', 'other'],
    default: 'other',
  },
  addedAt: {
    type: Date,
    default: Date.now,
  },
});

module.exports = mongoose.model('TrustedApp', trustedAppSchema);
