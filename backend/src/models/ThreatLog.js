const mongoose = require('mongoose');

/**
 * ThreatLog Schema — Anonymized Security Event Telemetry
 * WHY Anonymized: SecureVault strictly respects privacy.
 * Threat logs store attack patterns, malicious URLs, scam keywords,
 * and rogue Wi-Fi signatures WITHOUT user identity or credentials.
 */
const ThreatLogSchema = new mongoose.Schema({
  threatCategory: {
    type: String,
    enum: ['PHISHING_URL', 'MALICIOUS_SMS', 'RISKY_APP', 'WEAK_WIFI'],
    required: true,
    index: true
  },
  riskLevel: {
    type: String,
    enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
    required: true,
    index: true
  },
  details: {
    type: String,
    required: true,
    trim: true
  },
  metadata: {
    type: Map,
    of: String,
    default: {}
  },
  reportedAt: {
    type: Date,
    default: Date.now,
    index: true
  }
});

// Compound index for time-series aggregation by category
ThreatLogSchema.index({ threatCategory: 1, reportedAt: -1 });

module.exports = mongoose.model('ThreatLog', ThreatLogSchema);
