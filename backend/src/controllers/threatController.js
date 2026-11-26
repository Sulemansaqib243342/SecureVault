const ThreatLog = require('../models/ThreatLog');

/**
 * Anonymized Threat Telemetry Reporting
 * POST /api/v1/threats/report
 */
exports.reportThreat = async (req, res, next) => {
  try {
    const { threatCategory, riskLevel, details, metadata } = req.body;

    if (!threatCategory || !riskLevel || !details) {
      return res.status(400).json({
        success: false,
        error: 'threatCategory, riskLevel, and details are required fields'
      });
    }

    const log = await ThreatLog.create({
      threatCategory,
      riskLevel,
      details,
      metadata: metadata || {}
    });

    res.status(201).json({
      success: true,
      message: 'Threat event logged successfully',
      threatId: log._id
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Public or authenticated threat query
 * GET /api/v1/threats
 */
exports.getRecentThreats = async (req, res, next) => {
  try {
    const limit = parseInt(req.query.limit) || 20;
    const threats = await ThreatLog.find()
      .sort({ reportedAt: -1 })
      .limit(limit);

    res.json({
      success: true,
      count: threats.length,
      data: threats
    });
  } catch (error) {
    next(error);
  }
};
