const ThreatLog = require('../models/ThreatLog');
const { threatReportSchema } = require('../utils/validators');

/**
 * Anonymized Threat Telemetry Reporting
 * POST /api/v1/threats/report
 */
exports.reportThreat = async (req, res, next) => {
  try {
    const parseResult = threatReportSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: parseResult.error.errors[0].message,
      });
    }

    const { threatCategory, riskLevel, details, metadata } = parseResult.data;

    const log = await ThreatLog.create({
      threatCategory,
      riskLevel,
      details,
      metadata,
    });

    res.status(201).json({
      success: true,
      message: 'Threat event logged successfully',
      threatId: log._id,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Admin-only Threat Telemetry Feed
 * GET /api/v1/threats
 */
exports.getRecentThreats = async (req, res, next) => {
  try {
    const parsedLimit = parseInt(req.query.limit, 10);
    const limit = Number.isFinite(parsedLimit) && parsedLimit > 0 ? Math.min(parsedLimit, 100) : 20;
    const threats = await ThreatLog.find()
      .sort({ reportedAt: -1 })
      .limit(limit);

    res.json({
      success: true,
      count: threats.length,
      data: threats,
    });
  } catch (error) {
    next(error);
  }
};
