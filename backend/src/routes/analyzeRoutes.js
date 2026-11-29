const express = require('express');
const { z } = require('zod');
const router = express.Router();
const { verifyToken } = require('../middleware/auth');
const { deepScanLimiter } = require('../middleware/rateLimiter');
const { performDeepScan } = require('../services/deepScanService');

const analyzeBodySchema = z.object({
  text: z.string().trim().min(1).max(1000, 'Message text must not exceed 1000 characters'),
  urls: z.array(z.string().url().max(300)).max(5).optional().default([]),
  clientRulesVerdict: z
    .enum(['dangerous', 'suspicious', 'low_risk', 'unknown'])
    .optional()
    .default('unknown'),
});

/**
 * POST /api/v1/analyze
 * Authenticated, rate-limited optional Cloud Deep Scan (Safe Browsing + RDAP +
 * SSRF-safe redirect expansion + delimited LLM classification).
 * Privacy: Message text is NEVER persisted to MongoDB or logged.
 */
router.post('/', verifyToken, deepScanLimiter, async (req, res, next) => {
  try {
    const parsed = analyzeBodySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        success: false,
        error: parsed.error.errors[0].message,
      });
    }

    const result = await performDeepScan(parsed.data);
    res.status(200).json({
      success: true,
      data: result,
    });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
