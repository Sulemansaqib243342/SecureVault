const crypto = require('crypto');
const { z } = require('zod');
const TrustedApp = require('../models/TrustedApp');

const trustedAppInputSchema = z.object({
  packageName: z.string().trim().min(3).max(128),
  certSha256: z
    .array(z.string().trim().regex(/^[a-fA-F0-9]{64}$/, 'Each certSha256 must be a 64-char hex SHA-256 digest'))
    .min(1, 'At least one signing certificate SHA-256 fingerprint is required'),
  displayName: z.string().trim().min(1).max(80),
  category: z.enum(['banking', 'mobility', 'messaging', 'productivity', 'utility', 'other']).default('other'),
});

/**
 * Public read-only TrustedApp registry with ETag caching.
 * GET /api/v1/trusted-apps
 */
exports.getTrustedApps = async (req, res, next) => {
  try {
    const apps = await TrustedApp.find()
      .select('packageName certSha256 displayName category addedAt -_id')
      .sort({ packageName: 1 })
      .lean();

    const body = JSON.stringify({ success: true, data: apps });
    const etag = `"${crypto.createHash('sha256').update(body).digest('hex')}"`;

    res.setHeader('ETag', etag);
    res.setHeader('Cache-Control', 'public, max-age=3600');

    if (req.headers['if-none-match'] === etag) {
      return res.status(304).end();
    }

    res.status(200).type('application/json').send(body);
  } catch (error) {
    next(error);
  }
};

/**
 * Admin-only upsert TrustedApp entry
 * POST /api/v1/admin/trusted-apps
 */
exports.upsertTrustedApp = async (req, res, next) => {
  try {
    const parsed = trustedAppInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        success: false,
        error: parsed.error.errors[0].message,
      });
    }

    const { packageName, certSha256, displayName, category } = parsed.data;
    const normalizedCerts = certSha256.map((c) => c.toLowerCase());

    const doc = await TrustedApp.findOneAndUpdate(
      { packageName },
      { packageName, certSha256: normalizedCerts, displayName, category },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    res.status(201).json({ success: true, data: doc });
  } catch (error) {
    next(error);
  }
};

/**
 * Admin-only delete TrustedApp entry
 * DELETE /api/v1/admin/trusted-apps/:packageName
 */
exports.deleteTrustedApp = async (req, res, next) => {
  try {
    const { packageName } = req.params;
    const deleted = await TrustedApp.findOneAndDelete({ packageName });
    if (!deleted) {
      return res.status(404).json({ success: false, error: 'Trusted app entry not found' });
    }
    res.json({ success: true, message: `Removed ${packageName} from trusted registry` });
  } catch (error) {
    next(error);
  }
};
