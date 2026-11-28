const { z } = require('zod');

const registerSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
  salt: z.string().min(16, 'Client master salt must be at least 16 characters'),
});

const loginSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(1, 'Password is required'),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1, 'Refresh token is required'),
});

const syncItemSchema = z.object({
  itemId: z.string().min(1, 'itemId is required'),
  ciphertext: z.string().min(1, 'ciphertext is required'),
  iv: z.string().min(1, 'iv is required'),
  authTag: z.string().min(1, 'authTag is required'),
  version: z.number().int().default(1),
  updatedAt: z.number().int().positive('updatedAt must be positive epoch ms'),
  isDeleted: z.boolean().default(false),
});

const syncSchema = z.object({
  lastSyncTimestamp: z.number().int().nonnegative().default(0),
  changes: z.array(syncItemSchema).default([]),
});

// WHY: Strict zod schema for public threat telemetry prevents arbitrary key injection,
// oversized payloads, and invalid categories/severities in ThreatLog.
const threatMetadataSchema = z
  .object({
    brand: z.string().max(64).optional(),
    tld: z.string().max(32).optional(),
    protocol: z.string().max(16).optional(),
    indicator: z.string().max(100).optional(),
    risk: z.string().max(64).optional(),
    security: z.string().max(32).optional(),
    category: z.string().max(64).optional(),
    count: z.string().max(16).optional(),
  })
  .strict()
  .optional()
  .default({});

const threatReportSchema = z.object({
  threatCategory: z.enum(['PHISHING_URL', 'MALICIOUS_SMS', 'RISKY_APP', 'WEAK_WIFI']),
  riskLevel: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
  details: z.string().trim().min(3, 'Details are required').max(500, 'Details must not exceed 500 characters'),
  metadata: threatMetadataSchema,
});

module.exports = {
  registerSchema,
  loginSchema,
  refreshSchema,
  syncSchema,
  threatReportSchema,
};
