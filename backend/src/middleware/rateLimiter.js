const rateLimit = require('express-rate-limit');

// Strict limiter for authentication endpoints (prevent brute-force password guessing)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15, // Limit each IP to 15 login/register/refresh attempts per window
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many authentication attempts from this IP. Please try again after 15 minutes.',
  },
});

// WHY: Admin login is a high-value target; a tighter threshold (5 attempts / 15 min)
// slows down credential stuffing and brute-force attacks against SOC admin accounts.
const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many admin login attempts. Please try again after 15 minutes.',
  },
});

// WHY: Public threat telemetry submission must be throttled per IP to prevent
// database flooding / log poisoning attacks against the ThreatLog collection.
const threatReportLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many threat reports submitted from this IP. Please slow down.',
  },
});

// General limiter for sync and vault endpoints
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 200, // 200 requests per 15 minutes
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many requests. Please slow down.',
  },
});

// Tight limiter for Cloud Deep Scan (/api/v1/analyze) to protect external API quotas
const deepScanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many Deep Scan requests. Please try again after 15 minutes.',
  },
});

module.exports = { authLimiter, adminLoginLimiter, threatReportLimiter, deepScanLimiter, apiLimiter };
