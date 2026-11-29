require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const connectDB = require('./config/db');
const errorHandler = require('./middleware/errorHandler');

const authRoutes = require('./routes/authRoutes');
const vaultRoutes = require('./routes/vaultRoutes');
const threatRoutes = require('./routes/threatRoutes');
const adminRoutes = require('./routes/adminRoutes');
const trustedAppRoutes = require('./routes/trustedAppRoutes');
const analyzeRoutes = require('./routes/analyzeRoutes');

/**
 * Validate critical security environment variables at startup.
 * WHY: Fail closed if secrets or admin credentials are missing or weak,
 * preventing the API from running with insecure defaults.
 */
function validateSecurityEnv() {
  const accessSecret = process.env.JWT_ACCESS_SECRET;
  const refreshSecret = process.env.JWT_REFRESH_SECRET;
  const adminSecret = process.env.JWT_ADMIN_SECRET;
  const adminEmail = process.env.ADMIN_EMAIL;
  const adminPasswordHash = process.env.ADMIN_PASSWORD_HASH;

  const errors = [];

  if (!accessSecret || accessSecret.length < 32) {
    errors.push('JWT_ACCESS_SECRET must be set and at least 32 characters long.');
  }
  if (!refreshSecret || refreshSecret.length < 32) {
    errors.push('JWT_REFRESH_SECRET must be set and at least 32 characters long.');
  }
  if (!adminSecret || adminSecret.length < 32) {
    errors.push('JWT_ADMIN_SECRET must be set and at least 32 characters long.');
  }
  if (accessSecret && refreshSecret && accessSecret === refreshSecret) {
    errors.push('JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be different.');
  }
  if (adminSecret && (adminSecret === accessSecret || adminSecret === refreshSecret)) {
    errors.push('JWT_ADMIN_SECRET must be distinct from JWT_ACCESS_SECRET and JWT_REFRESH_SECRET.');
  }
  if (!adminEmail || !adminEmail.trim()) {
    errors.push('ADMIN_EMAIL must be set in .env.');
  }
  if (!adminPasswordHash || !adminPasswordHash.startsWith('$2')) {
    errors.push('ADMIN_PASSWORD_HASH must be set to a valid bcrypt hash in .env (use scripts/hash-admin-password.js).');
  }

  if (errors.length > 0) {
    console.error('❌ FATAL: Server security configuration check failed:');
    errors.forEach((err) => console.error(`   - ${err}`));
    process.exit(1);
  }
}

validateSecurityEnv();

// Initialize MongoDB Connection
connectDB();

const app = express();

// WHY: When deployed behind a reverse proxy (Vercel/Render), trust proxy must be set
// so req.ip and express-rate-limit key by the real client IP from X-Forwarded-For.
const rawTrustProxy = process.env.TRUST_PROXY;
const trustProxyValue =
  rawTrustProxy === 'false'
    ? false
    : rawTrustProxy === 'true'
      ? true
      : Number.isInteger(Number(rawTrustProxy)) && rawTrustProxy !== ''
        ? Number(rawTrustProxy)
        : 1;
app.set('trust proxy', trustProxyValue);

// WHY: Enforce an explicit CORS origin allowlist from CORS_ORIGINS instead of
// reflecting arbitrary origins (`origin: true`), blocking CSRF/cross-origin scraping.
const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

// Security Middlewares
// WHY crossOriginResourcePolicy: 'cross-origin': Helmet's default 'same-origin'
// blocks cross-origin fetch() responses from the Admin Portal (e.g. localhost:5173
// or a separate Vercel admin domain) even when CORS headers allow the origin.
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);
app.use(
  cors({
    origin: (origin, callback) => {
      // Allow requests with no Origin header (native mobile apps, curl, server-to-server)
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error(`CORS policy: Origin ${origin} is not allowed`));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: '10mb' }));
app.use(morgan('dev'));

// Ensure MongoDB connection is ready on serverless cold starts
app.use(async (req, res, next) => {
  try {
    await connectDB();
    next();
  } catch (err) {
    next(err);
  }
});

// Health Check Endpoint
app.get('/api/v1/health', (req, res) => {
  res.status(200).json({
    success: true,
    service: 'SecureVault Backend API',
    status: 'ONLINE',
    timestamp: new Date().toISOString(),
  });
});

// Deterministic HTTPS Canary for Wi-Fi SSL-strip / HTTP-injection checks
app.get('/api/v1/wifi/canary', (req, res) => {
  const crypto = require('crypto');
  const canary = 'securevault-canary-v1';
  const sha256 = crypto.createHash('sha256').update(canary).digest('hex');
  res.status(200).json({
    success: true,
    canary,
    sha256,
  });
});

// Mount Routes
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/vault', vaultRoutes);
app.use('/api/v1/threats', threatRoutes);
app.use('/api/v1/admin', adminRoutes);
app.use('/api/v1/trusted-apps', trustedAppRoutes);
app.use('/api/v1/analyze', analyzeRoutes);

// 404 Handler
app.use('*', (req, res) => {
  res.status(404).json({
    success: false,
    error: `Route not found: ${req.method} ${req.originalUrl}`,
  });
});

// Central Error Handler
app.use(errorHandler);

const PORT = process.env.PORT || 5050;
if (!process.env.VERCEL) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 SecureVault API Server running on port ${PORT}`);
    console.log(`👉 Health Check: http://localhost:${PORT}/api/v1/health`);
  });
}

module.exports = app;
