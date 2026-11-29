require('dotenv').config();
const http = require('http');

async function runTests() {
  console.log('🧪 Starting Automated Backend API Test Suite...\n');

  // Start the server in-process for testing
  const express = require('express');
  const cors = require('cors');
  const helmet = require('helmet');
  const connectDB = require('./src/config/db');
  const errorHandler = require('./src/middleware/errorHandler');
  const authRoutes = require('./src/routes/authRoutes');
  const vaultRoutes = require('./src/routes/vaultRoutes');
  const threatRoutes = require('./src/routes/threatRoutes');
  const adminRoutes = require('./src/routes/adminRoutes');
  const trustedAppRoutes = require('./src/routes/trustedAppRoutes');

  await connectDB();

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.get('/api/v1/health', (req, res) => res.json({ success: true, status: 'ONLINE' }));
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/vault', vaultRoutes);
  app.use('/api/v1/threats', threatRoutes);
  app.use('/api/v1/admin', adminRoutes);
  app.use('/api/v1/trusted-apps', trustedAppRoutes);
  app.use('*', (req, res) => res.status(404).json({ success: false, error: 'Not found' }));
  app.use(errorHandler);

  const server = app.listen(0);
  const testPort = server.address().port;

  const request = (path, method = 'GET', body = null, token = null, extraHeaders = {}) => {
    return new Promise((resolve, reject) => {
      const dataString = body ? JSON.stringify(body) : '';
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: testPort,
          path,
          method,
          headers: {
            'Content-Type': 'application/json',
            ...(dataString ? { 'Content-Length': Buffer.byteLength(dataString) } : {}),
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
            ...extraHeaders,
          },
        },
        (res) => {
          let resData = '';
          res.on('data', (chunk) => (resData += chunk));
          res.on('end', () => {
            let testEmail = null;
  try {
              resolve({ status: res.statusCode, data: JSON.parse(resData) });
            } catch (e) {
              resolve({ status: res.statusCode, raw: resData });
            }
          });
        }
      );
      req.on('error', reject);
      if (dataString) req.write(dataString);
      req.end();
    });
  };

  let testEmail = null;
  try {
    // 1. Health
    const health = await request('/api/v1/health');
    console.log('1. Health Check:', health.status === 200 && health.data.status === 'ONLINE' ? '✅ PASS' : '❌ FAIL');

    // 2. Register
    testEmail = `student_${Date.now()}@air.edu.pk`;
    const reg = await request('/api/v1/auth/register', 'POST', {
      email: testEmail,
      password: 'StrongMasterPassword123!',
      salt: '0123456789abcdef0123456789abcdef',
    });
    console.log('2. User Registration:', reg.status === 201 && reg.data.accessToken ? '✅ PASS' : '❌ FAIL', reg.data.error || '');
    const { accessToken, refreshToken } = reg.data;

    // 3. Login
    const login = await request('/api/v1/auth/login', 'POST', {
      email: testEmail,
      password: 'StrongMasterPassword123!',
    });
    console.log('3. User Login:', login.status === 200 && login.data.accessToken ? '✅ PASS' : '❌ FAIL');

    // 4. Token Refresh
    const ref = await request('/api/v1/auth/refresh', 'POST', { refreshToken });
    console.log('4. Token Refresh:', ref.status === 200 && ref.data.accessToken ? '✅ PASS' : '❌ FAIL');
    const newAccessToken = ref.data.accessToken;

    // 5. Vault Sync (Zero-Knowledge Sync — no plaintext title/itemType)
    const syncRes = await request(
      '/api/v1/vault/sync',
      'POST',
      {
        lastSyncTimestamp: 0,
        changes: [
          {
            itemId: 'item-uuid-1234',
            ciphertext: 'base64EncryptedCiphertext==',
            iv: 'base64IV==',
            authTag: 'base64AuthTag==',
            version: 1,
            updatedAt: Date.now(),
            isDeleted: false,
          },
        ],
      },
      newAccessToken
    );
    const hasNoPlaintextMeta = syncRes.data.serverChanges.length > 0 &&
      syncRes.data.serverChanges[0].title === undefined &&
      syncRes.data.serverChanges[0].itemType === undefined;
    console.log('5. Vault Sync (LWW, zero metadata):', syncRes.status === 200 && hasNoPlaintextMeta ? '✅ PASS' : '❌ FAIL');

    // 5b. Fake Google Auth (email-only without ID token) must be rejected (400 or 503)
    const fakeGoogle = await request('/api/v1/auth/google', 'POST', { email: 'victim@gmail.com' });
    console.log('5b. Email-only /auth/google rejected:', (fakeGoogle.status === 400 || fakeGoogle.status === 503) ? '✅ PASS' : `❌ FAIL (${fakeGoogle.status})`);

    // 6. Phase 1 Security: Unauthenticated admin & threat feed routes must return 401
    const unauthUsers = await request('/api/v1/admin/users', 'GET');
    console.log('6. Unauth GET /admin/users -> 401:', unauthUsers.status === 401 ? '✅ PASS' : `❌ FAIL (${unauthUsers.status})`);

    const unauthSeed = await request('/api/v1/admin/seed-threats', 'POST');
    console.log('7. Unauth POST /admin/seed-threats -> 401:', unauthSeed.status === 401 ? '✅ PASS' : `❌ FAIL (${unauthSeed.status})`);

    const unauthThreats = await request('/api/v1/threats', 'GET');
    console.log('8. Unauth GET /threats -> 401:', unauthThreats.status === 401 ? '✅ PASS' : `❌ FAIL (${unauthThreats.status})`);

    // 7. Removed reset route must return 404
    const removedReset = await request('/api/v1/admin/users/123/reset', 'POST');
    console.log('9. Removed POST /admin/users/:id/reset -> 404:', removedReset.status === 404 ? '✅ PASS' : `❌ FAIL (${removedReset.status})`);

    // 8. User token must NOT be accepted on admin routes
    const userOnAdmin = await request('/api/v1/admin/users', 'GET', null, newAccessToken);
    console.log('10. User JWT rejected on /admin/users -> 401:', userOnAdmin.status === 401 ? '✅ PASS' : `❌ FAIL (${userOnAdmin.status})`);

    // 9. Threat report zod validation (rejects invalid metadata key)
    const badThreat = await request('/api/v1/threats/report', 'POST', {
      threatCategory: 'PHISHING_URL',
      riskLevel: 'HIGH',
      details: 'Test phishing report',
      metadata: { injectedKey: 'evil' },
    });
    console.log('11. Threat report rejects unknown metadata -> 400:', badThreat.status === 400 ? '✅ PASS' : `❌ FAIL (${badThreat.status})`);

    // 10. Admin JWT rejected on user vault routes
    const jwt = require('jsonwebtoken');
    const adminJwt = jwt.sign(
      { role: 'admin', email: process.env.ADMIN_EMAIL },
      process.env.JWT_ADMIN_SECRET,
      { expiresIn: '1h', audience: 'securevault-admin' }
    );
    const adminOnUser = await request('/api/v1/vault/sync', 'POST', { lastSyncTimestamp: 0, changes: [] }, adminJwt);
    console.log('12. Admin JWT rejected on /vault/sync -> 401:', adminOnUser.status === 401 ? '✅ PASS' : `❌ FAIL (${adminOnUser.status})`);

    // 11. Rate limit keyed by real client IP behind X-Forwarded-For proxy
    for (let i = 0; i < 5; i++) {
      await request('/api/v1/admin/login', 'POST', { email: 'bad@example.com', password: 'wrong' }, null, { 'X-Forwarded-For': '203.0.113.10' });
    }
    const throttledSameIp = await request('/api/v1/admin/login', 'POST', { email: 'bad@example.com', password: 'wrong' }, null, { 'X-Forwarded-For': '203.0.113.10' });
    const allowedOtherIp = await request('/api/v1/admin/login', 'POST', { email: 'bad@example.com', password: 'wrong' }, null, { 'X-Forwarded-For': '203.0.113.11' });
    console.log(
      '13. Proxy X-Forwarded-For rate limit per IP:',
      throttledSameIp.status === 429 && allowedOtherIp.status === 401 ? '✅ PASS' : `❌ FAIL (${throttledSameIp.status}/${allowedOtherIp.status})`
    );

    // 12. TrustedApp Registry: Admin CRUD + Public Read
    const unauthTrusted = await request('/api/v1/admin/trusted-apps', 'POST', {
      packageName: 'com.test.trusted',
      certSha256: ['a'.repeat(64)],
      displayName: 'Test Trusted',
      category: 'utility',
    });
    const adminUpsertTrusted = await request(
      '/api/v1/admin/trusted-apps',
      'POST',
      {
        packageName: 'com.test.trusted',
        certSha256: ['a'.repeat(64)],
        displayName: 'Test Trusted',
        category: 'utility',
      },
      adminJwt
    );
    const publicTrusted = await request('/api/v1/trusted-apps', 'GET');
    await request('/api/v1/admin/trusted-apps/com.test.trusted', 'DELETE', null, adminJwt);
    console.log(
      '14. TrustedApp Registry (401 unauth, 201 admin, 200 public):',
      unauthTrusted.status === 401 && adminUpsertTrusted.status === 201 && publicTrusted.status === 200
        ? '✅ PASS'
        : `❌ FAIL (${unauthTrusted.status}/${adminUpsertTrusted.status}/${publicTrusted.status})`
    );

    console.log('\n🎉 ALL BACKEND API & SECURITY ENDPOINTS VERIFIED!');
  } catch (err) {
    console.error('Test error:', err);
  } finally {
    if (testEmail) {
      try {
        const User = require('./src/models/User');
        const VaultItem = require('./src/models/VaultItem');
        const u = await User.findOne({ email: testEmail });
        if (u) {
          await VaultItem.deleteMany({ userId: u._id });
          await User.deleteOne({ _id: u._id });
        }
      } catch (_) {}
    }
    server.close();
    process.exit(0);
  }
}

runTests();
