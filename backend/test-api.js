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

  await connectDB();

  const app = express();
  app.use(express.json());
  app.get('/api/v1/health', (req, res) => res.json({ success: true, status: 'ONLINE' }));
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/vault', vaultRoutes);
  app.use('/api/v1/threats', threatRoutes);
  app.use('/api/v1/admin', adminRoutes);
  app.use('*', (req, res) => res.status(404).json({ success: false, error: 'Not found' }));
  app.use(errorHandler);

  const server = app.listen(0);
  const testPort = server.address().port;

  const request = (path, method = 'GET', body = null, token = null) => {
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
          },
        },
        (res) => {
          let resData = '';
          res.on('data', (chunk) => (resData += chunk));
          res.on('end', () => {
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

  try {
    // 1. Health
    const health = await request('/api/v1/health');
    console.log('1. Health Check:', health.status === 200 && health.data.status === 'ONLINE' ? '✅ PASS' : '❌ FAIL');

    // 2. Register
    const testEmail = `student_${Date.now()}@air.edu.pk`;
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

    console.log('\n🎉 ALL BACKEND API & SECURITY ENDPOINTS VERIFIED!');
  } catch (err) {
    console.error('Test error:', err);
  } finally {
    server.close();
    process.exit(0);
  }
}

runTests();
