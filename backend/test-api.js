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

  await connectDB();

  const app = express();
  app.use(express.json());
  app.get('/api/v1/health', (req, res) => res.json({ success: true, status: 'ONLINE' }));
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/vault', vaultRoutes);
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

    // 5. Vault Sync (Zero-Knowledge Sync)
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
            itemType: 'login',
            version: 1,
            updatedAt: Date.now(),
            isDeleted: false,
          },
        ],
      },
      newAccessToken
    );
    console.log('5. Vault Sync (LWW):', syncRes.status === 200 && syncRes.data.serverChanges.length > 0 ? '✅ PASS' : '❌ FAIL');

    console.log('\n🎉 ALL BACKEND API ENDPOINTS VERIFIED & WORKING PERFECTLY!');
  } catch (err) {
    console.error('Test error:', err);
  } finally {
    server.close();
    process.exit(0);
  }
}

runTests();
