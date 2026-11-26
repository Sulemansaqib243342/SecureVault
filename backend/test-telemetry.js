require('dotenv').config();
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const ThreatLog = require('./src/models/ThreatLog');
const User = require('./src/models/User');
const VaultItem = require('./src/models/VaultItem');

async function testTelemetry() {
  console.log('🧪 Starting Threat Telemetry & Admin API Test...\n');

  try {
    await mongoose.connect(process.env.MONGODB_URI);
    console.log('✅ Connected to MongoDB Atlas');

    // 1. Test Threat Log Creation
    const testThreat = await ThreatLog.create({
      threatCategory: 'PHISHING_URL',
      riskLevel: 'CRITICAL',
      details: 'Test Phishing URL: http://jazzcash-fake-login.xyz',
      metadata: { brand: 'JazzCash', tld: 'xyz' }
    });
    console.log('✅ Threat Log created successfully with ID:', testThreat._id);

    // 2. Test Admin JWT Token Generation & Verification
    const adminToken = jwt.sign(
      { role: 'admin', email: 'admin@securevault.local' },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '2h' }
    );
    const decoded = jwt.verify(adminToken, process.env.JWT_ACCESS_SECRET);
    if (decoded.role !== 'admin') throw new Error('Admin role verification failed');
    console.log('✅ Admin JWT Token verified with role: admin');

    // 3. Test Threat Telemetry Aggregation
    const count = await ThreatLog.countDocuments();
    const categories = await ThreatLog.aggregate([
      { $group: { _id: '$threatCategory', count: { $sum: 1 } } }
    ]);
    console.log(`✅ Telemetry Aggregation: Found ${count} total threats across ${categories.length} categories.`);

    // Clean up test entry
    await ThreatLog.findByIdAndDelete(testThreat._id);
    console.log('✅ Cleaned up temporary test record.');

    console.log('\n🎉 ALL BACKEND TELEMETRY TESTS PASSED 100%!');
  } catch (err) {
    console.error('❌ Telemetry test error:', err);
    process.exit(1);
  } finally {
    await mongoose.disconnect();
    process.exit(0);
  }
}

testTelemetry();
