// ============================================
// SecureVault - MongoDB Connection Test Script
// Run this: node test-connection.js
// ============================================

const mongoose = require('mongoose');
const dns = require('dns');

// Use public DNS to prevent ISP DNS blocking
try {
  dns.setServers(['8.8.8.8', '1.1.1.1']);
} catch (e) {
  // Ignore if restricted
}

require('dotenv').config();

async function testConnection() {
  console.log('🔌 MongoDB Atlas se connect ho rahe hain...\n');
  console.log('Connection URI:', process.env.MONGODB_URI ? process.env.MONGODB_URI.replace(/:([^:@]+)@/, ':****@') : 'UNDEFINED');

  try {
    await mongoose.connect(process.env.MONGODB_URI, {
      serverSelectionTimeoutMS: 10000,
    });
    console.log('\n✅ SUCCESS! MongoDB Atlas se connect ho gaya!\n');

    const db = mongoose.connection.db;
    const adminDb = db.admin();
    const info = await adminDb.serverInfo();
    console.log(`   MongoDB Version: ${info.version}`);
    console.log(`   Database Name:   ${mongoose.connection.name}`);
    console.log(`   Host:            ${mongoose.connection.host}`);
    console.log('\n🎉 Database 100% ready hai! Ab Phase 2 shuru kar sakte hain.\n');

    await mongoose.disconnect();
    process.exit(0);
  } catch (err) {
    console.log('\n❌ CONNECTION FAIL!\n');
    console.log(`   Error: ${err.message}\n`);

    if (err.message.includes('Authentication failed') || err.message.includes('bad auth')) {
      console.log('   👉 Fix: Atlas > Database Access mein ja kar password check karo.');
    } else if (err.message.includes('whitelist') || err.message.includes('IP') || err.name === 'MongooseServerSelectionError') {
      console.log('   👉 Fix: Atlas > Network Access mein jao, "Add IP Address" dabao aur "Allow Access from Anywhere" (0.0.0.0/0) select karo.');
    } else {
      console.log('   👉 Fix:', err.message);
    }

    process.exit(1);
  }
}

testConnection();
