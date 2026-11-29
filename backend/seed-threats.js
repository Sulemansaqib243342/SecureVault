require('dotenv').config();
const mongoose = require('mongoose');
const ThreatLog = require('./src/models/ThreatLog');

async function seed() {
  console.log('🌱 Seeding coarse, zero-PII cybersecurity threat events for Admin Dashboard...\n');
  try {
    await mongoose.connect(process.env.MONGODB_URI);

    const demoEvents = [
      {
        threatCategory: 'PHISHING_URL',
        riskLevel: 'CRITICAL',
        details: 'Coarse URL threat indicator triggered (Brand Impersonation, High-Risk TLD)',
        metadata: { brand: 'JazzCash', tld: 'xyz', protocol: 'http', indicator: 'Brand Impersonation' },
        reportedAt: new Date(Date.now() - 3600000 * 2)
      },
      {
        threatCategory: 'MALICIOUS_SMS',
        riskLevel: 'HIGH',
        details: 'Coarse SMS threat indicator triggered (Social Engineering Urgency Cues)',
        metadata: { tld: 'top', indicator: 'Urgency_Cash_Grant' },
        reportedAt: new Date(Date.now() - 3600000 * 5)
      },
      {
        threatCategory: 'RISKY_APP',
        riskLevel: 'CRITICAL',
        details: 'Permission audit found 1 critical risky app (SMS + Overlay).',
        metadata: { category: 'Permission_Audit', count: '1', risk: 'SMS_Overlay_Combo' },
        reportedAt: new Date(Date.now() - 3600000 * 8)
      },
      {
        threatCategory: 'WEAK_WIFI',
        riskLevel: 'CRITICAL',
        details: 'Weak or vulnerable Wi-Fi configuration detected (Open / Unencrypted).',
        metadata: { security: 'OPEN', risk: 'Open_Unencrypted' },
        reportedAt: new Date(Date.now() - 3600000 * 14)
      },
      {
        threatCategory: 'PHISHING_URL',
        riskLevel: 'HIGH',
        details: 'Coarse URL threat indicator triggered (Typosquatting)',
        metadata: { brand: 'Meezan Bank', tld: 'top', indicator: 'Typosquatting' },
        reportedAt: new Date(Date.now() - 3600000 * 22)
      },
      {
        threatCategory: 'WEAK_WIFI',
        riskLevel: 'MEDIUM',
        details: 'Weak or vulnerable Wi-Fi configuration detected (WEP Deprecated).',
        metadata: { security: 'WEP', risk: 'Deprecated_Cipher' },
        reportedAt: new Date(Date.now() - 3600000 * 30)
      }
    ];

    await ThreatLog.deleteMany({});
    const inserted = await ThreatLog.insertMany(demoEvents);
    console.log(`✅ Seeded ${inserted.length} zero-PII threat events successfully!`);
  } catch (e) {
    console.error('❌ Seeding error:', e);
  } finally {
    await mongoose.disconnect();
    process.exit(0);
  }
}

seed();
