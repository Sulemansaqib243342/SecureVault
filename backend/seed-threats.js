require('dotenv').config();
const mongoose = require('mongoose');
const ThreatLog = require('./src/models/ThreatLog');

async function seed() {
  console.log('🌱 Seeding realistic cybersecurity threat events for Admin Dashboard...\n');
  try {
    await mongoose.connect(process.env.MONGODB_URI);

    const demoEvents = [
      {
        threatCategory: 'PHISHING_URL',
        riskLevel: 'CRITICAL',
        details: 'Phishing domain impersonating JazzCash: http://jazzcash-biometric-verify.xyz/auth',
        metadata: { brand: 'JazzCash', tld: 'xyz', protocol: 'http' },
        reportedAt: new Date(Date.now() - 3600000 * 2)
      },
      {
        threatCategory: 'MALICIOUS_SMS',
        riskLevel: 'HIGH',
        details: 'Smishing scam claiming BISP grant: "URGENT: BISP 25,000 RS approved. Claim at http://bisp-claim.top"',
        metadata: { keywords: 'urgent, bisp, claim', tld: 'top' },
        reportedAt: new Date(Date.now() - 3600000 * 5)
      },
      {
        threatCategory: 'RISKY_APP',
        riskLevel: 'CRITICAL',
        details: 'Malicious Flashlight Utility requested SMS read (2FA OTPs) + Screen Overlay permission.',
        metadata: { packageName: 'com.flashlight.pro.utility', dangerousPerms: 'READ_SMS, SYSTEM_ALERT_WINDOW' },
        reportedAt: new Date(Date.now() - 3600000 * 8)
      },
      {
        threatCategory: 'WEAK_WIFI',
        riskLevel: 'CRITICAL',
        details: 'Unencrypted Open Public Wi-Fi access point detected: "Airport_Free_HighSpeed_Guest"',
        metadata: { ssid: 'Airport_Free_HighSpeed_Guest', security: 'OPEN', risk: 'MitM_Traffic_Snoop' },
        reportedAt: new Date(Date.now() - 3600000 * 14)
      },
      {
        threatCategory: 'PHISHING_URL',
        riskLevel: 'HIGH',
        details: 'Typosquatting attack targeting Meezan Bank: http://meezanbank-auth-verify.top/login',
        metadata: { brand: 'Meezan Bank', tld: 'top' },
        reportedAt: new Date(Date.now() - 3600000 * 22)
      },
      {
        threatCategory: 'WEAK_WIFI',
        riskLevel: 'MEDIUM',
        details: 'Outdated WEP encryption protocol detected on office access point: "Legacy_Router_01"',
        metadata: { ssid: 'Legacy_Router_01', security: 'WEP' },
        reportedAt: new Date(Date.now() - 3600000 * 30)
      },
      {
        threatCategory: 'MALICIOUS_SMS',
        riskLevel: 'HIGH',
        details: 'FBR tax penalty smishing text containing suspicious short link.',
        metadata: { keywords: 'fbr notice, penalty' },
        reportedAt: new Date(Date.now() - 3600000 * 48)
      },
      {
        threatCategory: 'PHISHING_URL',
        riskLevel: 'CRITICAL',
        details: 'Direct IP hostname credentials harvester: http://192.168.1.150/easypaisa/login.php',
        metadata: { host: '192.168.1.150', brand: 'EasyPaisa' },
        reportedAt: new Date(Date.now() - 3600000 * 60)
      }
    ];

    // Delete existing demo events to avoid duplicates
    await ThreatLog.deleteMany({});
    const inserted = await ThreatLog.insertMany(demoEvents);
    console.log(`✅ Seeded ${inserted.length} threat events successfully!`);
  } catch (e) {
    console.error('❌ Seeding error:', e);
  } finally {
    await mongoose.disconnect();
    process.exit(0);
  }
}

seed();
