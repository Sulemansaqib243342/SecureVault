const jwt = require('jsonwebtoken');
const User = require('../models/User');
const VaultItem = require('../models/VaultItem');
const ThreatLog = require('../models/ThreatLog');

/**
 * Admin Login
 * POST /api/v1/admin/login
 */
exports.adminLogin = async (req, res, next) => {
  try {
    const { email, password } = req.body;

    const expectedEmail = process.env.ADMIN_EMAIL || 'admin@securevault.local';
    const expectedPassword = process.env.ADMIN_PASSWORD || 'Admin@SecureVault2026!';

    if (!email || !password || email !== expectedEmail || password !== expectedPassword) {
      return res.status(401).json({
        success: false,
        error: 'Invalid administrator credentials'
      });
    }

    const token = jwt.sign(
      { role: 'admin', email },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '2h' }
    );

    res.json({
      success: true,
      token,
      admin: {
        email,
        role: 'Administrator',
        system: 'SecureVault Telemetry Center'
      }
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Get Aggregated Overview Statistics
 * GET /api/v1/admin/stats/overview
 */
exports.getOverviewStats = async (req, res, next) => {
  try {
    const [totalUsers, totalVaultItems, totalThreats] = await Promise.all([
      User.countDocuments(),
      VaultItem.countDocuments({ isDeleted: false }),
      ThreatLog.countDocuments()
    ]);

    // Aggregate threats by category
    const categoryAgg = await ThreatLog.aggregate([
      { $group: { _id: '$threatCategory', count: { $sum: 1 } } }
    ]);
    const threatsByCategory = {
      PHISHING_URL: 0,
      MALICIOUS_SMS: 0,
      RISKY_APP: 0,
      WEAK_WIFI: 0
    };
    categoryAgg.forEach(item => {
      if (item._id) threatsByCategory[item._id] = item.count;
    });

    // Aggregate threats by severity
    const severityAgg = await ThreatLog.aggregate([
      { $group: { _id: '$riskLevel', count: { $sum: 1 } } }
    ]);
    const threatsBySeverity = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0
    };
    severityAgg.forEach(item => {
      if (item._id) threatsBySeverity[item._id] = item.count;
    });

    // Recent 10 threats
    const recentThreats = await ThreatLog.find()
      .sort({ reportedAt: -1 })
      .limit(10);

    res.json({
      success: true,
      data: {
        totalUsers,
        totalVaultItems,
        totalThreats,
        threatsByCategory,
        threatsBySeverity,
        recentThreats
      }
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Get Time Series Threat History for Charts
 * GET /api/v1/admin/stats/threats
 */
exports.getThreatTimeSeries = async (req, res, next) => {
  try {
    const sevenDaysAgo = new Date();
    sevenDaysAgo.setDate(sevenDaysAgo.getDate() - 7);

    const timeSeries = await ThreatLog.aggregate([
      {
        $match: {
          reportedAt: { $gte: sevenDaysAgo }
        }
      },
      {
        $group: {
          _id: {
            day: { $dateToString: { format: '%Y-%m-%d', date: '$reportedAt' } },
            category: '$threatCategory'
          },
          count: { $sum: 1 }
        }
      },
      { $sort: { '_id.day': 1 } }
    ]);

    res.json({
      success: true,
      data: timeSeries
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Seed Demo Threat Events for Presentation & Testing
 * POST /api/v1/admin/seed-threats
 */
exports.seedDemoThreats = async (req, res, next) => {
  try {
    const count = await ThreatLog.countDocuments();
    if (count > 0 && req.query.force !== 'true') {
      return res.json({
        success: true,
        message: `Database already contains ${count} threat events. Use ?force=true to seed additional samples.`
      });
    }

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
        details: 'Smishing scam claiming BISP cash grant: "URGENT: BISP 25,000 RS approved. Claim at http://bisp-claim.top"',
        metadata: { keywords: 'urgent, bisp, claim', tld: 'top' },
        reportedAt: new Date(Date.now() - 3600000 * 5)
      },
      {
        threatCategory: 'RISKY_APP',
        riskLevel: 'CRITICAL',
        details: 'Malicious Flashlight Utility requested SMS read (2FA interception) + Screen Overlay permission.',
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

    await ThreatLog.insertMany(demoEvents);

    res.status(201).json({
      success: true,
      message: `Seeded ${demoEvents.length} realistic threat events for live demonstration!`
    });
  } catch (error) {
    next(error);
  }
};
