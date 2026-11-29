const express = require('express');
const router = express.Router();
const adminController = require('../controllers/adminController');
const trustedAppController = require('../controllers/trustedAppController');
const adminAuth = require('../middleware/adminAuth');
const { adminLoginLimiter } = require('../middleware/rateLimiter');

// Public admin login with strict rate limiting against brute-force attacks
router.post('/login', adminLoginLimiter, adminController.adminLogin);

// Protected telemetry & user metadata endpoints (require valid admin JWT)
router.get('/stats/overview', adminAuth, adminController.getOverviewStats);
router.get('/stats/threats', adminAuth, adminController.getThreatTimeSeries);
router.get('/users', adminAuth, adminController.getAllUsers);
router.post('/seed-threats', adminAuth, adminController.seedDemoThreats);

// Admin-only TrustedApp Registry CRUD
router.post('/trusted-apps', adminAuth, trustedAppController.upsertTrustedApp);
router.delete('/trusted-apps/:packageName', adminAuth, trustedAppController.deleteTrustedApp);

module.exports = router;
