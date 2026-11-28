const express = require('express');
const router = express.Router();
const threatController = require('../controllers/threatController');
const adminAuth = require('../middleware/adminAuth');
const { threatReportLimiter } = require('../middleware/rateLimiter');

// Submit anonymous threat telemetry from mobile clients (rate-limited & schema-validated)
router.post('/report', threatReportLimiter, threatController.reportThreat);

// Get recent threats (restricted to authenticated SOC administrators)
router.get('/', adminAuth, threatController.getRecentThreats);

module.exports = router;
