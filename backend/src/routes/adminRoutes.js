const express = require('express');
const router = express.Router();
const adminController = require('../controllers/adminController');
const adminAuth = require('../middleware/adminAuth');

// Public admin login
router.post('/login', adminController.adminLogin);

// Protected telemetry endpoints
router.get('/stats/overview', adminAuth, adminController.getOverviewStats);
router.get('/stats/threats', adminAuth, adminController.getThreatTimeSeries);
router.get('/users', adminController.getAllUsers);
router.post('/users/:id/reset', adminController.resetUserPassword);
router.post('/seed-threats', adminController.seedDemoThreats); // accessible for setup / defense demo

module.exports = router;
