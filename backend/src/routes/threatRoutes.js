const express = require('express');
const router = express.Router();
const threatController = require('../controllers/threatController');

// Submit anonymous threat telemetry from mobile clients
router.post('/report', threatController.reportThreat);

// Get recent threats
router.get('/', threatController.getRecentThreats);

module.exports = router;
