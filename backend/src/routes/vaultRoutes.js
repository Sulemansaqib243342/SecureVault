const express = require('express');
const router = express.Router();
const syncController = require('../controllers/syncController');
const { verifyToken } = require('../middleware/auth');
const { apiLimiter } = require('../middleware/rateLimiter');

// All vault routes require valid JWT bearer token
router.use(verifyToken);
router.use(apiLimiter);

// Vault sync endpoint (Delta LWW)
router.post('/sync', syncController.syncVault);

module.exports = router;
