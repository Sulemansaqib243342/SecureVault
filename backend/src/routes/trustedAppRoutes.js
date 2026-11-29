const express = require('express');
const router = express.Router();
const trustedAppController = require('../controllers/trustedAppController');
const { apiLimiter } = require('../middleware/rateLimiter');

// Public read-only trusted app registry (rate-limited + ETag cached)
router.get('/', apiLimiter, trustedAppController.getTrustedApps);

module.exports = router;
