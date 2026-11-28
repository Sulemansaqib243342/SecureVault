const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const { authLimiter } = require('../middleware/rateLimiter');

// Public routes with rate limiting
router.post('/register', authLimiter, authController.register);
router.post('/login', authLimiter, authController.login);
router.post('/google', authLimiter, authController.googleAuth);
// WHY: Rate limit refresh endpoint to prevent token-guessing / DoS against DB lookups.
router.post('/refresh', authLimiter, authController.refreshToken);
router.post('/logout', authController.logout);

module.exports = router;
