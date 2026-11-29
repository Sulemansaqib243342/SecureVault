const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const User = require('../models/User');
const { registerSchema, loginSchema, refreshSchema } = require('../utils/validators');

const generateAccessToken = (user) => {
  return jwt.sign(
    { id: user._id, email: user.email },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: process.env.JWT_ACCESS_EXPIRY || '15m', audience: 'securevault-user' }
  );
};

const generateRefreshToken = (user) => {
  return jwt.sign(
    { id: user._id },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: process.env.JWT_REFRESH_EXPIRY || '7d' }
  );
};

// POST /api/v1/auth/register
const register = async (req, res, next) => {
  try {
    const parseResult = registerSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: parseResult.error.errors[0].message,
      });
    }

    const { email, password, salt } = parseResult.data;

    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(409).json({
        success: false,
        error: 'An account with this email already exists.',
      });
    }

    // Hash account authentication password (separate from zero-knowledge master key)
    const saltRounds = 12;
    const passwordHash = await bcrypt.hash(password, saltRounds);

    const user = new User({
      email,
      passwordHash,
      salt,
      refreshTokens: [],
    });

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    user.refreshTokens.push(refreshToken);
    await user.save();

    res.status(201).json({
      success: true,
      message: 'Account successfully registered.',
      accessToken,
      refreshToken,
      user: {
        id: user._id,
        email: user.email,
        salt: user.salt,
      },
    });
  } catch (error) {
    next(error);
  }
};

// POST /api/v1/auth/login
const login = async (req, res, next) => {
  try {
    const parseResult = loginSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: parseResult.error.errors[0].message,
      });
    }

    const { email, password } = parseResult.data;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({
        success: false,
        error: 'Invalid email or password.',
      });
    }

    const isMatch = await bcrypt.compare(password, user.passwordHash);
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        error: 'Invalid email or password.',
      });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // Keep at most 5 active refresh tokens per user (prune older sessions)
    if (user.refreshTokens.length >= 5) {
      user.refreshTokens.shift();
    }
    user.refreshTokens.push(refreshToken);
    await user.save();

    res.status(200).json({
      success: true,
      accessToken,
      refreshToken,
      user: {
        id: user._id,
        email: user.email,
        salt: user.salt,
      },
    });
  } catch (error) {
    next(error);
  }
};

// POST /api/v1/auth/refresh
const refreshToken = async (req, res, next) => {
  try {
    const parseResult = refreshSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: parseResult.error.errors[0].message,
      });
    }

    const { refreshToken: token } = parseResult.data;

    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
    } catch (err) {
      return res.status(401).json({
        success: false,
        error: 'Invalid or expired refresh token. Please log in again.',
      });
    }

    const user = await User.findById(decoded.id);
    if (!user || !user.refreshTokens.includes(token)) {
      return res.status(401).json({
        success: false,
        error: 'Refresh token has been revoked.',
      });
    }

    // Token rotation: remove used refresh token and issue a fresh pair
    user.refreshTokens = user.refreshTokens.filter((t) => t !== token);
    const newAccessToken = generateAccessToken(user);
    const newRefreshToken = generateRefreshToken(user);
    user.refreshTokens.push(newRefreshToken);
    await user.save();

    res.status(200).json({
      success: true,
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    });
  } catch (error) {
    next(error);
  }
};

// POST /api/v1/auth/logout
const logout = async (req, res, next) => {
  try {
    const { refreshToken: token } = req.body;
    if (token) {
      try {
        const decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
        await User.findByIdAndUpdate(decoded.id, {
          $pull: { refreshTokens: token },
        });
      } catch (err) {
        // Token invalid, ignore
      }
    }

    res.status(200).json({
      success: true,
      message: 'Logged out successfully.',
    });
  } catch (error) {
    next(error);
  }
};

// POST /api/v1/auth/google
const googleAuth = async (req, res, next) => {
  try {
    const googleClientId = process.env.GOOGLE_CLIENT_ID;
    if (!googleClientId) {
      return res.status(503).json({
        success: false,
        error: 'Google Sign-In is not configured on this server (missing GOOGLE_CLIENT_ID).',
      });
    }

    const { idToken, salt } = req.body;
    if (!idToken || typeof idToken !== 'string') {
      return res.status(400).json({
        success: false,
        error: 'Google ID token is required.',
      });
    }

    // WHY: Verify the cryptographic signature, issuer, expiry, and audience of the
    // Google ID token server-side; never trust a client-submitted email address.
    const client = new OAuth2Client(googleClientId);
    let payload;
    try {
      const ticket = await client.verifyIdToken({
        idToken,
        audience: googleClientId,
      });
      payload = ticket.getPayload();
    } catch (verifyErr) {
      return res.status(401).json({
        success: false,
        error: 'Invalid or expired Google ID token.',
      });
    }

    if (!payload || !payload.email || !payload.email_verified) {
      return res.status(401).json({
        success: false,
        error: 'Google account email is not verified.',
      });
    }

    const cleanEmail = payload.email.trim().toLowerCase();
    const googleSub = payload.sub;
    const displayName = payload.name || cleanEmail.split('@')[0];

    let user = await User.findOne({ email: cleanEmail });

    if (!user) {
      const crypto = require('crypto');
      const userSalt = (typeof salt === 'string' && salt.length >= 16)
        ? salt
        : crypto.randomBytes(16).toString('hex');
      const randomSecret = crypto.randomBytes(32).toString('hex');
      const passwordHash = await bcrypt.hash(`GOOGLE_OAUTH_${googleSub}_${randomSecret}`, 12);

      user = new User({
        email: cleanEmail,
        passwordHash,
        salt: userSalt,
      });
      await user.save();
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    user.refreshTokens.push(refreshToken);
    if (user.refreshTokens.length > 5) {
      user.refreshTokens = user.refreshTokens.slice(-5);
    }
    await user.save();

    res.status(200).json({
      success: true,
      message: 'Authenticated with Google successfully.',
      accessToken,
      refreshToken,
      user: {
        id: user._id,
        email: user.email,
        salt: user.salt,
        displayName,
      },
    });
  } catch (error) {
    next(error);
  }
};

module.exports = {
  register,
  login,
  refreshToken,
  logout,
  googleAuth,
};
