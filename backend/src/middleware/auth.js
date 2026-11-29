const jwt = require('jsonwebtoken');

const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      error: 'Authentication failed: No token provided or invalid format',
    });
  }

  const token = authHeader.split(' ')[1];

  try {
    // WHY: Enforcing audience 'securevault-user' ensures admin tokens cannot be
    // accepted on user endpoints.
    const decoded = jwt.verify(token, process.env.JWT_ACCESS_SECRET, {
      audience: 'securevault-user',
    });
    req.user = {
      id: decoded.id,
      email: decoded.email,
    };
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        error: 'Token expired',
        code: 'TOKEN_EXPIRED',
      });
    }
    return res.status(401).json({
      success: false,
      error: 'Invalid or revoked token',
    });
  }
};

module.exports = { verifyToken };
