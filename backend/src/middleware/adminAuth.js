const jwt = require('jsonwebtoken');

module.exports = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      error: 'Admin authorization header required'
    });
  }

  const token = authHeader.split(' ')[1];
  try {
    // WHY: Use dedicated JWT_ADMIN_SECRET and enforce audience 'securevault-admin'
    // so standard user JWTs can never be accepted on admin routes.
    const decoded = jwt.verify(token, process.env.JWT_ADMIN_SECRET, {
      audience: 'securevault-admin',
    });
    if (decoded.role !== 'admin') {
      return res.status(403).json({
        success: false,
        error: 'Access denied: Requires administrator privileges'
      });
    }
    req.admin = decoded;
    next();
  } catch (err) {
    return res.status(401).json({
      success: false,
      error: 'Invalid or expired administrator token'
    });
  }
};
