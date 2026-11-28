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
    // WHY: Enforcing audience 'securevault-admin' ensures a standard user JWT
    // (even if signed with the same secret) can never be accepted as an admin token.
    const adminSecret = process.env.JWT_ADMIN_SECRET || process.env.JWT_ACCESS_SECRET;
    const decoded = jwt.verify(token, adminSecret, {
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
