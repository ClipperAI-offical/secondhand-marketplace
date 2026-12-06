const jwt = require('jsonwebtoken');
const { supabaseAdmin } = require('../db');

// JWT_SECRET must be set in environment — no hardcoded fallback
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET environment variable is required and must be at least 32 characters long.');
}

// Verify JWT token from cookie
function authenticateToken(req, res, next) {
  const token = req.cookies.token;
  if (!token) {
    return res.status(401).json({ success: false, message: 'Login required. Please sign in first.' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ success: false, message: 'Invalid or expired session. Please login again.' });
    }
    req.user = user;
    next();
  });
}

// Optional auth - doesn't fail if no token
function optionalAuth(req, res, next) {
  const token = req.cookies.token;
  if (!token) {
    return next();
  }
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (!err) req.user = user;
    next();
  });
}

// Admin only. The role is re-read from the database so a demotion (or a ban)
// takes effect immediately instead of lasting until the JWT expires.
async function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(403).json({ success: false, message: 'Admin access required.' });
  }
  const { data, error } = await supabaseAdmin
    .from('users').select('role,is_banned').eq('id', req.user.id).maybeSingle();
  if (error) {
    return res.status(503).json({ success: false, message: 'Could not verify access. Please try again.' });
  }
  if (!data || data.role !== 'admin' || data.is_banned) {
    return res.status(403).json({ success: false, message: 'Admin access required.' });
  }
  req.user.role = data.role;
  next();
}

// Re-check the account on every authenticated request instead of trusting the
// JWT payload. A ban takes effect immediately, and a role change applies to
// sessions that were issued before the change. The token is re-signed in
// memory with the current role and the same expiry, so route handlers that
// decode `req.cookies.token` see fresh data.
async function loadAccount(req, res, next) {
  const token = req.cookies && req.cookies.token;
  if (!token) return next();

  let decoded;
  try {
    decoded = jwt.verify(token, JWT_SECRET);
  } catch (e) {
    // Invalid/expired token: let the route answer 401/403 as it normally does.
    return next();
  }

  try {
    let { data, error } = await supabaseAdmin
      .from('users')
      .select('id, name, email, role, is_banned, token_version')
      .eq('id', decoded.id)
      .maybeSingle();

    if (error) {
      // Pre-migration database (no token_version column yet): retry without it.
      ({ data, error } = await supabaseAdmin
        .from('users')
        .select('id, name, email, role, is_banned')
        .eq('id', decoded.id)
        .maybeSingle());
      if (!error && data) data.token_version = null;
    }

    if (error) {
      return res.status(503).json({ success: false, message: 'Could not verify your account. Please try again.' });
    }
    if (!data) {
      return res.status(401).json({ success: false, message: 'Account no longer exists.' });
    }
    if (data.is_banned) {
      return res.status(403).json({ success: false, message: 'Account is banned. Contact admin.' });
    }
    // Password changed after this token was issued (token_version was bumped).
    if (data.token_version != null && decoded.pwdv !== undefined && decoded.pwdv !== data.token_version) {
      return res.status(401).json({ success: false, message: 'Session expired. Please login again.' });
    }

    req.user = { ...decoded, role: data.role };

    if (data.role !== decoded.role || data.name !== decoded.name || data.email !== decoded.email) {
      const ttl = decoded.exp ? Math.max(60, decoded.exp - Math.floor(Date.now() / 1000)) : '7d';
      req.cookies.token = jwt.sign(
        { id: data.id, name: data.name, email: data.email, role: data.role, ...(data.token_version != null ? { pwdv: data.token_version } : {}) },
        JWT_SECRET,
        { expiresIn: ttl }
      );
    }
  } catch (e) {
    return res.status(503).json({ success: false, message: 'Could not verify your account. Please try again.' });
  }

  next();
}

// Seller or admin
async function requireSellerOrAdmin(req, res, next) {
  if (!req.user) {
    return res.status(403).json({ success: false, message: 'Seller account required.' });
  }
  const { data, error } = await supabaseAdmin
    .from('users').select('role,is_banned').eq('id', req.user.id).maybeSingle();
  if (error) {
    return res.status(503).json({ success: false, message: 'Could not verify access. Please try again.' });
  }
  if (!data || data.is_banned || (data.role !== 'seller' && data.role !== 'admin')) {
    return res.status(403).json({ success: false, message: 'Seller account required.' });
  }
  req.user.role = data.role;
  next();
}

module.exports = {
  authenticateToken,
  optionalAuth,
  requireAdmin,
  requireSellerOrAdmin,
  loadAccount,
  JWT_SECRET
};
