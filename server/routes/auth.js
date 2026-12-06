const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const { generateSecret, verifyTotp, otpauthUri } = require('../mfa');
const jwt = require('jsonwebtoken');
const { supabase, supabaseAdmin } = require('../db');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET environment variable is required and must be at least 32 characters long.');
}

// Password strength validation
function validatePassword(password) {
  if (password.length < 8) return false;
  if (!/[A-Z]/.test(password)) return false;
  if (!/[a-z]/.test(password)) return false;
  if (!/[0-9]/.test(password)) return false;
  if (!/[^A-Za-z0-9]/.test(password)) return false;
  return true;
}

// Register a new user (customer or seller)
router.post('/register', async (req, res) => {
  try {
    const { name, email, phone, password, role, city, address, ageConfirmed, acceptTerms } = req.body;

    if (!name || !email || !phone || !password) {
      return res.status(400).json({ success: false, message: 'Name, email, phone and password are required.' });
    }

    if (!ageConfirmed || !acceptTerms) {
      return res.status(400).json({ success: false, message: 'You must confirm you are 18+ and accept the Terms and Privacy Policy.' });
    }

    if (!validatePassword(password)) {
      return res.status(400).json({
        success: false,
        message: 'Password must be at least 8 characters with uppercase, lowercase, number and special character.'
      });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ success: false, message: 'Invalid email format.' });
    }

    const phoneDigits = phone.replace(/\D/g, '');
    if (phoneDigits.length < 10) {
      return res.status(400).json({ success: false, message: 'Invalid phone number.' });
    }

    // Check existing email
    const { data: existing, error: checkErr } = await supabaseAdmin
      .from('users')
      .select('id')
      .eq('email', email)
      .single();

    if (checkErr && checkErr.code !== 'PGRST116') {
      return res.status(500).json({ success: false, message: 'Database error.' });
    }
    if (existing) {
      return res.status(409).json({ success: false, message: 'Email already registered.' });
    }

    // Role can only be customer or seller
    const allowedRoles = ['customer', 'seller'];
    const userRole = role && allowedRoles.includes(role) ? role : 'customer';

    bcrypt.hash(password, 12, async (hashErr, hashedPassword) => {
      if (hashErr) {
        return res.status(500).json({ success: false, message: 'Error securing password.' });
      }

      const { data: newUser, error: insertErr } = await supabaseAdmin
        .from('users')
        .insert({
          name,
          email,
          phone,
          password: hashedPassword,
          role: userRole,
          city: city || '',
          address: address || '',
          is_banned: 0
        })
        .select()
        .single();

      if (insertErr) {
        return res.status(500).json({ success: false, message: 'Could not create account.' });
      }

      const token = jwtSign({ id: newUser.id, name, email, role: userRole, pwdv: 1 });
      res.cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
        maxAge: 7 * 24 * 60 * 60 * 1000
      });

      res.status(201).json({
        success: true,
        message: 'Account created successfully.',
        user: { id: newUser.id, name, email, phone, role: userRole }
      });
    });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// Login
router.post('/login', async (req, res) => {
  try {
    const { email, password, remember } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }

    const { data: user, error } = await supabaseAdmin
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !user) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    if (user.is_banned) {
      return res.status(403).json({ success: false, message: 'Account is banned. Contact admin.' });
    }

    bcrypt.compare(password, user.password, (compareErr, isMatch) => {
      if (compareErr || !isMatch) {
        return res.status(401).json({ success: false, message: 'Invalid email or password.' });
      }

      if (user.mfa_enabled && user.totp_secret) {
        const mfaToken = jwt.sign({ id: user.id, purpose: 'mfa' }, JWT_SECRET, { expiresIn: '5m' });
        return res.json({ success: true, mfaRequired: true, mfaToken });
      }

      const token = jwtSign({ id: user.id, name: user.name, email: user.email, role: user.role, pwdv: user.token_version || 1 });
      res.cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
        maxAge: remember === false ? 24 * 60 * 60 * 1000 : 30 * 24 * 60 * 60 * 1000
      });

      res.json({
        success: true,
        message: 'Login successful.',
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          phone: user.phone,
          role: user.role,
          city: user.city,
          address: user.address,
          avatar: user.avatar,
          is_banned: user.is_banned || 0
        }
      });
    });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// Logout
router.post('/logout', (req, res) => {
  res.clearCookie('token', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict' });
  res.json({ success: true, message: 'Logged out.' });
});

// Get current user profile
router.get('/me', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, JWT_SECRET);

    const { data: user, error } = await supabaseAdmin
      .from('users')
      .select('id, name, email, phone, role, city, address, avatar, is_verified, is_banned, created_at')
      .eq('id', decoded.id)
      .single();

    if (error || !user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    res.json({ success: true, user });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

// Update profile
router.put('/profile', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, JWT_SECRET);

    const { name, phone, city, address } = req.body;

    if (phone !== undefined) {
      const phoneDigits = phone.replace(/\D/g, '');
      if (phoneDigits.length < 10) {
        return res.status(400).json({ success: false, message: 'Invalid phone number.' });
      }
    }
    if (name !== undefined && (!name || !String(name).trim())) {
      return res.status(400).json({ success: false, message: 'Name cannot be empty.' });
    }
    if (name !== undefined && String(name).length > 80) {
      return res.status(400).json({ success: false, message: 'Name is too long.' });
    }

    const patch = {};
    if (name !== undefined) patch.name = String(name).trim();
    if (phone !== undefined) patch.phone = String(phone).trim();
    if (city !== undefined) patch.city = String(city).trim();
    if (address !== undefined) patch.address = String(address).trim();

    if (Object.keys(patch).length === 0) {
      return res.status(400).json({ success: false, message: 'Nothing to update.' });
    }

    const { error } = await supabaseAdmin
      .from('users')
      .update(patch)
      .eq('id', decoded.id);

    if (error) {
      return res.status(500).json({ success: false, message: 'Update failed.' });
    }

    res.json({ success: true, message: 'Profile updated.' });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

// Change password
router.post('/change-password', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, JWT_SECRET);

    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ success: false, message: 'Both passwords required.' });
    }
    if (!validatePassword(newPassword)) {
      return res.status(400).json({
        success: false,
        message: 'New password must be at least 8 characters with uppercase, lowercase, number and special character.'
      });
    }

    const { data: user, error } = await supabaseAdmin
      .from('users')
      .select('password')
      .eq('id', decoded.id)
      .single();

    if (error || !user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    bcrypt.compare(currentPassword, user.password, (compareErr, match) => {
      if (compareErr || !match) {
        return res.status(401).json({ success: false, message: 'Current password is incorrect.' });
      }

      bcrypt.hash(newPassword, 12, async (hashErr, hash) => {
        if (hashErr) {
          return res.status(500).json({ success: false, message: 'Could not save password.' });
        }

        const { error: updateErr } = await supabaseAdmin
          .from('users')
          .update({ password: hash })
          .eq('id', decoded.id);

        if (updateErr) {
          return res.status(500).json({ success: false, message: 'Update failed.' });
        }

        // Invalidate all other existing sessions (no-op until the
        // token_version column migration is applied).
        await bumpTokenVersion(decoded.id);

        res.json({ success: true, message: 'Password changed successfully.' });
      });
    });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

// Upgrade a customer account to seller (self-service, no admin needed)
router.post('/become-seller', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const decoded = jwt.verify(token, JWT_SECRET);

    const { data: user, error } = await supabaseAdmin
      .from('users')
      .select('id, name, email, phone, role, is_banned')
      .eq('id', decoded.id)
      .single();

    if (error || !user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }
    if (user.is_banned) {
      return res.status(403).json({ success: false, message: 'Account is banned.' });
    }
    if (user.role === 'admin') {
      return res.json({ success: true, message: 'Admin already has seller access.', user });
    }
    if (user.role === 'seller') {
      return res.json({ success: true, message: 'You are already a seller.', user });
    }

    const { error: updateErr } = await supabaseAdmin
      .from('users')
      .update({ role: 'seller' })
      .eq('id', user.id);

    if (updateErr) throw updateErr;

    const newToken = jwtSign({ id: user.id, name: user.name, email: user.email, role: 'seller', pwdv: (await getTokenVersion(user.id)) || 1 });
    res.cookie('token', newToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
      maxAge: 30 * 24 * 60 * 60 * 1000
    });

    res.json({
      success: true,
      message: 'Seller access enabled.',
      user: { ...user, role: 'seller' }
    });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Could not enable seller access.' });
  }
});

function jwtSign(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}

// --- MFA (TOTP) + session token version -------------------------------
// Requires users.totp_secret / users.mfa_enabled / users.token_version
// (see supabase/mfa-token-version.sql). Until that migration is applied
// these endpoints answer 503 and login behaves exactly as before.

async function getTokenVersion(userId) {
  try {
    const { data } = await supabaseAdmin.from('users').select('token_version').eq('id', userId).maybeSingle();
    return data && data.token_version != null ? data.token_version : null;
  } catch (e) {
    return null;
  }
}

async function bumpTokenVersion(userId) {
  try {
    const current = await getTokenVersion(userId);
    if (current != null) {
      await supabaseAdmin.from('users').update({ token_version: current + 1 }).eq('id', userId);
    }
  } catch (e) { /* pre-migration: no token_version column yet */ }
}

async function loadUserById(id) {
  const { data, error } = await supabaseAdmin.from('users').select('*').eq('id', id).single();
  return (!error && data) ? data : null;
}

function sessionCookie(res, payload) {
  res.cookie('token', jwtSign(payload), {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
    maxAge: 30 * 24 * 60 * 60 * 1000
  });
}

router.post('/mfa/setup', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ success: false, message: 'Login required.' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await loadUserById(decoded.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });
    if (!('totp_secret' in user)) {
      return res.status(503).json({ success: false, message: 'MFA is not configured on the server yet (database migration pending).' });
    }
    if (user.mfa_enabled) {
      return res.status(400).json({ success: false, message: 'MFA is already enabled. Disable it first to reset.' });
    }
    const secret = generateSecret();
    const { error } = await supabaseAdmin.from('users').update({ totp_secret: secret }).eq('id', user.id);
    if (error) return res.status(500).json({ success: false, message: 'Could not save MFA secret.' });
    res.json({ success: true, secret, otpauthUrl: otpauthUri(secret, user.email) });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

router.post('/mfa/enable', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ success: false, message: 'Login required.' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await loadUserById(decoded.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });
    if (!user.totp_secret) return res.status(400).json({ success: false, message: 'Run MFA setup first.' });
    if (!verifyTotp(user.totp_secret, req.body.code)) {
      return res.status(401).json({ success: false, message: 'Invalid code.' });
    }
    const { error } = await supabaseAdmin.from('users').update({ mfa_enabled: true }).eq('id', user.id);
    if (error) return res.status(500).json({ success: false, message: 'Could not enable MFA.' });
    res.json({ success: true, message: 'MFA enabled.' });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

router.post('/mfa/disable', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ success: false, message: 'Login required.' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await loadUserById(decoded.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });
    const { password, code } = req.body;
    if (!password || !code) return res.status(400).json({ success: false, message: 'Password and code are required.' });
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ success: false, message: 'Current password is incorrect.' });
    if (!user.totp_secret || !verifyTotp(user.totp_secret, code)) {
      return res.status(401).json({ success: false, message: 'Invalid code.' });
    }
    const { error } = await supabaseAdmin.from('users').update({ mfa_enabled: false, totp_secret: null }).eq('id', user.id);
    if (error) return res.status(500).json({ success: false, message: 'Could not disable MFA.' });
    res.json({ success: true, message: 'MFA disabled.' });
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid session.' });
  }
});

router.post('/mfa/verify', async (req, res) => {
  try {
    const { code, mfaToken } = req.body;
    if (!code || !mfaToken) return res.status(400).json({ success: false, message: 'Code and MFA token are required.' });
    let decoded;
    try {
      decoded = jwt.verify(mfaToken, JWT_SECRET);
    } catch (e) {
      return res.status(401).json({ success: false, message: 'MFA session expired. Please login again.' });
    }
    if (decoded.purpose !== 'mfa') return res.status(401).json({ success: false, message: 'Invalid MFA token.' });
    const user = await loadUserById(decoded.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });
    if (user.is_banned) return res.status(403).json({ success: false, message: 'Account is banned. Contact admin.' });
    if (!user.mfa_enabled || !user.totp_secret) {
      return res.status(400).json({ success: false, message: 'MFA is not enabled for this account.' });
    }
    if (!verifyTotp(user.totp_secret, code)) return res.status(401).json({ success: false, message: 'Invalid code.' });
    sessionCookie(res, { id: user.id, name: user.name, email: user.email, role: user.role, pwdv: user.token_version || 1 });
    res.json({ success: true, message: 'Login successful.', user: { id: user.id, name: user.name, email: user.email, phone: user.phone, role: user.role } });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Could not verify MFA.' });
  }
});

module.exports = router;
